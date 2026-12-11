//! 中转轮询入口透明前置网关（Relay Front-Proxy Gateway）。
//!
//! 职责：
//! 1. 直接监听 `relay_domains` 的对外端口（同端口双协议支持 SOCKS5 与 HTTP/HTTPS CONNECT），
//!    并将后端 `sing-box` 的 `in-relay-<id>` 映射到本机回环内部端口 `127.0.0.1:<internal_port>`。
//! 2. 认证与自动切 IP 触发：
//!    - 常规凭据 `user:pass`：认证通过后直接零拷贝桥接到后端 `sing-box` 当前选中的 selector 出口；
//!    - 切 IP 凭据（如密码带 `pass/1`、`pass-1`、`pass-next`、`pass~1`、`pass+1`、`pass_next` 等，
//!      或用户名带 `user-1`、`user-next` 等后缀）：先校验基础账密，通过后**同步调用** Clash API
//!      将 `relay-auto-<id>` 切换到分组环上的下一个存活节点（刷新粘滞窗口与实时状态），
//!      随后将本次连接也直接转发到切换后的新出口，后续再用常规凭据请求即保持在该新 IP 节点。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::config_manager::{outbound_tag, DEFAULT_LISTEN_IP, DEFAULT_RELAY_USER, DEFAULT_SS_PASS};
use crate::db::Db;
use crate::subscription_fetch::BoxFut;
use crate::types::{Node, RelayDomain};
use crate::utils::safe_int;

/// 内部回环端口分配区间（避开内核临时端口段 15000..=49999 与面板节点默认段 52001..）。
pub const BACKEND_PORT_START: i64 = 61001;
pub const BACKEND_PORT_END: i64 = 65500;

/// 客户端认证握手总超时（防止慢连接占满 fd）。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 连接本机 sing-box 回环入站的超时。
const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// HTTP 代理首个请求头最大字节数。
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
/// 切 IP 时单候选快速测活超时（毫秒）与单次切换最大探测候选数。
const ROTATE_PROBE_TIMEOUT_MS: u64 = 2000;
const ROTATE_MAX_PROBE_CANDIDATES: usize = 4;
const ROTATE_TOTAL_BUDGET: Duration = Duration::from_millis(3500);

/// 支持的「切下一个 IP 节点」触发后缀（大小写不敏感）。
const ROTATE_SUFFIXES: &[&str] = &[
    "/next", "-next", "_next", "~next", "+next", "/rotate", "-rotate", "_rotate", "~rotate",
    "+rotate", "/1", "-1", "_1", "~1", "+1",
];

/// 凭据校验结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayAuthOutcome {
    /// 认证失败。
    Denied,
    /// 常规认证通过，保持当前出口直接转发。
    Normal,
    /// 基础账密验证通过且携带切 IP 后缀：先切至下一存活节点，再转发。
    RotateNext,
}

/// 常量时间字节相等比较。
fn constant_time_eq(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 若字符串以合法切 IP 后缀结尾且剥离后前缀非空，返回基础串。
pub fn strip_rotate_suffix(input: &str) -> Option<&str> {
    let lower = input.to_ascii_lowercase();
    for suffix in ROTATE_SUFFIXES {
        if lower.ends_with(suffix) && input.len() > suffix.len() {
            return input.get(..input.len() - suffix.len());
        }
    }
    None
}

/// 校验客户端提交的 `(got_user, got_pass)`：
/// 1. 优先精确匹配 `(expected_user, expected_pass)` → `Normal`（防止真实密码本身以 `-1` 结尾时误触发）；
/// 2. 其次检查密码后缀 `pass<suffix>` → `RotateNext`；
/// 3. 再次检查用户名后缀 `user<suffix>` → `RotateNext`；
/// 4. 其余一律 `Denied`。
pub fn match_relay_credentials(
    got_user: &str,
    got_pass: &str,
    expected_user: &str,
    expected_pass: &str,
) -> RelayAuthOutcome {
    if got_user == expected_user && constant_time_eq(got_pass, expected_pass) {
        return RelayAuthOutcome::Normal;
    }
    if got_user == expected_user {
        if let Some(base_pass) = strip_rotate_suffix(got_pass) {
            if constant_time_eq(base_pass, expected_pass) {
                return RelayAuthOutcome::RotateNext;
            }
        }
    }
    if constant_time_eq(got_pass, expected_pass) {
        if let Some(base_user) = strip_rotate_suffix(got_user) {
            if base_user == expected_user {
                return RelayAuthOutcome::RotateNext;
            }
        }
    }
    RelayAuthOutcome::Denied
}

/// 切 IP 动作执行器抽象（解耦协议网关与 Clash API，支持纯离线集成测试）。
pub trait RelayRotator: Send + Sync {
    /// 将指定 `relay_id`（对应 selector `relay-auto-<relay_id>`）切换到下一个存活节点，
    /// 返回切换后的目标 outbound tag（若无可用候选返回 `Ok(None)`）。
    fn rotate_next<'a>(&'a self, relay_id: &'a str) -> BoxFut<'a, Result<Option<String>, String>>;
}

/// 空切换器（仅用于无需切换后端的测试默认桩）。
#[derive(Default)]
pub struct NoopRelayRotator;

impl RelayRotator for NoopRelayRotator {
    fn rotate_next<'a>(&'a self, _relay_id: &'a str) -> BoxFut<'a, Result<Option<String>, String>> {
        Box::pin(async { Ok(None) })
    }
}

type ClashTargetFn = dyn Fn() -> (String, Option<String>) + Send + Sync;
type SwitchHookFn = dyn Fn(&str, &str) + Send + Sync;

/// 生产环境 Clash API 环形顺序切 IP 执行器。
pub struct ClashRelayRotator {
    db: Arc<Db>,
    clash_target: Arc<ClashTargetFn>,
    http: reqwest::Client,
    /// 每个 relay 独立互斥，保证同一入口并发触发切 IP 时严格按序推进。
    locks: StdMutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// 切换成功后的联动回调（例如刷新粘滞计时器、更新 Stats 当前出口）。
    hooks: StdMutex<Vec<Arc<SwitchHookFn>>>,
}

impl ClashRelayRotator {
    pub fn new(db: Arc<Db>, clash_target: Arc<ClashTargetFn>, http: reqwest::Client) -> Self {
        Self {
            db,
            clash_target,
            http,
            locks: StdMutex::new(HashMap::new()),
            hooks: StdMutex::new(Vec::new()),
        }
    }

    /// 注册切换成功回调 `fn(relay_id, new_outbound_tag)`。
    pub fn add_switch_hook<F>(&self, hook: F)
    where
        F: Fn(&str, &str) + Send + Sync + 'static,
    {
        self.hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::new(hook));
    }

    fn lock_for(&self, relay_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        // 顺手清理过多无用键（防御性上限）
        if map.len() > 256 && !map.contains_key(relay_id) {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        Arc::clone(
            map.entry(relay_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn relay_group_matches(rd: &RelayDomain, node: &Node) -> bool {
        if rd.groups.is_empty() || rd.groups.iter().any(|g| g == "ALL") {
            return true;
        }
        match node.base.group.as_deref() {
            Some(g) => rd.groups.iter().any(|x| x == g),
            None => false,
        }
    }

    async fn fetch_selector_state(
        &self,
        base: &str,
        secret: Option<&str>,
        selector_tag: &str,
    ) -> (Option<String>, HashSet<String>) {
        let url = format!(
            "{}/proxies/{}",
            base.trim_end_matches('/'),
            urlencoding::encode(selector_tag)
        );
        let mut req = self.http.get(url).timeout(Duration::from_secs(2));
        if let Some(sec) = secret.filter(|s| !s.is_empty()) {
            req = req.header("authorization", format!("Bearer {sec}"));
        }
        let Ok(resp) = req.send().await else {
            return (None, HashSet::new());
        };
        if !resp.status().is_success() {
            return (None, HashSet::new());
        }
        let Ok(body) = resp.json::<Value>().await else {
            return (None, HashSet::new());
        };
        let now = body
            .get("now")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let all = body
            .get("all")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        (now, all)
    }

    async fn probe_tag_alive(
        &self,
        base: &str,
        secret: Option<&str>,
        tag: &str,
        test_url: &str,
    ) -> bool {
        let url = format!(
            "{}/proxies/{}/delay?url={}&timeout={}",
            base.trim_end_matches('/'),
            urlencoding::encode(tag),
            urlencoding::encode(test_url),
            ROTATE_PROBE_TIMEOUT_MS
        );
        let mut req = self
            .http
            .get(url)
            .timeout(Duration::from_millis(ROTATE_PROBE_TIMEOUT_MS + 500));
        if let Some(sec) = secret.filter(|s| !s.is_empty()) {
            req = req.header("authorization", format!("Bearer {sec}"));
        }
        let Ok(resp) = req.send().await else {
            return false;
        };
        if !resp.status().is_success() {
            return false;
        }
        resp.json::<Value>()
            .await
            .ok()
            .and_then(|v| v.get("delay").and_then(|d| d.as_i64()))
            .map(|d| d > 0)
            .unwrap_or(false)
    }

    async fn select_outbound(
        &self,
        base: &str,
        secret: Option<&str>,
        selector_tag: &str,
        target_tag: &str,
    ) -> Result<(), String> {
        let url = format!(
            "{}/proxies/{}",
            base.trim_end_matches('/'),
            urlencoding::encode(selector_tag)
        );
        let mut req = self
            .http
            .put(url)
            .timeout(Duration::from_secs(2))
            .json(&json!({ "name": target_tag }));
        if let Some(sec) = secret.filter(|s| !s.is_empty()) {
            req = req.header("authorization", format!("Bearer {sec}"));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("Clash PUT 请求失败: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Clash PUT 状态码 {}", resp.status()));
        }
        Ok(())
    }
}

impl RelayRotator for ClashRelayRotator {
    fn rotate_next<'a>(&'a self, relay_id: &'a str) -> BoxFut<'a, Result<Option<String>, String>> {
        Box::pin(async move {
            let relay_mutex = self.lock_for(relay_id);
            let _guard = relay_mutex.lock().await;

            let relays = self
                .db
                .list_relay_domains()
                .map_err(|e| format!("读取 relay_domains 失败: {e}"))?;
            let Some(rd) = relays.iter().find(|r| r.id == relay_id) else {
                return Ok(None);
            };
            let mut nodes = self
                .db
                .list_nodes(None, None, None)
                .map_err(|e| format!("读取节点列表失败: {e}"))?;
            nodes.retain(|n| {
                n.base.status.as_deref() != Some("disabled") && Self::relay_group_matches(rd, n)
            });
            nodes.sort_by(|a, b| {
                a.base
                    .port
                    .unwrap_or(0)
                    .cmp(&b.base.port.unwrap_or(0))
                    .then_with(|| a.id.cmp(&b.id))
            });

            let settings = self
                .db
                .get_setting_or("system", json!({}))
                .unwrap_or_else(|_| json!({}));
            let test_url = crate::scheduler::normalize_test_url(
                settings.get("testUrl").and_then(|v| v.as_str()),
            );

            let (base, secret) = (self.clash_target)();
            let selector_tag = format!("relay-auto-{relay_id}");
            let (current_tag, selector_all) = self
                .fetch_selector_state(&base, secret.as_deref(), &selector_tag)
                .await;

            let mut ring: Vec<(String, bool)> = nodes
                .iter()
                .map(|n| {
                    let tag = outbound_tag(&n.base.protocol, n.base.port.unwrap_or(0));
                    let online = n.base.status.as_deref() == Some("online");
                    (tag, online)
                })
                .filter(|(tag, _)| {
                    tag != "direct" && (selector_all.is_empty() || selector_all.contains(tag))
                })
                .collect();
            // 去重防同端口异常脏行
            let mut seen = HashSet::new();
            ring.retain(|(tag, _)| seen.insert(tag.clone()));

            if ring.is_empty() {
                return Ok(None);
            }
            if ring.len() == 1 {
                return Ok(Some(ring[0].0.clone()));
            }

            let start_idx = current_tag
                .as_deref()
                .and_then(|cur| ring.iter().position(|(t, _)| t == cur))
                .map(|idx| (idx + 1) % ring.len())
                .unwrap_or(0);

            let mut online_cands: Vec<String> = Vec::new();
            let mut fallback_cands: Vec<String> = Vec::new();
            for offset in 0..ring.len() {
                let (tag, is_online) = &ring[(start_idx + offset) % ring.len()];
                if current_tag.as_deref() == Some(tag.as_str()) {
                    continue;
                }
                if *is_online {
                    online_cands.push(tag.clone());
                } else {
                    fallback_cands.push(tag.clone());
                }
            }
            let mut ordered_cands = online_cands;
            ordered_cands.extend(fallback_cands);
            if ordered_cands.is_empty() {
                return Ok(current_tag);
            }

            let deadline = tokio::time::Instant::now() + ROTATE_TOTAL_BUDGET;
            let mut chosen: Option<String> = None;
            for cand in ordered_cands.iter().take(ROTATE_MAX_PROBE_CANDIDATES) {
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
                let ok = tokio::time::timeout(
                    remain,
                    self.probe_tag_alive(&base, secret.as_deref(), cand, &test_url),
                )
                .await
                .unwrap_or(false);
                if ok {
                    chosen = Some(cand.clone());
                    break;
                }
            }
            // 快速测活全超时（例如探测目标短时抖动）时，按环推进到首个优先候选，确保切 IP 指令生效。
            let target = chosen.unwrap_or_else(|| ordered_cands[0].clone());

            self.select_outbound(&base, secret.as_deref(), &selector_tag, &target)
                .await?;

            let hooks = self.hooks.lock().unwrap_or_else(|e| e.into_inner()).clone();
            for hook in hooks {
                hook(relay_id, &target);
            }
            tracing::info!(
                relay_id = %relay_id,
                selector = %selector_tag,
                from = ?current_tag,
                to = %target,
                "中转入口收到切 IP 链接请求，已切换至下一节点"
            );
            Ok(Some(target))
        })
    }
}

/// 单条中转入口运行期路由配置（支持无损热更新账密与后端回环端口）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayRoute {
    pub relay_id: String,
    pub backend_port: u16,
    pub expected_user: String,
    pub expected_pass: String,
}

struct ActiveListener {
    bind_addr: SocketAddr,
    route: Arc<RwLock<RelayRoute>>,
    stop_tx: watch::Sender<bool>,
    join: tokio::task::JoinHandle<()>,
}

/// 中转入口透明前置网关：管理所有 `relay_domains` 的对外端口监听与内部回环端口规划。
pub struct RelayGateway {
    rotator: Arc<dyn RelayRotator>,
    /// relay_id -> 稳定分配的本机回环内部端口（供 sing-box `in-relay-<id>` 监听）。
    backend_ports: StdMutex<BTreeMap<String, u16>>,
    /// relay_id -> 正在运行的对外监听器。
    listeners: tokio::sync::Mutex<BTreeMap<String, ActiveListener>>,
}

impl std::fmt::Debug for RelayGateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ports = self
            .backend_ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        f.debug_struct("RelayGateway")
            .field("backend_ports", &ports)
            .finish_non_exhaustive()
    }
}

impl RelayGateway {
    pub fn new(rotator: Arc<dyn RelayRotator>) -> Self {
        Self {
            rotator,
            backend_ports: StdMutex::new(BTreeMap::new()),
            listeners: tokio::sync::Mutex::new(BTreeMap::new()),
        }
    }

    /// 当前已缓存的 `relay_id -> backend_port` 快照。
    pub fn assigned_backend_ports(&self) -> BTreeMap<String, i64> {
        self.backend_ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), i64::from(*v)))
            .collect()
    }

    /// 为本次配置构建规划每个有效 `relay_domains` 对应的 `127.0.0.1` 内部端口。
    ///
    /// 幂等性保证：只要某 `relay_id` 已分配的内部端口不与 `forbidden_ports` 冲突，
    /// 始终返回相同端口号，确保 `ConfigManager::config_unchanged` 不会误判配置变动。
    pub fn plan_backend_ports(
        &self,
        nodes: &[Value],
        relay_domains: &[Value],
        settings: &Value,
        clash_port: i64,
    ) -> BTreeMap<String, i64> {
        let mut forbidden =
            crate::config_manager::plan_inbound_ports(nodes, relay_domains, settings);
        if (1..=65535).contains(&clash_port) {
            forbidden.insert(clash_port);
        }
        if let Some(arr) = settings.get("reservedPorts").and_then(|v| v.as_array()) {
            for item in arr {
                let p = safe_int(item, 0);
                if (1..=65535).contains(&p) {
                    forbidden.insert(p);
                }
            }
        }

        // 按 build_config 相同口径筛出有效且不重复的 relay_domains
        let mut used_public: BTreeSet<i64> = nodes
            .iter()
            .filter(|n| n.get("status").and_then(|v| v.as_str()) != Some("disabled"))
            .map(|n| safe_int(&n.get("port").cloned().unwrap_or(json!(0)), 0))
            .filter(|p| (1..=65535).contains(p))
            .collect();
        let mut valid_ids: Vec<String> = Vec::new();
        for rd in relay_domains {
            let rd_id = rd
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let rd_port = safe_int(&rd.get("port").cloned().unwrap_or(json!(0)), 0);
            if rd_id.is_empty() || !(1..=65535).contains(&rd_port) || used_public.contains(&rd_port)
            {
                continue;
            }
            used_public.insert(rd_port);
            valid_ids.push(rd_id);
        }

        let valid_set: HashSet<&str> = valid_ids.iter().map(|s| s.as_str()).collect();
        let mut guard = self.backend_ports.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|id, _| valid_set.contains(id.as_str()));

        let mut taken = forbidden;
        for id in &valid_ids {
            if let Some(&existing) = guard.get(id) {
                let p = i64::from(existing);
                if !taken.contains(&p) {
                    taken.insert(p);
                } else {
                    guard.remove(id);
                }
            }
        }

        for id in valid_ids {
            if guard.contains_key(&id) {
                continue;
            }
            let mut chosen: Option<u16> = None;
            for cand in BACKEND_PORT_START..=BACKEND_PORT_END {
                if taken.contains(&cand) {
                    continue;
                }
                let port_u16 = cand as u16;
                if std::net::TcpListener::bind(("127.0.0.1", port_u16)).is_ok() {
                    chosen = Some(port_u16);
                    break;
                }
            }
            if let Some(port_u16) = chosen {
                taken.insert(i64::from(port_u16));
                guard.insert(id, port_u16);
            }
        }

        guard
            .iter()
            .map(|(k, v)| (k.clone(), i64::from(*v)))
            .collect()
    }

    /// 从已生成的 `sing-box` 配置 JSON 与 DB `relay_domains` 同步对外监听器。
    ///
    /// - 对外地址与端口不变的入口：仅原子刷新内存 `RelayRoute`（账密与后端端口），不断已有连接；
    /// - 新增或改端口的入口：重新绑定 `listen_ip:rd_port`；
    /// - 已删除的入口：平滑停止对应监听协程并释放端口。
    pub async fn sync_with_config(
        &self,
        config: &Value,
        relay_domains: &[Value],
        settings: &Value,
    ) -> Result<(), String> {
        let listen_ip_str = settings
            .get("listenIp")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_LISTEN_IP);
        let listen_ip: IpAddr = listen_ip_str
            .trim()
            .parse()
            .unwrap_or_else(|_| IpAddr::from([0, 0, 0, 0]));

        // 从 config["inbounds"] 提取每个 in-relay-<id> 实际写入的 listen_port 和账密
        let mut backend_map: HashMap<String, (u16, String, String)> = HashMap::new();
        if let Some(inbounds) = config.get("inbounds").and_then(|v| v.as_array()) {
            for ib in inbounds {
                let Some(tag) = ib.get("tag").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Some(rd_id) = tag.strip_prefix("in-relay-") else {
                    continue;
                };
                let listen = ib.get("listen").and_then(|v| v.as_str()).unwrap_or("");
                // 只有被映射到 127.0.0.1 回环的 in-relay-<id> 才需要网关接管对外端口
                if listen != "127.0.0.1" {
                    continue;
                }
                let bp = safe_int(&ib.get("listen_port").cloned().unwrap_or(json!(0)), 0);
                if !(1..=65535).contains(&bp) {
                    continue;
                }
                let user = ib
                    .get("users")
                    .and_then(|u| u.get(0))
                    .and_then(|u| u.get("username"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_RELAY_USER)
                    .to_string();
                let pass = ib
                    .get("users")
                    .and_then(|u| u.get(0))
                    .and_then(|u| u.get("password"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_SS_PASS)
                    .to_string();
                backend_map.insert(rd_id.to_string(), (bp as u16, user, pass));
            }
        }

        let mut desired: BTreeMap<String, (SocketAddr, RelayRoute)> = BTreeMap::new();
        for rd in relay_domains {
            let rd_id = rd
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let public_port = safe_int(&rd.get("port").cloned().unwrap_or(json!(0)), 0);
            if rd_id.is_empty() || !(1..=65535).contains(&public_port) {
                continue;
            }
            let Some(&(backend_port, ref user, ref pass)) = backend_map.get(&rd_id) else {
                continue;
            };
            let bind_addr = SocketAddr::new(listen_ip, public_port as u16);
            let route = RelayRoute {
                relay_id: rd_id.clone(),
                backend_port,
                expected_user: user.clone(),
                expected_pass: pass.clone(),
            };
            desired.insert(rd_id, (bind_addr, route));
        }

        self.reconcile_desired(desired).await
    }

    /// 直接按目标路由表调和监听器（测试与生产共用）。
    pub async fn reconcile_desired(
        &self,
        desired: BTreeMap<String, (SocketAddr, RelayRoute)>,
    ) -> Result<(), String> {
        let mut active = self.listeners.lock().await;

        // 1. 先停掉已删除或改了对外监听地址/端口的旧监听器（释放旧端口避免同端口换 IP 冲突）
        let to_remove: Vec<String> = active
            .iter()
            .filter_map(|(id, item)| match desired.get(id) {
                Some((addr, _)) if *addr == item.bind_addr => None,
                _ => Some(id.clone()),
            })
            .collect();
        for id in to_remove {
            if let Some(old) = active.remove(&id) {
                let _ = old.stop_tx.send(true);
                old.join.abort();
            }
        }

        // 2. 更新保留监听器的内存路由，或为新增/改端口条目绑定新 TcpListener
        let mut newly_bound: Vec<(String, TcpListener, SocketAddr, RelayRoute)> = Vec::new();
        for (id, (bind_addr, route)) in desired {
            if let Some(existing) = active.get(&id) {
                *existing.route.write().unwrap_or_else(|e| e.into_inner()) = route;
                continue;
            }
            match TcpListener::bind(bind_addr).await {
                Ok(listener) => {
                    newly_bound.push((id, listener, bind_addr, route));
                }
                Err(e) => {
                    return Err(format!("中转入口端口绑定失败 ({bind_addr}): {e}"));
                }
            }
        }

        for (id, listener, bind_addr, route) in newly_bound {
            let route_arc = Arc::new(RwLock::new(route));
            let (stop_tx, stop_rx) = watch::channel(false);
            let rotator = Arc::clone(&self.rotator);
            let route_for_loop = Arc::clone(&route_arc);
            let join = tokio::spawn(async move {
                accept_loop(listener, route_for_loop, rotator, stop_rx).await;
            });
            active.insert(
                id,
                ActiveListener {
                    bind_addr,
                    route: route_arc,
                    stop_tx,
                    join,
                },
            );
        }

        Ok(())
    }

    /// 停止全部对外监听器（sing-box 停止时联动调用）。
    pub async fn stop_all(&self) {
        let mut active = self.listeners.lock().await;
        for (_, item) in std::mem::take(&mut *active) {
            let _ = item.stop_tx.send(true);
            item.join.abort();
        }
    }

    /// 当前活跃对外监听端口列表（调试与测试断言用）。
    pub async fn active_ports(&self) -> Vec<u16> {
        let active = self.listeners.lock().await;
        active.values().map(|v| v.bind_addr.port()).collect()
    }
}

async fn accept_loop(
    listener: TcpListener,
    route: Arc<RwLock<RelayRoute>>,
    rotator: Arc<dyn RelayRotator>,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let snap = route.read().unwrap_or_else(|e| e.into_inner()).clone();
                        let rot = Arc::clone(&rotator);
                        tokio::spawn(async move {
                            let _ = handle_client_conn(stream, snap, rot).await;
                        });
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "中转前置网关 accept 瞬时错误");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }
}

async fn handle_client_conn(
    mut client: TcpStream,
    route: RelayRoute,
    rotator: Arc<dyn RelayRotator>,
) -> std::io::Result<()> {
    let _ = client.set_nodelay(true);
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read(&mut first))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "handshake timeout"))??;
    if n == 0 {
        return Ok(());
    }
    if first[0] == 0x05 {
        handle_socks5_conn(client, route, rotator).await
    } else if first[0].is_ascii_alphabetic() {
        handle_http_conn(client, first[0], route, rotator).await
    } else {
        Ok(())
    }
}

async fn handle_socks5_conn(
    mut client: TcpStream,
    route: RelayRoute,
    rotator: Arc<dyn RelayRotator>,
) -> std::io::Result<()> {
    let outcome = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        // 1. 读取客户端认证方法列表（首字节 0x05 已消费）
        let mut nmethods_buf = [0u8; 1];
        client.read_exact(&mut nmethods_buf).await?;
        let nmethods = nmethods_buf[0] as usize;
        if nmethods == 0 {
            client.write_all(&[0x05, 0xFF]).await?;
            return Ok::<Option<RelayAuthOutcome>, std::io::Error>(None);
        }
        let mut methods = vec![0u8; nmethods];
        client.read_exact(&mut methods).await?;
        if !methods.contains(&0x02) {
            client.write_all(&[0x05, 0xFF]).await?;
            return Ok(None);
        }
        client.write_all(&[0x05, 0x02]).await?;

        // 2. RFC 1929 用户名密码子协商: [0x01, ULEN, UNAME, PLEN, PASSWD]
        let mut ver = [0u8; 1];
        client.read_exact(&mut ver).await?;
        if ver[0] != 0x01 {
            return Ok(None);
        }
        let mut ulen_buf = [0u8; 1];
        client.read_exact(&mut ulen_buf).await?;
        let mut uname_bytes = vec![0u8; ulen_buf[0] as usize];
        if !uname_bytes.is_empty() {
            client.read_exact(&mut uname_bytes).await?;
        }
        let mut plen_buf = [0u8; 1];
        client.read_exact(&mut plen_buf).await?;
        let mut pass_bytes = vec![0u8; plen_buf[0] as usize];
        if !pass_bytes.is_empty() {
            client.read_exact(&mut pass_bytes).await?;
        }

        let auth = match (
            std::str::from_utf8(&uname_bytes),
            std::str::from_utf8(&pass_bytes),
        ) {
            (Ok(u), Ok(p)) => {
                match_relay_credentials(u, p, &route.expected_user, &route.expected_pass)
            }
            _ => RelayAuthOutcome::Denied,
        };
        if auth == RelayAuthOutcome::Denied {
            client.write_all(&[0x01, 0x01]).await?;
            return Ok(None);
        }
        Ok(Some(auth))
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "socks5 auth timeout"))??;

    let Some(auth) = outcome else {
        return Ok(());
    };

    // 3. 若命中切 IP 后缀，在回复客户端认证成功前同步完成 selector 切换，彻底消除时序竞态！
    if auth == RelayAuthOutcome::RotateNext {
        if let Err(e) = rotator.rotate_next(&route.relay_id).await {
            tracing::warn!(relay_id = %route.relay_id, error = %e, "切 IP 失败，继续转发当前出口");
        }
    }

    // 4. 连接本机 sing-box 回环入站并完成内部 SOCKS5 认证握手
    let backend_addr = SocketAddr::from(([127, 0, 0, 1], route.backend_port));
    let mut backend = match connect_and_auth_backend_socks5(
        backend_addr,
        &route.expected_user,
        &route.expected_pass,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                relay_id = %route.relay_id,
                backend = %backend_addr,
                error = %e,
                "连接后端 sing-box 回环入站失败"
            );
            // 认证已通过，但上游代理未就绪：先回认证成功再在请求阶段回 General Failure，或直接关闭
            let _ = client.write_all(&[0x01, 0x00]).await;
            let mut discard = [0u8; 64];
            let _ = tokio::time::timeout(Duration::from_secs(1), client.read(&mut discard)).await;
            let _ = client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    // 5. 通知客户端认证通过，随后原样双向零拷贝透传 SOCKS5 命令帧与全部数据流
    client.write_all(&[0x01, 0x00]).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut backend).await;
    Ok(())
}

async fn connect_and_auth_backend_socks5(
    addr: SocketAddr,
    user: &str,
    pass: &str,
) -> std::io::Result<TcpStream> {
    let mut stream = tokio::time::timeout(BACKEND_CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "backend connect timeout")
        })??;
    let _ = stream.set_nodelay(true);

    tokio::time::timeout(BACKEND_CONNECT_TIMEOUT, async {
        stream.write_all(&[0x05, 0x01, 0x02]).await?;
        let mut method_reply = [0u8; 2];
        stream.read_exact(&mut method_reply).await?;
        if method_reply[0] != 0x05 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid socks5 backend version",
            ));
        }
        if method_reply[1] == 0x02 {
            let ub = user.as_bytes();
            let pb = pass.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "backend credentials exceed 255 bytes",
                ));
            }
            let mut frame = Vec::with_capacity(3 + ub.len() + pb.len());
            frame.push(0x01);
            frame.push(ub.len() as u8);
            frame.extend_from_slice(ub);
            frame.push(pb.len() as u8);
            frame.extend_from_slice(pb);
            stream.write_all(&frame).await?;
            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await?;
            if auth_reply[1] != 0x00 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "backend socks5 auth rejected",
                ));
            }
        } else if method_reply[1] != 0x00 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "backend socks5 method rejected",
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "backend handshake timeout")
    })??;

    Ok(stream)
}

async fn handle_http_conn(
    mut client: TcpStream,
    first_byte: u8,
    route: RelayRoute,
    rotator: Arc<dyn RelayRotator>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    buf.push(first_byte);

    let header_end = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(pos) = find_double_crlf(&buf) {
                return Ok::<Option<usize>, std::io::Error>(Some(pos));
            }
            if buf.len() >= MAX_HTTP_HEADER_BYTES {
                return Ok(None);
            }
            let n = client.read(&mut tmp).await?;
            if n == 0 {
                return Ok(None);
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "http header timeout"))??;

    let Some(end_pos) = header_end else {
        return Ok(());
    };

    let head_bytes = &buf[..end_pos];
    let rest_bytes = &buf[end_pos + 4..];
    let Ok(head_str) = std::str::from_utf8(head_bytes) else {
        return Ok(());
    };

    let mut lines = head_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        return Ok(());
    };
    let is_connect = request_line
        .split_whitespace()
        .next()
        .map(|m| m.eq_ignore_ascii_case("CONNECT"))
        .unwrap_or(false);

    let mut got_creds: Option<(String, String)> = None;
    let mut kept_headers: Vec<&str> = Vec::new();
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let trimmed_name = name.trim();
            if trimmed_name.eq_ignore_ascii_case("Proxy-Authorization") {
                got_creds = decode_basic_auth(val.trim());
                continue;
            }
            if !is_connect
                && (trimmed_name.eq_ignore_ascii_case("Proxy-Connection")
                    || trimmed_name.eq_ignore_ascii_case("Connection"))
            {
                continue;
            }
        }
        kept_headers.push(line);
    }

    let auth = match got_creds {
        Some((ref u, ref p)) => {
            match_relay_credentials(u, p, &route.expected_user, &route.expected_pass)
        }
        None => RelayAuthOutcome::Denied,
    };
    if auth == RelayAuthOutcome::Denied {
        let resp = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Aura Relay\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        let _ = client.write_all(resp).await;
        return Ok(());
    }

    if auth == RelayAuthOutcome::RotateNext {
        if let Err(e) = rotator.rotate_next(&route.relay_id).await {
            tracing::warn!(relay_id = %route.relay_id, error = %e, "HTTP 代理触发切 IP 失败，继续转发");
        }
    }

    let backend_addr = SocketAddr::from(([127, 0, 0, 1], route.backend_port));
    let mut backend =
        match tokio::time::timeout(BACKEND_CONNECT_TIMEOUT, TcpStream::connect(backend_addr)).await
        {
            Ok(Ok(s)) => s,
            _ => {
                let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
                return Ok(());
            }
        };
    let _ = backend.set_nodelay(true);

    let backend_basic = BASE64.encode(format!("{}:{}", route.expected_user, route.expected_pass));
    let mut rewritten = String::with_capacity(head_str.len() + 128);
    rewritten.push_str(request_line);
    rewritten.push_str("\r\n");
    rewritten.push_str("Proxy-Authorization: Basic ");
    rewritten.push_str(&backend_basic);
    rewritten.push_str("\r\n");
    for h in kept_headers {
        if !h.is_empty() {
            rewritten.push_str(h);
            rewritten.push_str("\r\n");
        }
    }
    if !is_connect {
        // 明文非 CONNECT 请求关闭单连接复用，确保下一次携带切 IP 凭据的请求必定走网关鉴权握手
        rewritten.push_str("Connection: close\r\n");
    }
    rewritten.push_str("\r\n");

    backend.write_all(rewritten.as_bytes()).await?;
    if !rest_bytes.is_empty() {
        backend.write_all(rest_bytes).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut backend).await;
    Ok(())
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_basic_auth(header_val: &str) -> Option<(String, String)> {
    let mut parts = header_val.split_whitespace();
    let scheme = parts.next()?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let encoded = parts.next()?;
    let raw = BASE64.decode(encoded.as_bytes()).ok()?;
    let decoded = std::str::from_utf8(&raw).ok()?;
    let (u, p) = decoded.split_once(':')?;
    Some((u.to_string(), p.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn credential_matching_supports_normal_and_rotation_suffixes() {
        // 1. 常规匹配
        assert_eq!(
            match_relay_credentials(
                "relayuser123",
                "relaypass123",
                "relayuser123",
                "relaypass123"
            ),
            RelayAuthOutcome::Normal
        );

        // 2. 用户提议的 `/1` 以及免 URL 编码后缀 `-1`, `-next`, `~1`, `+1`, `/rotate` 等
        for suffix in [
            "/1", "-1", "_1", "~1", "+1", "/next", "-next", "_next", "/rotate", "-ROTATE",
        ] {
            let p = format!("relaypass123{suffix}");
            assert_eq!(
                match_relay_credentials("relayuser123", &p, "relayuser123", "relaypass123"),
                RelayAuthOutcome::RotateNext,
                "password suffix {suffix} should trigger RotateNext"
            );
            let u = format!("relayuser123{suffix}");
            assert_eq!(
                match_relay_credentials(&u, "relaypass123", "relayuser123", "relaypass123"),
                RelayAuthOutcome::RotateNext,
                "username suffix {suffix} should trigger RotateNext"
            );
        }

        // 3. 真实密码本身以 `-1` 结尾时，精确输入不误触发，再加后缀才触发
        assert_eq!(
            match_relay_credentials("u", "secret-1", "u", "secret-1"),
            RelayAuthOutcome::Normal
        );
        assert_eq!(
            match_relay_credentials("u", "secret-1/1", "u", "secret-1"),
            RelayAuthOutcome::RotateNext
        );
        assert_eq!(
            match_relay_credentials("u", "secret-1-next", "u", "secret-1"),
            RelayAuthOutcome::RotateNext
        );

        // 4. 错误密码加 `/1` 必须拒绝（防未授权刷切 IP）
        assert_eq!(
            match_relay_credentials(
                "relayuser123",
                "wrongpass/1",
                "relayuser123",
                "relaypass123"
            ),
            RelayAuthOutcome::Denied
        );
        assert_eq!(
            match_relay_credentials(
                "wronguser-next",
                "relaypass123",
                "relayuser123",
                "relaypass123"
            ),
            RelayAuthOutcome::Denied
        );
        // 5. 未知数字后缀（如 `-2026`）不误触发
        assert_eq!(
            match_relay_credentials(
                "relayuser123",
                "relaypass123-2026",
                "relayuser123",
                "relaypass123"
            ),
            RelayAuthOutcome::Denied
        );
    }

    struct MockDynamicBackend {
        current_node: Arc<AtomicUsize>,
        nodes: Vec<&'static str>,
    }

    impl RelayRotator for MockDynamicBackend {
        fn rotate_next<'a>(
            &'a self,
            _relay_id: &'a str,
        ) -> BoxFut<'a, Result<Option<String>, String>> {
            Box::pin(async move {
                let prev = self.current_node.load(Ordering::SeqCst);
                let next = (prev + 1) % self.nodes.len();
                self.current_node.store(next, Ordering::SeqCst);
                Ok(Some(self.nodes[next].to_string()))
            })
        }
    }

    /// 启动一个最小模拟 sing-box mixed 入站（同时支持 SOCKS5 与 HTTP 代理），
    /// 返回当前选中的模拟节点出口 IP，用于端到端验证「带 /1 请求一次即切下一个 IP 节点」！
    async fn spawn_mock_singbox_mixed(
        expected_user: &'static str,
        expected_pass: &'static str,
        current_node: Arc<AtomicUsize>,
        exit_ips: Vec<&'static str>,
    ) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let cur = Arc::clone(&current_node);
                let ips = exit_ips.clone();
                tokio::spawn(async move {
                    let mut first = [0u8; 1];
                    if s.read_exact(&mut first).await.is_err() {
                        return;
                    }
                    let ip = ips[cur.load(Ordering::SeqCst)];
                    if first[0] == 0x05 {
                        // SOCKS5 auth
                        let mut nm = [0u8; 1];
                        s.read_exact(&mut nm).await.unwrap();
                        let mut ms = vec![0u8; nm[0] as usize];
                        s.read_exact(&mut ms).await.unwrap();
                        s.write_all(&[0x05, 0x02]).await.unwrap();
                        let mut ver = [0u8; 1];
                        s.read_exact(&mut ver).await.unwrap();
                        let mut ul = [0u8; 1];
                        s.read_exact(&mut ul).await.unwrap();
                        let mut u = vec![0u8; ul[0] as usize];
                        s.read_exact(&mut u).await.unwrap();
                        let mut pl = [0u8; 1];
                        s.read_exact(&mut pl).await.unwrap();
                        let mut p = vec![0u8; pl[0] as usize];
                        s.read_exact(&mut p).await.unwrap();
                        if u != expected_user.as_bytes() || p != expected_pass.as_bytes() {
                            let _ = s.write_all(&[0x01, 0x01]).await;
                            return;
                        }
                        s.write_all(&[0x01, 0x00]).await.unwrap();
                        // SOCKS5 CONNECT cmd: [0x05, 0x01, 0x00, ATYP, ...]
                        let mut hdr = [0u8; 4];
                        s.read_exact(&mut hdr).await.unwrap();
                        match hdr[3] {
                            0x01 => {
                                let mut rest = [0u8; 6];
                                s.read_exact(&mut rest).await.unwrap();
                            }
                            0x03 => {
                                let mut dlen = [0u8; 1];
                                s.read_exact(&mut dlen).await.unwrap();
                                let mut rest = vec![0u8; dlen[0] as usize + 2];
                                s.read_exact(&mut rest).await.unwrap();
                            }
                            _ => return,
                        }
                        s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                            .await
                            .unwrap();
                        // 读完客户端 HTTP 请求并返回当前节点的模拟出口 IP
                        let mut req_buf = [0u8; 512];
                        let _ = s.read(&mut req_buf).await;
                        // 重新读最新选中的出口 IP
                        let active_ip = ips[cur.load(Ordering::SeqCst)];
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            active_ip.len(),
                            active_ip
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        // HTTP proxy
                        let mut buf = vec![first[0]];
                        let mut tmp = [0u8; 1024];
                        while find_double_crlf(&buf).is_none() {
                            let n = s.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let head = String::from_utf8_lossy(&buf);
                        let expected_b64 =
                            BASE64.encode(format!("{expected_user}:{expected_pass}"));
                        if !head.contains(&format!("Proxy-Authorization: Basic {expected_b64}")) {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 407 Unauthorized\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            return;
                        }
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            ip.len(),
                            ip
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });
        port
    }

    async fn socks5_fetch_ip(proxy_port: u16, user: &str, pass: &str) -> Result<String, String> {
        let mut s = TcpStream::connect(("127.0.0.1", proxy_port))
            .await
            .map_err(|e| e.to_string())?;
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut mr = [0u8; 2];
        s.read_exact(&mut mr).await.unwrap();
        assert_eq!(mr, [0x05, 0x02]);

        let mut auth = vec![0x01, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        s.write_all(&auth).await.unwrap();
        let mut ar = [0u8; 2];
        s.read_exact(&mut ar).await.unwrap();
        if ar[1] != 0x00 {
            return Err("auth rejected".into());
        }

        // CONNECT 1.1.1.1:80
        s.write_all(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0, 80])
            .await
            .unwrap();
        let mut cr = [0u8; 10];
        s.read_exact(&mut cr).await.unwrap();
        assert_eq!(cr[1], 0x00);

        s.write_all(b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let text = String::from_utf8_lossy(&out);
        Ok(text.split("\r\n\r\n").nth(1).unwrap_or("").to_string())
    }

    #[tokio::test]
    async fn socks5_and_http_rotation_link_switches_to_next_ip_persistently() {
        let current_node = Arc::new(AtomicUsize::new(0));
        let exit_ips = vec!["198.51.100.1", "198.51.100.2", "198.51.100.3"];
        let backend_port = spawn_mock_singbox_mixed(
            "relayuser123",
            "relaypass123",
            Arc::clone(&current_node),
            exit_ips.clone(),
        )
        .await;

        let rotator = Arc::new(MockDynamicBackend {
            current_node: Arc::clone(&current_node),
            nodes: exit_ips,
        });
        let gw = RelayGateway::new(rotator);

        // 找一个空闲本地端口给网关监听
        let probe_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let public_port = probe_l.local_addr().unwrap().port();
        drop(probe_l);

        let mut desired = BTreeMap::new();
        desired.insert(
            "r1".to_string(),
            (
                SocketAddr::from(([127, 0, 0, 1], public_port)),
                RelayRoute {
                    relay_id: "r1".to_string(),
                    backend_port,
                    expected_user: "relayuser123".to_string(),
                    expected_pass: "relaypass123".to_string(),
                },
            ),
        );
        gw.reconcile_desired(desired).await.unwrap();

        // 1. 常规 SOCKS5 请求 → 节点 1 (198.51.100.1)
        assert_eq!(
            socks5_fetch_ip(public_port, "relayuser123", "relaypass123")
                .await
                .unwrap(),
            "198.51.100.1"
        );
        // 再次常规请求 → 保持节点 1
        assert_eq!(
            socks5_fetch_ip(public_port, "relayuser123", "relaypass123")
                .await
                .unwrap(),
            "198.51.100.1"
        );

        // 2. 用 `relaypass123/1` 请求一次 → 自动切到节点 2 (198.51.100.2)
        assert_eq!(
            socks5_fetch_ip(public_port, "relayuser123", "relaypass123/1")
                .await
                .unwrap(),
            "198.51.100.2"
        );
        // 3. 换回正常 `relaypass123` 请求 → 已经稳定保持在新的节点 2！
        assert_eq!(
            socks5_fetch_ip(public_port, "relayuser123", "relaypass123")
                .await
                .unwrap(),
            "198.51.100.2"
        );

        // 4. 用 URL 免转义的 `relaypass123-1` 再请求一次 → 切到节点 3 (198.51.100.3)
        assert_eq!(
            socks5_fetch_ip(public_port, "relayuser123", "relaypass123-1")
                .await
                .unwrap(),
            "198.51.100.3"
        );
        assert_eq!(
            socks5_fetch_ip(public_port, "relayuser123", "relaypass123")
                .await
                .unwrap(),
            "198.51.100.3"
        );

        // 5. HTTP 代理协议带 `relaypass123-next` 同样触发切回节点 1 并重写后端 Basic 头成功转发！
        let client = reqwest::Client::builder()
            .proxy(
                reqwest::Proxy::http(format!(
                    "http://relayuser123:relaypass123-next@127.0.0.1:{public_port}"
                ))
                .unwrap(),
            )
            .build()
            .unwrap();
        let body = client
            .get("http://api.ipify.org/")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "198.51.100.1");

        // 6. 错误密码带 `/1` 必须被拒绝且绝不切走当前节点 1
        assert!(socks5_fetch_ip(public_port, "relayuser123", "badpass/1")
            .await
            .is_err());
        assert_eq!(
            socks5_fetch_ip(public_port, "relayuser123", "relaypass123")
                .await
                .unwrap(),
            "198.51.100.1"
        );

        gw.stop_all().await;
    }

    #[test]
    fn backend_port_planning_is_idempotent_and_avoids_conflicts() {
        let gw = RelayGateway::new(Arc::new(NoopRelayRotator));
        let nodes = vec![json!({"id": "n1", "port": 61001, "status": "online"})];
        let relays = vec![
            json!({"id": "r1", "port": 33440}),
            json!({"id": "r2", "port": 33441}),
        ];
        let p1 = gw.plan_backend_ports(&nodes, &relays, &json!({}), 9095);
        assert_eq!(p1.len(), 2);
        assert_ne!(p1["r1"], 61001, "不得与已有节点端口冲突");
        assert_ne!(p1["r1"], p1["r2"], "不同 relay 内部端口必须互异");

        // 再次规划必须稳定返回完全一致的端口（防止 config_unchanged 抖动）
        let p2 = gw.plan_backend_ports(&nodes, &relays, &json!({}), 9095);
        assert_eq!(p1, p2);
    }

    #[tokio::test]
    async fn clash_relay_rotator_skips_dead_candidate_and_advances_ring() {
        use axum::{
            extract::{Path, State},
            routing::get,
            Json, Router,
        };

        let db = Arc::new(Db::open_in_memory().unwrap());
        db.init_db().unwrap();
        for (name, port) in [("n1", 52001), ("n2", 52002), ("n3", 52003)] {
            let created = db
                .create_node(&crate::types::NodeCreate {
                    name: name.into(),
                    protocol: "socks5".into(),
                    port: Some(port),
                    group: Some("KR".into()),
                    status: Some("online".into()),
                    raw_config: Some(json!({"server": "1.2.3.4", "server_port": 1080})),
                    ..Default::default()
                })
                .unwrap();
            let _ = created;
        }
        db.upsert_relay_domains(&[RelayDomain {
            id: "r1".into(),
            domain: "krh.zemeil.cyou".into(),
            port: 33440,
            auth_user: Some("relayuser123".into()),
            auth_pass: Some("relaypass123".into()),
            groups: vec!["KR".into()],
        }])
        .unwrap();

        // 启动真实本地 Mock Clash API 服务器：n2 测活超时/504，n1 和 n3 存活
        let current_sel = Arc::new(StdMutex::new("out-socks5-52001".to_string()));
        let app = Router::new()
            .route(
                "/proxies/:tag",
                get(
                    |Path(tag): Path<String>, State(sel): State<Arc<StdMutex<String>>>| async move {
                        assert_eq!(tag, "relay-auto-r1");
                        let now = sel.lock().unwrap().clone();
                        Json(json!({
                            "now": now,
                            "all": ["out-socks5-52001", "out-socks5-52002", "out-socks5-52003"]
                        }))
                    },
                )
                .put(
                    |Path(tag): Path<String>,
                     State(sel): State<Arc<StdMutex<String>>>,
                     Json(body): Json<Value>| async move {
                        assert_eq!(tag, "relay-auto-r1");
                        *sel.lock().unwrap() = body
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap()
                            .to_string();
                        axum::http::StatusCode::NO_CONTENT
                    },
                ),
            )
            .route(
                "/proxies/:tag/delay",
                get(|Path(tag): Path<String>| async move {
                    if tag == "out-socks5-52002" {
                        (
                            axum::http::StatusCode::GATEWAY_TIMEOUT,
                            Json(json!({"message": "timeout"})),
                        )
                    } else {
                        (axum::http::StatusCode::OK, Json(json!({"delay": 85})))
                    }
                }),
            )
            .with_state(Arc::clone(&current_sel));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clash_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base = format!("http://127.0.0.1:{clash_port}");
        let rotator = ClashRelayRotator::new(
            Arc::clone(&db),
            Arc::new(move || (base.clone(), Some("test-sec".into()))),
            reqwest::Client::new(),
        );
        let hooked = Arc::new(StdMutex::new(Vec::<(String, String)>::new()));
        let hooked_cl = Arc::clone(&hooked);
        rotator.add_switch_hook(move |rid, target| {
            hooked_cl
                .lock()
                .unwrap()
                .push((rid.to_string(), target.to_string()));
        });

        // 第 1 次切换：从 52001 出发，跳过死节点 52002，落到 52003
        let next1 = rotator.rotate_next("r1").await.unwrap();
        assert_eq!(next1.as_deref(), Some("out-socks5-52003"));
        assert_eq!(*current_sel.lock().unwrap(), "out-socks5-52003");

        // 第 2 次切换：从 52003 环形绕回到 52001
        let next2 = rotator.rotate_next("r1").await.unwrap();
        assert_eq!(next2.as_deref(), Some("out-socks5-52001"));
        assert_eq!(*current_sel.lock().unwrap(), "out-socks5-52001");

        assert_eq!(
            *hooked.lock().unwrap(),
            vec![
                ("r1".to_string(), "out-socks5-52003".to_string()),
                ("r1".to_string(), "out-socks5-52001".to_string()),
            ]
        );
    }
}
