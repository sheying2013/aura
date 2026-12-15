//! Aura 面板后端启动装配。
//!
//! 对齐 Python backend/app.py 的 lifespan：
//! 建目录 → init_db → relayDomains 落库 → 应用并拉起内核 → 起后台任务 → 监听端口。
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use aura::app::{build_router, AppState};
use aura::auth::Auth;
use aura::config_apply::{ConfigManager, DbSettings};
use aura::db::Db;
use aura::log_redact::{install_panic_hook, RedactingMakeWriter};
use aura::panel_config::PanelConfig;
use aura::relay_gateway::{ClashRelayRotator, RelayGateway};
use aura::scheduler::{self, epoch_now, GuardConfig, OpState, ProbeEngine};
use aura::singbox_proc::ProcPaths;
use aura::stats::{Stats, StatsStore};
use aura::subscription_fetch::Fetcher;
use aura::types::RelayDomain;
use aura::wire::{AppAuthStore, ConfigAdapter, ConfigService, Prober};

/// 后台周期任务统一用 Delay 语义的 interval。
///
/// tokio 的 interval 默认是 MissedTickBehavior::Burst：只要某轮被阻塞（网络抖动、
/// DB 争锁），错过的那几次 tick 会在恢复瞬间以零间隔连续补发，把 DB 与 clash API
/// 打成尖峰。Delay 语义下错过的 tick 直接丢掉、只按周期往后排，天然不会堆积。
fn periodic(period: Duration) -> tokio::time::Interval {
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("panel-config") {
        let result = match args.next() {
            Some(port) if args.next().is_none() => print_panel_config(Some(&port)),
            None => print_panel_config(None),
            Some(_) => Err(anyhow::anyhow!("用法: aura panel-config [PORT]")),
        };
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("读取面板配置失败: {err}");
                ExitCode::FAILURE
            }
        };
    }
    tracing_subscriber::fmt()
        .with_writer(RedactingMakeWriter)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    install_panic_hook();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!("aura 启动失败: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn print_panel_config(port_override: Option<&str>) -> anyhow::Result<()> {
    let data_dir = std::env::var("AURA_DATA_DIR").unwrap_or_else(|_| "data".to_string());
    let data_path = std::path::PathBuf::from(data_dir);
    let config_path = data_path.join("panel.conf");
    let mut panel = PanelConfig::load_from(&config_path);
    if !panel.panel_path.starts_with('/') || panel.panel_path.chars().any(char::is_whitespace) {
        anyhow::bail!("面板登录路径不合法");
    }
    if let Some(raw) = port_override {
        if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
            anyhow::bail!("面板端口不合法，应为 1-65535 的整数");
        }
        panel.port = raw
            .parse()
            .map_err(|_| anyhow::anyhow!("面板端口不合法，应为 1-65535 的整数"))?;
        if !(1..=65535).contains(&panel.port) {
            anyhow::bail!("面板端口不合法，应为 1-65535 的整数");
        }
        panel.save_to(&config_path)?;
    }
    let port = panel.port;
    if !(1..=65535).contains(&port) {
        anyhow::bail!("面板端口不合法，应为 1-65535 的整数");
    }
    println!("{port}\n{}", panel.panel_path);
    Ok(())
}

async fn run() -> anyhow::Result<()> {
    // Python 侧是 backend/data 与 backend/static，容器里对应 /app/backend/data。
    let data_dir = std::env::var("AURA_DATA_DIR").unwrap_or_else(|_| "data".to_string());
    let data_path = std::path::PathBuf::from(&data_dir);
    std::fs::create_dir_all(&data_path)?;
    let static_dir = std::env::var("AURA_STATIC_DIR").unwrap_or_else(|_| "static".to_string());
    let panel = PanelConfig::load_from(&data_path.join("panel.conf"));

    let db = Arc::new(Db::open(data_path.join("panel.db"))?);
    db.init_db()?;

    // lifespan: settings.system.relayDomains 同步进 relay_domains 表（失败忽略）。
    if let Ok(system) = db.get_setting_or("system", json!({})) {
        if let Some(list) = system.get("relayDomains").and_then(|v| v.as_array()) {
            match serde_json::from_value::<Vec<RelayDomain>>(json!(list)) {
                Ok(domains) => {
                    let _ = db.upsert_relay_domains(&domains);
                }
                Err(err) => tracing::warn!("relayDomains 解析失败: {err}"),
            }
        }
    }

    let paths = ProcPaths::from_env();
    let mgr = Arc::new(ConfigManager::production(
        paths,
        Arc::clone(&db) as Arc<dyn DbSettings>,
    ));
    let mgr_for_clash = Arc::clone(&mgr);
    let relay_rotator = Arc::new(ClashRelayRotator::new(
        Arc::clone(&db),
        Arc::new(move || (mgr_for_clash.clash_base(), mgr_for_clash.get_clash_secret())),
        reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new()),
    ));
    let relay_gateway = Arc::new(RelayGateway::new(Arc::clone(&relay_rotator) as _));
    mgr.set_relay_gateway(Arc::clone(&relay_gateway));
    let cfg: Arc<dyn ConfigService> =
        Arc::new(ConfigAdapter::new(Arc::clone(&mgr), Arc::clone(&db)));

    // lifespan: 已有配置就应用并拉起内核（配置不存在则等用户创建节点后再启动）。
    //
    // 失败必须重试、用尽后退出，不能只 warn 降级：一旦降级，容器是 running、
    // 面板是 200，但 sing-box 没起来，节点静默全断，从外部完全看不出故障
    // （2026-10-23 日本机「端口被占用: 33444」事故就是这个形态）。
    // 退出后由 --restart always 重新拉起，形成可见、可自愈的失败。
    if cfg.config_exists() || mgr.paths().config_bak_path().exists() {
        const STARTUP_APPLY_ATTEMPTS: u32 = 3;
        let mut last_err: Option<anyhow::Error> = None;
        for attempt in 1..=STARTUP_APPLY_ATTEMPTS {
            match mgr.apply_config(false).await {
                Ok(report) => {
                    tracing::info!(
                        ok = report.ok(),
                        written = report.written,
                        restarted = report.restarted,
                        message = %report.message(),
                        "启动时应用配置"
                    );
                    last_err = None;
                    break;
                }
                Err(err) => {
                    tracing::warn!(
                        attempt = attempt,
                        attempts = STARTUP_APPLY_ATTEMPTS,
                        "启动时应用配置失败: {err:#}"
                    );
                    last_err = Some(err);
                    if attempt < STARTUP_APPLY_ATTEMPTS {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                }
            }
        }
        if let Some(err) = last_err {
            return Err(anyhow::anyhow!(
                "启动时应用配置重试用尽，节点内核未启动: {err:#}"
            ));
        }
    }

    let auth = Arc::new(Auth::new(Arc::new(AppAuthStore::new(
        Arc::clone(&db),
        panel.username.clone(),
    ))));
    let initial_password_path = data_path.join(aura::auth::INITIAL_PASSWORD_FILE);
    match auth.bootstrap(Some(&initial_password_path)) {
        Ok(Some(_)) => tracing::warn!(
            audit = "auth",
            action = "bootstrap",
            outcome = "rotated",
            password_file = %initial_password_path.display(),
            "已生成一次性初始管理员密码，请从该文件读取并登录后立即修改"
        ),
        Ok(None) => {}
        Err(err) => return Err(anyhow::anyhow!("初始化管理员凭据失败: {err}")),
    }
    let stats = Arc::new(Stats::new(Arc::clone(&db) as Arc<dyn StatsStore>));
    let fetcher = Arc::new(Fetcher::from_env());

    // 探活引擎：clash API + 出口 IP 直连探测 + 出口情报补查，全部走生产实现。
    let op: Arc<dyn OpState> = mgr.clone();
    let engine = Arc::new(
        ProbeEngine::new(
            Arc::clone(&db),
            Arc::clone(&cfg),
            reqwest::Client::builder()
                .timeout(Duration::from_secs(12))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        )
        .with_op(op),
    );
    let prober: Arc<dyn Prober> = Arc::clone(&engine) as Arc<dyn Prober>;
    {
        let engine_hook = Arc::clone(&engine);
        let stats_hook = Arc::clone(&stats);
        relay_rotator.add_switch_hook(move |relay_id, target_tag| {
            engine_hook.note_manual_switch(relay_id);
            stats_hook.set_relay_now(&format!("relay-auto-{relay_id}"), target_tag);
        });
    }

    let state = AppState::new(
        Arc::clone(&db),
        auth,
        Arc::clone(&stats),
        Arc::clone(&cfg),
        prober,
        fetcher,
    )
    .with_panel_path(panel.panel_path.clone())
    .with_static_dir(static_dir);

    let subs_store = Arc::clone(&state.subs_store);
    let subs_applier = Arc::clone(&state.applier);
    let subs_fetcher = Arc::clone(&state.fetcher);

    spawn_stats_loops(Arc::clone(&stats), Arc::clone(&cfg), Arc::clone(&db));
    spawn_scheduler_loops(
        Arc::clone(&engine),
        Arc::clone(&mgr),
        subs_store,
        subs_applier,
        subs_fetcher,
    );

    let port = panel.port.clamp(1, 65535) as u16;
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("aura 面板已监听 http://{addr}{}", panel.panel_path);
    axum::serve(
        listener,
        build_router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

/// 后台任务，逐一对齐 Python backend/scheduler.py 里的守护与探活循环。
fn spawn_scheduler_loops(
    engine: Arc<ProbeEngine>,
    mgr: Arc<ConfigManager>,
    subs_store: Arc<dyn aura::subs_proxy::SubsStore>,
    subs_applier: Arc<dyn aura::subs_proxy::ConfigApplier>,
    subs_fetcher: Arc<dyn aura::subscription_fetch::SubscriptionFetcher>,
) {
    // fast loop：进程守护 + fd 泄漏回收（Python _guard_loop）
    let guard_cfg = GuardConfig::default();
    tokio::spawn(async move {
        scheduler::guard_loop(mgr, guard_cfg).await;
    });

    let stop = Arc::new(tokio::sync::Notify::new());
    tokio::spawn(scheduler::probe_loop(
        Arc::clone(&engine),
        Arc::clone(&stop),
    ));
    tokio::spawn(scheduler::revive_loop(
        Arc::clone(&engine),
        Arc::clone(&stop),
    ));
    tokio::spawn(scheduler::relay_rotate_loop(
        Arc::clone(&engine),
        Arc::clone(&stop),
    ));
    tokio::spawn(scheduler::enrich_loop(
        Arc::clone(&engine),
        Arc::clone(&stop),
    ));

    // 订阅自动刷新循环（对应 Python _sub_refresh_loop，按 SUB_REFRESH_INTERVAL 周期检查 autoRefresh）
    let sub_db = Arc::clone(engine.db());
    tokio::spawn(async move {
        let mut tick = periodic(Duration::from_secs_f64(scheduler::SUB_REFRESH_INTERVAL));
        // 跳过启动时刻的立即触发，首个周期后再自动刷新。
        tick.tick().await;
        loop {
            tick.tick().await;
            let enabled = sub_db
                .get_setting("system")
                .ok()
                .map(|s| aura::ipinfo::truthy(s.get("autoRefresh")))
                .unwrap_or(false);
            if !enabled {
                continue;
            }
            let _ = aura::subs_proxy::refresh_subs(
                subs_store.as_ref(),
                subs_applier.as_ref(),
                subs_fetcher.as_ref(),
                None,
                true,
            )
            .await;
        }
    });
}

/// 后台任务，逐一对齐 Python backend/stats.py 里的四个循环。
fn spawn_stats_loops(stats: Arc<Stats>, cfg: Arc<dyn ConfigService>, db: Arc<Db>) {
    // 1s：向 SSE 客户端推送快照（Python _broadcast）
    {
        let stats = Arc::clone(&stats);
        tokio::spawn(async move {
            let mut tick = periodic(Duration::from_secs(1));
            loop {
                tick.tick().await;
                stats.broadcast_once(epoch_now());
            }
        });
    }

    // 实时 /traffic 流：消费 clash API 瞬时上下行速率（Python _traffic_reader）
    {
        let stats = Arc::clone(&stats);
        let cfg = Arc::clone(&cfg);
        tokio::spawn(async move {
            let client = reqwest::Client::new();
            loop {
                if !cfg.is_running() {
                    stats.reset_global_rate();
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
                let url = format!("{}/traffic", cfg.clash_base().trim_end_matches('/'));
                let mut req = client.get(url);
                if let Some(secret) = cfg.clash_secret() {
                    req = req.header("authorization", format!("Bearer {secret}"));
                }
                match req.send().await {
                    Ok(mut resp) if resp.status().is_success() => {
                        let mut buf = String::new();
                        while let Ok(Ok(Some(chunk))) =
                            tokio::time::timeout(Duration::from_secs(10), resp.chunk()).await
                        {
                            buf.push_str(&String::from_utf8_lossy(&chunk));
                            while let Some(pos) = buf.find('\n') {
                                let line = buf[..pos].trim().to_string();
                                buf.drain(..=pos);
                                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                                    let up = v.get("up").and_then(|x| x.as_u64()).unwrap_or(0);
                                    let down = v.get("down").and_then(|x| x.as_u64()).unwrap_or(0);
                                    stats.set_global_rate(up, down);
                                }
                            }
                            if buf.len() > 64 * 1024 {
                                buf.clear();
                            }
                        }
                    }
                    _ => {}
                }
                stats.reset_global_rate();
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }

    // 5s：采样 /connections 并把流量归属写库（Python _connections_sampler）
    {
        let stats = Arc::clone(&stats);
        let cfg = Arc::clone(&cfg);
        tokio::spawn(async move {
            let client = reqwest::Client::new();
            let mut tick = periodic(Duration::from_secs(5));
            loop {
                tick.tick().await;
                if !cfg.is_running() {
                    continue;
                }
                let secret = cfg.clash_secret();
                // 采样异常时跳过本轮，绝不把空列表喂给 sample_and_persist（否则清空 conn_state 导致双倍计费）。
                let Some(conns) =
                    fetch_connections(&client, &cfg.clash_base(), secret.as_deref()).await
                else {
                    continue;
                };
                stats.sample_and_persist(&conns);
            }
        });
    }

    // 15s：刷新 clash tag → 节点映射（Python _tag_map_refresh_loop）
    {
        let stats = Arc::clone(&stats);
        tokio::spawn(async move {
            let mut tick = periodic(Duration::from_secs(15));
            loop {
                tick.tick().await;
                stats.refresh_tag_maps();
            }
        });
    }

    // 2s：刷新 relay selector 当前出口（Python _update_relay_now）
    {
        let stats = Arc::clone(&stats);
        let cfg = Arc::clone(&cfg);
        let db = Arc::clone(&db);
        tokio::spawn(async move {
            let client = reqwest::Client::new();
            let mut tick = periodic(Duration::from_secs(2));
            loop {
                tick.tick().await;
                if !cfg.is_running() {
                    continue;
                }
                // 同步 rusqlite 查询放到 blocking 池，避免占住 tokio worker。
                let db_bg = Arc::clone(&db);
                let domains =
                    match tokio::task::spawn_blocking(move || db_bg.list_relay_domains()).await {
                        Ok(Ok(v)) => v,
                        _ => continue,
                    };
                let base = cfg.clash_base();
                let secret = cfg.clash_secret();
                // 多个 relay 并发查询：串行时 N 个 relay × 2s 超时会把 2s 周期彻底拖垮。
                let mut set = tokio::task::JoinSet::new();
                for rd in domains {
                    let tag = format!("relay-auto-{}", rd.id);
                    let url = format!("{}/proxies/{}", base.trim_end_matches('/'), tag);
                    let client = client.clone();
                    let secret = secret.clone();
                    set.spawn(async move {
                        let mut req = client.get(url).timeout(Duration::from_secs(2));
                        if let Some(secret) = secret.as_deref() {
                            req = req.header("authorization", format!("Bearer {secret}"));
                        }
                        let resp = req.send().await.ok()?;
                        if !resp.status().is_success() {
                            return None;
                        }
                        let body = resp.json::<Value>().await.ok()?;
                        let now = body.get("now").and_then(|v| v.as_str())?.to_string();
                        Some((tag, now))
                    });
                }
                // 整轮总预算：超时就丢掉本轮（JoinSet 被 drop 时会 abort 未完成任务）。
                let collected = tokio::time::timeout(Duration::from_secs(3), async move {
                    let mut out = Vec::new();
                    while let Some(res) = set.join_next().await {
                        if let Ok(Some(pair)) = res {
                            out.push(pair);
                        }
                    }
                    out
                })
                .await;
                if let Ok(items) = collected {
                    for (tag, now) in items {
                        stats.set_relay_now(&tag, &now);
                    }
                }
            }
        });
    }
}

/// 读 clash /connections；网络/HTTP/解析失败返回 None，避免误清空 conn_state 导致流量重复累加。
async fn fetch_connections(
    client: &reqwest::Client,
    base: &str,
    secret: Option<&str>,
) -> Option<Vec<Value>> {
    let url = format!("{}/connections", base.trim_end_matches('/'));
    let mut req = client.get(url).timeout(Duration::from_secs(3));
    if let Some(secret) = secret {
        req = req.header("authorization", format!("Bearer {secret}"));
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.json::<Value>().await.ok()?;
    Some(
        body.get("connections")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default(),
    )
}
