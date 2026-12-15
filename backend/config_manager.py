"""sing-box 配置生成与子进程托管。

- build_config(): 从 DB 数据生成 sing-box JSON（移植前端 generateSingboxConfig + clash_api 块 + 协议归一化）
- 校验（sing-box check）、原子写、SIGHUP 热重载、.bak 回滚
- 端口冲突检测、启动/停止/重启/状态

协议归一化：ss→shadowsocks；ssr→sing-box 1.6 起已移除，跳过并告警；其余透传。
"""
import asyncio
import json
import os
import random
import secrets
import signal
import socket
import subprocess
import time
from typing import Any, Dict, List, Optional, Set

import httpx

import db
import log_redact
import netguard
from utils import safe_int as _safe_int

SINGBOX_BIN = os.environ.get("SINGBOX_BIN", "sing-box")
DATA_DIR = db.DATA_DIR
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
CONFIG_BAK_PATH = os.path.join(DATA_DIR, "config.json.bak")
LOG_PATH = os.path.join(DATA_DIR, "singbox.log")
# 单文件上限 20MiB + 2 个轮转副本 ≈ 60MiB 总量（原 50MiB×3 ≈ 200MiB，小硬盘机两三天就吃满）
LOG_MAX_BYTES = 20 * 1024 * 1024
LOG_BACKUP_COUNT = 2
CLASH_HOST = "127.0.0.1"
# 不用 9090（与其他面板/服务冲突常见），选 9095 避开常见占用；
# 面板设置里的 clashPort 可覆盖（sing-box external_controller 端口必须与探活一致）
CLASH_PORT = 9095


def get_clash_port() -> int:
    try:
        settings = db.get_setting("system", {}) or {}
        p = int(settings.get("clashPort") or CLASH_PORT)
        return p if 1 <= p <= 65535 else CLASH_PORT
    except Exception:
        return CLASH_PORT

# 前端 protocol 值 → sing-box outbound type；None = 不支持（跳过）
PROTOCOL_TYPE_MAP: Dict[str, Optional[str]] = {
    "shadowsocks": "shadowsocks",
    "ss": "shadowsocks",
    "vmess": "vmess",
    "vless": "vless",
    "trojan": "trojan",
    "hysteria2": "hysteria2",
    "tuic": "tuic",
    "wireguard": "wireguard",
    "socks": "socks",
    "socks5": "socks",
    "http": "http",
    "https": "http",
    "ssr": None,  # sing-box >=1.6 已移除 ShadowsocksR
}


def _tls_enabled_dict(cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """类型安全地取 tls 配置。clash YAML 把 tls: true 存成字符串 'true'，
    JSON 可能存 bool，必须兼容。返回启用时的 tls dict，否则 None。"""
    tls = cfg.get("tls")
    if isinstance(tls, dict):
        return tls if tls.get("enabled") else None
    if isinstance(tls, str):
        return {"enabled": True} if tls.lower() == "true" else None
    if isinstance(tls, bool):
        return {"enabled": True} if tls else None
    return None

def _normalize_transport(tr: Any) -> Optional[Dict[str, Any]]:
    """transport 规范化：sing-box V2RayTransportOptions 必须是对象。

    老订阅节点 DB 里可能存字符串（如 "ws"），直接透传会让 check 失败
    （json: cannot unmarshal string into ... transport）。字符串 → {type: str}。
    tcp 是 sing-box 默认传输层，不生成 transport 字段（枚举无 tcp）。
    类型映射：h2→http（sing-box 无 h2，HTTP/2 由 http 类型承载）。
    v2ray streamSettings 嵌套结构也在此转换。
    未知/不支持类型（kcp/quic/mkcp 等 sing-box 1.7.7 不支持）静默丢弃。
    """
    _known = frozenset({"ws", "http", "grpc", "httpupgrade"})
    if isinstance(tr, dict):
        # v2ray streamSettings 格式：{network: "ws", wsSettings: {path: "/", headers: {...}}}
        if "network" in tr:
            mapped = _v2ray_stream_to_transport(tr)
            if mapped and mapped.get("type") in _known:
                return mapped
            return None
        t = (tr.get("type") or "").strip()
        if t and t != "tcp":
            tr = dict(tr)
            # 类型映射：h2 → http，grpc → grpc（不变）
            _type_map = {"h2": "http", "h2c": "http", "httpupgrade": "httpupgrade"}
            tr["type"] = _type_map.get(t, t)
            if tr["type"] not in _known:
                return None  # kcp/quic 等 sing-box 不支持，丢弃
            return tr
        return None
    if isinstance(tr, str) and tr and tr.strip() != "tcp":
        t = tr.strip()
        _type_map = {"h2": "http", "h2c": "http", "httpupgrade": "httpupgrade"}
        mapped_type = _type_map.get(t, t)
        if mapped_type not in _known:
            return None  # kcp/quic 等 sing-box 不支持，丢弃
        return {"type": mapped_type}
    return None


def _v2ray_stream_to_transport(stream: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """v2ray streamSettings → sing-box V2RayTransportOptions"""
    network = (stream.get("network") or "").strip()
    if not network or network == "tcp":
        return None
    _type_map = {"h2": "http", "ws": "ws", "grpc": "grpc", "httpupgrade": "httpupgrade"}
    stype = _type_map.get(network, network)
    result: Dict[str, Any] = {"type": stype}
    # wsSettings
    ws = stream.get("wsSettings")
    if isinstance(ws, dict):
        if ws.get("path"):
            result["path"] = ws["path"]
        if isinstance(ws.get("headers"), dict):
            result["headers"] = ws["headers"]
    # grpcSettings
    grpc = stream.get("grpcSettings")
    if isinstance(grpc, dict):
        if grpc.get("serviceName"):
            result["service_name"] = grpc["serviceName"]
    # httpSettings (v2ray h2/http)
    hs = stream.get("httpSettings")
    if isinstance(hs, dict):
        if hs.get("path"):
            result["path"] = hs["path"]
        if isinstance(hs.get("host"), list) and hs["host"]:
            result["host"] = hs["host"]
    return result if result.get("type") else None


# 进程状态
_proc: Optional[asyncio.subprocess.Process] = None
_started_at: Optional[float] = None
_last_good_config: Optional[Dict] = None  # 最近一次成功 apply 的配置（回滚参考）
_op_lock = asyncio.Lock()  # 串行化 apply/start/stop，避免 SIGHUP/SIGTERM 竞态
_operation_generation = 0


def operation_generation() -> int:
    """探活快照版本：配置操作开始即失效，操作完成后也不能使用旧结果。"""
    return _operation_generation


def _begin_operation() -> None:
    global _operation_generation
    _operation_generation += 1
_logf = None  # sing-box 日志文件句柄，避免 fd 泄漏
_log_task: Optional[asyncio.Task] = None  # 将 sing-box stdout/stderr 写入轮转文件
_wait_task: Optional[asyncio.Task] = None  # 收割子进程的 wait() 任务


# ---------- clash secret ----------

def get_clash_secret() -> str:
    secret = db.get_setting("clash_secret")
    if not secret:
        secret = secrets.token_urlsafe(16)
        db.set_setting("clash_secret", secret)
    return secret


def clash_base() -> str:
    return f"http://{CLASH_HOST}:{get_clash_port()}"


def find_singbox_pids() -> List[int]:
    """按命令行特征找出本面板的 sing-box 进程（host 网络下可能逃逸出容器 PID 空间）。

    slim 镜像无 pkill/ps，直接扫 /proc；无 /proc 的平台返回空列表。
    """
    pids: List[int] = []
    cmdline_marker = f"sing-box run -c {CONFIG_PATH}"
    try:
        entries = os.listdir("/proc")
    except OSError:
        return pids
    for pid in entries:
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read().replace(b"\x00", b" ").decode(errors="ignore")
        except (OSError, IOError):
            continue
        if cmdline_marker in cmd:
            pids.append(int(pid))
    return pids


def singbox_fd_count() -> int:
    """本面板 sing-box 当前打开的 fd 总数（正常约 20；连接泄漏时会涨到上千）。

    事故（2026-10-22 新加坡机）：出站拨回本机公网 IP 的 hairpin 连接半开不释放，
    fd 涨到 1875 后整机 load 224、sshd 无法 fork。看门狗靠这个计数判定是否重启。
    """
    total = 0
    for pid in find_singbox_pids():
        try:
            total += len(os.listdir(f"/proc/{pid}/fd"))
        except OSError:
            continue
    return total


def _signal_singbox(sig: signal.Signals) -> int:
    """向本面板的 sing-box 进程发信号，返回命中数。

    Linux（host 网络 + slim 镜像无 pkill/ps）遍历 /proc 按命令行特征找进程；
    macOS/其他无 /proc 平台回退 pkill -f（按完整命令匹配，避免误杀其他 sing-box）。
    命中数为 0 时调用方应降级处理（如冷重启兜底）。
    """
    hits = 0
    cmdline_marker = f"sing-box run -c {CONFIG_PATH}"
    try:
        pids = find_singbox_pids()
        for pid in pids:
            try:
                os.kill(pid, sig)
                hits += 1
            except (OSError, ProcessLookupError):
                pass
        if hits:
            return hits
    except OSError:
        pass
    # 无 /proc（macOS 等）或未命中：pkill 按命令行特征兜底（信号参数必须在最前，
    # 否则被当作 pattern 的一部分，macOS 会退化成默认 SIGTERM 直接杀进程）
    try:
        import subprocess
        sig_name = signal.Signals(sig).name  # SIGHUP / SIGTERM → "-HUP" / "-TERM"
        proc = subprocess.run(["pkill", f"-{sig_name}", "-f", cmdline_marker],
                              capture_output=True, timeout=5)
        hits = 1 if proc.returncode == 0 else 0
    except Exception:
        hits = 0
    return hits


def outbound_tag(protocol: str, port: int) -> str:
    return f"out-{protocol}-{port}"


# ---------- 配置生成 ----------

def _plan_inbound_ports(nodes: List[Dict[str, Any]],
                        relay_domains: List[Dict[str, Any]],
                        settings: Dict[str, Any]) -> Set[int]:
    """本次配置会占用的全部入站端口（节点 + 中转域名 + 面板总入口）。

    供 netguard 判定「出站是否打回自己的入站」用：命中即回环自引用，必须跳过该节点。
    """
    ports: Set[int] = set()
    for node in nodes:
        # disabled（手动停用或自动停用）都不生成入站：自动停用只保留出站供健康复查，
        # 手动停用连出站都不生成。所以入站端口集合直接跳过全部 disabled。
        if node.get("status") == "disabled":
            continue
        port = _safe_int(node.get("port"))
        if port:
            ports.add(port)
    for rd in relay_domains:
        port = _safe_int((rd or {}).get("port"))
        if port:
            ports.add(port)
    main_port = _safe_int((settings or {}).get("inboundPort") or 0)
    if main_port > 0:
        ports.add(main_port)
    return ports


def build_config() -> Dict[str, Any]:
    """从 DB 数据生成完整 sing-box 配置。返回 {config, errors, notes}。"""
    nodes = db.list_nodes()
    relay_domains = db.list_relay_domains()
    settings = db.get_setting("system", {}) or {}
    listen_ip = settings.get("listenIp", "0.0.0.0")
    test_url = settings.get("testUrl", "https://www.gstatic.com/generate_204")

    inbound_ports = _plan_inbound_ports(nodes, relay_domains, settings)
    self_domains = netguard.self_domains_from_settings(settings, relay_domains)

    inbounds: List[Dict] = []
    outbounds: List[Dict] = []
    route_rules: List[Dict] = []
    errors: List[Dict[str, str]] = []
    notes: List[str] = []
    outbound_tag_set: Set[str] = set()
    used_inbound_ports: Set[int] = set()  # 已占用的入站端口（节点 + relay），防总入口冲突

    # build_config 是同步函数且在事件循环线程里跑：上百个域名的 DNS/端口探测必须限时，
    # 超预算的节点退化为「不改写」，宁可少一层优化也不能把接口拖卡（每轮重新计时）。
    netguard.begin_pass()

    for node in nodes:
        # 自动停用保留 outbound 供健康复查；无 inbound，也不进入业务 selector。
        probe_only = node.get("status") == "disabled"
        if probe_only and not node.get("disabledAuto"):
            continue
        sb_type = PROTOCOL_TYPE_MAP.get(node["protocol"])
        if sb_type is None:
            errors.append({"node": node["name"], "reason": f"协议 {node['protocol']} 不被 sing-box 1.7 支持，已跳过"})
            continue
        node_port = _safe_int(node.get("port") or 0)
        if not probe_only and not (1 <= node_port <= 65535):
            errors.append({"node": node["name"], "reason": f"入站端口非法（{node.get('port')}），已跳过"})
            continue
        tag_in = f"in-mixed-{node_port}"
        tag_out = outbound_tag(node["protocol"], node_port)
        entry_proto = node.get("entryProto") or "mixed"
        inbound_item = None
        if not probe_only and entry_proto == "ss":
            # Shadowsocks 单协议入站：aes-256-gcm + 节点 ss 密码
            ss_pass = node.get("ssPass") or node.get("authPass") or "relaypass"
            inbound_item = {
                "type": "shadowsocks", "tag": tag_in, "listen": listen_ip,
                "listen_port": node_port,
                "method": "aes-256-gcm",
                "password": ss_pass,
            }
        elif not probe_only:
            inbound_item = {
                "type": "mixed", "tag": tag_in, "listen": listen_ip,
                "listen_port": node_port,
                "users": [{"username": node.get("authUser") or "user", "password": node.get("authPass") or "pass"}],
            }
        cfg = node.get("rawConfig") or {}
        # 坏 server_port（脏字符串/缺失）：跳过该节点，不中断整份配置（P0 防瘫痪）
        srv_port = _safe_int(cfg.get("server_port") or cfg.get("port") or 0)
        if not (1 <= srv_port <= 65535):
            errors.append({"node": node["name"],
                           "reason": f"server_port 非法（{cfg.get('server_port') or cfg.get('port')}），已跳过"})
            continue
        out_item = {"type": sb_type, "tag": tag_out}
        tls = _tls_enabled_dict(cfg)
        if sb_type == "shadowsocks":
            out_item.update({
                "server": cfg.get("server") or cfg.get("address", ""),
                "server_port": _safe_int(cfg.get("server_port") or cfg.get("port") or 0),
                "method": cfg.get("method") or cfg.get("cipher", "aes-256-gcm"),
                "password": cfg.get("password", ""),
            })
        elif sb_type in ("vmess", "vless"):
            out_item.update({
                "server": cfg.get("server") or cfg.get("address", ""),
                "server_port": _safe_int(cfg.get("server_port") or cfg.get("port") or 0),
                "uuid": cfg.get("uuid", ""),
            })
            if sb_type == "vmess":
                out_item["security"] = cfg.get("security", "auto")
            # TLS 生成：优先嵌套 tls 字典（clash YAML / JSON 解析后），否则对 vless
            # 检测平铺 reality 键（vless:// URI 解析把 pbk/sid/spx 等存为平铺键）
            if tls:
                # P0 fix: tls dict 有 reality 但缺 server_name → 从 rawConfig 兜底
                if tls.get("reality") and not tls.get("server_name"):
                    tls["server_name"] = (cfg.get("sni") or cfg.get("server_name")
                                          or cfg.get("server") or cfg.get("address", ""))
                # P0 fix: tls dict 无 server_name 且非 reality → 补 insecure 兜底
                if not tls.get("server_name") and not tls.get("reality"):
                    tls["server_name"] = (cfg.get("sni") or cfg.get("server_name")
                                          or cfg.get("server") or cfg.get("address", ""))
                    tls["insecure"] = True
                out_item["tls"] = tls
            elif sb_type == "vless":
                has_reality = cfg.get("pbk") or cfg.get("spx") or cfg.get("public_key")
                if has_reality:
                    # reality 协议客户端：server_name 必须填（空→退化成普通 TLS x509），
                    # 无 sni 用 server 兜底（IP 也行，由 pbk 校验成败），无需 insecure
                    out_item["tls"] = {
                        "enabled": True,
                        "server_name": (cfg.get("sni") or cfg.get("server_name")
                                        or cfg.get("server") or cfg.get("address", "")),
                        "reality": {
                            "enabled": True,
                            "public_key": cfg.get("pbk") or cfg.get("spx") or cfg.get("public_key", ""),
                            "short_id": cfg.get("sid") or cfg.get("short_id", ""),
                        },
                        "utls": {
                            "enabled": True,
                            "fingerprint": cfg.get("fp") or "chrome",
                        },
                    }
                else:
                    out_item["tls"] = {
                        "enabled": True,
                        "server_name": cfg.get("sni") or cfg.get("server_name") or cfg.get("server", ""),
                        "insecure": True,
                    }
            if sb_type == "vless" and cfg.get("flow"):
                out_item["flow"] = cfg["flow"]
            tr = _normalize_transport(cfg.get("transport") or cfg.get("streamSettings"))
            if tr:
                out_item["transport"] = tr
        elif sb_type == "trojan":
            out_item.update({
                "server": cfg.get("server") or cfg.get("address", ""),
                "server_port": _safe_int(cfg.get("server_port") or cfg.get("port") or 0),
                "password": cfg.get("password", ""),
            })
            if tls:
                out_item["tls"] = tls
            else:
                # trojan 协议强制 TLS；订阅节点未带 tls 配置时按 sni 推断。
                # 推断的 server_name 是猜的，必须 insecure（同 vless 推断）
                out_item["tls"] = {
                    "enabled": True,
                    "server_name": cfg.get("sni") or cfg.get("server_name") or cfg.get("server", ""),
                    "insecure": True,
                }
            tr = _normalize_transport(cfg.get("transport") or cfg.get("streamSettings"))
            if tr:
                out_item["transport"] = tr
        elif sb_type in ("socks", "http"):
            out_item.update({
                "server": cfg.get("server") or cfg.get("address", ""),
                "server_port": _safe_int(cfg.get("server_port") or cfg.get("port") or 0),
            })
            # sing-box 的 http outbound 要求带 password（无认证代理也必须补空串）
            out_item["username"] = cfg.get("username", "")
            out_item["password"] = cfg.get("password", "")
            if tls:
                out_item["tls"] = tls
        elif sb_type == "hysteria2":
            out_item.update({
                "server": cfg.get("server") or cfg.get("address", ""),
                "server_port": _safe_int(cfg.get("server_port") or cfg.get("port") or 0),
                "password": cfg.get("password") or cfg.get("auth") or "",
            })
            tls_dict: Dict[str, Any] = {"enabled": True}
            # hysteria2 强制要求 tls.server_name，缺省用 server 兜底（否则整份配置 check 失败）
            tls_dict["server_name"] = (cfg.get("sni") or cfg.get("server_name")
                                       or cfg.get("server") or cfg.get("address", ""))
            # hy2 机场节点证书多与 SNI 不匹配，默认 insecure 跳过证书校验（实测连通关键，与前端一致）
            if cfg.get("insecure") in (False, "0", "false"):
                pass  # 显式关闭才不设 insecure
            else:
                tls_dict["insecure"] = True
            out_item["tls"] = tls_dict
            # hy2 obfs（clash 订阅常见 salamander；sing-box JSON 导入时可能已是 dict）→ sing-box 对象形式
            obfs = cfg.get("obfs")
            if isinstance(obfs, dict):
                if obfs.get("type"):
                    out_item["obfs"] = dict(obfs)
            elif obfs:
                out_item["obfs"] = {"type": obfs,
                                    "password": cfg.get("obfsPassword") or cfg.get("obfs-password") or ""}
        elif sb_type == "tuic":
            out_item.update({
                "server": cfg.get("server") or cfg.get("address", ""),
                "server_port": _safe_int(cfg.get("server_port") or cfg.get("port") or 0),
                "uuid": cfg.get("uuid", ""),
                "password": cfg.get("password", ""),
            })
            # sing-box 的 tuic outbound 强制 TLS
            if cfg.get("sni"):
                out_item["tls"] = {"enabled": True, "server_name": cfg["sni"]}
            else:
                out_item["tls"] = {"enabled": True}
        elif sb_type == "wireguard":
            out_item.update({
                "server": cfg.get("server") or cfg.get("address", ""),
                "server_port": _safe_int(cfg.get("server_port") or cfg.get("port") or 0),
                # sing-box wireguard outbound: private_key + peer_public_key + local_address
                "private_key": cfg.get("private_key") or cfg.get("local_private_key", ""),
                "peer_public_key": cfg.get("peer_public_key") or cfg.get("public_key", ""),
                # P2-10：订阅给字符串（如 "10.0.0.2/32"）时归一为数组，sing-box 需要数组
                "local_address": (cfg.get("local_address") or ["10.0.0.2/32"])
                    if isinstance(cfg.get("local_address"), list)
                    else [cfg.get("local_address")] if cfg.get("local_address")
                    else ["10.0.0.2/32"],
            })
        # 自引用防护：出站拨回本机公网 IP 会走云 NAT hairpin（多一个 socket + conntrack），
        # 上游挂掉时半开连接不释放会把 fd 吃光（2026-10-22 新加坡机事故）。命中本机时
        # 改写 127.0.0.1；命中本面板入站端口则是回环自引用，直接跳过该节点。
        kind, detail = netguard.apply_rewrite(out_item, inbound_ports, self_domains)
        if kind == netguard.LOOP:
            errors.append({"node": node["name"], "reason": f"{detail}，已跳过"})
            continue
        if kind == netguard.HAIRPIN:
            notes.append(f"{node['name']}: {detail}")

        outbounds.append(out_item)
        outbound_tag_set.add(tag_out)
        if inbound_item is not None:
            used_inbound_ports.add(node_port)
            inbounds.append(inbound_item)
            route_rules.append({"inbound": [tag_in], "outbound": tag_out})

    # 多域名轮询入口
    for rd in relay_domains:
        rd_id = rd["id"]
        rd_port = _safe_int(rd["port"])
        if not (1 <= rd_port <= 65535) or rd_port in used_inbound_ports:
            errors.append({"node": f"中转域名 {rd.get('domain') or rd_id}", "reason": f"端口非法或冲突（{rd_port}），已跳过"})
            continue
        rd_in_tag = f"in-relay-{rd_id}"
        rd_out_tag = f"relay-auto-{rd_id}"
        selected_groups = rd.get("groups") or ["ALL"]
        rd_nodes = [n for n in nodes if n.get("status") != "disabled"
                    and ("ALL" in selected_groups or n.get("group") in selected_groups)]
        used_inbound_ports.add(rd_port)
        inbounds.append({
            "type": "mixed", "tag": rd_in_tag, "listen": listen_ip,
            "listen_port": rd_port,
            "users": [{"username": rd.get("authUser") or "relayuser", "password": rd.get("authPass") or "relaypass"}],
        })
        rd_targets = [outbound_tag(n["protocol"], n["port"]) for n in rd_nodes]
        rd_targets = [t for t in rd_targets if t in outbound_tag_set]
        # 用 selector 代替 urltest：轮询切换走 clash API PUT /proxies 运行时切换，
        # 只影响新连接、不断已有连接（热重载会全局断连，urltest 无法随机切换）。
        # 关闭随机轮询时：selector 由探活调度定时切到延迟最优节点（urltest 语义由面板模拟）。
        rd_selector = {
            "type": "selector", "tag": rd_out_tag,
            "outbounds": rd_targets if rd_targets else ["direct"],
        }
        # 随机轮询（注册机/爬虫场景）：启动时选中随机节点，之后定时器随机 PUT 切换
        if settings.get("randomRotateEnabled") and settings.get("randomRotateCurrent"):
            cur = settings["randomRotateCurrent"]
            if cur in rd_targets:
                rd_selector["default"] = cur
        outbounds.append(rd_selector)
        route_rules.append({"inbound": [rd_in_tag], "outbound": rd_out_tag})

    # 面板总入口（系统设置「入站监听端口」）：全局 mixed 入口 + main-auto selector，
    # 出口由探活/粘滞/随机轮询调度（与 relay 同一套机制，ALL 组语义）。
    # 端口为 0/冲突/未配置时不生成（避免占用端口和启动失败）。
    main_port = _safe_int(settings.get("inboundPort") or 0)
    if main_port > 0 and main_port not in used_inbound_ports:
        main_nodes = [n for n in nodes if n.get("status") != "disabled"]
        main_targets = [outbound_tag(n["protocol"], n["port"]) for n in main_nodes]
        main_targets = [t for t in main_targets if t in outbound_tag_set]
        if main_targets:
            main_selector = {
                "type": "selector", "tag": "main-auto",
                "outbounds": main_targets,
            }
            # 随机轮询开启时沿用当前选中（与 relay 一致，重启后不丢出口）
            if settings.get("randomRotateEnabled") and settings.get("randomRotateCurrent"):
                cur = settings["randomRotateCurrent"]
                if cur in main_targets:
                    main_selector["default"] = cur
            outbounds.append(main_selector)
            inbounds.append({
                "type": "mixed", "tag": "in-main", "listen": listen_ip,
                "listen_port": main_port,
                "users": [{"username": settings.get("mainAuthUser") or "user",
                           "password": settings.get("mainAuthPass") or "pass"}],
            })
            route_rules.append({"inbound": ["in-main"], "outbound": "main-auto"})

    outbounds.append({"type": "direct", "tag": "direct"})
    outbounds.append({"type": "block", "tag": "block"})

    # 日志等级可配置（系统设置「日志等级」）；白名单校验防误配
    log_level = str((db.get_setting("system", {}) or {}).get("logLevel") or "info").lower()
    if log_level not in ("trace", "debug", "info", "warn", "error", "fatal"):
        log_level = "info"

    config = {
        "log": {"level": log_level, "timestamp": True},
        "experimental": {
            "clash_api": {
                "external_controller": f"{CLASH_HOST}:{get_clash_port()}",
                "secret": get_clash_secret(),
                "default_mode": "rule",
            }
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": route_rules, "auto_detect_interface": True},
    }
    if notes:
        head = "; ".join(notes[:3])
        tail = " …" if len(notes) > 3 else ""
        log_redact.safe_print(f"[config] 出站 hairpin 改写 {len(notes)} 个：{head}{tail}")
    return {"config": config, "errors": errors, "notes": notes}


def check_config(config: Dict[str, Any]) -> tuple:
    """sing-box check 校验。返回 (ok, message)。"""
    tmp = os.path.join(DATA_DIR, ".check.json")
    try:
        with open(tmp, "w") as f:
            json.dump(config, f)
        r = subprocess.run(
            [SINGBOX_BIN, "check", "-c", tmp],
            capture_output=True, text=True, timeout=20,
        )
        if r.returncode == 0:
            return True, "OK"
        return False, (r.stderr or r.stdout or "check failed").strip()
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _detect_port_conflict(ports: Set[int]) -> List[int]:
    """端口冲突检测：仅跳过当前正在运行中的 sing-box 实际监听端口，
    不能跳过 DB 里刚新增的新端口（否则新增冲突端口会被静默放行并触发崩溃回滚）。"""
    managed = set()
    if is_running():
        active_cfg = _last_good_config
        if active_cfg is None and os.path.exists(CONFIG_PATH):
            try:
                with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                    active_cfg = json.load(f)
            except Exception:
                active_cfg = None
        if isinstance(active_cfg, dict):
            for ib in active_cfg.get("inbounds") or []:
                lp = _safe_int(ib.get("listen_port") or 0)
                if lp > 0:
                    managed.add(lp)
            ctrl = ((active_cfg.get("experimental") or {}).get("clash_api") or {}).get("external_controller") or ""
            if ":" in str(ctrl):
                cp = _safe_int(str(ctrl).rsplit(":", 1)[-1])
                if cp > 0:
                    managed.add(cp)
        managed.add(get_clash_port())
    conflicted = []
    for p in ports | {get_clash_port()}:
        if p in managed:
            continue
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", p))
        except OSError:
            conflicted.append(p)
        finally:
            s.close()
    return conflicted


def _atomic_write_config(config: Dict[str, Any]) -> None:
    """原子写 config.json + 旧配置留档 .bak。"""
    os.makedirs(DATA_DIR, exist_ok=True)
    if os.path.exists(CONFIG_PATH):
        try:
            os.replace(CONFIG_PATH, CONFIG_BAK_PATH)
        except OSError:
            pass
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)


# ---------- 进程托管 ----------

def is_running() -> bool:
    """进程对象存在且尚未被 wait() 收割，视为运行中。

    注意：asyncio 的 Process.returncode 只有调用过 wait()/poll() 才会更新，
    直接读 returncode 判断"进程是否还活着"在进程已退出但未收割时为 False
    （永远返回 None），导致崩溃守护/防重入失效。统一用 _wait_task 判断。

    Docker host 网络部署下 sing-box 子进程可能进入宿主机 PID 空间（容器内
    看不到 /proc，_wait_task 立即 done），此时用 clash API 探测兜底判断——
    host 网络共享 127.0.0.1，容器内外都能访问 clash API 端口（9095）。
    """
    global _proc
    if _proc is not None and (_wait_task is None or not _wait_task.done()):
        return True
    # 兜底：clash API 探测（host 网络下容器内外一致）
    try:
        import urllib.request
        req = urllib.request.Request(
            f"http://{CLASH_HOST}:{get_clash_port()}/version",
            headers={"Authorization": f"Bearer {get_clash_secret()}"},
        )
        r = urllib.request.urlopen(req, timeout=1)
        return r.status == 200
    except Exception:
        return False


async def _log_reader(reader: asyncio.StreamReader) -> None:
    """把 sing-box 输出写入有上限的日志文件，避免磁盘被持续输出打满。"""
    global _logf
    redactor = log_redact.StreamRedactor()

    def _write(data: bytes) -> None:
        if not data or _logf is None:
            return
        try:
            _logf.write(data)
            if _logf.tell() >= LOG_MAX_BYTES:
                _rotate_log()
        except OSError:
            pass

    try:
        while True:
            chunk = await reader.read(64 * 1024)
            if not chunk:
                _write(redactor.finish())
                return
            _write(redactor.push(chunk))
    except asyncio.CancelledError:
        raise


def _open_log() -> None:
    global _logf
    os.makedirs(DATA_DIR, exist_ok=True)
    # 历史版本可能已经留下超大日志，启动时直接截断当前文件，不保留超大旧副本。
    try:
        if os.path.getsize(LOG_PATH) > LOG_MAX_BYTES:
            with open(LOG_PATH, "wb"):
                pass
    except OSError:
        pass
    _logf = open(LOG_PATH, "ab", buffering=0)


def _rotate_log() -> None:
    global _logf
    if _logf is None:
        return
    try:
        _logf.flush()
        _logf.close()
        _logf = None
        for index in range(LOG_BACKUP_COUNT - 1, 0, -1):
            source = f"{LOG_PATH}.{index}"
            target = f"{LOG_PATH}.{index + 1}"
            if os.path.exists(source):
                os.replace(source, target)
        if os.path.exists(LOG_PATH):
            os.replace(LOG_PATH, f"{LOG_PATH}.1")
        _logf = open(LOG_PATH, "ab", buffering=0)
    except OSError:
        try:
            _logf = open(LOG_PATH, "ab", buffering=0)
        except OSError:
            _logf = None


async def _reap_proc() -> None:
    """收割 sing-box 子进程并打印退出信息。

    进程退出后本任务 done()，is_running() 据此返回 False（不能把 _wait_task 置
    None——那样 is_running 会误判"活着"）。注意 asyncio 的 Process.returncode
    只有调用过 wait()/poll() 才会更新，直接读它永远显示进程活着。
    """
    proc = _proc
    if proc is None:
        return
    try:
        await proc.wait()
    except Exception:
        return
    # 退出后回读 singbox.log 尾行，把真实死因（如 bind: address already in use）带上
    tail = ""
    try:
        with open(LOG_PATH, "r", errors="replace") as f:
            lines = f.read().splitlines()[-3:]
        tail = " | ".join(l for l in lines if l.strip())[-400:]
    except Exception:
        pass
    log_redact.safe_print(f"[singbox] 进程已退出 code={proc.returncode} {tail}")


async def start() -> bool:
    """用 config.json 启动（缺失时尝试 .bak）。返回是否成功启动。"""
    async with _op_lock:
        _begin_operation()
        return await _start_unlocked()


async def _start_unlocked() -> bool:
    """无锁内核版 start（调用方需已持 _op_lock）。"""
    global _proc, _started_at, _logf, _log_task, _wait_task
    if is_running():
        return True
    cfg = CONFIG_PATH
    if not os.path.exists(cfg):
        cfg = CONFIG_BAK_PATH
    if not os.path.exists(cfg):
        return False
    # 先校验
    try:
        with open(cfg) as f:
            data = json.load(f)
    except Exception:
        return False
    ok, _ = await asyncio.to_thread(check_config, data)
    if not ok:
        return False
    _open_log()
    try:
        _proc = await asyncio.create_subprocess_exec(
            SINGBOX_BIN, "run", "-c", cfg, "-D", DATA_DIR,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
    except Exception:
        if _logf is not None:
            _logf.close()
            _logf = None
        raise
    _started_at = time.time()
    # 通过 PIPE 读取并轮转日志；直接把文件句柄交给子进程无法在运行中轮转。
    if _proc.stdout is not None:
        _log_task = asyncio.create_task(_log_reader(_proc.stdout))
    # 关键：spawn 收割任务——asyncio 的 Process.returncode 不调用 wait() 永远不会更新，
    # 崩溃守护靠这个任务感知进程退出，否则 sing-box 死后守护会永远以为它活着。
    _wait_task = asyncio.create_task(_reap_proc())
    # 启动后短观察：若立即退出（如 clash API 端口被占），把真实死因从日志带回。
    # 注意不能用 wait_for——它超时后会取消被等待的收割任务，守护就废了。
    done, _ = await asyncio.wait({_wait_task}, timeout=2.0)
    if _wait_task in done:
        return False  # 进程已退出（_reap_proc 已把退出信息打印到 stdout）
    return True  # 存活超过 2s，视为启动成功


async def stop() -> None:
    async with _op_lock:
        _begin_operation()
        await _stop_unlocked()


async def _stop_unlocked() -> None:
    """无锁内核版 stop（调用方需已持 _op_lock，如 _apply_config_impl 内）。"""
    global _proc, _logf, _log_task, _wait_task
    if _proc is not None:
        try:
            _proc.send_signal(signal.SIGTERM)
            try:
                await asyncio.wait_for(_proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                _proc.kill()
        except Exception:
            pass
        # 取消收割任务，避免其 try/finally 中访问已回收的 _proc
        if _wait_task is not None:
            _wait_task.cancel()
            try:
                await _wait_task
            except (asyncio.CancelledError, Exception):
                pass
            _wait_task = None
        if _log_task is not None:
            _log_task.cancel()
            try:
                await _log_task
            except (asyncio.CancelledError, Exception):
                pass
            _log_task = None
        _proc = None
        # 关闭日志句柄避免 fd 泄漏
        if _logf is not None:
            try:
                _logf.close()
            except Exception:
                pass
            _logf = None
        return
    # _proc 丢失但 clash 探测仍活着（如 uvicorn 崩溃重启后 sing-box 残留），
    # 兜底遍历 /proc 按命令行特征清理，避免面板显示已停止而 sing-box 仍占用端口。
    if is_running():
        _signal_singbox(signal.SIGTERM)


async def reload_config(config: Dict) -> bool:
    """SIGHUP 热重载（sing-box 收到后内部 check() 重读磁盘配置，失败保留旧实例）。

    send_signal 只证明信号已发出，不代表重载成功——sing-box 收到 SIGHUP 后
    先 check()，新配置无效会保留旧实例。因此这里在发出后轮询 clash API：
    旧实例 close 再起新实例期间 /version 短暂不可达，恢复即视为重载成功。

    host 网络下 sing-box 可能逃逸出容器 PID 空间（_proc 指向的容器进程可能
    已 reaped/失效），统一用 /proc 扫描真实运行的 sing-box 进程发信号。
    """
    global _proc
    _begin_operation()
    if not is_running():
        return False
    # 优先 _proc（正常路径）；逃逸场景 /proc 扫描兜底，命中才认为信号发出
    if _proc is not None:
        try:
            _proc.send_signal(signal.SIGHUP)
        except Exception:
            if _signal_singbox(signal.SIGHUP) == 0:
                return False
    else:
        if _signal_singbox(signal.SIGHUP) == 0:
            return False
    # 等 clash API 恢复 + 验证新配置真正加载：
    # /version 可达只说明实例活着——旧实例 SIGHUP 后 check() 失败会保留旧配置，
    # 此时 /version 依然 200，仅靠可达性会误报重载成功（曾致配置更新不生效）。
    # 判据：socket 探测新配置的 inbound 端口是否已监听（reload 成功 = 新端口已起）。
    # sing-box /configs 不返回 inbounds（Clash 兼容字段），不能用它比对。
    # 候选配置显式传入；last-good 必须留到 apply 确认成功后才更新。
    probe_endpoints = []
    for ib in config.get("inbounds", []):
        if ib.get("listen_port"):
            listen_ip = str(ib.get("listen") or "127.0.0.1")
            if listen_ip == "0.0.0.0":
                listen_ip = "127.0.0.1"
            elif listen_ip == "::":
                listen_ip = "::1"
            probe_endpoints.append((listen_ip, int(ib["listen_port"])))
    hdrs = {"Authorization": f"Bearer {get_clash_secret()}"}

    async def _probe_ok() -> bool:
        """逐一确认候选入站，避免旧端口及最后一个 listen 地址干扰判断。"""
        for listen_ip, port in probe_endpoints:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(listen_ip, port), timeout=1.0
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            except Exception:
                return False
        return True

    try:
        # 信号发出后立即探测一次（reload 可能 <0.5s 完成，轮询首拍可能漏）
        async with httpx.AsyncClient(timeout=1.0) as client:
            try:
                r = await client.get(f"{clash_base()}/version", headers=hdrs)
                if r.status_code == 200 and await _probe_ok():
                    return True
            except Exception:
                pass
        # 未立即命中：轮询等待 clash API 恢复窗口 + 端口监听
        async with httpx.AsyncClient(timeout=1.0) as client:
            for _ in range(12):
                await asyncio.sleep(0.5)
                try:
                    r = await client.get(f"{clash_base()}/version", headers=hdrs)
                    if r.status_code != 200:
                        continue  # 旧实例已关，等待新实例就绪
                except Exception:
                    continue
                if await _probe_ok():
                    return True
                log_redact.safe_print(f"[reload] 等待端口监听中: {probe_endpoints}")
    except Exception:
        pass
    # 6s 内新端口未全部监听——热重载未生效，返回 False 由调用方冷重启兜底
    return False


async def status() -> Dict[str, Any]:
    running = is_running()
    version = None
    if running:
        version = await asyncio.to_thread(_get_singbox_version)
    uptime = (time.time() - _started_at) if (running and _started_at) else None
    clash_ok = False
    if running:
        try:
            async with httpx.AsyncClient(timeout=1.5) as client:
                r = await client.get(f"{clash_base()}/version",
                                     headers={"Authorization": f"Bearer {get_clash_secret()}"})
                clash_ok = r.status_code == 200
        except Exception:
            clash_ok = False
    return {
        "running": running,
        # host 网络下 sing-box 可能逃逸出容器 PID 空间（_proc 为 None 但 clash 探测运行中）
        "pid": _proc.pid if (running and _proc is not None) else None,
        "uptime": uptime,
        "version": version,
        "clashApiOk": clash_ok,
        "controller": f"{CLASH_HOST}:{get_clash_port()}",
        # 连接泄漏观测：fd 涨到上千即浏览器侧可见，配合 _guard_loop 自动重启
        "fdCount": (await asyncio.to_thread(singbox_fd_count)) if running else 0,
    }


def _get_singbox_version() -> Optional[str]:
    try:
        r = subprocess.run([SINGBOX_BIN, "version"], capture_output=True, text=True, timeout=10)
        return r.stdout.strip().splitlines()[0] if r.stdout else None
    except Exception:
        return None


async def apply_config(provided: Optional[Dict] = None) -> Dict[str, Any]:
    """生成→校验→原子写→热重载→验证 clash API。失败回滚。全程加锁防并发竞态。"""
    async with _op_lock:
        _begin_operation()
        return await _apply_config_impl(provided)


async def _apply_config_impl(provided: Optional[Dict] = None) -> Dict[str, Any]:
    """生成→校验→原子写→热重载→验证 clash API。失败回滚。"""
    global _last_good_config
    if provided is not None:
        config, errors = provided, []
    else:
        built = build_config()
        config, errors = built["config"], built["errors"]

    # 1. 端口冲突检测（sing-box 未运行时也检查全部端口，避免漏报）
    all_ports = set()
    for ib in config.get("inbounds", []):
        if ib.get("listen_port"):
            all_ports.add(int(ib["listen_port"]))
    conflict = await asyncio.to_thread(_detect_port_conflict, all_ports)
    if conflict:
        return {
            "ok": False,
            "message": f"端口被占用: {conflict}",
            "running": is_running(),
            "clashApiOk": False,
            "errors": errors,
        }

    # 2. check 校验（失败不落地，用 to_thread 避免阻塞事件循环）
    ok, msg = await asyncio.to_thread(check_config, config)
    if not ok:
        return {
            "ok": False,
            "message": f"配置校验失败: {msg}",
            "running": is_running(),
            "clashApiOk": False,
            "errors": errors,
        }

    # 3. 原子写候选配置；只有运行确认成功后才提交 _last_good_config。
    prev_good = _last_good_config

    async def _rollback(message: str) -> Dict[str, Any]:
        """恢复旧配置并尽力重启；失败时绝不把候选配置留作 last-good。"""
        global _last_good_config
        if prev_good is None:
            _last_good_config = None
            try:
                await _stop_unlocked()
            except Exception as exc:
                message = f"{message}；清理失败实例异常: {exc}"
            return {
                "ok": False,
                "message": f"{message}；无可用旧配置可回滚",
                "running": is_running(),
                "clashApiOk": False,
                "errors": errors,
            }

        _last_good_config = prev_good
        try:
            _atomic_write_config(prev_good)
        except Exception as exc:
            return {
                "ok": False,
                "message": f"{message}；旧配置文件回滚失败: {exc}",
                "running": is_running(),
                "clashApiOk": False,
                "errors": errors,
            }
        try:
            await _stop_unlocked()
            restored = await _start_unlocked()
            recovery = "已恢复运行" if restored else "恢复启动失败"
        except Exception as exc:
            recovery = f"恢复启动异常: {exc}"
        return {
            "ok": False,
            "message": f"{message}；已回滚上一份配置，{recovery}",
            "running": is_running(),
            "clashApiOk": False,
            "errors": errors,
        }

    try:
        _atomic_write_config(config)
        # 4. 运行中则热重载，未运行则启动（调用方已持锁，用无锁内核版）
        if is_running():
            reloaded = await reload_config(config)
            if not reloaded:
                # 热重载未生效，冷重启兜底，保证候选配置真正运行。
                log_redact.safe_print("[apply] SIGHUP 热重载未生效，降级冷重启")
                await _stop_unlocked()
                if not await _start_unlocked():
                    return await _rollback(
                        "sing-box 重启失败（热重载未生效，请查看 singbox.log）"
                    )
        elif not await _start_unlocked():
            return await _rollback("sing-box 启动失败（请查看 singbox.log）")

        # 5. 验证 clash API 可达（5s 内轮询，async httpx 不阻塞，带 Bearer secret）
        clash_ok = False
        clash_hdrs = {"Authorization": f"Bearer {get_clash_secret()}"}
        async with httpx.AsyncClient(timeout=1.5) as client:
            for _ in range(10):
                try:
                    r = await client.get(f"{clash_base()}/version", headers=clash_hdrs)
                    if r.status_code == 200:
                        clash_ok = True
                        break
                except Exception:
                    pass
                await asyncio.sleep(0.5)
    except Exception as exc:
        return await _rollback(f"配置应用异常: {exc}")

    if not clash_ok:
        return await _rollback("配置已启动但 clash API 未就绪")

    running = is_running()
    if not running:
        return await _rollback("配置验证后 sing-box 已退出")

    # 候选配置已经启动且 API 已确认可达，现在才允许成为回滚基线。
    _last_good_config = config
    return {
        "ok": True,
        "message": "配置应用成功，sing-box 已热重载",
        "running": running,
        "clashApiOk": True,
        "errors": errors,
    }


def get_proc() -> Optional[asyncio.subprocess.Process]:
    return _proc
