"""FastAPI 入口：路由注册、CORS、静态挂载、lifespan（建库 + 拉起 sing-box + 启动后台任务）。

面板入口：http://<host>:19001/admin
"""
import asyncio
import ipaddress
import os
import re
import sqlite3
import time
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional, Tuple

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

import auth
import config_manager
import db
import log_redact
import models
import panel_config
import probe_ip
import scheduler
import stats
import subs_proxy

log_redact.configure_logging()


def _apply_outcome_fields(applied: Any) -> Tuple[bool, str]:
    """将内核应用结果或异常统一转换为 API 的真实状态与错误文本。"""
    if isinstance(applied, dict):
        ok = bool(applied.get("ok"))
        msg = applied.get("message")
        if ok:
            return True, msg or "配置已生效"
        return False, msg or "配置未生效"
    if isinstance(applied, Exception):
        return False, str(applied)
    return False, "未知错误"


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DATA_DIR = db.DATA_DIR
# 面板路径前缀（默认 /admin，可用 aura CLI / panel.conf 修改）
PANEL_PATH = panel_config.get("panel_path") or "/admin"


def _client_ip(request: Request) -> str:
    # Uvicorn 按可信代理列表处理转发头；应用不接受客户端自报的 XFF。
    return request.client.host if request.client else ""


def require_auth(request: Request) -> str:
    """所有 /api 请求必须带有效 Bearer token。

    兼容 query token（?token=）：EventSource 无法自定义 header，SSE 端点用它带 token。
    """
    token = ""
    auth_header = request.headers.get("authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[len("Bearer "):].strip()
    elif request.url.path == "/api/stats/stream":
        token = request.query_params.get("token", "")
    if not token or not auth.verify_token(token):
        raise HTTPException(status_code=401, detail="未登录或登录已过期")
    setup_routes = {
        ("GET", "/api/auth/check"), ("GET", "/api/auth/status"),
        ("POST", "/api/auth/change-password"), ("POST", "/api/auth/logout"),
    }
    if auth.is_password_change_required() and (request.method, request.url.path) not in setup_routes:
        raise HTTPException(status_code=403, detail="请先修改初始密码")
    return token


@asynccontextmanager
async def lifespan(app: FastAPI):
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(STATIC_DIR, exist_ok=True)
    db.init_db()
    auth.bootstrap(os.path.join(DATA_DIR, auth.INITIAL_PASSWORD_FILE))
    # 启动前先把 settings.relayDomains（唯一真源）整表同步到 relay_domains：
    # 历史版本遗留的脏表（旧凭据/旧域名）会在容器重启后回退生成旧 config，
    # 造成"改过 relay 凭据但重启后失效"（akkh pu.993699.xyz 事故根因）。
    _s = db.get_setting("system", {}) or {}
    if isinstance(_s.get("relayDomains"), list):
        try:
            db.upsert_relay_domains(_s["relayDomains"])
        except Exception:
            pass
    # 有配置时先按当前 DB 重建（settings 可能已改 clashPort/listenIp 等，
    # 旧 config.json 可能是过期端口生成 → sing-box 起不来）再拉起
    if os.path.exists(config_manager.CONFIG_PATH) or os.path.exists(config_manager.CONFIG_BAK_PATH):
        try:
            await config_manager.apply_config()
        except Exception:
            pass
        await config_manager.start()
    # 后台任务
    scheduler.start_scheduler(asyncio.get_event_loop())
    stats.start_tasks(asyncio.get_event_loop())
    try:
        yield
    finally:
        await scheduler.stop_scheduler()
        await stats.stop_tasks()
        await config_manager.stop()


app = FastAPI(title="SingBox 中转枢纽", lifespan=lifespan, openapi_url=None)

@app.get("/api/auth/status", dependencies=[Depends(require_auth)])
def auth_status():
    return {
        "authenticated": True,
        "username": auth.get_username(),
        "passwordChangeRequired": auth.is_password_change_required(),
    }


@app.post("/api/auth/login")
async def auth_login(body: dict, request: Request):
    username = body.get("username", "")
    password = body.get("password", "")
    result = await auth.login(username, password, _client_ip(request))
    if not result["ok"]:
        raise HTTPException(status_code=401, detail=result["error"])
    return result


@app.post("/api/auth/logout", dependencies=[Depends(require_auth)])
def auth_logout(request: Request):
    token = request.headers.get("authorization", "")[len("Bearer "):].strip()
    auth.logout_token(token)
    return {"ok": True}


@app.post("/api/auth/change-password", dependencies=[Depends(require_auth)])
def auth_change_password(body: dict):
    old_password = body.get("oldPassword", "")
    new_password = body.get("newPassword", "")
    result = auth.change_password(old_password, new_password)
    if not result["ok"]:
        raise HTTPException(status_code=400, detail=result["error"])
    return result


@app.get("/api/auth/check", dependencies=[Depends(require_auth)])
def auth_check():
    return {"ok": True}

# ---------- 节点 CRUD ----------

@app.get("/api/nodes", response_model=models.NodeListResponse, dependencies=[Depends(require_auth)])
def list_nodes(q: Optional[str] = None, group: Optional[str] = None, subId: Optional[str] = None):
    items = db.list_nodes(q=q, group=group, sub_id=subId)
    return {"items": items, "total": len(items)}


@app.post("/api/nodes", response_model=models.Node, status_code=201, dependencies=[Depends(require_auth)])
def create_node(body: models.NodeCreate):
    port = body.port
    if port is not None and port != 0:
        if not (1 <= int(port) <= 65535):
            raise HTTPException(status_code=422, detail="端口必须在 1-65535 范围内")
    if not port:
        port = db.get_next_available_port(None)
        if port is None:
            raise HTTPException(status_code=409, detail={"reason": "端口池已耗尽，无法自动分配端口"})
    # 冲突检查：nodes + relay_domains + reservedPorts + clashPort + inboundPort 全查
    sys_cfg = db.get_setting("system", {}) or {}
    used_ports = set(n["port"] for n in db.list_nodes())
    used_ports |= set(rd["port"] for rd in db.list_relay_domains())
    for p in (sys_cfg.get("reservedPorts", []) or []):
        parsed_p = db._parse_port(p, allow_auto=False)
        if parsed_p:
            used_ports.add(parsed_p)
    used_ports.add(config_manager.get_clash_port())
    inb_p = db._parse_port(sys_cfg.get("inboundPort"), allow_auto=False)
    if inb_p:
        used_ports.add(inb_p)
    if port in used_ports:
        raise HTTPException(status_code=409, detail={"port": port, "reason": "端口已被占用（节点/域名/保留段）"})
    node = {
        "id": db.new_node_id(),
        "name": body.name,
        "protocol": body.protocol,
        "group": body.group or "默认分组",
        "port": port,
        "segment": None,
        "authUser": body.authUser,
        "authPass": body.authPass,
        "status": body.status or "offline",
        "ping": body.ping or 0,
        "exitIp": body.exitIp or "N/A",
        "upTraffic": body.upTraffic or 0,
        "downTraffic": body.downTraffic or 0,
        "rawConfig": body.rawConfig or {},
        "subId": body.subId,
        "subName": body.subName,
        "stale": False,
        "selected": False,
        "entryProto": body.entryProto or "mixed",
        "ssPass": body.ssPass,
    }
    try:
        return db.create_node(node)
    except sqlite3.IntegrityError:
        # P2-9：并发创建同端口竞态（check-then-insert 非原子）→ 明确 409 而非 500
        raise HTTPException(status_code=409, detail={"port": port, "reason": "端口已被占用（并发创建）"})


@app.post("/api/nodes/batch", response_model=models.NodeBatchResponse, dependencies=[Depends(require_auth)])
def create_node_batch(body: models.NodeBatchRequest):
    prepared = []
    skipped_unparsable = 0
    for n in body.nodes:
        rc = n.rawConfig or {}
        # 前端只传整条 URI（rawConfig.uri）→ 用完整解析器补 server/port/password 等结构字段
        if rc.get("uri") and not rc.get("server"):
            parsed = subs_proxy._parse_link(rc["uri"])
            if not parsed:
                # 无法解析的 URI 直接跳过：不产生 server/port 为空的坏节点
                # （会污染批内端口分配，并在 config 生成时产出非法 outbound 致整批 apply 失败）
                skipped_unparsable += 1
                continue
            rc = {**parsed.get("rawConfig", {}), "uri": rc["uri"]}
            n_name = parsed.get("name") or n.name
            n_proto = parsed.get("protocol") or n.protocol
            n = models.NodeCreate(
                **{**n.model_dump(), "name": n_name, "protocol": n_proto, "rawConfig": rc}
            )
        prepared.append({
            "id": db.new_node_id(),
            "name": n.name,
            "protocol": n.protocol,
            "group": n.group or "默认分组",
            # port 交给 db.create_node_batch 批内自动分配（52001 起自增，避免批内冲突）
            "port": n.port,
            "segment": None,
            "authUser": n.authUser,
            "authPass": n.authPass,
            "status": n.status or "offline",
            "ping": n.ping or 0,
            "exitIp": n.exitIp or "N/A",
            "upTraffic": n.upTraffic or 0,
            "downTraffic": n.downTraffic or 0,
            "rawConfig": rc,
            "subId": n.subId,
            "subName": n.subName,
            "stale": False,
            "selected": False,
            "entryProto": n.entryProto or "mixed",
            "ssPass": n.ssPass,
        })
    result = db.create_node_batch(prepared)
    if skipped_unparsable:
        result["failed"] = skipped_unparsable
    return result


@app.patch("/api/nodes/{node_id}", response_model=models.Node, dependencies=[Depends(require_auth)])
def patch_node(node_id: str, body: models.NodePatch):
    # exclude_unset=True 只取用户实际传的字段，允许显式传 None 清空可选字段
    patch = {k: v for k, v in body.model_dump(exclude_unset=True).items()}
    node = db.update_node(node_id, patch)
    if not node:
        raise HTTPException(status_code=404, detail="节点不存在")
    return node


@app.put("/api/nodes/{node_id}/port", response_model=models.Node, dependencies=[Depends(require_auth)])
def update_node_port(node_id: str, body: models.PortUpdateRequest):
    node = db.update_node_port(node_id, body.port)
    if not node:
        raise HTTPException(status_code=404, detail="节点不存在")
    return node


@app.post("/api/nodes/convert-entry", response_model=models.EntryConvertResponse, dependencies=[Depends(require_auth)])
async def convert_node_entry(body: models.EntryConvertRequest):
    """批量切换节点对外入口协议：mixed（socks5+http）↔ ss（Shadowsocks aes-256-gcm）。

    - 转 ss：ssPass 可统一指定，空则每个节点随机生成
    - 转回 mixed：恢复原 authUser/authPass 认证
    转换后自动重载 sing-box 配置使新入口生效。
    """
    if body.entryProto not in ("mixed", "ss"):
        raise HTTPException(status_code=400, detail="entryProto 仅支持 mixed | ss")

    converted, failed, errors = 0, 0, []
    items = []
    ids = body.ids or [n["id"] for n in db.list_nodes()]
    for node_id in ids:
        node = db.get_node(node_id)
        if not node:
            failed += 1
            errors.append({"node": node_id, "reason": "节点不存在"})
            continue
        if body.entryProto == node.get("entryProto"):
            items.append(node)
            continue
        new_proto = body.entryProto
        updated = db.update_node_entry(node_id, new_proto, body.ssPass)
        if not updated:
            failed += 1
            errors.append({"node": node.get("name", node_id), "reason": "更新失败"})
            continue
        items.append(updated)
        converted += 1

    # 热重载 sing-box 使新入口生效（失败不阻断返回，配置保留待下次 apply）
    try:
        applied = await config_manager.apply_config()
        applied_ok, applied_msg = _apply_outcome_fields(applied)
    except Exception as exc:
        applied_ok, applied_msg = _apply_outcome_fields(exc)

    return {
        "ok": True,
        "converted": converted,
        "failed": failed,
        "errors": errors,
        "items": items,
        "configApplied": applied_ok,
        "configMessage": applied_msg,
    }


@app.delete("/api/nodes/{node_id}", status_code=204, dependencies=[Depends(require_auth)])
def delete_node(node_id: str):
    if not db.delete_node(node_id):
        raise HTTPException(status_code=404, detail="节点不存在")


@app.post("/api/nodes/delete-batch", response_model=models.DeleteBatchResponse, dependencies=[Depends(require_auth)])
def delete_node_batch(body: models.DeleteBatchRequest):
    if not body.ids:
        raise HTTPException(status_code=400, detail="ids 不能为空")
    return {"deleted": db.delete_node_batch(body.ids)}


@app.post("/api/nodes/batch-group", dependencies=[Depends(require_auth)])
async def update_nodes_batch_group(body: dict):
    """节点列表批量编辑分组：ids 全部改到 group。分组影响 relay 轮询池 → 重建配置。"""
    ids = body.get("ids") or []
    group = (body.get("group") or "").strip()
    if not ids:
        raise HTTPException(status_code=400, detail="ids 不能为空")
    if not group:
        raise HTTPException(status_code=400, detail="group 不能为空")
    updated = db.update_nodes_group(ids, group)
    # 分组变更影响 relay 域名轮询池（按 group 匹配节点）→ 重建配置
    try:
        applied = await config_manager.apply_config()
        applied_ok, applied_msg = _apply_outcome_fields(applied)
    except Exception as exc:
        applied_ok, applied_msg = _apply_outcome_fields(exc)
    return {
        "ok": True,
        "updated": updated,
        "configApplied": applied_ok,
        "configMessage": applied_msg,
    }


@app.post("/api/groups/rename", dependencies=[Depends(require_auth)])
async def rename_group(body: dict):
    """分组重命名：批量更新节点分组 + relay 域名引用，重命名后重建配置。"""
    old_name = (body.get("oldName") or "").strip()
    new_name = (body.get("newName") or "").strip()
    if not old_name or not new_name:
        raise HTTPException(status_code=400, detail="oldName/newName 不能为空")
    result = db.rename_group(old_name, new_name)
    if result["updated"] == 0 and result["relayUpdated"] == 0:
        raise HTTPException(status_code=404, detail=f"分组 [{old_name}] 不存在")
    # 分组名变更影响 relay 池 → 重建配置
    try:
        applied = await config_manager.apply_config()
        applied_ok, applied_msg = _apply_outcome_fields(applied)
    except Exception as exc:
        applied_ok, applied_msg = _apply_outcome_fields(exc)
    return {
        "ok": True,
        **result,
        "configApplied": applied_ok,
        "configMessage": applied_msg,
    }


@app.post("/api/nodes/{node_id}/traffic/reset", response_model=models.Node, dependencies=[Depends(require_auth)])
def reset_node_traffic(node_id: str):
    node = db.reset_node_traffic(node_id)
    if not node:
        raise HTTPException(status_code=404, detail="节点不存在")
    return node


@app.post("/api/traffic/reset", dependencies=[Depends(require_auth)])
def reset_all_traffic():
    db.reset_all_traffic()
    return {"ok": True}


# ---------- 探活 ----------

@app.post("/api/nodes/ping", response_model=List[models.PingResultItem], dependencies=[Depends(require_auth)])
async def ping_nodes(body: models.PingRequest):
    return await scheduler.probe_nodes(ids=body.ids, all_=body.all,
                                       include_disabled=body.includeDisabled,
                                       manual=True)


@app.get("/api/nodes/{node_id}/exit-ip", dependencies=[Depends(require_auth)])
async def get_exit_ip(node_id: str):
    node = db.get_node(node_id)
    if not node:
        raise HTTPException(status_code=404, detail="节点不存在")
    proto = (node.get("protocol") or "").lower()
    # 原生代理协议可直连探测，无需本地 sing-box 在跑
    if proto not in probe_ip.NATIVE_PROXY_PROTOS and not config_manager.is_running():
        raise HTTPException(status_code=409, detail="sing-box 未运行")
    ip = await scheduler._fetch_exit_ip(node)
    if not ip:
        # 探测失败要能说清断在哪：协议不支持直连、端点缺失、混合入站不可用……
        # 否则用户只看到一句 502，无从判断是节点问题还是链路问题。
        reason = probe_ip.diagnose(node)
        detail = "出口 IP 探测失败：" + reason if reason else "出口 IP 探测失败"
        raise HTTPException(status_code=502, detail=detail)
    patch = {"exitIp": ip}
    # 异步查 IP 情报（ipinfo.io 归属地 + ipapi.is 纯净度评分），失败降级不阻塞
    try:
        import ipinfo
        info = await asyncio.to_thread(ipinfo.lookup, ip)
        for k in ("exitCountry", "exitFlag", "exitCity", "exitType", "exitScore"):
            if k in info:
                patch[k] = info[k]
    except Exception:
        pass
    db.update_node(node_id, patch)
    node = db.get_node(node_id)
    if not node:
        raise HTTPException(status_code=404, detail="节点不存在")
    return {"exitIp": ip, "ping": node.get("ping"), **{k: patch.get(k) for k in
            ("exitCountry", "exitFlag", "exitCity", "exitType", "exitScore") if k in patch}}


# ---------- sing-box 配置 ----------

@app.get("/api/config", dependencies=[Depends(require_auth)])
def get_config():
    built = config_manager.build_config()
    return {
        "config": built["config"],
        "errors": built["errors"],
        "applied": os.path.exists(config_manager.CONFIG_PATH),
        "singboxRunning": config_manager.is_running(),
        "generatedAt": int(time.time() * 1000),
    }


def _validate_custom_singbox_config(cfg: Any) -> None:
    if not isinstance(cfg, dict):
        raise HTTPException(status_code=422, detail="config 必须是 JSON 对象")
    log_cfg = cfg.get("log")
    if isinstance(log_cfg, dict) and str(log_cfg.get("output") or "").strip():
        raise HTTPException(status_code=422, detail="自定义配置禁止指定 log.output 文件路径")
    exp = cfg.get("experimental")
    if isinstance(exp, dict):
        cf = exp.get("cache_file")
        if isinstance(cf, dict) and str(cf.get("path") or "").strip():
            raise HTTPException(status_code=422, detail="自定义配置禁止指定 cache_file.path")
        clash = exp.get("clash_api")
        if isinstance(clash, dict) and str(clash.get("external_controller") or "").strip():
            ctrl = str(clash["external_controller"]).strip()
            host = ctrl.rsplit(":", 1)[0].strip("[]") if ":" in ctrl else ctrl.strip("[]")
            if host not in ("127.0.0.1", "::1", "localhost"):
                raise HTTPException(status_code=422, detail="clash_api.external_controller 仅允许监听回环地址")


@app.post("/api/config/apply", response_model=models.ConfigApplyResponse, dependencies=[Depends(require_auth)])
async def apply_config(body: Optional[dict] = None):
    if body and body.get("config"):
        _validate_custom_singbox_config(body["config"])
        return await config_manager.apply_config(body["config"])
    return await config_manager.apply_config()


@app.get("/api/config/status", response_model=models.ConfigStatus, dependencies=[Depends(require_auth)])
async def config_status():
    return await config_manager.status()


@app.post("/api/config/start", dependencies=[Depends(require_auth)])
async def config_start():
    ok = await config_manager.start()
    return {"running": ok}


@app.post("/api/config/stop", dependencies=[Depends(require_auth)])
async def config_stop():
    await config_manager.stop()
    return {"running": False}


@app.post("/api/config/restart", dependencies=[Depends(require_auth)])
async def config_restart():
    await config_manager.stop()
    await asyncio.sleep(0.5)
    ok = await config_manager.start()
    return {"running": ok}


# ---------- 订阅 ----------

@app.get("/api/subs", response_model=List[models.Subscription], dependencies=[Depends(require_auth)])
def list_subs():
    return db.list_subs()


@app.post("/api/subs", response_model=models.Subscription, status_code=201, dependencies=[Depends(require_auth)])
def create_sub(body: models.SubCreate):
    sub = db.create_sub(body.url, body.name, body.group)
    if not sub:
        raise HTTPException(status_code=409, detail="订阅 URL 已存在")
    return sub


@app.delete("/api/subs/{sub_id}", status_code=204, dependencies=[Depends(require_auth)])
def delete_sub(sub_id: str):
    if not db.delete_sub(sub_id):
        raise HTTPException(status_code=404, detail="订阅不存在")


@app.patch("/api/subs/{sub_id}", response_model=models.Subscription, dependencies=[Depends(require_auth)])
def patch_sub(sub_id: str, body: dict):
    """编辑订阅（名称/链接/分组），仅接受白名单字段。"""
    allowed = {k: v for k, v in body.items() if k in ("name", "url", "group") and v is not None}
    if not allowed:
        raise HTTPException(status_code=400, detail="无可更新字段")
    if "url" in allowed:
        if not isinstance(allowed["url"], str) or not allowed["url"].strip():
            raise HTTPException(status_code=422, detail="订阅链接不能为空")
        allowed["url"] = allowed["url"].strip()
    try:
        sub = db.update_sub(sub_id, allowed)
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="订阅 URL 已存在")
    if not sub:
        raise HTTPException(status_code=404, detail="订阅不存在")
    return sub


@app.post("/api/subs/{sub_id}/toggle", response_model=models.Subscription, dependencies=[Depends(require_auth)])
def toggle_sub(sub_id: str, body: models.SubToggleRequest):
    sub = db.update_sub(sub_id, {"enabled": body.enabled})
    if not sub:
        raise HTTPException(status_code=404, detail="订阅不存在")
    return sub


@app.post("/api/subs/fetch", response_model=models.SubFetchResponse, dependencies=[Depends(require_auth)])
async def sub_fetch(body: models.SubFetchRequest):
    return await subs_proxy.fetch_subscription(body.url)


@app.post("/api/subs/refresh", response_model=models.SubRefreshResponse, dependencies=[Depends(require_auth)])
async def sub_refresh(body: models.SubRefreshRequest):
    results = await subs_proxy.refresh_subs(ids=body.ids, all_=body.all)
    return {"results": results}


@app.post("/api/subs/parse", response_model=models.SubParseResponse, dependencies=[Depends(require_auth)])
def sub_parse(body: models.SubParseRequest):
    nodes = subs_proxy.parse_content(body.content)
    return {"nodes": nodes}


# ---------- 流量统计 ----------

@app.get("/api/stats", response_model=models.StatsResponse, dependencies=[Depends(require_auth)])
def get_stats():
    return stats.get_stats()


@app.get("/api/stats/stream")
async def stats_stream(token: str = Depends(require_auth)):
    q = stats.subscribe_sse()

    async def gen():
        try:
            while True:
                payload = await q.get()
                if not auth.verify_token(token):
                    return
                yield f"data: {payload}\n\n"
        finally:
            stats.unsubscribe_sse(q)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/stats/connections", dependencies=[Depends(require_auth)])
async def stats_connections():
    if not config_manager.is_running():
        return {"connections": []}
    import httpx
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            r = await client.get(f"{config_manager.clash_base()}/connections",
                                 headers={"Authorization": f"Bearer {config_manager.get_clash_secret()}"})
            return r.json()
    except Exception:
        return {"connections": []}


# ---------- 面板设置 ----------

def _relay_current_exits() -> dict:
    """查 clash API 各 relay selector 的当前出口 tag，映射为节点名（供仪表盘显示）。

    失败时返回空 dict（轮询展示降级，不影响主流程）。不写库，纯响应增强。
    """
    try:
        import httpx
        r = httpx.get(f"{config_manager.clash_base()}/proxies", timeout=2.0,
                      headers={"Authorization": f"Bearer {config_manager.get_clash_secret()}"})
        if r.status_code != 200:
            return {}
        proxies = r.json().get("proxies", {})
        # tag → 节点名（out-{proto}-{port} 反查 db）
        nodes = {f"out-{n.get('protocol')}-{n.get('port')}": n.get("name")
                 for n in db.list_nodes()}
        out = {}
        for rd in db.list_relay_domains():
            tag = f"relay-auto-{rd['id']}"
            p = proxies.get(tag)
            if p and p.get("now"):
                out[rd["id"]] = {"tag": p["now"], "name": nodes.get(p["now"]) or p["now"]}
        return out
    except Exception:
        return {}


@app.get("/api/settings", dependencies=[Depends(require_auth)])
def get_settings():
    s = db.get_setting("system", {})
    # 附加当前轮询出口（relayExits: {relay_id: {tag, name}}），前端仪表盘显示当前出口节点
    s["relayExits"] = _relay_current_exits()
    return s


def _normalize_export_domain(value: str) -> str:
    if not isinstance(value, str):
        raise HTTPException(status_code=422, detail="节点导出域名必须是字符串")
    domain = value.strip().removesuffix(".")
    if not domain:
        if value.strip():
            raise HTTPException(status_code=422, detail="节点导出域名格式无效")
        return ""
    try:
        domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise HTTPException(status_code=422, detail="节点导出域名格式无效")
    labels = domain.split(".")
    if (len(domain) > 253 or len(labels) < 2 or
            any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in labels)):
        raise HTTPException(status_code=422, detail="请填写裸域名，不含协议、端口或路径")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    raise HTTPException(status_code=422, detail="请填写域名而非 IP 地址")


_ALLOWED_SETTING_KEYS = frozenset({
    "inboundPort",
    "mainAuthUser",
    "mainAuthPass",
    "clashPort",
    "probeInterval",
    "offlineGraceFails",
    "logLevel",
    "listenIp",
    "exportDomain",
    "testUrl",
    "reservedPorts",
    "stickyEnabled",
    "stickyTimeout",
    "randomRotateEnabled",
    "randomRotateInterval",
    "randomRotateCurrent",
    "autoRefresh",
    "relayDomains",
})


@app.put("/api/settings", dependencies=[Depends(require_auth)])
async def put_settings(body: dict):
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="设置必须是对象")
    # 运行时附加键（GET 响应增强，非持久化配置）不得写回 DB（P2-6：前端全量 PUT
    # 会把 relayExits 等每次 GET 附加的运行时数据持久化，脏数据累积）
    body.pop("relayExits", None)
    for k in body:
        if k not in _ALLOWED_SETTING_KEYS:
            raise HTTPException(status_code=422, detail=f"未知配置项: {k}")
    if "exportDomain" in body:
        body["exportDomain"] = _normalize_export_domain(body["exportDomain"])
    for key in ("testUrl", "logLevel", "listenIp", "stickyTimeout", "randomRotateCurrent", "mainAuthUser", "mainAuthPass"):
        if key in body and body[key] is not None and not isinstance(body[key], str):
            raise HTTPException(status_code=422, detail=f"{key} 必须是字符串")
    for key in ("stickyEnabled", "randomRotateEnabled", "autoRefresh"):
        if key in body and body[key] is not None and not isinstance(body[key], bool):
            raise HTTPException(status_code=422, detail=f"{key} 必须是布尔值")
    if "reservedPorts" in body and body["reservedPorts"] is not None and not isinstance(body["reservedPorts"], list):
        raise HTTPException(status_code=422, detail="reservedPorts 必须是列表")
    # testUrl 校验：sing-box clash API 对 http:// url 置空并回退 gstatic，探活测的不是
    # 配置的 URL → 强制 https://（否则所有节点探活失真，曾导致大量误停用）
    if body.get("testUrl"):
        tu = str(body["testUrl"])
        if tu.startswith("http://"):
            body["testUrl"] = tu.replace("http://", "https://", 1)
    # 合并省略的设置键；显式 relayDomains=[] 仍表示删除全部入口。
    cur = db.get_setting("system", {}) or {}
    body = {**cur, **body}
    body.pop("relayExits", None)
    for key in ("clashPort", "inboundPort", "probeInterval", "randomRotateInterval", "offlineGraceFails"):
        if key not in body or body[key] is None:
            continue
        if isinstance(body[key], bool):
            raise HTTPException(status_code=422, detail=f"{key} 必须是整数")
        try:
            value = int(body[key])
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail=f"{key} 必须是整数")
        if key in ("clashPort", "inboundPort"):
            if not (1 <= value <= 65535 or (key == "inboundPort" and value == 0)):
                raise HTTPException(status_code=422, detail=f"{key} 端口无效")
        elif key == "offlineGraceFails":
            if not (1 <= value <= 10):
                raise HTTPException(status_code=422, detail="offlineGraceFails 必须在 1..=10 范围内")
        elif value < (10 if key == "probeInterval" else 5):
            raise HTTPException(status_code=422, detail=f"{key} 间隔过短")
        body[key] = value
    if "relayDomains" in body:
        domains = body["relayDomains"]
        if not isinstance(domains, list):
            raise HTTPException(status_code=422, detail="relayDomains 必须是列表")
        seen_ids, seen_ports = set(), set()
        occupied = {n["port"] for n in db.list_nodes()}
        occupied |= {body.get("clashPort", config_manager.get_clash_port())}
        if body.get("inboundPort"):
            occupied.add(body["inboundPort"])
        for domain in domains:
            try:
                relay = models.RelayDomain.model_validate(domain)
            except ValueError:
                raise HTTPException(status_code=422, detail="轮询入口格式无效")
            if not relay.id or not relay.domain.strip() or not 1024 <= relay.port <= 65535:
                raise HTTPException(status_code=422, detail="轮询入口域名或端口无效")
            if relay.id in seen_ids or relay.port in seen_ports or relay.port in occupied:
                raise HTTPException(status_code=409, detail="轮询入口 ID 重复或端口冲突")
            seen_ids.add(relay.id)
            seen_ports.add(relay.port)
        body["relayDomains"] = [models.RelayDomain.model_validate(d).model_dump() for d in domains]
    previous = {k: v for k, v in cur.items() if k != "relayExits"}
    if isinstance(previous.get("relayDomains"), list):
        try:
            previous["relayDomains"] = [models.RelayDomain.model_validate(d).model_dump()
                                        for d in previous["relayDomains"]]
        except ValueError:
            pass  # A valid update must be able to replace malformed legacy data.
    changed = {key for key in body.keys() | previous.keys()
               if body.get(key) != previous.get(key)}
    # Export-only changes never affect relay_domains or the running proxy core.
    if changed == {"exportDomain"}:
        db.set_setting("system", body)
        return {"ok": True, "configApplied": True, "configReloaded": False,
                "configMessage": "节点导出域名已保存，无需重载内核",
                "exportDomain": body.get("exportDomain", "")}
    db.set_system_settings(body)
    # 设置/域名变更后自动重生成并热重载 sing-box（新域名入口立即生效）
    # 返回实际应用结果：前端"保存按钮"据此显示配置是否真正生效（端口冲突/校验失败可见）
    try:
        applied = await config_manager.apply_config()
        applied_ok, applied_msg = _apply_outcome_fields(applied)
        reloaded = bool(applied.get("ok"))
    except Exception as exc:
        applied_ok, applied_msg = _apply_outcome_fields(exc)
        reloaded = False
    return {
        "ok": True,
        "configApplied": applied_ok,
        "configReloaded": reloaded,
        "configMessage": applied_msg,
        "exportDomain": body.get("exportDomain", ""),
    }


# ---------- 静态挂载（面板路径前缀 /admin） ----------

@app.get("/", include_in_schema=False)
async def root_redirect():
    return RedirectResponse(url=PANEL_PATH + "/")


@app.get(PANEL_PATH, include_in_schema=False)
async def panel_redirect():
    return RedirectResponse(url=PANEL_PATH + "/")


# 静态文件挂到 /admin 前缀；/admin 下 html=True 自动出 index.html
app.mount(PANEL_PATH, StaticFiles(directory=STATIC_DIR, html=True), name="static")
