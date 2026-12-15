"""认证模块：密码哈希、token 签发/校验、首次改密强制。

安全要点：
- 密码用 PBKDF2-SHA256 加盐哈希（非明文/非裸哈希）
- token 用 secrets.token_hex 随机生成，服务端存 SHA256(token) 防泄漏
- 登录失败延迟（防爆破），失败计数暂存在内存
- 首次启动生成一次性随机密码（0600 文件），首次登录强制改密，改密后删除密码文件
"""
import asyncio
import hashlib
import hmac
import os
import secrets
import threading
import time

import db
import log_redact
import panel_config

TOKEN_TTL = 7 * 24 * 60 * 60  # 7 天
FAIL_LOCKOUT_SECONDS = 5  # 失败后延迟
FAILURE_WINDOW_SECONDS = 60
MAX_FAILURES_PER_KEY = 10
MAX_FAILURE_KEYS = 1000
MAX_PASSWORD_LEN = 1024
INITIAL_PASSWORD_FILE = "initial-admin-password"

# 认证快照、密码更新和 token 状态必须跨事件循环/同步路由线程原子处理。
_auth_lock = threading.RLock()
# 内存 token 缓存: token_hash -> {created_at, exp_at}
_tokens: dict = {}
# 失败计数: ip -> [timestamps]
_failures: dict = {}
_initial_password_path: str | None = None


def get_username() -> str:
    """当前面板登录用户名（默认 admin，可由 aura CLI / panel.conf 修改）。"""
    return panel_config.get("username") or "admin"


def hash_password(password: str, salt: str = "") -> str:
    """PBKDF2-SHA256 哈希。salt 为空时自动生成（返回 salt$hash）。"""
    if not salt:
        salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return f"{salt}${h.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, h = stored.split("$", 1)
        return hmac.compare_digest(hash_password(password, salt), stored)
    except Exception:
        return False


def _get_auth() -> dict:
    with _auth_lock:
        # 凭据只由启动时的 bootstrap 或改密流程创建，读取路径绝不生成默认密码。
        return db.get_setting("auth", {}) or {}


def _read_initial_password(path: str) -> str | None:
    try:
        if not os.path.isfile(path) or os.path.getsize(path) > 4096:
            return None
        with open(path, "r", encoding="utf-8") as handle:
            value = handle.read().strip()
        return value or None
    except OSError:
        return None


def _write_initial_password(path: str, password: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = os.path.join(parent, f".{os.path.basename(path)}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    fd = None
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = None
            handle.write(password + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except OSError as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise RuntimeError(f"写入初始密码文件失败: {exc}") from exc


def _remove_initial_password(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        log_redact.audit("password_file_cleanup", action="password_file", outcome="cleanup_failed", error=str(exc))


def bootstrap(initial_password_file: str | None = None) -> str | None:
    """启动时初始化管理员凭据；返回新生成的一次性明文供测试，主程序只提示文件路径。"""
    global _initial_password_path
    with _auth_lock:
        if initial_password_file:
            _initial_password_path = initial_password_file
        auth = db.get_setting("auth", {}) or {}
        stored_hash = str(auth.get("password_hash") or "")
        change_required = bool(auth.get("password_change_required", False))
        legacy_default = bool(stored_hash and verify_password("admin", stored_hash))
        if not stored_hash or change_required or legacy_default:
            existing = _read_initial_password(initial_password_file) if initial_password_file else None
            existing_matches = bool(existing and verify_password(existing, stored_hash))
            if not stored_hash or not existing_matches or legacy_default:
                password = secrets.token_hex(24)
                if initial_password_file:
                    _write_initial_password(initial_password_file, password)
                fresh = {
                    "password_hash": hash_password(password),
                    "password_change_required": True,
                    "created_at": int(time.time() * 1000),
                }
                try:
                    db.set_setting("auth", fresh)
                except Exception as exc:
                    if initial_password_file:
                        try:
                            os.unlink(initial_password_file)
                        except OSError:
                            pass
                    raise RuntimeError(f"保存管理员凭据失败: {exc}") from exc
                log_redact.audit("bootstrap", action="bootstrap", outcome="rotated", password_file=initial_password_file or "", source="startup")
                return password
            return None
        if initial_password_file:
            _remove_initial_password(initial_password_file)
        return None


def _prune_failures(now: float) -> None:
    """仅在持锁时调用；淘汰过期记录，不丢弃仍有效的限流桶。"""
    for key, timestamps in list(_failures.items()):
        recent = [t for t in timestamps if now - t < FAILURE_WINDOW_SECONDS]
        if recent:
            _failures[key] = recent[-MAX_FAILURES_PER_KEY:]
        else:
            del _failures[key]


def _record_failure(key: str) -> None:
    with _auth_lock:
        now = time.time()
        _prune_failures(now)
        if key not in _failures and len(_failures) >= MAX_FAILURE_KEYS:
            # 跟踪表满时逐出最久未失败的 key，避免攻击者刷满表锁死全站登录（对齐 aura-rs）。
            oldest_key = min(_failures.items(), key=lambda item: item[1][-1] if item[1] else float("-inf"))[0]
            _failures.pop(oldest_key, None)
        _failures[key] = (_failures.get(key, []) + [now])[-MAX_FAILURES_PER_KEY:]


def is_rate_limited(key: str) -> bool:
    """60 秒内 >=10 次失败或最近失败后 5 秒内限流（严格按本 key 判定）。"""
    with _auth_lock:
        now = time.time()
        _prune_failures(now)
        recent = _failures.get(key, [])
        if len(recent) >= MAX_FAILURES_PER_KEY:
            return True
        return bool(recent and now - recent[-1] < FAIL_LOCKOUT_SECONDS)


def _issue_token() -> str:
    """在认证锁内签发并清理过期 token。"""
    token = secrets.token_hex(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = time.time()
    _tokens[token_hash] = {"created_at": now, "exp_at": now + TOKEN_TTL}
    for th in [k for k, v in _tokens.items() if v["exp_at"] < now]:
        del _tokens[th]
    return token


def _login(username: str, password: str, key: str) -> tuple[dict, bool]:
    # 检查失败计数、校验当前密码和签发 token 是一个原子认证操作。
    with _auth_lock:
        if is_rate_limited(key):
            log_redact.audit("login", action="login", outcome="rate_limited", username=username, source=key)
            return {"ok": False, "error": "尝试过于频繁，请稍后再试"}, False
        auth = _get_auth()
        if len(password) > MAX_PASSWORD_LEN or username != get_username() or not verify_password(password, auth.get("password_hash", "")):
            _record_failure(key)
            log_redact.audit("login", action="login", outcome="denied", username=username, source=key)
            return {"ok": False, "error": "用户名或密码错误"}, True
        change_required = bool(auth.get("password_change_required", False))
        log_redact.audit("login", action="login", outcome="success", username=username, source=key, password_change_required=change_required)
        return {
            "ok": True,
            "token": _issue_token(),
            "passwordChangeRequired": change_required,
        }, False


async def login(username: str, password: str, client_ip: str = "") -> dict:
    """验证登录。同步认证在线程中执行，失败延迟不持认证锁。"""
    result, delay = await asyncio.to_thread(_login, username, password, client_ip or "unknown")
    if delay:
        await asyncio.sleep(FAIL_LOCKOUT_SECONDS)
    return result


def verify_token(token: str) -> bool:
    if not token:
        return False
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with _auth_lock:
        entry = _tokens.get(token_hash)
        if not entry:
            return False
        if entry["exp_at"] < time.time():
            del _tokens[token_hash]
            return False
        return True


def change_password(old_password: str, new_password: str) -> dict:
    """修改密码。校验旧密码 + 新密码强度。成功清首次改密标记，签发新 token。"""
    with _auth_lock:
        audit_user = get_username()
        if len(old_password) > MAX_PASSWORD_LEN:
            log_redact.audit("password_change", action="password_change", outcome="denied", username=audit_user, reason="old_password_too_long")
            return {"ok": False, "error": "旧密码错误"}
        if len(new_password) < 6:
            log_redact.audit("password_change", action="password_change", outcome="denied", username=audit_user, reason="new_password_too_short")
            return {"ok": False, "error": "新密码至少 6 位"}
        if len(new_password.encode("utf-8")) > MAX_PASSWORD_LEN:
            log_redact.audit("password_change", action="password_change", outcome="denied", username=audit_user, reason="new_password_too_long")
            return {"ok": False, "error": "新密码过长"}
        if new_password == old_password:
            log_redact.audit("password_change", action="password_change", outcome="denied", username=audit_user, reason="same_password")
            return {"ok": False, "error": "新密码不能与旧密码相同"}
        auth = _get_auth()
        if not verify_password(old_password, auth.get("password_hash", "")):
            log_redact.audit("password_change", action="password_change", outcome="denied", username=audit_user, reason="old_password_mismatch")
            return {"ok": False, "error": "旧密码错误"}
        auth["password_hash"] = hash_password(new_password)
        auth["password_change_required"] = False
        auth["changed_at"] = int(time.time() * 1000)
        db.set_setting("auth", auth)
        if _initial_password_path:
            _remove_initial_password(_initial_password_path)
        # 改密后旧 token 全部失效，签发新 token 保持当前会话
        _tokens.clear()
        log_redact.audit("password_change", action="password_change", outcome="success", username=audit_user)
        return {"ok": True, "message": "密码修改成功", "token": _issue_token()}


def is_password_change_required() -> bool:
    with _auth_lock:
        return bool((db.get_setting("auth", {}) or {}).get("password_change_required", False))


def logout_token(token: str) -> None:
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with _auth_lock:
        _tokens.pop(token_hash, None)
        log_redact.audit("logout", action="logout", outcome="success", username=get_username())
