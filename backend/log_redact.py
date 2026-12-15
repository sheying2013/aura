"""日志敏感信息通用脱敏：密码、Token、Cookie、代理凭据与订阅链接。
脱敏只替换凭据片段，保留时间戳、操作类型、来源、状态码与错误类别，便于审计。
"""
import codecs
import json
import logging
import re
import traceback

SENSITIVE_KEY = (
    r"(?:password[_-]?hash|password|passwd|pwd|pass|access[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|token[_-]?hash|token|client[_-]?secret|secret|api[_-]?key|apikey|"
    r"authorization|auth[_-]?(?:pass|password|user|token|key)|authuser|authpass|"
    r"ss[_-]?pass|sspass|mainauth(?:user|pass)|cookie|set-cookie|psk|private[_-]?key|uuid|"
    r"sub[_-]?(?:url|token|link)|subscription(?:[_-]?(?:url|token|link))?|"
    r"clash[_-]?secret|clashsecret)"
)
_URL_RE = re.compile(
    r'(?i)\b((?:https?|wss?|socks5h?|socks4a?|https?-proxy|hysteria2?|hy2|tuic|trojan|vless|vmess|ssr?|wireguard|wg)://)([^\s"\'<>]+)'
)
_HEADER_RE = re.compile(r'(?i)\b(Authorization|Proxy-Authorization)\s*:\s*(?:Bearer\s+|Basic\s+)?[^\s,;]+')
_COOKIE_HEADER_RE = re.compile(r'(?i)\b(Cookie|Set-Cookie)\s*:\s*[^\s,;]+(?:\s*;\s*[^\s,;]+)*')
_BEARER_RE = re.compile(r'(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+')
_BASIC_RE = re.compile(r'(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}')
_JSON_KV_RE = re.compile(r'(?i)("(?:' + SENSITIVE_KEY + r')"\s*:\s*)"(?:\\.|[^"\\])*"')
_QUOTED_KV_RE = re.compile(r'(?i)("(?:' + SENSITIVE_KEY + r')"\s*[:=]\s*)([^"{\s,;}\[\]]+)')
_PLAIN_KV_RE = re.compile(
    r'(?i)\b(' + SENSITIVE_KEY + r')\s*([:=])\s*(?:"(?:\\.|[^"\\])*"|\'[^\']*\'|[^\s,;}\[\]]+)'
)


def _redact_uri(scheme: str, raw: str) -> str:
    if "[REDACTED]" in raw:
        return scheme + raw
    rest = raw
    suffix = ""
    while rest and rest[-1] in ".,;:!?)]}":
        suffix = rest[-1] + suffix
        rest = rest[:-1]
    lower = scheme.lower()
    http_like = lower in ("http://", "https://", "ws://", "wss://")
    proxy_like = lower in (
        "socks://", "socks5://", "socks5h://", "socks4://", "socks4a://",
        "http-proxy://", "https-proxy://",
    )
    if http_like or proxy_like:
        cut = len(rest)
        for ch in "/?#":
            pos = rest.find(ch)
            if pos != -1:
                cut = min(cut, pos)
        authority, tail = rest[:cut], rest[cut:]
        if "@" in authority:
            authority = "***:***@" + authority.rsplit("@", 1)[1]
        if not tail:
            masked = scheme + authority
        elif http_like:
            masked = scheme + authority + "/[REDACTED]"
        else:
            masked = scheme + authority + "[REDACTED]"
    else:
        masked = scheme + "[REDACTED]"
    return masked + suffix


def redact_sensitive(text: str) -> str:
    """脱敏任意日志文本；保持幂等，已脱敏文本再次处理不会扩大替换范围。"""
    if not text:
        return text
    def _url_sub(match: re.Match) -> str:
        if "[REDACTED]" in match.group(2):
            return match.group(0)
        return _redact_uri(match.group(1), match.group(2))
    out = _URL_RE.sub(_url_sub, text)
    out = _HEADER_RE.sub(lambda m: f"{m.group(1)}: [REDACTED]", out)
    out = _COOKIE_HEADER_RE.sub(lambda m: f"{m.group(1)}: [REDACTED]", out)
    out = _BEARER_RE.sub("Bearer [REDACTED]", out)
    out = _BASIC_RE.sub("Basic [REDACTED]", out)
    out = _JSON_KV_RE.sub(lambda m: m.group(1) + '"[REDACTED]"', out)
    out = _QUOTED_KV_RE.sub(lambda m: m.group(1) + "[REDACTED]", out)
    out = _PLAIN_KV_RE.sub(lambda m: m.group(1) + m.group(2) + "[REDACTED]", out)
    return out


STREAM_TRIGGERS = (
    "password", "passwd", "pwd", "pass", "access-token", "access_token",
    "refresh-token", "refresh_token", "id-token", "id_token", "token", "secret",
    "api-key", "api_key", "apikey", "authorization", "auth", "cookie",
    "set-cookie", "psk", "private-key", "uuid", "sub-url", "sub_token",
    "subscription", "clash-secret", "authuser", "authpass", "ss-pass", "sspass",
    "https://", "http://", "wss://", "ws://", "socks://", "socks5://",
    "socks5h://", "socks4://", "socks4a://", "https-proxy://", "http-proxy://",
    "hysteria2://", "hysteria://", "hy2://", "tuic://", "trojan://", "vless://",
    "vmess://", "ssr://", "ss://", "wireguard://", "wg://",
)
_STREAM_CANDIDATE_RE = re.compile(
    "(?i)(?:"
    + "|".join(re.escape(item) for item in STREAM_TRIGGERS)
    + "|" + SENSITIVE_KEY + r"\s*[:=]"
    + ")"
)
_MAX_TRIGGER_LEN = max(len(item) for item in STREAM_TRIGGERS)


def _safe_flush_length(tail: str) -> int:
    """返回可以立即写出的前缀长度；可能组成敏感字段的尾部继续缓冲。"""
    cut = len(tail)
    match = _STREAM_CANDIDATE_RE.search(tail)
    if match:
        cut = match.start()
    limit = min(len(tail), _MAX_TRIGGER_LEN)
    for size in range(1, limit + 1):
        suffix = tail[-size:].lower()
        if any(item.startswith(suffix) for item in STREAM_TRIGGERS):
            cut = min(cut, len(tail) - size)
    return cut


class StreamRedactor:
    """流式脱敏：完整行立即处理；无换行的安全内容直接写出，敏感尾部跨块缓冲。"""

    def __init__(self) -> None:
        self._pending = ""
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def push(self, chunk: bytes) -> bytes:
        self._pending += self._decoder.decode(chunk, final=False)
        out = []
        while True:
            pos = self._pending.find("\n")
            if pos == -1:
                break
            out.append(redact_sensitive(self._pending[:pos + 1]))
            self._pending = self._pending[pos + 1:]
        if self._pending:
            cut = _safe_flush_length(self._pending)
            if cut:
                out.append(redact_sensitive(self._pending[:cut]))
                self._pending = self._pending[cut:]
            if len(self._pending) > 1024 * 1024:
                out.append(redact_sensitive(self._pending) + "\n")
                self._pending = ""
        return "".join(out).encode("utf-8", "replace")

    def finish(self) -> bytes:
        if not self._pending:
            return b""
        line = self._pending + self._decoder.decode(b"", final=True)
        self._pending = ""
        return redact_sensitive(line).encode("utf-8", "replace")


def safe_print(*args, **kwargs) -> None:
    print(redact_sensitive(" ".join(str(arg) for arg in args)), **kwargs)


_audit_logger = logging.getLogger("aura.audit")
_audit_logger.setLevel(logging.INFO)
_logging_configured = False


def audit(event: str, **fields) -> None:
    """写结构化审计事件；凭据字段经过统一脱敏，只保留可排障维度。"""
    parts = [f"audit={event}"]
    for key, value in fields.items():
        val = str(value).replace("\n", " ").replace("\r", " ")
        if any(c in val for c in (" ", "\t", '"')):
            val = json.dumps(val, ensure_ascii=False)
        parts.append(f"{key}={val}")
    _audit_logger.info(redact_sensitive(" ".join(parts)))


def _redact_record(record: logging.LogRecord) -> None:
    try:
        record.msg = redact_sensitive(record.getMessage())
        record.args = ()
        if record.exc_info:
            record.exc_text = redact_sensitive(
                "".join(traceback.format_exception(*record.exc_info))
            )
        if record.stack_info:
            record.stack_info = redact_sensitive(record.stack_info)
    except Exception:
        # 脱敏链路异常时按失败关闭处理，避免原始凭据落日志。
        record.msg = "[日志内容已隐藏]"
        record.args = ()
        record.exc_text = None
        record.stack_info = None


def configure_logging() -> None:
    """接管标准 logging（含 uvicorn）记录工厂，异常堆栈同样脱敏。"""
    global _logging_configured
    if _logging_configured:
        return
    old_factory = logging.getLogRecordFactory()

    def factory(*args, **kwargs):
        record = old_factory(*args, **kwargs)
        _redact_record(record)
        return record

    logging.setLogRecordFactory(factory)
    if not _audit_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        _audit_logger.addHandler(handler)
    _audit_logger.setLevel(logging.INFO)
    _logging_configured = True
