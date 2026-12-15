//! 日志敏感信息通用脱敏：密码、Token、Cookie、代理凭据与订阅链接。
//!
//! 所有应用日志、启动错误、panic 文本及 sing-box 子进程日志都经过这里。
//! 只替换敏感片段，保留时间戳、请求来源、操作类型、状态码与错误类别，便于审计。
use std::io::{self, Write};
use std::sync::OnceLock;

use regex::Regex;
use tracing_subscriber::fmt::MakeWriter;

struct Rules {
    url: Regex,
    header: Regex,
    cookie_header: Regex,
    bearer: Regex,
    basic: Regex,
    json_kv: Regex,
    quoted_kv: Regex,
    plain_kv: Regex,
}

const SENSITIVE_KEY: &str = r#"(?:password[_-]?hash|password|passwd|pwd|pass|access[_-]?token|refresh[_-]?token|id[_-]?token|token[_-]?hash|token|client[_-]?secret|secret|api[_-]?key|apikey|authorization|auth[_-]?(?:pass|password|user|token|key)|authuser|authpass|ss[_-]?pass|sspass|mainauth(?:user|pass)|cookie|set-cookie|psk|private[_-]?key|uuid|sub[_-]?(?:url|token|link)|subscription(?:[_-]?(?:url|token|link))?|clash[_-]?secret|clashsecret)"#;

fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| {
        let key = SENSITIVE_KEY;
        let json_kv = format!(r#"(?i)("(?:{key})"\s*:\s*)"(?:\\.|[^"\\])*""#);
        let quoted_kv = format!(r#"(?i)("(?:{key})"\s*[:=]\s*)([^"{{\s,;}}\[\]]+)"#);
        let plain_kv = format!(r#"(?i)\b({key})\s*([:=])\s*(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s,;}}\[\]]+)"#);
        Rules {
            url: Regex::new(r#"(?i)\b((?:https?|wss?|socks5h?|socks4a?|https?-proxy|hysteria2?|hy2|tuic|trojan|vless|vmess|ssr?|wireguard|wg)://)([^\s"'<>]+)"#).expect("url regex"),
            header: Regex::new(r#"(?i)\b(Authorization|Proxy-Authorization)\s*:\s*(?:Bearer\s+|Basic\s+)?[^\s,;]+"#).expect("header regex"),
            cookie_header: Regex::new(r#"(?i)\b(Cookie|Set-Cookie)\s*:\s*[^\s,;]+(?:\s*;\s*[^\s,;]+)*"#).expect("cookie header regex"),
            bearer: Regex::new(r#"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"#).expect("bearer regex"),
            basic: Regex::new(r#"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}"#).expect("basic regex"),
            json_kv: Regex::new(&json_kv).expect("json kv regex"),
            quoted_kv: Regex::new(&quoted_kv).expect("quoted kv regex"),
            plain_kv: Regex::new(&plain_kv).expect("plain kv regex"),
        }
    })
}

fn redact_uri(scheme: &str, raw: &str) -> String {
    // 保留句末标点，只处理 URL 本体。
    let mut rest = raw;
    let mut suffix = String::new();
    while let Some(ch) = rest.chars().last() {
        if matches!(ch, '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}') {
            suffix.insert(0, ch);
            rest = &rest[..rest.len() - ch.len_utf8()];
        } else {
            break;
        }
    }
    let lower = scheme.to_ascii_lowercase();
    let http_like = matches!(lower.as_str(), "http://" | "https://" | "ws://" | "wss://");
    let proxy_like = matches!(
        lower.as_str(),
        "socks://"
            | "socks5://"
            | "socks5h://"
            | "socks4://"
            | "socks4a://"
            | "http-proxy://"
            | "https-proxy://"
    );
    let masked = if http_like || proxy_like {
        let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(cut);
        let authority = match authority.rsplit_once('@') {
            Some((_, host)) => format!("***:***@{host}"),
            None => authority.to_string(),
        };
        if tail.is_empty() {
            format!("{scheme}{authority}")
        } else if http_like {
            format!("{scheme}{authority}/[REDACTED]")
        } else {
            format!("{scheme}{authority}[REDACTED]")
        }
    } else {
        // 节点协议 URI 的路径/查询/UUID/密码整体视为凭据。
        format!("{scheme}[REDACTED]")
    };
    format!("{masked}{suffix}")
}

/// 脱敏任意日志文本。该函数保持幂等：已脱敏文本再次处理不会扩大替换范围。
pub fn redact_sensitive(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let r = rules();
    let mut text = r
        .url
        .replace_all(input, |caps: &regex::Captures| {
            if caps[2].contains("[REDACTED]") {
                caps[0].to_string()
            } else {
                redact_uri(&caps[1], &caps[2])
            }
        })
        .into_owned();
    text = r
        .header
        .replace_all(&text, |caps: &regex::Captures| {
            format!("{}: [REDACTED]", &caps[1])
        })
        .into_owned();
    text = r
        .cookie_header
        .replace_all(&text, |caps: &regex::Captures| {
            format!("{}: [REDACTED]", &caps[1])
        })
        .into_owned();
    text = r
        .bearer
        .replace_all(&text, "Bearer [REDACTED]")
        .into_owned();
    text = r.basic.replace_all(&text, "Basic [REDACTED]").into_owned();
    text = r
        .json_kv
        .replace_all(&text, |caps: &regex::Captures| {
            format!("{}\"[REDACTED]\"", &caps[1])
        })
        .into_owned();
    text = r
        .quoted_kv
        .replace_all(&text, |caps: &regex::Captures| {
            format!("{}[REDACTED]", &caps[1])
        })
        .into_owned();
    text = r
        .plain_kv
        .replace_all(&text, |caps: &regex::Captures| {
            format!("{}{}[REDACTED]", &caps[1], &caps[2])
        })
        .into_owned();
    text
}

/// 按行缓冲的流式脱敏器，处理子进程输出被任意分块读取的情况。
#[derive(Default)]
pub struct StreamRedactor {
    pending: Vec<u8>,
}

impl StreamRedactor {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut start = 0usize;
        while let Some(pos) = self.pending[start..].iter().position(|b| *b == b'\n') {
            let end = start + pos + 1;
            let line = String::from_utf8_lossy(&self.pending[start..end]);
            out.extend_from_slice(redact_sensitive(&line).as_bytes());
            start = end;
        }
        if start > 0 {
            self.pending.drain(..start);
        }
        if self.pending.len() > 1024 * 1024 {
            let line = String::from_utf8_lossy(&self.pending);
            out.extend_from_slice(redact_sensitive(&line).as_bytes());
            out.push(b'\n');
            self.pending.clear();
        }
        out
    }

    pub fn finish(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        let line = String::from_utf8_lossy(&self.pending);
        let out = redact_sensitive(&line).into_bytes();
        self.pending.clear();
        out
    }
}

/// 将写入内容按行脱敏后再交给底层 writer。
pub struct RedactingWriter<W: Write> {
    inner: W,
    redactor: StreamRedactor,
}

impl<W: Write> RedactingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            redactor: StreamRedactor::default(),
        }
    }

    fn write_pending(&mut self) -> io::Result<()> {
        let bytes = self.redactor.finish();
        if !bytes.is_empty() {
            self.inner.write_all(&bytes)?;
        }
        Ok(())
    }
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let out = self.redactor.push(buf);
        if !out.is_empty() {
            self.inner.write_all(&out)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.write_pending()?;
        self.inner.flush()
    }
}

impl<W: Write> Drop for RedactingWriter<W> {
    fn drop(&mut self) {
        let _ = self.write_pending();
        let _ = self.inner.flush();
    }
}

/// tracing-subscriber 的 MakeWriter：每条事件使用脱敏 writer 写 stderr。
#[derive(Clone, Copy, Default)]
pub struct RedactingMakeWriter;

impl<'a> MakeWriter<'a> for RedactingMakeWriter {
    type Writer = RedactingWriter<io::Stderr>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter::new(io::stderr())
    }
}

/// 安装脱敏 panic hook，避免异常栈/panic 消息把凭据带进容器日志。
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let backtrace = std::backtrace::Backtrace::force_capture();
        let message = redact_sensitive(&format!("{info}\nBacktrace:\n{backtrace}"));
        eprintln!("{message}");
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_passwords_tokens_and_keeps_audit_fields() {
        let raw = r#"2026-12-15T20:00:00Z INFO request_id=req-7 action=login source=198.51.100.7 status=200 password="hunter2" token=abc123 Authorization: Bearer eyJhbGciOi.secret.sig"#;
        let out = redact_sensitive(raw);
        for secret in ["hunter2", "abc123", "eyJhbGciOi", "secret.sig"] {
            assert!(!out.contains(secret), "secret leaked: {out}");
        }
        assert!(out.contains("request_id=req-7"));
        assert!(out.contains("action=login"));
        assert!(out.contains("source=198.51.100.7"));
        assert!(out.contains("status=200"));
    }

    #[test]
    fn redacts_subscription_urls_and_proxy_credentials() {
        let raw = "fetch https://sub.example.com/api/v1/client/subscribe?token=SECRET_TOKEN failed; node socks5://myuser:mypass@203.0.113.5:1080; ss://YWVzLTI1Ni1nY206cGFzcw@host:8388#tag";
        let out = redact_sensitive(raw);
        for secret in [
            "SECRET_TOKEN",
            "myuser",
            "mypass",
            "client/subscribe",
            "YWVzLTI1Ni1nY206cGFzcw",
        ] {
            assert!(!out.contains(secret), "secret leaked: {out}");
        }
        assert!(out.contains("sub.example.com"));
        assert!(out.contains("socks5://***:***@203.0.113.5:1080"));
        assert!(out.contains("failed"));
    }

    #[test]
    fn redacts_json_and_cookie_credentials() {
        let raw = r#"{"password":"p@ss","authPass":"proxy-pass","sub_url":"https://example.com/sub/xyz","node_id":"n1"} Cookie: session=deadbeef; other=1"#;
        let out = redact_sensitive(raw);
        for secret in ["p@ss", "proxy-pass", "sub/xyz", "deadbeef"] {
            assert!(!out.contains(secret), "secret leaked: {out}");
        }
        assert!(out.contains("node_id"));
        assert!(out.contains("n1"));
    }

    #[test]
    fn stream_redactor_handles_chunk_boundaries_and_idempotence() {
        let mut r = StreamRedactor::default();
        let mut out = Vec::new();
        out.extend(r.push(b"GET https://example.com/sub?token=abc"));
        out.extend(r.push(b"def status=401\npassword=xyz"));
        out.extend(r.finish());
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("abcdef"));
        assert!(!text.contains("xyz"));
        assert!(text.contains("status=401"));
        assert_eq!(redact_sensitive(&text), text, "脱敏必须幂等");
    }
}
