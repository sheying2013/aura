"""管理后台鉴权与日志脱敏回归：临时 SQLite，不启动内核或外网。"""
import logging
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import auth  # noqa: E402
import db  # noqa: E402
import log_redact  # noqa: E402


@pytest.fixture
def isolated_auth_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(db, "DB_PATH", str(tmp_path / "panel.db"))
    monkeypatch.setattr(db, "_conn", None)
    db.init_db()
    monkeypatch.setattr(auth, "get_username", lambda: "admin")
    monkeypatch.setattr(auth, "_initial_password_path", None)
    with auth._auth_lock:
        auth._tokens.clear()
        auth._failures.clear()
    yield
    with auth._auth_lock:
        auth._tokens.clear()
        auth._failures.clear()
    if db._conn is not None:
        db._conn.close()
        db._conn = None


def test_default_admin_login_fails_without_bootstrap(isolated_auth_db):
    result, delay = auth._login("admin", "admin", "default-check")
    assert result["ok"] is False
    assert delay is True


def test_bootstrap_rotates_legacy_default_and_uses_private_file(isolated_auth_db, tmp_path):
    db.set_setting("auth", {
        "password_hash": auth.hash_password("admin"),
        "password_change_required": False,
    })
    path = tmp_path / auth.INITIAL_PASSWORD_FILE
    password = auth.bootstrap(str(path))
    assert password and password != "admin" and len(password) >= 48
    assert path.read_text(encoding="utf-8").strip() == password
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    denied, denied_delay = auth._login("admin", "admin", "legacy")
    assert denied["ok"] is False and denied_delay is True
    session, delay = auth._login("admin", password, "bootstrap")
    assert session["ok"] is True and session["passwordChangeRequired"] is True
    assert delay is False
    assert auth.bootstrap(str(path)) is None
    assert path.read_text(encoding="utf-8").strip() == password


def test_initial_password_file_is_removed_after_password_change(isolated_auth_db, tmp_path):
    path = tmp_path / auth.INITIAL_PASSWORD_FILE
    password = auth.bootstrap(str(path))
    assert password and path.exists()
    changed = auth.change_password(password, "new-password-123")
    assert changed["ok"] is True
    assert not path.exists()
    assert auth.bootstrap(str(path)) is None


def test_log_redaction_preserves_audit_fields():
    raw = (
        "2026-12-15T20:00:00Z INFO request_id=req-7 action=login source=198.51.100.7 status=200 "
        "password=hunter2 token=abc123 Authorization: Bearer eyJhbGciOi.secret.sig "
        "Cookie: session=deadbeef; other=1 "
        "fetch https://sub.example.com/api/v1/client/subscribe?token=SECRET_TOKEN failed "
        "node socks5://myuser:mypass@203.0.113.5:1080"
    )
    out = log_redact.redact_sensitive(raw)
    for secret in ("hunter2", "abc123", "eyJhbGciOi", "deadbeef", "SECRET_TOKEN", "myuser", "mypass", "client/subscribe"):
        assert secret not in out
    for marker in ("request_id=req-7", "action=login", "source=198.51.100.7", "status=200", "failed"):
        assert marker in out
    assert out.count("Authorization: [REDACTED]") == 1
    assert "status=200" in out
    assert log_redact.redact_sensitive(out) == out


def test_stream_redactor_handles_split_sensitive_fields():
    redactor = log_redact.StreamRedactor()
    chunks = [
        b"GET /api/stats/stream?token=", b"split-secret status=401\n",
        b"Authorization: Bearer part-one", b"-part-two status=200\n",
        b"https://sub.example.com/sub/", b"private-token?clash=1\n",
        b"password=", b"cross-chunk-password\n",
        b"sock", b"s5://trigger-user:trigger-pass@203.0.113.9:1080 status=200\n",
        b"aut", b"horization: Bearer trigger-token\n",
    ]
    out = b"".join(redactor.push(chunk) for chunk in chunks) + redactor.finish()
    text = out.decode()
    for secret in (
        "split-secret", "part-one", "part-two", "private-token", "cross-chunk-password",
        "trigger-user", "trigger-pass", "trigger-token",
    ):
        assert secret not in text
    assert "status=401" in text and "status=200" in text
    assert "https://sub.example.com/[REDACTED]" in text


def test_audit_logger_redacts_fields_and_keeps_outcome(caplog):
    with caplog.at_level(logging.INFO, logger="aura.audit"):
        log_redact.audit(
            "login", action="login", outcome="denied", status=401,
            password="audit-secret", token="audit-token",
        )
    text = caplog.text
    assert "audit-secret" not in text and "audit-token" not in text
    assert "audit=login" in text and "action=login" in text
    assert "outcome=denied" in text and "status=401" in text
    assert "password=[REDACTED]" in text
