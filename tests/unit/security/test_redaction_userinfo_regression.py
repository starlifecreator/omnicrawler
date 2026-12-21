"""ISSUE-01/02/03 回归守卫：userinfo/query 凭据脱敏与合法 userinfo 抓取。

第八期审计（2026-12-21）：urllib 把整段 ``user:pass@host`` 当主机名喂
DNS，必然失败，且 PolicyBlockedError 把含口令整段拼进异常消息，口令经
异常文本旁路泄进日志/诊断/错误中心/导出/状态库；合法 userinfo URL
必失败并误报 DNS；query/token 明文存状态库。

本文件是命名守卫：每条用例对应一条验收标准，canary 出现在任何输出面
即判红。
"""

from __future__ import annotations

import base64
import logging
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from omnicrawler.core.config import AppConfig
from omnicrawler.core.errors import CredentialScopeError, PolicyBlockedError
from omnicrawler.core.models import CrawlRequest, ExtractedRecord, FetchResult
from omnicrawler.security.redaction import (
    extract_url_credentials,
    redact_exception_text,
    redact_log_text,
    redact_url_for_storage,
)

CANARY = "CANARY-PW-7f3a9"
QUERY_CANARY = "CANARY-QUERY-51bc2"


# ── ISSUE-01：异常文本旁路 ──────────────────────────────────────────


def test_issue01_bare_userinfo_in_exception_text_is_redacted() -> None:
    """无 scheme 的裸 user:pass@host 是异常文本的真实形态，必须脱敏。"""
    text = f"DNS解析失败，已按安全策略阻止访问: alice:{CANARY}@example.invalid: [Errno -2]"
    cleaned = redact_exception_text(text)
    assert CANARY not in cleaned
    assert "example.invalid" in cleaned  # 定位信息保留
    assert CANARY not in redact_log_text(text)


def test_issue01_scheme_userinfo_query_and_headers_are_redacted() -> None:
    text = (
        f"GET https://alice:{CANARY}@example.invalid/x?api_key={QUERY_CANARY}&page=2 failed; "
        f"Authorization: Bearer {QUERY_CANARY} token={QUERY_CANARY}"
    )
    cleaned = redact_exception_text(text)
    assert CANARY not in cleaned
    assert QUERY_CANARY not in cleaned
    assert "page=2" in cleaned  # 普通参数保留
    assert "example.invalid" in cleaned


def test_issue01_dns_failure_message_never_contains_password(monkeypatch) -> None:
    """连接层把 userinfo@host 当主机名传入时，先剥离再解析、异常不泄口令。"""
    from omnicrawler.security.policy import NetworkTargetPolicy

    def boom(host, port, type=None):  # noqa: A002 - 与 socket.getaddrinfo 同签名
        raise socket.gaierror(f"Name or service not known: {host}")

    monkeypatch.setattr(socket, "getaddrinfo", boom)
    config = AppConfig(Path("c.yaml"), Path("."), {"http": {"dns_fail_closed": True}}, Path("work"))
    policy = NetworkTargetPolicy(config)
    with pytest.raises(PolicyBlockedError) as caught:
        policy.addresses(f"alice:{CANARY}@example.invalid", 443)
    assert CANARY not in str(caught.value)
    assert "example.invalid" in str(caught.value)


def test_issue01_log_formatter_exception_is_redacted() -> None:
    from omnicrawler.core.logging_utils import JsonFormatter, _text_formatter

    try:
        raise RuntimeError(f"connect alice:{CANARY}@example.invalid token={QUERY_CANARY}")
    except RuntimeError:
        record = logging.LogRecord("t", logging.ERROR, "mod", 1, "failed", (), __import__("sys").exc_info())
    for formatter in (JsonFormatter(), _text_formatter()):
        out = formatter.format(record)
        assert CANARY not in out
        assert QUERY_CANARY not in out


def test_issue01_egress_audit_never_contains_canary(tmp_path: Path) -> None:
    from omnicrawler.security.egress import EgressBroker

    raw = {
        "project": {"name": "t", "workspace": str(tmp_path / "work")},
        "source": {"kind": "static_html", "seeds": ["https://example.invalid/"]},
        "http": {"allow_private_network": True},
    }
    config = AppConfig(tmp_path / "c.yaml", tmp_path, raw, tmp_path / "work")
    broker = EgressBroker(config)
    broker.record_failure(
        f"https://alice:{CANARY}@example.invalid/x?api_key={QUERY_CANARY}",
        error=f"boom alice:{CANARY}@example.invalid token={QUERY_CANARY}",
    )
    audit = (tmp_path / "work" / "logs" / "egress-audit.jsonl").read_text(encoding="utf-8")
    assert CANARY not in audit
    assert QUERY_CANARY not in audit


# ── ISSUE-02：合法 userinfo URL 正确处理 ────────────────────────────


class _EchoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 2
    seen: list[dict[str, str]] = []

    def do_GET(self) -> None:  # noqa: N802
        type(self).seen.append({
            "path": self.path,
            "host": self.headers.get("Host", ""),
            "authorization": self.headers.get("Authorization", ""),
        })
        if self.path == "/redir-crosshost":
            body = b"go"
            self.send_response(302)
            self.send_header(
                "Location", f"http://alice:{CANARY}@localhost:{self.server.server_port}/echo"
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"hello"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # noqa: ANN002 - 静默测试服务日志
        pass


@pytest.fixture()
def echo_server():
    _EchoHandler.seen = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _fetcher_config(tmp_path: Path, seed: str, *, keep_alive: bool) -> AppConfig:
    raw = {
        "project": {"name": "t", "workspace": str(tmp_path / "work")},
        "source": {"kind": "static_html", "seeds": [seed]},
        "http": {
            "delay_seconds": 0.0,
            "timeout_seconds": 5,
            "retries": 1,
            "keep_alive": keep_alive,
            "allow_private_network": True,
            "robots_fail_closed": False,
        },
    }
    return AppConfig(tmp_path / "c.yaml", tmp_path, raw, tmp_path / "work")


@pytest.mark.parametrize("keep_alive", [False, True])
def test_issue02_userinfo_url_fetches_with_basic_auth(
    echo_server: str, tmp_path: Path, keep_alive: bool
) -> None:
    """合法 userinfo URL 必须抓取成功：转 Basic 认证，Host/final_url 无凭据。"""
    from omnicrawler.fetching.http_client import HTTPFetcher

    host = echo_server.removeprefix("http://")
    url = f"http://alice:{CANARY}@{host}/hello"
    fetcher = HTTPFetcher(_fetcher_config(tmp_path, url, keep_alive=keep_alive))
    try:
        result = fetcher.fetch(CrawlRequest(url))
    finally:
        if fetcher._pool is not None:
            fetcher._pool.close()
    assert result.status == 200
    assert result.body == b"hello"
    assert CANARY not in result.final_url
    assert "@" not in result.final_url
    seen = _EchoHandler.seen[-1]
    expected = "Basic " + base64.b64encode(f"alice:{CANARY}".encode()).decode()
    assert seen["authorization"] == expected
    assert CANARY not in seen["host"]
    assert "@" not in seen["host"]


def test_issue02_crosshost_userinfo_redirect_is_credential_scope_blocked(
    echo_server: str, tmp_path: Path
) -> None:
    """跨主机 userinfo 重定向 fail-closed，且归因是凭据作用域而非 DNS。"""
    from omnicrawler.fetching.http_client import HTTPFetcher
    from omnicrawler.quality.diagnostics import diagnose

    seed = f"{echo_server}/redir-crosshost"
    fetcher = HTTPFetcher(_fetcher_config(tmp_path, seed, keep_alive=False))
    with pytest.raises(CredentialScopeError) as caught:
        fetcher.fetch(CrawlRequest(seed))
    assert CANARY not in str(caught.value)
    assert "DNS" not in str(caught.value)
    report = diagnose(str(caught.value))
    assert report.category.value == "access_policy"
    assert CANARY not in report.user_facing


def test_issue02_extract_url_credentials_keeps_explicit_auth_header() -> None:
    clean, headers = extract_url_credentials(
        f"https://alice:{CANARY}@example.invalid/x", {"Authorization": "Bearer explicit"}
    )
    assert clean == "https://example.invalid/x"
    assert headers["Authorization"] == "Bearer explicit"


# ── ISSUE-03：状态库只存脱敏 URL，续跑靠凭据引用 ────────────────────


def _db_bytes(path: Path) -> bytes:
    blob = path.read_bytes()
    wal = path.with_name(path.name + "-wal")
    if wal.exists():
        blob += wal.read_bytes()
    return blob


def test_issue03_state_db_has_no_canary_and_resume_restores_url(tmp_path: Path) -> None:
    pytest.importorskip("cryptography", reason="凭据密封需要 security extra")
    from omnicrawler.state import StateStore

    url = f"https://alice:{CANARY}@example.invalid/x?api_key={QUERY_CANARY}&page=2"
    db = tmp_path / "state.sqlite3"
    with StateStore(db) as state:
        request = CrawlRequest(url, meta={"root_url": url})
        assert state.enqueue(request) is True
        # 认领恢复原始 URL（断点续跑可用），身份与行一致。
        claimed = state.claim(1)
        assert claimed[0].url == url
        assert claimed[0].fingerprint == request.fingerprint
        assert "_url_secret_ref" not in claimed[0].meta
        # 失败/错误/响应/记录/summary/checkpoint 全部落盘面。
        state.mark_failed(
            claimed[0], RuntimeError(f"boom alice:{CANARY}@example.invalid"), 3
        )
        run_id = state.start_run("t", "c.yaml")
        state.add_error(run_id, request, "fetch", RuntimeError(f"token={QUERY_CANARY}"))
        result = FetchResult(request, url, 200, {}, b"hi", 0.01)
        state.save_response(run_id, result, None)
        state.save_records(run_id, request, [ExtractedRecord(url, "page", {"url": url})])
        state.save_checkpoint(run_id, "setup", "setup", {"seed": url})
        state.finish_run(run_id, "failed", {"error": f"alice:{CANARY}@example.invalid"})
    blob = _db_bytes(db)
    assert CANARY.encode() not in blob
    assert QUERY_CANARY.encode() not in blob


def test_issue03_old_state_db_is_scrubbed_on_open(tmp_path: Path) -> None:
    """旧库（v2）打开时清洗明文凭据并升到 v3。"""
    from omnicrawler.state import StateStore

    db = tmp_path / "state.sqlite3"
    with StateStore(db) as state:
        state.enqueue(CrawlRequest("https://example.invalid/plain"))
        # 模拟旧版本明文落盘 + 旧 schema 版本。
        state.conn.execute(
            "UPDATE frontier SET url=?, last_error=?",
            (f"https://alice:{CANARY}@example.invalid/x?api_key={QUERY_CANARY}",
             f"DNS失败 alice:{CANARY}@example.invalid"),
        )
        state.conn.execute("PRAGMA user_version=2")
        state.conn.commit()
    with StateStore(db) as state:
        assert state.conn.execute("PRAGMA user_version").fetchone()[0] == 3
        row = state.rows("SELECT url, last_error FROM frontier")[0]
        assert CANARY not in row["url"] and QUERY_CANARY not in row["url"]
        assert CANARY not in row["last_error"]
    assert CANARY.encode() not in _db_bytes(db)


def test_issue01_error_center_files_have_no_canary(tmp_path: Path) -> None:
    from omnicrawler.quality.error_center import build_error_center
    from omnicrawler.state import StateStore

    db = tmp_path / "state.sqlite3"
    with StateStore(db) as state:
        run_id = state.start_run("t", "c.yaml")
        # 直接塞旧形态明文，验证导出层防御脱敏（不依赖写入层已清洗）。
        state.conn.execute(
            "INSERT INTO errors(run_id, url, stage, error_type, message, retryable, created_at)"
            " VALUES(?,?,?,?,?,?,datetime('now'))",
            (run_id, f"https://alice:{CANARY}@example.invalid/x?api_key={QUERY_CANARY}",
             "fetch", "PolicyBlockedError",
             f"DNS解析失败: alice:{CANARY}@example.invalid token={QUERY_CANARY}", 0),
        )
        state.conn.commit()
        build_error_center(state, tmp_path / "output", run_id)
    for name in ("error_center.json", "error_center.html"):
        text = (tmp_path / "output" / name).read_text(encoding="utf-8")
        assert CANARY not in text, name
        assert QUERY_CANARY not in text, name


def test_storage_url_drops_userinfo_and_masks_sensitive_query() -> None:
    stored = redact_url_for_storage(
        f"https://alice:{CANARY}@example.invalid:8443/x?api_key={QUERY_CANARY}&page=2"
    )
    assert stored == "https://example.invalid:8443/x?api_key=<redacted>&page=2"


def test_regression_fixture_and_template_health_files_have_no_canary(tmp_path: Path) -> None:
    """预演门禁诊断跑发现的两面：regression_fixtures 与 template_health。"""
    import copy

    from omnicrawler.core.config import DEFAULTS, AppConfig
    from omnicrawler.core.models import CrawlRequest, ExtractedRecord, FetchResult
    from omnicrawler.services.regression_library import RegressionLibrary
    from omnicrawler.templates.template_monitor import TemplateMonitor

    url = f"https://alice:{CANARY}@example.invalid/x?api_key={QUERY_CANARY}&page=2"
    raw = copy.deepcopy(DEFAULTS)
    config = AppConfig(tmp_path / "task.yaml", tmp_path, raw, tmp_path / "work")
    result = FetchResult(CrawlRequest(url), url, 200,
                         {"content-type": "text/html"},
                         b"<html><body><h1>T</h1></body></html>", 0.1)
    record = ExtractedRecord(url, "html", {"title": "T", "link": url})
    manifest = RegressionLibrary(config).capture(result, records=[record], processor="html")
    assert manifest is not None
    monitor = TemplateMonitor(config)
    assert monitor.observe(result, [record], {"title": {"selector": "h1"}}) is not None
    for directory in (config.workspace / "regression_fixtures",
                      config.workspace / "template_health"):
        for path in directory.rglob("*"):
            if path.is_file() and path.suffix in {".json", ".jsonl"}:
                text = path.read_text(encoding="utf-8")
                assert CANARY not in text, path
                assert QUERY_CANARY not in text, path
