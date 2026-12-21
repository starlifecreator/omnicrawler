"""ISSUE-07/08/09/10 默认体验回归：无 selector 拆分、动态页、零记录提示、分页预算。"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import yaml

from omnicrawler.core.config import AppConfig, load_config
from omnicrawler.core.models import CrawlRequest, FetchResult
from omnicrawler.extraction.extractors import HTMLProcessor, JSONProcessor
from omnicrawler.fetching.routing import browser_decision
from omnicrawler.gui.runner.run_summary import build_run_summary_card
from omnicrawler.pipeline import Pipeline
from omnicrawler.pipeline._exports import classify_zero_records
from omnicrawler.pipeline._run import default_max_requests
from omnicrawler.sources.sources import GenericSource


def _cfg(tmp_path: Path, raw: dict) -> AppConfig:
    return AppConfig(tmp_path / "c.yaml", tmp_path, raw, tmp_path / "work")


def _result(url: str, body: str, content_type: str = "text/html; charset=utf-8") -> FetchResult:
    return FetchResult(CrawlRequest(url), url, 200, {"content-type": content_type},
                       body.encode("utf-8"), 0.01)


# ── ISSUE-07 默认结构化拆分 ──────────────────────────────────────────────

def test_default_html_list_and_product_split(tmp_path: Path) -> None:
    items = "".join(
        f'<li class="item"><a href="/p/{i}">Product {i}</a>'
        f'<span class="price">£{i}.99</span></li>' for i in range(1, 21)
    )
    html = (f"<html><head><title>Shop</title></head><body>"
            f"<nav><a href='/'>Home</a><a href='/login'>Login</a></nav>"
            f"<ul>{items}</ul></body></html>")
    outcome = HTMLProcessor(_cfg(tmp_path, {})).process(_result("https://example.org/list", html))
    assert len(outcome.records) == 20
    first = outcome.records[0].data
    assert first["title"] == "Product 1"
    assert first["url"] == "https://example.org/p/1"
    assert first["price_amount"] == 1.99 and first["price_currency"] == "GBP"
    assert outcome.delivery_notice and outcome.delivery_notice["code"] == "auto_structured"


def test_default_html_article_whole_page_notice(tmp_path: Path) -> None:
    html = "<html><head><title>A</title></head><body><article>" + \
        "Real content sentence. " * 30 + "</article></body></html>"
    outcome = HTMLProcessor(_cfg(tmp_path, {})).process(_result("https://example.org/a", html))
    assert len(outcome.records) == 1
    assert outcome.delivery_notice and outcome.delivery_notice["code"] == "whole_page_delivery"
    assert "item_selector" in outcome.delivery_notice["action"]


def test_default_json_api_split_and_cursor_follow(tmp_path: Path) -> None:
    payload = {"items": [{"id": i, "title": f"T{i}"} for i in range(10)],
               "next_cursor": "abc123", "total": 30}
    body = json.dumps(payload)
    outcome = JSONProcessor(_cfg(tmp_path, {})).process(
        _result("https://example.org/api/items", body, "application/json"))
    assert len(outcome.records) == 10
    assert outcome.records[0].data == {"id": 0, "title": "T0"}

    source = GenericSource(_cfg(tmp_path, {
        "source": {"kind": "crawl", "seeds": ["https://example.org/api/items"]}}))
    children = source.discover(_result("https://example.org/api/items", body, "application/json"))
    assert [child.url for child in children] == ["https://example.org/api/items?cursor=abc123"]
    assert children[0].meta["_priority_next"] is True
    assert children[0].depth == 0  # 续页不吃 max_depth，预算才是上限


def test_auto_cursor_stops_on_repeat_and_has_more_false(tmp_path: Path) -> None:
    source = GenericSource(_cfg(tmp_path, {
        "source": {"kind": "crawl", "seeds": ["https://example.org/api"]}}))
    repeated = json.dumps({"items": [{"id": 1, "t": "a"}], "next_cursor": "abc"})
    assert source.discover(
        _result("https://example.org/api?cursor=abc", repeated, "application/json")) == []
    done = json.dumps({"items": [{"id": 1, "t": "a"}], "next_cursor": "x", "has_more": False})
    assert source.discover(_result("https://example.org/api", done, "application/json")) == []


# ── ISSUE-08 动态页默认识别 ──────────────────────────────────────────────

@pytest.mark.parametrize("body,code", [
    ("<html><body><h1>Quotes</h1><div id='list'></div>"
     "<script>fetch('/api').then(r=>r.json()).then(render)</script></body></html>",
     "javascript_shell"),
    ("<html><body><h1>Feed</h1>" + "<article>post text</article>" * 5 +
     "<div id='sentinel'></div><script>new IntersectionObserver(loadMore)"
     ".observe(sentinel)</script></body></html>", "infinite_scroll"),
    ("<html><body><h1>Items</h1>" + "<p>item</p>" * 5 +
     "<button id='load-more'>Load more</button>"
     "<script>document.querySelector('#load-more').onclick=load</script></body></html>",
     "load_more"),
])
def test_dynamic_pages_escalate_by_default(body: str, code: str) -> None:
    decision = browser_decision(_result("https://example.org/", body))
    assert decision.escalate and decision.code == code
    if code in {"infinite_scroll", "load_more"}:
        assert decision.default_actions(), "动态页必须有默认滚动/点击策略"
    if code == "load_more":
        assert decision.action_selector == "#load-more"
        clicks = [a for a in decision.default_actions() if a["action"] == "click"]
        assert clicks and all(a["optional"] and a["if_present"] for a in clicks)


def test_static_article_does_not_escalate() -> None:
    body = "<html><body><article>" + "Real content sentence. " * 30 + \
        "</article><script>analytics()</script></body></html>"
    assert browser_decision(_result("https://example.org/", body)).escalate is False


# ── ISSUE-09 零记录可行动提示 ────────────────────────────────────────────

@pytest.mark.parametrize("kwargs,category", [
    (dict(processed=0, error_texts=["PermanentFetchError HTTP 401: https://x/"],
          notices=[], pdf_summary=None), "login_required"),
    (dict(processed=1, error_texts=["文档工作台插件未安装"], notices=[],
          pdf_summary=None), "plugin_required"),
    (dict(processed=1, error_texts=[], notices=[{"code": "confirmed_empty"}],
          pdf_summary=None), "confirmed_empty"),
    (dict(processed=1, error_texts=[], notices=[], pdf_summary=None), "page_no_content"),
])
def test_zero_record_classification(kwargs: dict, category: str) -> None:
    diagnosis = classify_zero_records(**kwargs)
    assert diagnosis["category"] == category
    assert diagnosis["message"] and diagnosis["action"]


def test_gui_card_shows_zero_record_diagnosis() -> None:
    card = build_run_summary_card({
        "records": 0, "processed": 0, "errors": 1,
        "zero_record_diagnosis": {
            "category": "login_required", "message": "目标需要登录。",
            "action": "添加凭据后重试。"},
    })
    assert len(card) == 4
    assert "目标需要登录" in card[0][0] and card[0][1] == "warn"


# ── ISSUE-10 分页优先级与预算 ────────────────────────────────────────────

def test_pagination_link_priority_over_nav(tmp_path: Path) -> None:
    links = "".join(f"<a href='/{name}'>{name}</a>"
                    for name in ["", "login", "author", "tag", "about"])
    page = f"<html><body>{links}<a rel='next' href='/list?page=2'>Next page</a></body></html>"
    source = GenericSource(_cfg(tmp_path, {
        "source": {"kind": "crawl", "seeds": ["https://example.org/list"]}}))
    children = source.discover(_result("https://example.org/list", page))
    nxt = [child for child in children if child.url.endswith("page=2")]
    assert nxt and nxt[0].meta["_priority_next"] is True
    assert nxt[0].priority > max(c.priority for c in children if c is not nxt[0])


def test_default_request_budget_is_bounded() -> None:
    assert default_max_requests(2) == 4  # 不再是 2×5=10
    assert default_max_requests(100) == 120
    assert default_max_requests(0) == 1


# ── 端到端：小预算先命中分页；401 零记录带分类 ───────────────────────────

@pytest.fixture
def site():
    visits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            visits.append(self.path)
            if self.path == "/private":
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path.startswith("/list"):
                page_no = 2 if "page=2" in self.path else 1
                items = "".join(
                    f'<li class="item"><a href="/p/{page_no}{i}">Item {page_no}-{i}</a></li>'
                    for i in range(5))
                nav = "".join(f'<a href="/{name}">{name}</a>'
                              for name in ["login", "author", "tag", "about", "missing"])
                nxt = '<a rel="next" href="/list?page=2">Next</a>' if page_no == 1 else ""
                body = f"<html><body>{nav}<ul>{items}</ul>{nxt}</body></html>".encode()
                status = 200
            else:
                body, status = b"not found", 404
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args) -> None:
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", visits
        finally:
            server.shutdown()
            thread.join(timeout=3)


def _run(tmp_path: Path, base: str, seed: str, **crawl) -> dict:
    raw = {
        "project": {"name": "lane5", "workspace": str(tmp_path / "work")},
        "source": {"kind": "crawl", "seeds": [base + seed]},
        "crawl": {"max_depth": 3, "concurrency": 1, **crawl},
        "http": {"delay_seconds": 0, "respect_robots": False,
                 "allow_private_network": True, "retries": 1},
        "egress": {"allowed_domains": ["127.0.0.1"],
                   "allowed_ports": [urlsplit(base).port]},
        "incremental": {"skip_unchanged": False},
        "resources": {"minimum_free_disk_bytes": 0},
    }
    config_path = tmp_path / "task.yaml"
    config_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with Pipeline(load_config(config_path)) as pipeline:
        return pipeline.run(run_pdf=False)


def test_small_budget_hits_pagination_first(tmp_path: Path, site) -> None:
    base, visits = site
    result = _run(tmp_path, base, "/list", max_pages=2)
    assert visits == ["/list", "/list?page=2"], visits
    assert result["processed"] == 2 and result["records"] == 10
    assert result["budget"]["max_pages"] == 2
    assert result["budget"]["max_requests"] == 4
    assert result["budget"]["attempted"] == 2


def test_login_zero_records_diagnosed(tmp_path: Path, site) -> None:
    base, _visits = site
    result = _run(tmp_path, base, "/private", max_pages=2)
    assert result["records"] == 0
    assert result["zero_record_diagnosis"]["category"] == "login_required"
    assert any("login_required" in warning for warning in result["warnings"])
