"""第八期产品修复第6路回归守卫：ISSUE-11/12/13/14。

命名与登记一一对应；每条断言对应验收标准中的可量化项。
"""
from __future__ import annotations

import time

from omnicrawler.core.models import ExtractedRecord
from omnicrawler.extraction.field_designer import analyze_html
from omnicrawler.extraction.intelligent_scraper import _apply_seed_gate, analyze_to_config
from omnicrawler.extraction.markdown_reducer import _ReducerParser, html_to_markdown
from omnicrawler.fetching.browser_engines import merge_iframe_documents, run_actions
from omnicrawler.quality.normalizers import normalize_records, parse_money_currency


# ── ISSUE-11 币种字段 ─────────────────────────────────────────

def test_issue11_price_currency_split_from_amount() -> None:
    records = [
        ExtractedRecord("https://example.invalid/", "item",
                        {"title": "A", "price_amount": "£51.77", "price_currency": ""}),
        ExtractedRecord("https://example.invalid/", "item",
                        {"title": "B", "price_amount": "$63.00", "price_currency": ""}),
        ExtractedRecord("https://example.invalid/", "item",
                        {"title": "C", "price_amount": "¥99.00", "price_currency": ""}),
    ]
    fields = {"title": {}, "price_amount": {}, "price_currency": {}}
    normalize_records(records, fields=fields)
    assert [r.data["price_amount"] for r in records] == ["51.77", "63", "99"]
    assert [r.data["price_currency"] for r in records] == ["GBP", "USD", "CNY"]


def test_issue11_currency_mapping_and_no_overwrite() -> None:
    assert parse_money_currency("€12,50") == "EUR"
    assert parse_money_currency("HK$100") == "HKD"
    assert parse_money_currency("100") is None
    row = ExtractedRecord("https://example.invalid/", "item",
                          {"price": "£10.00", "currency": "EUR"})
    normalize_records([row], fields={"price": {}, "currency": {}})
    assert row.data["currency"] == "EUR"  # 已有非空币种不覆盖


# ── ISSUE-12 Markdown 结构保真 ────────────────────────────────

_ZH_HTML = (
    "<h1>中文标题</h1><h2>二级标题</h2>"
    '<p>正文段落，包含<a href="https://example.invalid/detail?id=3">链接文本</a>。</p>'
    "<table><tr><th>名称</th><th>值</th></tr><tr><td>甲</td><td>1</td></tr></table>"
    '<pre><code class="language-python">print("你好")</code></pre>'
    "<ul><li>第一项<ul><li>嵌套项</li></ul></li><li>第二项</li></ul>"
    "<ol><li>步骤一</li><li>步骤二</li></ol>"
    '<p><img src="https://example.invalid/a.png" alt="示意图"></p>'
)


def _assert_structure(markdown: str) -> None:
    assert "# 中文标题" in markdown
    assert "## 二级标题" in markdown
    assert "| 名称 | 值 |" in markdown and "| --- | --- |" in markdown
    assert "```python" in markdown and 'print("你好")' in markdown
    assert "- 第一项" in markdown and "  - 嵌套项" in markdown
    assert "1. 步骤一" in markdown and "2. 步骤二" in markdown
    assert "[链接文本](https://example.invalid/detail?id=3)" in markdown
    assert "![示意图](https://example.invalid/a.png)" in markdown
    # 查准下限：结构标记不得粘连正文（旧缺陷「## 二级正文」）
    assert "二级标题正文" not in markdown


def test_issue12_markdown_structure_fidelity() -> None:
    _assert_structure(html_to_markdown(_ZH_HTML))


def test_issue12_markdown_delivery_structure_fidelity() -> None:
    parser = _ReducerParser(delivery=True)
    parser.feed(_ZH_HTML)
    parser.close()
    _assert_structure(parser.text())


# ── ISSUE-13 iframe 与动作条件跳过 ────────────────────────────

def test_issue13_iframe_content_merged_into_main_document() -> None:
    main = "<html><body><p>主文档</p><iframe src='/frame'></iframe></body></html>"
    frame = "<html><body><p>iframe 内的目标文本</p></body></html>"
    merged = merge_iframe_documents(main, [("https://example.invalid/frame", frame)])
    assert "iframe 内的目标文本" in merged
    assert 'data-omnicrawler-iframe-src="https://example.invalid/frame"' in merged
    assert merge_iframe_documents(main, []) == main
    assert merge_iframe_documents(main, [("x", main)]) == main  # 不重复主文档


class _AbsentEngine:
    """元素不存在的引擎：locate 返回 None，click 若被调用即失败。"""

    def locate(self, action):  # noqa: ANN001, ANN202
        return None

    def click(self, action) -> None:  # noqa: ANN001
        raise AssertionError("absent element must be skipped, not clicked")


def test_issue13_absent_action_skipped_without_timeout() -> None:
    for raw in (
        {"action": "click", "selector": "#load-more", "if_present": True, "timeout_ms": 10000},
        {"action": "click", "selector": "#load-more", "skip_if_absent": True, "timeout_ms": 10000},
        {"action": "click", "selector": "#load-more", "optional": True, "timeout_ms": 10000},
    ):
        trace: list[dict] = []
        started = time.monotonic()
        run_actions([raw], _AbsentEngine(), trace=trace)  # type: ignore[arg-type]
        assert time.monotonic() - started < 1.0  # 不空等 10 秒超时
        assert trace[0]["status"] == "skipped_absent"


# ── ISSUE-14 字段推荐与生成配置 ───────────────────────────────

def test_issue14_field_suggest_deduplicates_names() -> None:
    items = "".join(
        f'<div class="card"><h3 class="title">商品{i}</h3>'
        f'<span class="price">£{i}.00</span></div>'
        for i in range(1, 8)
    )
    candidates = analyze_html(f"<html><body>{items}</body></html>", limit=100)
    names = [c.suggested_name for c in candidates]
    assert len(names) == len(set(names)), names


def test_issue14_generated_config_carries_private_gate() -> None:
    advisories: list[str] = []
    config = _apply_seed_gate({"http": {}}, "http://127.0.0.1:8765/list", advisories)
    assert config["http"]["allow_private_network"] is True
    assert advisories  # 明示而非静默
    public = _apply_seed_gate({"http": {}}, "https://example.com/list")
    assert "allow_private_network" not in public["http"]


def test_issue14_analyze_to_config_private_seed_runnable() -> None:
    items = "".join(
        f'<li class="item"><span class="name">条目{i}</span>'
        f'<span class="price">£{i}.50</span></li>'
        for i in range(1, 6)
    )
    html = f"<html><body><ul>{items}</ul></body></html>"
    advisories: list[str] = []
    config = analyze_to_config(html, "http://127.0.0.1:8765/list", advisories=advisories)
    assert config["http"]["allow_private_network"] is True
    fields = config["extract"]["fields"]
    assert len(fields) == len(set(fields))
    for rule in fields.values():
        examples = rule.get("examples") or []
        assert len(examples) == len(set(examples)), rule
