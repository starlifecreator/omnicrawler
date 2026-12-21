"""默认结构化拆分（ISSUE-07）：无 selector / 无字段配置时也不交整页 dump。

判据（保守优先，宁可整页交付并明示，也不把导航/页脚拆成假记录）：

* HTML：同父、同标签、同 class 的兄弟元素 ≥3 个，文本互不相同占多数，
  多数项带链接/标题/价格，且合计文本占页面可见文本有可观比例；
  导航/页眉/页脚/侧栏内的重复项一律不算列表。
* JSON：载荷里最大的「对象数组」（顶层或嵌套 ≤3 层）即记录集合；
  单对象载荷本身已是结构化，不拆。
* 拆不出来时由调用方交付整页记录并附 ``delivery_notice`` 明示，
  不静默交 dump（验收 2）。
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

from .html_tools import node_attr, node_text, select_nodes

_EXCLUDED_ANCESTORS = frozenset({"nav", "header", "footer", "aside", "script", "style", "noscript", "form"})
_EXCLUDED_ITEM_TAGS = frozenset({
    "a", "span", "p", "button", "script", "style", "option", "td", "th",
    "img", "input", "label", "br", "hr", "svg", "path",
})
_PRICE_RE = re.compile(
    r"(?P<symbol>[£$€¥￥₹])\s?(?P<amount>\d[\d,]*(?:\.\d+)?)"
    r"|(?P<amount2>\d[\d,]*(?:\.\d+)?)\s?(?P<code>USD|GBP|EUR|CNY|RMB|JPY|元)"
)
_SYMBOL_CURRENCY = {"£": "GBP", "$": "USD", "€": "EUR", "¥": "JPY", "￥": "CNY", "₹": "INR"}
_CLASS_FIELD_HINTS = (
    ("price", "price_raw"), ("title", "title"), ("name", "title"),
    ("author", "author"), ("date", "date"), ("time", "date"),
    ("rating", "rating"), ("stock", "stock"), ("availability", "stock"),
)


def _tag(node: Any) -> str:
    return str(getattr(node, "name", None) or getattr(node, "tag", "") or "").lower()


def _classes(node: Any) -> tuple[str, ...]:
    raw = node_attr(node, "class") or ""
    return tuple(sorted(raw.split()))


def _parent(node: Any) -> Any:
    return getattr(node, "parent", None)


def _in_excluded_region(node: Any) -> bool:
    current = _parent(node)
    while current is not None:
        if _tag(current) in _EXCLUDED_ANCESTORS:
            return True
        # 语义角色同样算导航区（class 名不可靠，只认 role）。
        if (node_attr(current, "role") or "").lower() in {"navigation", "banner", "contentinfo"}:
            return True
        current = _parent(current)
    return False


def parse_price(text: str) -> dict[str, Any]:
    """从文本里拆金额与币种；拆不出返回空 dict（不猜）。"""
    match = _PRICE_RE.search(text or "")
    if not match:
        return {}
    raw = match.group(0).strip()
    amount_text = (match.group("amount") or match.group("amount2") or "").replace(",", "")
    try:
        amount: float | int = float(amount_text)
    except ValueError:
        return {}
    if amount == int(amount):
        amount = int(amount)
    currency = _SYMBOL_CURRENCY.get(match.group("symbol") or "", "")
    if not currency:
        code = match.group("code") or ""
        currency = {"RMB": "CNY", "元": "CNY"}.get(code, code)
    return {"price_raw": raw, "price_amount": amount, "price_currency": currency}


def item_fields(node: Any, base_url: str) -> dict[str, Any]:
    """把一个列表项拆成通用字段：title/url/text/price/image + class 提示字段。"""
    text = node_text(node)
    data: dict[str, Any] = {}
    # class/id 提示字段先取（价格元素通常自带 class）。
    for descendant in select_nodes(node, "*"):
        marker = " ".join(_classes(descendant)) + " " + (node_attr(descendant, "id") or "")
        marker = marker.lower()
        for hint, field_name in _CLASS_FIELD_HINTS:
            if hint in marker and field_name not in data:
                value = node_text(descendant)
                if value and len(value) <= 300:
                    data[field_name] = value
    if "title" not in data:
        for selector in ("h1", "h2", "h3", "h4", "strong"):
            for heading in select_nodes(node, selector):
                value = node_text(heading)
                if value:
                    data["title"] = value[:300]
                    break
            if "title" in data:
                break
    links = []
    for anchor in select_nodes(node, "a[href]"):
        href = (node_attr(anchor, "href") or "").strip()
        if href and not href.startswith(("#", "javascript:", "mailto:", "tel:")):
            links.append((href, node_text(anchor)))
    if links:
        # 标题链接优先：锚文本与标题一致或最长的那个。
        href, anchor_text = max(links, key=lambda pair: len(pair[1]))
        data["url"] = urljoin(base_url, href)
        if "title" not in data and anchor_text:
            data["title"] = anchor_text[:300]
    for image in select_nodes(node, "img[src]"):
        src = (node_attr(image, "src") or "").strip()
        if src and not src.startswith("data:"):
            data["image"] = urljoin(base_url, src)
            break
    price = parse_price(str(data.get("price_raw") or text))
    data.update(price)
    if text:
        data["text"] = text[:2000]
    return data


def auto_list_items(document: Any) -> list[Any] | None:
    """识别可拆分的重复列表项；识别不出返回 None（调用方整页交付并明示）。"""
    page_text_len = max(1, len(node_text(document)))
    groups: dict[tuple[int, str, tuple[str, ...]], list[Any]] = {}
    for node in select_nodes(document, "*"):
        tag = _tag(node)
        if tag in _EXCLUDED_ITEM_TAGS or not tag:
            continue
        parent = _parent(node)
        if parent is None or _in_excluded_region(node):
            continue
        groups.setdefault((id(parent), tag, _classes(node)), []).append(node)

    best: tuple[float, list[Any]] | None = None
    for (_parent_id, _tag_name, _cls), items in groups.items():
        if len(items) < 3:
            continue
        texts = [node_text(item) for item in items]
        usable = [(item, text) for item, text in zip(items, texts, strict=True)
                  if 3 <= len(text) <= 1500]
        if len(usable) < 3 or len(usable) < len(items) * 0.6:
            continue
        distinct = len({text for _item, text in usable})
        if distinct < len(usable) * 0.6:
            continue
        rich = 0
        for item, text in usable:
            if (select_nodes(item, "a[href]") or select_nodes(item, "h1, h2, h3, h4")
                    or parse_price(text)):
                rich += 1
        if rich < len(usable) * 0.6:
            continue
        coverage = sum(len(text) for _item, text in usable) / page_text_len
        if coverage < 0.15:
            continue
        # 项数与覆盖率主导；单项越短越像列表项（整块容器文本长、项数少）。
        avg_len = sum(len(text) for _item, text in usable) / len(usable)
        score = len(usable) * (0.5 + coverage) / (1.0 + avg_len / 500.0)
        if best is None or score > best[0]:
            best = (score, [item for item, _text in usable])
    return best[1] if best else None


def auto_json_items(payload: Any) -> tuple[list[Any], str] | None:
    """定位载荷里最大的对象数组；返回 (记录列表, 路径)。单对象返回 None。"""
    candidates: list[tuple[float, list[Any], str]] = []

    def visit(value: Any, path: str, depth: int) -> None:
        if depth > 3:
            return
        if isinstance(value, list):
            dicts = [item for item in value if isinstance(item, dict)]
            if len(dicts) >= 2 and len(dicts) >= len(value) * 0.8:
                avg_keys = sum(len(item) for item in dicts) / len(dicts)
                if avg_keys >= 2:
                    # 浅层优先：同规模时 items/data 这类一层路径胜过深层巧合数组。
                    candidates.append((len(dicts) * avg_keys / (1 + depth), dicts, path))
            for index, item in enumerate(value[:5]):
                visit(item, f"{path}[{index}]", depth + 1)
        elif isinstance(value, dict):
            for key, item in value.items():
                visit(item, f"{path}.{key}" if path != "$" else f"$.{key}", depth + 1)

    visit(payload, "$", 0)
    if not candidates:
        return None
    candidates.sort(key=lambda entry: entry[0], reverse=True)
    _score, items, path = candidates[0]
    # 单对象载荷（商品详情等）自带多个标量字段时，嵌套数组多半是它的
    # 子集合（图片/变体），不是记录列表——除非键名明确是集合语义。
    if isinstance(payload, dict) and path != "$":
        leaf = path.rsplit(".", 1)[-1].lower()
        known = {"items", "data", "results", "records", "list", "products",
                 "entries", "rows", "hits", "nodes", "edges"}
        scalars = sum(1 for value in payload.values() if not isinstance(value, (dict, list)))
        if leaf not in known and scalars >= 4:
            return None
    return items, path


def whole_page_notice(kind: str) -> dict[str, Any]:
    """整页交付的明示（验收 2）：状态 + 可行动下一步，不静默交 dump。"""
    return {
        "code": "whole_page_delivery",
        "kind": kind,
        "message": "未识别出可自动拆分的列表/API 结构，本页按整页交付（1 条记录）。",
        "action": "如需结构化表，请在任务里设置 extract.item_selector 与 extract.fields，"
                  "或用字段推荐（field-suggest）生成选择器后重试。",
    }
