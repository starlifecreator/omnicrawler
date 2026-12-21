from __future__ import annotations

import re
from dataclasses import dataclass

from ..core.models import FetchResult

# S2.5.10：挑战页特征词收窄——强特征（页面任意前缀命中即判），
# 弱特征（access denied / captcha 等易在普通正文出现）仅当位于
# 可见文本（剥离 script/style 后）才判，避免脚本内特征词误判。
_STRONG_CHALLENGE_MARKERS = (
    b"cf-chl-", b"cloudflare ray id", b"just a moment",
    b"checking your browser", b"enable javascript and cookies",
)
_WEAK_CHALLENGE_MARKERS = (b"access denied", b"captcha")

# S2.5.10：SPA 根节点——不再要求空根（立即闭合），容器含子元素同样命中
_APP_ROOT_RE = re.compile(
    r"<(?:div|main)\b[^>]*\bid=[\"'](?:app|root|__next|__nuxt)[\"']",
    flags=re.I,
)

# ISSUE-08：GUI 默认 auto_browser_fallback=True，但旧判据只认
# 「可见文本<80 + ≥3 脚本 + app/root 根节点」，真实动态页大量漏检：
# 单脚本 fetch 渲染的列表（容器叫 #list）、无限滚动、加载更多按钮。
# 放宽到结构信号组合，静态正文页（长文本、无动态控件）仍不升级。
_EMPTY_CONTAINER_RE = re.compile(
    r"<(?:div|main|section|ul|ol)\b[^>]*(?:id|class)=[\"'][^\"']*"
    r"(?:list|results?|items?|feed|products?|quotes?|content)[^\"']*[\"'][^>]*>"
    r"\s*(?:<!--.*?-->)?\s*</(?:div|main|section|ul|ol)>",
    flags=re.I | re.S,
)
_FETCH_SCRIPT_RE = re.compile(r"\bfetch\s*\(|xmlhttprequest|\baxios\b|\$\.ajax", flags=re.I)
_LOAD_MORE_RE = re.compile(
    r"<(?:button|a)\b(?P<attrs>[^>]*)>\s*(?:load\s+more|show\s+more|加载更多|查看更多|更多)\s*</(?:button|a)>"
    r"|<(?:button|a)\b(?P<attrs2>[^>]*(?:id|class)=[\"'][^\"']*(?:load[-_ ]?more|show[-_ ]?more)[^\"']*[\"'][^>]*)>",
    flags=re.I,
)
_INFINITE_RE = re.compile(
    r"intersectionobserver|addEventListener\(\s*[\"']scroll[\"']|data-infinite|infinite[-_ ]?scroll",
    flags=re.I,
)
_ID_ATTR_RE = re.compile(r"\bid=[\"']([\w-]+)[\"']", flags=re.I)
_CLASS_ATTR_RE = re.compile(r"\bclass=[\"']([^\"']+)[\"']", flags=re.I)


def _selector_from_attrs(attrs: str) -> str:
    id_match = _ID_ATTR_RE.search(attrs or "")
    if id_match:
        return f"#{id_match.group(1)}"
    class_match = _CLASS_ATTR_RE.search(attrs or "")
    if class_match:
        classes = [name for name in class_match.group(1).split() if re.fullmatch(r"[\w-]+", name)]
        if classes:
            return "." + ".".join(classes[:2])
    return ""


@dataclass(frozen=True, slots=True)
class BrowserDecision:
    escalate: bool
    code: str
    reason: str = ""
    # 加载更多控件的选择器（仅来自页面 id/class，不含页面文本）。
    action_selector: str = ""

    def default_actions(self) -> list[dict]:
        """升级到浏览器时、用户未配置动作的默认策略（有界、失败可跳过）。"""
        if self.code == "infinite_scroll":
            return [{"action": "scroll_bottom", "times": 20, "pause_ms": 500, "optional": True}]
        if self.code == "load_more":
            actions: list[dict] = []
            if self.action_selector:
                for _ in range(10):
                    actions.append({
                        "action": "click", "selector": self.action_selector,
                        "optional": True, "if_present": True, "timeout_ms": 3000,
                    })
                    actions.append({"action": "wait_ms", "value": 500})
            actions.append({"action": "scroll_bottom", "times": 5, "pause_ms": 500, "optional": True})
            return actions
        return []


def browser_decision(result: FetchResult) -> BrowserDecision:
    """Bounded reason codes; page contents are never included in diagnostics."""
    if result.request.kind == "asset" or result.content_type not in {"", "text/html", "application/xhtml+xml"}:
        return BrowserDecision(False, "non_html_or_asset")
    # B03-012：挑战标记只扫前 200KB（响应体开头）——已知权衡：绝大多数验证页
    # 在头部即注入挑战脚本，扫全量在大响应上徒增开销；极端情况（挑战脚本后置）
    # 会漏判，可接受。
    prefix = result.body[:200_000].lower()
    if any(marker in prefix for marker in _STRONG_CHALLENGE_MARKERS):
        return BrowserDecision(True, "challenge_signature", "检测到验证页或访问挑战")
    text = prefix.decode("utf-8", errors="ignore")
    # 弱特征词只在可见文本内匹配（脚本/样式内出现不算）
    visible_text = re.sub(
        r"<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>", " ", text, flags=re.I | re.S
    ).lower()
    visible_text = re.sub(r"<!--.*?-->", " ", visible_text, flags=re.S)
    visible = re.sub(r"<[^>]+>", " ", visible_text)
    visible = re.sub(r"\s+", " ", visible).strip()
    if (
        any(marker.decode() in visible for marker in _WEAK_CHALLENGE_MARKERS)
        and (len(visible) < 500 or result.status in {403, 429, 503})
    ):
        return BrowserDecision(True, "challenge_visible", "检测到验证页或访问挑战")
    scripts = len(re.findall(r"<script\b", text, flags=re.I))
    app_roots = _APP_ROOT_RE.search(text) is not None
    if len(visible) < 80 and scripts >= 1 and app_roots:
        return BrowserDecision(True, "javascript_shell", "页面主要内容需要 JavaScript 渲染")
    if scripts >= 1 and _EMPTY_CONTAINER_RE.search(text) and _FETCH_SCRIPT_RE.search(text):
        return BrowserDecision(True, "javascript_shell", "列表容器为空，内容由脚本请求后渲染")
    if len(visible) < 300 and scripts >= 1 and _FETCH_SCRIPT_RE.search(text) and app_roots:
        return BrowserDecision(True, "javascript_shell", "页面主要内容需要 JavaScript 渲染")
    # 选择器必须保留原始大小写（id/class 区分大小写），不能用小写副本。
    load_more = _LOAD_MORE_RE.search(result.body[:200_000].decode("utf-8", errors="ignore"))
    if load_more and scripts >= 1:
        selector = _selector_from_attrs(load_more.group("attrs") or load_more.group("attrs2") or "")
        return BrowserDecision(
            True, "load_more", "页面有「加载更多」交互，默认切浏览器并逐次点击",
            action_selector=selector,
        )
    if scripts >= 1 and _INFINITE_RE.search(text) and re.search(
        r"sentinel|infinite|load[-_ ]?more|加载更多", text
    ):
        # IntersectionObserver 也常用于图片懒加载，单独出现不升级；
        # 须同时有哨兵/无限滚动/加载更多信号。
        return BrowserDecision(
            True, "infinite_scroll", "页面为无限滚动，默认切浏览器并滚动加载",
        )
    return BrowserDecision(False, "static_content")


def needs_browser(result: FetchResult) -> tuple[bool, str]:
    """Compatibility API for page probes and extractors."""
    decision = browser_decision(result)
    return decision.escalate, decision.reason
