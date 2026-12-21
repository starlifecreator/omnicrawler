"""第 7 路回归：ISSUE-15 审计完整性 + ISSUE-16 质量小项。

覆盖：egress 审计哈希链与校验入口、审计记录脱敏、未引用/未启用插件
加载成本、boilerplate 正文排除、错误建议分类驱动、warning 收敛分级。
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from types import SimpleNamespace

CANARY = "CANARY-LANE7-SECRET"


def _broker(tmp_path: Path):
    from omnicrawler.core.config import AppConfig
    from omnicrawler.security.egress import EgressBroker

    config = AppConfig(
        tmp_path / "task.yaml", tmp_path,
        {
            "project": {"name": "lane7"},
            "source": {"kind": "url_list", "seeds": ["https://example.com/"]},
            "egress": {"audit": True},
        },
        tmp_path / "ws",
    )
    return EgressBroker(config)


# ── ISSUE-15：审计哈希链 + 校验入口 ──────────────────────────────

def test_egress_audit_is_hash_chained_and_verifiable(tmp_path: Path) -> None:
    from omnicrawler.security.security_audit import verify_egress_audit

    broker = _broker(tmp_path)
    broker._audit("authorized", url="https://example.com/a", purpose="fetch")
    broker._audit("blocked", url="https://example.com/b", purpose="fetch",
                  reason=f"upstream https://user:{CANARY}@example.com/x failed")
    lines = broker.audit_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    records = [json.loads(line) for line in lines]
    assert records[0]["seq"] == 1 and records[1]["seq"] == 2
    assert records[1]["prev_hash"] == records[0]["record_hash"]
    # 审计记录本身过脱敏：reason 里的 userinfo 口令不得落盘
    assert CANARY not in broker.audit_path.read_text(encoding="utf-8")

    result = verify_egress_audit(broker.audit_path)
    assert result["ok"] is True and result["verified"] == 2 and not result["broken"]


def test_egress_audit_tamper_is_detected_and_located(tmp_path: Path) -> None:
    from omnicrawler.security.security_audit import verify_egress_audit

    broker = _broker(tmp_path)
    for index in range(3):
        broker._audit("authorized", url=f"https://example.com/{index}", purpose="fetch")
    lines = broker.audit_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["url"] = "https://evil.example.com/"
    lines[1] = json.dumps(tampered, ensure_ascii=False, sort_keys=True)
    broker.audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify_egress_audit(broker.audit_path)
    assert result["ok"] is False
    assert result["broken"], "篡改必须被检出"
    assert any(item.get("line") == 2 for item in result["broken"]), result["broken"]


def test_egress_audit_legacy_unchained_is_reported_not_ok(tmp_path: Path) -> None:
    from omnicrawler.security.security_audit import egress_audit_report, verify_egress_audit

    path = tmp_path / "egress-audit.jsonl"
    path.write_text(
        json.dumps({"timestamp": "t", "event": "authorized",
                    "url": "https://example.com/"}) + "\n",
        encoding="utf-8",
    )
    result = verify_egress_audit(path)
    assert result["ok"] is False and result["unchained"] == 1
    report = egress_audit_report(path)
    assert report["integrity"]["ok"] is False and report["ok"] is False


def test_egress_audit_chain_continues_across_broker_restart(tmp_path: Path) -> None:
    from omnicrawler.security.security_audit import verify_egress_audit

    first = _broker(tmp_path)
    first._audit("authorized", url="https://example.com/a", purpose="fetch")
    second = _broker(tmp_path)
    second._audit("authorized", url="https://example.com/b", purpose="fetch")
    records = [json.loads(line) for line in
               second.audit_path.read_text(encoding="utf-8").splitlines()]
    assert [r["seq"] for r in records] == [1, 2]
    assert verify_egress_audit(second.audit_path)["ok"] is True


def test_audit_chain_verify_tolerates_malformed_line(tmp_path: Path) -> None:
    from omnicrawler.security.audit_chain import AuditChain

    path = tmp_path / "audit-chain.jsonl"
    chain = AuditChain(path)
    chain.append({"a": 1})
    with path.open("a", encoding="utf-8") as handle:
        handle.write("{not json\n")
    result = chain.verify()
    assert result["ok"] is False
    assert any(item.get("line") == 2 for item in result["broken"])


# ── ISSUE-16.4：错误建议分类驱动 ────────────────────────────────

def test_diagnose_plugin_signature_not_proxy_or_doctor() -> None:
    from omnicrawler.quality.diagnostics import diagnose

    report = diagnose("创作者签名有效但未在信任列表，拒绝加载插件 doc-workbench（代理配置正常）")
    assert report.category.value == "plugin_trust"
    assert "信任" in report.action and "doctor" not in report.action


def test_diagnose_export_and_pdf_and_policy_categories() -> None:
    from omnicrawler.quality.diagnostics import diagnose

    export = diagnose("IllegalCharacterError: xlsx 导出失败，单元格含控制字符")
    assert export.category.value == "export"
    assert "doctor" not in export.action

    pdf = diagnose("文档工作台插件未安装，无法处理 PDF")
    assert pdf.category.value == "plugin_missing"
    assert "安装" in pdf.action

    policy = diagnose("PolicyBlockedError: 私有地址已被安全策略阻止")
    assert policy.category.value == "policy_blocked"


def test_diagnose_error_type_drives_category_over_keywords() -> None:
    from omnicrawler.quality.error_center import diagnose_error

    # 消息里混入无关关键词（代理/超时），分类仍由 error_type 决定
    diagnosis = diagnose_error(
        "export", "ExportError", "导出失败；此前代理超时已恢复", False
    )
    assert diagnosis.category == "export"
    assert "doctor" not in diagnosis.recommendation

    diagnosis = diagnose_error(
        "plugin", "PermissionError", "插件签名未在信任列表", False
    )
    assert diagnosis.category == "plugin_trust"


def test_envelope_suggest_plugin_trust_before_generic_permission() -> None:
    from omnicrawler.cli._json_envelope import _suggest

    exc = PermissionError("插件 doc-workbench 签名有效但未在信任列表，拒绝加载")
    suggestion = _suggest(exc)
    assert "信任" in suggestion and "网络策略" not in suggestion


# ── ISSUE-16.3：boilerplate 排除 ────────────────────────────────

def test_default_text_excludes_boilerplate(tmp_path: Path) -> None:
    from omnicrawler.core.config import AppConfig
    from omnicrawler.core.models import CrawlRequest, FetchResult
    from omnicrawler.extraction.extractors import HTMLProcessor

    html = """<html><head><title>标题</title></head><body>
    <header class="site-header">站点头部导航 首页 登录 注册</header>
    <nav>导航菜单 产品 定价 关于我们</nav>
    <main><h1>正文标题</h1><p>这是正文第一段，包含足够多的实质内容用于提取。</p>
    <p>这是正文第二段，继续提供实质内容。</p></main>
    <aside class="sidebar">侧边栏推荐 相关文章列表</aside>
    <footer>页脚版权所有 联系我们 隐私政策</footer>
    <script>var tracker = 1;</script></body></html>"""
    config = AppConfig(tmp_path / "task.yaml", tmp_path,
                       {"project": {"name": "t"},
                        "source": {"kind": "url_list", "seeds": []},
                        "extract": {"fields": {}}},
                       tmp_path / "ws")
    result = FetchResult(request=CrawlRequest("https://example.com/a"),
                         final_url="https://example.com/a", status=200,
                         headers={"content-type": "text/html"},
                         body=html.encode(), elapsed_seconds=0.01)
    processed = HTMLProcessor(config).process(result)
    assert processed.records, "应产出记录"
    text = processed.records[0].data["text"]
    assert "正文第一段" in text
    for boiler in ("导航菜单", "页脚版权", "侧边栏推荐", "站点头部"):
        assert boiler not in text, f"boilerplate 未排除: {boiler}"


# ── ISSUE-16.1/16.5：插件加载成本与 warning 收敛 ────────────────

def _write_market_plugin(root: Path, plugin_id: str, types: str = '"processor"') -> Path:
    directory = root / "plugins_installed" / plugin_id
    directory.mkdir(parents=True)
    (directory / "plugin.py").write_text(
        "PLUGIN_METADATA = {\n"
        f'    "name": "{plugin_id}", "version": "1.0.0",\n'
        f'    "plugin_types": [{types}], "permissions": [],\n'
        "}\n\n"
        "def handle(operation, payload):\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    (directory / "helpers.py").write_text("VALUE = 1\n", encoding="utf-8")
    (directory / "utils.py").write_text("VALUE = 2\n", encoding="utf-8")
    return directory


def test_unenabled_market_plugin_skipped_before_read_and_no_stray_warning(
    tmp_path: Path,
) -> None:
    from omnicrawler.plugins.plugin_loader import load_local_plugins
    from omnicrawler.plugins.plugin_registry import Registry

    _write_market_plugin(tmp_path, "enabled-one")
    broken = _write_market_plugin(tmp_path, "disabled-one")
    # 未启用插件的入口故意写成非法源码：若被读取/预检会报错，证明跳过发生在读取前
    (broken / "plugin.py").write_text("def broken(:\n", encoding="utf-8")

    registry = Registry()
    records: list[logging.LogRecord] = []

    class _Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    logger = logging.getLogger("omnicrawler.plugins.plugin_loader")
    handler = _Capture(level=logging.DEBUG)
    logger.addHandler(handler)
    old_level = logger.level
    logger.setLevel(logging.DEBUG)
    try:
        load_local_plugins(
            registry, ["plugins_installed/"], tmp_path,
            fail_open=True, enabled_market_plugins={"enabled-one"},
            signature_policy="developer",
        )
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)

    stats = registry.plugin_load_stats
    assert stats["skipped_unenabled"] == 1, stats
    stray_warnings = [r for r in records if r.levelno >= logging.WARNING
                      and "非入口" in r.getMessage()]
    assert not stray_warnings, [r.getMessage() for r in stray_warnings]


def test_unreferenced_enabled_plugin_skips_verification(tmp_path: Path) -> None:
    from omnicrawler.plugins.plugin_loader import load_local_plugins
    from omnicrawler.plugins.plugin_registry import Registry

    _write_market_plugin(tmp_path, "unused-proc")
    _write_market_plugin(tmp_path, "used-proc")
    _write_market_plugin(tmp_path, "hooky", types='"hook"')

    registry = Registry()
    load_local_plugins(
        registry, ["plugins_installed/"], tmp_path,
        fail_open=True,
        enabled_market_plugins={"unused-proc", "used-proc", "hooky"},
        referenced_plugin_ids={"used-proc"},
        signature_policy="developer",
    )
    stats = registry.plugin_load_stats
    assert stats["skipped_unreferenced"] == 1, stats
    assert "used-proc" in registry.processors
    assert "unused-proc" not in registry.processors
    # hook 插件是隐式引用（事件触发），不得按未引用跳过
    assert registry.hooks, "hook 插件应被加载"
    assert stats["load_ms_total"] >= 0


# ── ISSUE-16.6：warning 分级（模板漂移但字段满分不报 invalid） ──

def test_template_monitor_grades_drift_with_perfect_fields_as_notice(
    tmp_path: Path,
) -> None:
    from omnicrawler.core.config import AppConfig
    from omnicrawler.core.models import CrawlRequest, ExtractedRecord, FetchResult
    from omnicrawler.templates.template_monitor import TemplateMonitor

    config = AppConfig(tmp_path / "task.yaml", tmp_path,
                       {"project": {"name": "t", "template_id": "tpl"},
                        "source": {"kind": "url_list", "seeds": []}},
                       tmp_path / "ws")
    monitor = TemplateMonitor(config)
    fields = {"title": {"selector": "h1"}}

    def observe(html: str, url: str):
        result = FetchResult(request=CrawlRequest(url), final_url=url,
                             status=200, headers={"content-type": "text/html"},
                             body=html.encode(), elapsed_seconds=0.01)
        records = [ExtractedRecord(url, "html_item", {"title": "x"}, {})]
        return monitor.observe(result, records, fields)

    first = observe("<html><body><h1>a</h1><p>one</p></body></html>",
                    "https://example.com/1")
    assert first is not None and first.status == "healthy"
    # 结构大幅变化但字段仍满分：只能是提示级，不得判 invalid/warning 淹没满分结果
    drifted = observe(
        "<html><body><div><section><article><h1>a</h1>"
        + "".join(f"<span>s{i}</span>" for i in range(60))
        + "</article></section></div></body></html>",
        "https://example.com/2",
    )
    assert drifted is not None
    assert drifted.field_success == 1.0
    assert drifted.status == "healthy" and drifted.invalidated is False
    assert drifted.severity in ("info", "none")
    summary = monitor.summary()
    assert summary["warnings"] == 0 and summary["invalid"] == 0
    assert summary["severity_counts"]["error"] == 0


def test_template_monitor_still_invalid_when_fields_fail(tmp_path: Path) -> None:
    from omnicrawler.core.config import AppConfig
    from omnicrawler.core.models import CrawlRequest, ExtractedRecord, FetchResult
    from omnicrawler.templates.template_monitor import TemplateMonitor

    config = AppConfig(tmp_path / "task.yaml", tmp_path,
                       {"project": {"name": "t", "template_id": "tpl"},
                        "source": {"kind": "url_list", "seeds": []}},
                       tmp_path / "ws")
    monitor = TemplateMonitor(config)
    result = FetchResult(request=CrawlRequest("https://example.com/1"),
                         final_url="https://example.com/1", status=200,
                         headers={"content-type": "text/html"},
                         body=b"<html><body><h1>a</h1></body></html>",
                         elapsed_seconds=0.01)
    records = [ExtractedRecord("https://example.com/1", "html_item",
                               {"title": ""}, {})]
    observation = monitor.observe(result, records, {"title": {"selector": "h1"}})
    assert observation is not None
    assert observation.status == "invalid" and observation.severity == "error"
    assert isinstance(observation, SimpleNamespace) is False  # 真实对象


def test_egress_audit_verify_spans_rotated_segment(tmp_path: Path) -> None:
    from omnicrawler.security.security_audit import verify_egress_audit

    broker = _broker(tmp_path)
    broker.AUDIT_MAX_BYTES = 700  # type: ignore[attr-defined]
    for index in range(30):
        broker._audit("authorized", url=f"https://example.com/{index}",
                      purpose="fetch", pad="x" * 40)
    assert broker.audit_path.with_suffix(".jsonl.1").is_file()
    result = verify_egress_audit(broker.audit_path)
    assert result["ok"] is True, result
    assert result["verified"] == result["total"] > 0
