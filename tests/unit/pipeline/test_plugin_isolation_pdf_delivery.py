"""ISSUE-05/06 回归：单插件隔离降级 + PDF 主记录交付 + 信任全路径一致。

判据（登记验收）：
- 三类坏插件（未签名 / 路径外 / 依赖冲突）只禁用自身，正常种子有交付，
  整跑 partial_success 并列明隔离插件；安全拒绝不放行（坏插件代码不执行）。
- PDF 种子文本进主记录流；零记录（无文字层/解析失败）不得 succeeded，
  warning 按类别明示。
- 同一维护者签名插件在 default（无 config）与 config 两条路径结论一致。
- ensure-pdf 一键补齐：已装时补启用配置并验信任。
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from omnicrawler.core.config import load_config
from omnicrawler.pipeline import Pipeline, build_registry


def _minimal_pdf(text: str) -> bytes:
    """手工构造带文字层的最小 PDF（不依赖 reportlab）。"""
    stream = f"BT /F1 24 Tf 72 720 Td ({text}) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for index, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{index} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref}\n%%EOF\n"
    ).encode()
    return bytes(out)


class _Server:
    def __init__(self, routes: dict[str, tuple[bytes, str]]) -> None:
        routes_ref = routes

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body, kind = routes_ref.get(
                    self.path, (b"<html><title>T</title>hello</html>", "text/html")
                )
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # noqa: ANN002
                return

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_port
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _write_config(root: Path, payload: dict) -> Path:
    path = root / "project.yaml"
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return path


def _base_payload(server: _Server, seeds: list[str]) -> dict:
    return {
        "project": {"name": "lane3", "workspace": "work"},
        "source": {"kind": "crawl", "seeds": seeds},
        "crawl": {"max_pages": 10, "max_depth": 0, "same_host": True},
        "http": {
            "respect_robots": False, "delay_seconds": 0,
            "allow_private_network": True,
        },
        "outputs": {"xlsx": False},
        "resources": {"minimum_free_disk_bytes": 0},
    }


@pytest.mark.parametrize(
    ("kind", "category"),
    [
        ("unsigned", "unsigned_or_bad_signature"),
        ("outside", "path_outside_project"),
        ("dependency", "dependency_unavailable"),
    ],
)
def test_bad_plugin_is_isolated_and_normal_seed_delivers(tmp_path, kind, category):
    server = _Server({"/page": (b"<html><title>Hi</title>body</html>", "text/html")})
    try:
        marker = tmp_path / "executed.txt"
        if kind == "unsigned":
            plugin = tmp_path / "bad.py"
            plugin.write_text(
                f"open({str(marker)!r}, 'w').write('x')\n"
                "def register(registry): pass\n",
                encoding="utf-8",
            )
            plugin_path = str(plugin)
            extra = {}
        elif kind == "outside":
            outside = tmp_path.parent / f"outside-{tmp_path.name}.py"
            outside.write_text("def register(registry): pass\n", encoding="utf-8")
            plugin_path = str(outside)
            extra = {}
        else:
            # 依赖冲突/缺失：developer 策略放行验签后，import 缺失依赖失败。
            plugin = tmp_path / "bad.py"
            plugin.write_text(
                "import definitely_missing_dependency_xyz\n"
                "def register(registry): pass\n",
                encoding="utf-8",
            )
            plugin_path = str(plugin)
            extra = {"signature_policy": "developer"}
        payload = _base_payload(server, [server.url("/page")])
        payload["plugins"] = {"paths": [plugin_path], **extra}
        config_path = _write_config(tmp_path, payload)
        with Pipeline(load_config(config_path)) as pipeline:
            summary = pipeline.run()
        # 正常种子有交付，整跑 partial 并列明隔离插件，坏插件未被放行执行。
        assert summary["records"] >= 1
        assert summary["status"] == "partial_success"
        isolated = summary["isolated_plugins"]
        assert len(isolated) == 1
        assert isolated[0]["category"] == category
        assert any(category in warning for warning in summary["warnings"])
        assert not marker.exists()
        records_file = tmp_path / "work" / "output" / "records.jsonl"
        assert records_file.is_file() and records_file.read_text(encoding="utf-8").strip()
    finally:
        server.close()


def test_pdf_seed_text_enters_main_records(tmp_path):
    pytest.importorskip("pypdf")
    server = _Server({"/doc.pdf": (_minimal_pdf("Hello PDF Lane3"), "application/pdf")})
    try:
        config_path = _write_config(
            tmp_path, _base_payload(server, [server.url("/doc.pdf")])
        )
        with Pipeline(load_config(config_path)) as pipeline:
            summary = pipeline.run()
        assert summary["status"] == "succeeded", summary.get("warnings")
        assert summary["records"] == 1
        assert summary["artifacts"] == 1
        lines = (tmp_path / "work" / "output" / "records.jsonl").read_text(
            encoding="utf-8"
        ).splitlines()
        record = json.loads(lines[0])
        data = record.get("data") or record
        assert "Hello PDF Lane3" in json.dumps(data, ensure_ascii=False)
    finally:
        server.close()


@pytest.mark.parametrize(
    ("body", "category"),
    [
        (b"%PDF-1.4\n%not-a-real-pdf\n%%EOF", "pdf_parse_failed"),
        (_minimal_pdf(""), "pdf_no_text"),
    ],
)
def test_pdf_zero_records_never_succeeded(tmp_path, body, category):
    pytest.importorskip("pypdf")
    server = _Server({"/doc.pdf": (body, "application/pdf")})
    try:
        config_path = _write_config(
            tmp_path, _base_payload(server, [server.url("/doc.pdf")])
        )
        with Pipeline(load_config(config_path)) as pipeline:
            summary = pipeline.run()
        assert summary["records"] == 0
        assert summary["status"] == "partial_success"
        assert any(category in warning for warning in summary["warnings"])
    finally:
        server.close()


def test_pdf_stage_plugin_missing_is_isolated_partial(tmp_path):
    """工作台阶段启用但插件未装：其余交付继续，分类 warning，不整跑失败。"""
    pytest.importorskip("pypdf")
    server = _Server({
        "/doc.pdf": (_minimal_pdf("Stage PDF"), "application/pdf"),
        "/page": (b"<html><title>Hi</title>body</html>", "text/html"),
    })
    try:
        payload = _base_payload(server, [server.url("/doc.pdf"), server.url("/page")])
        payload["processors"] = {"pdf": {"enabled": True, "main_records": "none"}}
        payload["plugins"] = {"paths": ["plugins/", "plugins_installed/"]}
        config_path = _write_config(tmp_path, payload)
        with Pipeline(load_config(config_path)) as pipeline:
            summary = pipeline.run()
        # 内置文本记录已交付；工作台缺失只降 partial 并分类明示。
        assert summary["records"] >= 1
        assert summary["status"] == "partial_success"
        assert any(
            "pdf_plugin_not_installed" in warning for warning in summary["warnings"]
        ), summary["warnings"]
    finally:
        server.close()


def test_trust_root_consistent_default_and_config(tmp_path):
    """项目根无 configs/ 时，config 路径与 default 路径用同一内置信任根。"""
    from omnicrawler.core.runtime_paths import application_dir
    from omnicrawler.plugins.plugin_signature import resolve_plugin_trust_sources

    config_path = _write_config(tmp_path, {
        "project": {"name": "x", "workspace": "work"},
        "source": {"kind": "static_html", "seeds": ["https://example.com/"]},
    })
    config = load_config(config_path)
    expected = application_dir() / "configs" / "plugin_trust.pub.pem"
    if not expected.is_file():
        pytest.skip("应用目录无内置信任根（pip 形态）")
    assert Path(config.plugin_trust_public_key) == expected
    pem = expected.read_text(encoding="utf-8").strip()
    assert resolve_plugin_trust_sources(config)[0] == pem
    assert resolve_plugin_trust_sources(None)[0] == pem


def test_ensure_pdf_enables_installed_workbench(tmp_path, monkeypatch):
    """已装工作台时 ensure-pdf 补启用配置并验信任（不覆盖白名单语义）。"""
    plugin_dir = tmp_path / "plugins_installed" / "document-workbench"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "plugin.py").write_text(
        "def run_operation(operation, payload=None):\n    return {'ok': True}\n",
        encoding="utf-8",
    )
    config_path = _write_config(tmp_path, {
        "project": {"name": "x", "workspace": "work"},
        "source": {"kind": "static_html", "seeds": ["https://example.com/"]},
        "plugins": {
            "paths": ["plugins_installed/"],
            "enabled_market_plugins": ["other-plugin"],
            "signature_policy": "developer",
        },
    })
    monkeypatch.setenv("OMNICRAWL_PLUGIN_SIGNATURE_POLICY", "developer")
    from omnicrawler.commands.plugins_catalog import ensure_pdf

    payload, code = ensure_pdf(config_path=str(config_path))
    assert code == 0, payload
    assert payload["category"] == "ready"
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert "document-workbench" in raw["plugins"]["enabled_market_plugins"]
    assert "other-plugin" in raw["plugins"]["enabled_market_plugins"]
    assert raw["processors"]["pdf"]["enabled"] is True
    assert raw["processors"]["pdf"]["main_records"] == "pages"


def test_build_registry_isolates_unsigned_plugin(tmp_path):
    plugin = tmp_path / "bad.py"
    plugin.write_text("def register(registry): pass\n", encoding="utf-8")
    config_path = _write_config(tmp_path, {
        "project": {"name": "x", "workspace": "work"},
        "source": {"kind": "static_html", "seeds": ["https://example.com/"]},
        "plugins": {"paths": [str(plugin)]},
    })
    registry = build_registry(load_config(config_path))
    assert "bad" not in [item.name for item in registry.plugins]
    assert registry.isolated_plugins()[0]["category"] == "unsigned_or_bad_signature"
