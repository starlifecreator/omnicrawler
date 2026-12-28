"""插件依赖冲突降级隔离：坏插件只停掉自己，其余照常。

回归背景：academic-paper-downloader 启用时声明依赖无法提供，
加载期 RuntimeError 穿透整轮，增强型任务全部 exit 1。
修复后依赖冲突只禁用该插件并在台账标注插件名与原因；
签名/权限等安全拒绝仍按 fail_open 穿透，不降级。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from omnicrawler.plugins.plugins import (
    SIGNATURE_POLICY_DEVELOPER,
    Registry,
    load_local_plugins,
)

pytestmark = pytest.mark.plugin_contract


def _build_plugin(root: Path, name: str, *, dependencies: list | None = None) -> Path:
    plugin_dir = root / "plugins" / name
    plugin_dir.mkdir(parents=True)
    metadata = {
        "name": name,
        "version": "1.0",
        "execution_mode": "subprocess",
        "plugin_types": ["source"],
        "permissions": [],
    }
    if dependencies is not None:
        metadata["dependencies"] = dependencies
    (plugin_dir / "plugin.py").write_text(
        f"PLUGIN_METADATA = {metadata!r}\n"
        "def handle(operation, payload):\n"
        "    if operation == 'source.seed':\n"
        "        return {'requests': [{'url': 'https://example.com/'}]}\n"
        "    return {'operation': operation}\n",
        encoding="utf-8",
    )
    return plugin_dir


def test_dependency_conflict_disables_only_that_plugin(tmp_path: Path) -> None:
    """fail_open=False（生产默认）下，依赖冲突不再穿透整轮。"""
    _build_plugin(
        tmp_path, "bad_dep_demo",
        dependencies=[{"name": "definitely_missing_dep_xyz", "version": ">=1.0", "license": "MIT"}],
    )
    _build_plugin(tmp_path, "good_demo")
    registry = Registry()
    load_local_plugins(
        registry, ["plugins/"], tmp_path,
        signature_policy=SIGNATURE_POLICY_DEVELOPER,
        fail_open=False,
    )
    # 坏插件被单独禁用，好插件照常注册并可运行
    assert "bad_dep_demo" not in registry.sources
    assert "good_demo" in registry.sources
    adapter = registry.sources["good_demo"](None)
    requests = adapter.seed()
    assert requests and requests[0].url == "https://example.com/"
    adapter.close()
    # 台账明确标注插件名、禁用级别与冲突原因
    disabled = [e for e in registry.plugin_errors if e.get("level") == "disabled"]
    assert len(disabled) == 1
    assert disabled[0]["plugin_id"] == "bad_dep_demo"
    assert "definitely_missing_dep_xyz" in disabled[0]["reason"]
    assert "已单独禁用" in disabled[0]["error"]
    # describe() 结果面可见
    described = registry.describe()
    assert any(e.get("plugin_id") == "bad_dep_demo" for e in described["errors"])


def test_version_conflict_also_degrades(tmp_path: Path) -> None:
    """版本冲突（装了但不满足声明区间）同样只禁用该插件。"""
    _build_plugin(
        tmp_path, "version_conflict_demo",
        dependencies=[{"name": "yaml", "version": ">=99.0", "license": "MIT"}],
    )
    _build_plugin(tmp_path, "good_demo2")
    registry = Registry()
    load_local_plugins(
        registry, ["plugins/"], tmp_path,
        signature_policy=SIGNATURE_POLICY_DEVELOPER,
        fail_open=False,
    )
    assert "version_conflict_demo" not in registry.sources
    assert "good_demo2" in registry.sources
    disabled = [e for e in registry.plugin_errors if e.get("level") == "disabled"]
    assert len(disabled) == 1
    assert disabled[0]["plugin_id"] == "version_conflict_demo"
