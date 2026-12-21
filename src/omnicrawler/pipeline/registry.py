"""组件注册表构建。"""

from __future__ import annotations

from ..core.config import AppConfig
from ..extraction import extractors
from ..plugins.plugins import (
    SIGNATURE_POLICIES,
    SIGNATURE_POLICY_STRICT,
    Registry,
    TrustPrompter,
    get_default_trust_prompter,
    load_local_plugins,
)
from ..security.egress import EgressBroker
from ..sources import site_adapters, sources
from . import exporters


def _referenced_plugin_ids(config: AppConfig) -> set[str]:
    """本次运行配置引用到的标识集合（ISSUE-16.1 未引用插件跳过判据）。

    深扫配置全部字符串值（``plugins`` 节除外 —— enabled 列表/授权键
    不是「引用」，否则全装即全引用、跳过永不发生）。插件 id 只要在
    source.kind / extract.processor / outputs.plugin_exporters 等
    任意位置出现即算被引用；hook 等隐式类型由加载器侧豁免。
    """
    referenced: set[str] = set()

    def walk(value: object) -> None:
        if isinstance(value, str):
            if value.strip():
                referenced.add(value.strip())
        elif isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)

    for name, section in (config.raw or {}).items():
        if name == "plugins":
            continue
        walk(section)
    return referenced


def build_registry(
    config: AppConfig | None = None,
    egress: EgressBroker | None = None,
    trust_prompter: TrustPrompter | None = None,
    *,
    for_run: bool = False,
) -> Registry:
    """注册所有内置组件并按配置加载本地插件。

    S4.1 ⑥：重量级 fetcher（浏览器/异步）延迟到本函数内导入——
    import pipeline 与构建纯 HTTP 注册表不全量加载浏览器栈。
    """
    from ..fetching import async_fetcher, browser_fetcher
    from ..fetching.http_client import HTTPFetcher

    registry = Registry()
    sources.register(registry)
    site_adapters.register(registry)
    extractors.register(registry)
    browser_fetcher.register(registry)
    async_fetcher.register(registry)
    exporters.register(registry)
    registry.register_fetcher("http", HTTPFetcher)
    if config:
        plugins_config = config.section("plugins")
        paths = [str(item) for item in plugins_config.get("paths", [])]
        policy = str(plugins_config.get("signature_policy", SIGNATURE_POLICY_STRICT))
        if policy not in SIGNATURE_POLICIES:
            raise ValueError(f"plugins.signature_policy 非法: {policy}")
        if trust_prompter is None:
            trust_prompter = get_default_trust_prompter()
        load_local_plugins(
            registry,
            paths,
            config.root,
            allow_external_paths=bool(plugins_config.get("allow_external_paths", False)),
            # ISSUE-05：单插件加载/验签/依赖失败一律隔离禁用该插件，其余管线
            # 与无关种子继续；整跑终态降 partial_success 并列明（见 _exports）。
            # 安全拒绝不因此放行——被隔离的插件不会被加载。
            # plugins.fail_open 保留为旧版附加导出器继续策略（_exports 读取），
            # 不再决定插件加载是否拖垮整跑。
            fail_open=True,
            approved_permissions=tuple(str(item) for item in plugins_config.get("approved_permissions", [])),
            permission_grants=(
                dict(plugins_config.get("permission_grants", {}))
                if plugins_config.get("permission_grants")
                else None if plugins_config.get("approved_permissions") else {}
            ),
            enabled_market_plugins=(
                {
                    str(item)
                    for item in plugins_config.get("enabled_market_plugins", [])
                }
                if plugins_config.get("enabled_market_plugins") is not None
                else None
            ),
            # 仅运行路径按引用过滤；插件列表/校验等展示路径全量加载，
            # 否则未引用插件会从列表里消失（看不见 ≠ 没装）。
            referenced_plugin_ids=_referenced_plugin_ids(config) if for_run else None,
            ast_allowed_patterns=tuple(
                str(item) for item in plugins_config.get("ast_allowed_patterns", [])
            ),
            signature_policy=policy,
            trust_prompter=trust_prompter,
            config=config,
            egress=egress,
        )
    return registry
