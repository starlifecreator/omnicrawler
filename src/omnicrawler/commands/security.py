from __future__ import annotations

from typing import Any

from ..core.config import load_config
from ..security.security_audit import egress_audit_report, verify_egress_audit


def execute(config: str, *, verify_audit: bool = False) -> dict[str, Any]:
    loaded = load_config(config)
    audit_path = loaded.workspace / "logs" / "egress-audit.jsonl"
    if verify_audit:
        # ISSUE-15：审计完整性校验入口 —— 只验哈希链并定位篡改，
        # 不做边界汇总。结果 ok=False 时 CLI 以非零码退出。
        return {"audit_integrity": verify_egress_audit(audit_path)}
    return egress_audit_report(audit_path)
