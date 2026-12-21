"""Export mixin: run exporters, assemble run summary and persist it."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from typing import Any

from ..core.export_policy import optional_exporters
from ..core.run_state import SUCCESS_RUN_STATES
from ..core.utils import atomic_write
from ..plugins.plugin_runtime import run_exporter
from ..quality.delivery_privacy import DeliveryPrivacy, delivery_privacy, delivery_privacy_session
from ..runtime.resource_profiles import profile_for
from ..security.redaction import redact_deep, redact_exception_text
from ._mixin_base import _PipelineBase
from .export_receipts import capture_export_receipts, export_receipts_match
from .primary_delivery_custody import guard_configured_primary


def _as_int(value: object) -> int:
    """宽容取整（审计 W6.4）：插件写入非数字 `endpoints` 时，此前 `int()` 会在**汇总阶段**
    抛 ValueError，把整次导出打断；这里退化成 0，让导出照常完成。
    """
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _export_error_code(exc: Exception) -> str:
    """Do not echo arbitrary plugin text, record values, paths or credentials in receipts."""
    code = str(exc).partition(":")[0]
    if code in {"E_CONTRACT", "E_PERMISSION", "E_QUOTA", "E_RESOURCE", "E_INTERNAL", "E_EGRESS_BLOCKED",
                "E_UNSUPPORTED_ENV"}:
        return code
    return "invalid_input" if isinstance(exc, ValueError) else "exporter_failed"


def classify_zero_records(
    *, processed: int, error_texts: list[str], notices: list[dict[str, Any]],
    pdf_summary: dict[str, Any] | None,
) -> dict[str, Any]:
    """零记录原因分类与下一步（ISSUE-09）：不让用户猜是登录/插件/无内容。"""
    joined = "\n".join(error_texts).lower()
    codes = {str(item.get("code", "")) for item in notices}
    if "confirmed_empty" in codes:
        return {"category": "confirmed_empty", "message": "页面明确声明列表为空，已确认无内容。",
                "action": "无需处理；如预期有内容，请确认种子 URL 与筛选条件。"}
    if any(token in joined for token in ("http 401", "401 unauthorized", "需要登录", "重新登录",
                                          "session_expired", "login_failed", "登录请求被")):
        return {"category": "login_required", "message": "目标需要登录或凭据已失效，本轮未拿到内容。",
                "action": "在任务的登录/凭据配置里添加 secret:// 凭据引用或浏览器登录会话后重试。"}
    if any(token in joined for token in ("插件未安装", "未在信任列表", "签名", "plugin", "未加载")):
        return {"category": "plugin_required", "message": "所需插件未安装或未受信任，内容未交付。",
                "action": "在插件/市场里安装所需插件并完成信任确认后重试。"}
    pdf_text = json.dumps(pdf_summary, ensure_ascii=False).lower() if pdf_summary else ""
    if "pdf" in joined or pdf_summary:
        return {"category": "pdf_no_delivery", "message": "抓到了 PDF 但未交付文本记录。",
                "action": "确认 PDF 处理已启用、文档插件已安装并受信任；扫描件还需启用 OCR。"}
    if error_texts:
        return {"category": "fetch_or_extract_failed", "message": "请求或提取失败，未交付记录。",
                "action": "查看错误中心（error_center）里与根因对应的建议后重试。"}
    if processed > 0:
        return {"category": "page_no_content", "message": "页面已抓取但未提取到记录。",
                "action": "确认页面确有目标内容；动态页开启浏览器渲染，列表页设置 item_selector/fields。"}
    return {"category": "no_pages_processed", "message": "本轮没有成功处理任何页面。",
            "action": "确认种子 URL 可达、未被 robots/范围策略拦截，并查看错误中心。"}


class _PipelineExports(_PipelineBase):
    def _run_exports(self, run_id: str, *, force: bool = False, retry_exporter: str | None = None) -> dict[str, Any]:
        from ..pipeline_ops.record_batch_delivery import checked_batch_export
        checked_batch_export(self.config, self.state, run_id)
        privacy = delivery_privacy(self.config)
        with delivery_privacy_session(privacy):
            return self._run_configured_exports(run_id, force=force, privacy=privacy, retry_exporter=retry_exporter)

    def _run_configured_exports(self, run_id: str, *, force: bool, privacy: DeliveryPrivacy,
                                retry_exporter: str | None = None) -> dict[str, Any]:
        self._failed_delivery = None
        outputs = self.config.section("outputs")
        primary = str(outputs.get("exporter", "default")).strip().casefold() or "default"
        extras_raw = outputs.get("plugin_exporters", [])
        if not isinstance(extras_raw, list):
            raise TypeError("outputs.plugin_exporters must be a list")
        names = [primary, *(str(item).strip().casefold() for item in extras_raw)]
        names = list(dict.fromkeys(name for name in names if name))
        options_by_name = outputs.get("exporter_options", {})
        if not isinstance(options_by_name, dict):
            raise TypeError("outputs.exporter_options must be a mapping")
        optional = optional_exporters(outputs)
        if self.config.section("plugins").get("fail_open", False):
            optional.update(names[1:])  # Preserve the legacy global continuation policy.
        selected = names
        if retry_exporter is not None:
            target = retry_exporter.strip().casefold()
            if target not in names[1:]:
                raise ValueError("只能补导本任务已配置的附加导出器")
            previous = self.state.export_commit(f"{run_id}:export:{target}")
            primary_commit = self.state.export_commit(f"{run_id}:export:{primary}")
            if not primary_commit or primary_commit["status"] != "succeeded":
                raise ValueError("指定运行没有已成功的主交付，不能独立补导")
            if not previous or previous["status"] not in {"failed", "retrying"}:
                raise ValueError("只允许补导指定运行中先前失败的导出项")
            selected, force = [target], False
        attempts: dict[str, dict[str, Any]] = {
            name: {"required": name not in optional, "status": "not_attempted"} for name in selected}

        for name in selected:
            if name not in self.registry.exporters:
                raise KeyError(f"Unknown exporter plugin: {name}")
            if not isinstance(options_by_name.get(name, {}), dict):
                raise TypeError(f"Exporter options must be a mapping: {name}")
        # Even a targeted retry must pass the original task's complete pre-export gate.
        validations = self._emit("before_export", run_id=run_id, exporters=names)
        validation_reports = [privacy.sanitize(result["delivery_validation"]) for result in validations
                              if isinstance(result, dict) and isinstance(result.get("delivery_validation"), dict)]
        blocked = [r for r in validation_reports if r.get("fatal") is True]
        if blocked:
            # Never echo arbitrary plugin text, duplicate keys, field names or sample data
            # in this user-facing exception. Counts are scoped to each report.
            details = []
            for report in blocked:
                counts = report.get("counts")
                if not isinstance(counts, dict):
                    continue
                tally = []
                for key, label in (("missing", "缺失"), ("duplicates", "重复"), ("suspicious", "异常")):
                    count = counts.get(key)
                    if type(count) is int and 0 < count <= 2**31 - 1:
                        tally.append(f"{label} {count}")
                if tally:
                    details.append("，".join(tally))
            message = "交付校验命中任务设置的阻断条件，未写入本次导出"
            if details:
                message += "；校验报告计数：" + "；".join(details)
            raise ValueError(message + "。请核对记录和 fail_on 规则。")
        guard = guard_configured_primary(self.config, self.state, self.registry, run_id, names, optional,
                                         retry=retry_exporter is not None, force=force, privacy=privacy)
        results: dict[str, Any] = {}
        for name in selected:
            options = options_by_name.get(name, {})
            idempotency_key = f"{run_id}:export:{name}"
            state_digest = self.state.export_input_digest(run_id) if name == "default" else None
            input_fingerprint = None
            refresh = force
            if state_digest is not None:
                from ..quality.artifact_integrity import verify_artifacts
                artifact_snapshot = verify_artifacts(self.state, run_id, workspace=self.workspace)
                input_fingerprint = hashlib.sha256(json.dumps(
                    {"state": state_digest, "config": self.config.raw, "artifacts": artifact_snapshot,
                     "privacy": privacy.fingerprint()},
                    sort_keys=True, ensure_ascii=False, default=str,
                ).encode("utf-8")).hexdigest()
                checkpoint = self.state.checkpoint(run_id, "export_input", idempotency_key)
                refresh = force or checkpoint is None or checkpoint["payload"].get("fingerprint") != input_fingerprint
                if not refresh and checkpoint is not None:
                    cached = self.state.export_commit(idempotency_key)
                    refresh = cached is None or not export_receipts_match(
                        self.workspace, cached["result"], checkpoint["payload"].get("output_receipts"),
                    )
            if not self.state.begin_export(run_id, name, idempotency_key):
                commit = self.state.export_commit(idempotency_key)
                if not refresh and commit and commit["status"] == "succeeded":
                    results[name] = commit["result"]
                    attempts[name]["status"] = "succeeded"
                    continue
                # S2.5.2：force（reprocess）路径绕过幂等提交缓存，重新导出刷新输出文件
                if refresh:
                    if commit is None:
                        raise RuntimeError(f"导出器{name}提交状态异常，拒绝重复提交")
                    if not self.state.begin_export(run_id, name, idempotency_key, force=True):
                        raise RuntimeError(f"导出器{name}已有未完成提交，拒绝重复提交")
                else:
                    raise RuntimeError(f"导出器{name}已有未完成提交，拒绝重复提交")
            exporter_raised = False
            try:
                if privacy.enabled:
                    from ..plugins.plugin_subprocess_adapter import SubprocessExporterAdapter
                    from .exporters import export_all

                    exporter = self.registry.exporters[name]
                    if exporter is not export_all and not isinstance(exporter, SubprocessExporterAdapter):
                        raise ValueError("此导出器未接入宿主管理的数据视图")
                try:
                    if guard is not None and name == primary:
                        value = guard.write_default(self.config, self.state)
                    else:
                        value = run_exporter(self.registry.exporters[name], self.config, self.state, run_id, options)
                except Exception:
                    exporter_raised = True
                    raise
                result_value = value if isinstance(value, dict) else {"value": value}
                if state_digest is None:
                    self.state.finish_export(idempotency_key, result_value)
                else:
                    if verify_artifacts(self.state, run_id, workspace=self.workspace) != artifact_snapshot:
                        raise ValueError("导出过程中源文件已变化，请重新导出")
                    receipts = capture_export_receipts(self.workspace, result_value)
                    self.state.finish_export(
                        idempotency_key, result_value, state_digest=state_digest,
                        input_fingerprint=input_fingerprint, output_receipts=receipts,
                    )
                results[name] = result_value
                attempts[name]["status"] = "succeeded"
            except Exception as exc:
                # Never downgrade custody/privacy/integrity or ledger failures.
                tolerated = exporter_raised and name in optional and retry_exporter is None
                code = _export_error_code(exc)
                attempts[name].update(status="failed", reason=code)
                self.state.fail_export(idempotency_key, f"{code}: 附加导出器未能完成交付" if tolerated else redact_exception_text(str(exc)))
                if not tolerated:
                    saved: dict[str, Any] = {"delivery_outcome": {"status": "failed", "primary": primary,
                                                                   "exporters": attempts}}
                    if primary == "default" and primary in results:
                        saved["files"] = results[primary].get("files", {})
                    self._failed_delivery = (run_id, saved)
                    raise
                self.registry.record_error(f"exporter:{name}", "附加交付失败；请检查该导出器的配置与输入格式")
        if guard is not None:
            try:
                guard.promote(self.state, results[primary])
            except Exception:
                self._failed_delivery = (run_id, {
                    "files": results[primary]["files"],
                    "delivery_outcome": {"status": "failed", "primary": primary, "exporters": attempts,
                                         "publication": {"status": "failed"}},
                })
                raise
        self._emit("after_export", run_id=run_id, results=results)
        primary_result = results.get(primary, {})
        if not isinstance(primary_result, dict):
            primary_result = {"result": primary_result}
        else:
            primary_result = dict(primary_result)
        # Reserved host metadata, never a plugin's self-reported success/failure.
        primary_result.pop("delivery_outcome", None)
        primary_result["plugin_exporters"] = {
            name: value for name, value in results.items() if name != primary
        }
        # 主导出器内部的格式隔离失败（ISSUE-04）同样是部分交付：
        # 即使只有一个导出器，也必须让整轮状态降为 partial_success，
        # 不得用 succeeded 掩盖某个已配置格式未交付。
        primary_format_failures = primary_result.get("format_failures")
        has_format_failures = isinstance(primary_format_failures, dict) and bool(primary_format_failures)
        if len(names) > 1 or has_format_failures:
            primary_result["delivery_outcome"] = {
                "status": "partial_success" if (
                    has_format_failures
                    or any(a["status"] == "failed" for a in attempts.values())
                ) else "succeeded",
                "primary": primary, "exporters": attempts,
            }
            if has_format_failures:
                primary_result["delivery_outcome"]["format_failures"] = dict(primary_format_failures)
            if retry_exporter is not None:
                primary_result["delivery_outcome"].update(scope="retry", run_id=run_id)
        if validation_reports:
            primary_result["validation"] = validation_reports
        return primary_result

    def _stage_exports(
        self,
        run_id: str,
        status: str,
        processed: int,
        pdf_summary: dict[str, Any] | None,
        callback: Callable[[str, dict[str, Any]], None] | None,
    ) -> dict[str, Any]:
        """Run exporters, assemble summary, emit lifecycle hooks and persist."""
        export_started = time.monotonic()
        if "plugin_batch" in self.config.section("extract"):
            from ..pipeline_ops.record_batch_delivery import BatchDeliveryIncompleteError, seal_batch_delivery

            try:
                seal_batch_delivery(self.config, self.state, run_id, status)
            except BatchDeliveryIncompleteError as exc:
                if status != "cancelled":
                    raise
                # Cancellation is a run outcome, not a failure to diagnose.
                # Its unsealed batch is still barred from publication/recovery.
                cancelled_summary: dict[str, Any] = {
                    "run_id": run_id, "status": status, "processed": processed,
                    **self.state.stats(run_id),
                    "batch_delivery": {"status": "not_published", "reason": "cancelled", "message": str(exc)},
                }
                self._write_pipeline_summary(cancelled_summary)
                self.state.finish_run(run_id, status, cancelled_summary)
                if callback:
                    callback("completed", cancelled_summary)
                return cancelled_summary
        delivery = None
        if self.config.section("download").get("verified_pdf_manifest", False):
            from ..pipeline_ops.provenance import write_configured_pdf_source_manifest
            delivery = write_configured_pdf_source_manifest(self.config, self.state, run_id=run_id)
        removals = None
        if status == "succeeded" and self.config.section("updates").get("notifications", {}).get("include_removed") is True:
            from ..services.record_deletions import finalize_removed

            # Collection completion is evidence for deletion comparison, not a
            # successful delivery. Exporters must see the confirmed changes in
            # their initial input so the files and their receipts agree.
            removals = finalize_removed(self.config, self.state, run_id, provisional_collection_status=status)
        exported = self._run_exports(run_id)
        if status == "succeeded" and exported.get("delivery_outcome", {}).get("status") == "partial_success":
            status = "partial_success"
        batch_retry = self.state.checkpoint(run_id, "plugin_batch_retry", "parent")
        if status == "succeeded" and batch_retry is not None:
            from ..pipeline_ops.record_batch_retry import settle_retried_frontier

            settle_retried_frontier(self.state, run_id)
        # ISSUE-05/06：被隔离的插件 / PDF 零记录等问题不得被 succeeded 掩盖。
        # warnings 与 isolated_plugins 进摘要，终态降 partial_success。
        # （集成顺序：先上游 settle——它要求 status 仍为 succeeded——再降级。）
        isolated = self.registry.isolated_plugins()
        warnings: list[str] = [
            f"插件已隔离禁用（{item.get('category', 'load_failed')}）: {item.get('path', '')}"
            f"——{item.get('error', '')}；下一步：{item.get('action', '')}"
            for item in isolated
        ]
        warnings.extend(getattr(self, "_run_warnings", []) or [])
        if warnings and status == "succeeded":
            status = "partial_success"
        self.metrics.record_stage("export", time.monotonic() - export_started)
        summary: dict[str, Any] = {
            "run_id": run_id, "status": status, "processed": processed,
            **self.state.stats(run_id), "export": exported, "pdf": pdf_summary,
        }
        # ISSUE-07/09/10：交付形态明示、预算语义与零记录分类进 summary，
        # GUI/CLI/导出摘要读同一份，不再只有「0 条」一个数字。
        notices = list(getattr(self, "_delivery_notices", []) or [])
        summary["delivery_notices"] = notices
        summary["budget"] = dict(getattr(self, "_run_budget", {}) or {})
        # 集成：lane5 交付警告与上方 lane3 隔离警告合并，不得互相遮蔽。
        delivery_warnings: list[str] = [
            f"{item.get('message', '')} {item.get('action', '')}".strip()
            for item in notices if item.get("code") == "whole_page_delivery"
        ]
        if summary["budget"].get("request_budget_exhausted"):
            delivery_warnings.append(
                f"请求预算已用尽：尝试 {summary['budget'].get('attempted')} 次"
                f"（crawl.max_requests={summary['budget'].get('max_requests')}，含失败），"
                f"成功交付 {processed} 页（crawl.max_pages={summary['budget'].get('max_pages')}）。"
                "如需更多页面请调大 max_pages/max_requests 后重试。"
            )
        if not _as_int(summary.get("records")):
            try:
                error_rows = self.state.rows(
                    "SELECT error_type, message FROM errors WHERE run_id=? ORDER BY id LIMIT 50",
                    (run_id,),
                )
                error_texts = [f"{row['error_type']} {row['message']}" for row in error_rows]
            except Exception:  # noqa: BLE001 - 诊断读取失败不阻断交付汇总
                error_texts = []
            diagnosis = classify_zero_records(
                processed=processed, error_texts=error_texts,
                notices=notices, pdf_summary=pdf_summary,
            )
            summary["zero_record_diagnosis"] = diagnosis
            delivery_warnings.append(f"零记录原因（{diagnosis['category']}）：{diagnosis['message']} {diagnosis['action']}")
            if status == "succeeded" and diagnosis["category"] in {
                "login_required", "plugin_required", "pdf_no_delivery",
            }:
                status = "partial_success"
                summary["status"] = status
        summary["warnings"] = warnings + delivery_warnings
        summary["coverage"] = self.state.discovery_coverage(run_id, limit=20)
        if batch_retry is not None:
            summary["batch_retry"] = batch_retry["payload"]
        if delivery is not None:
            summary["pdf_delivery"] = delivery
        summary["api_discovery"] = {
            "bundles": len(self._api_discoveries),
            "endpoints": sum(_as_int(item.get("endpoints", 0)) for item in self._api_discoveries),
            "items": self._api_discoveries,
        }
        adaptive_checkpoint = self.state.checkpoint(run_id, "adaptive", "admission") or {}
        summary["adaptive"] = adaptive_checkpoint.get("payload", {})
        summary["template_health"] = self.template_monitor.summary()
        summary["resource_profile"] = profile_for(self.config).to_dict()
        summary["metrics"] = self.metrics.write(self.workspace / "output", self.workspace)
        summary["plugins"] = self.registry.describe()
        summary["isolated_plugins"] = isolated
        summary["warnings"] = warnings + delivery_warnings
        summary["storage"] = self.record_sinks.status()
        summary["storage_warnings"] = summary["storage"]["recent_errors"]
        from ..services.record_notifications import dispatch, report

        try:
            summary["notifications"] = dispatch(self.config, egress=self.egress) if status == "succeeded" else report(self.config)
        except Exception as exc:
            summary["notifications"] = {"status": "unavailable", "error_type": type(exc).__name__}
        if removals is not None:
            summary["notifications"]["removals"] = removals
        summary["egress_audit"] = self.egress.audit_status()
        self._emit("after_run", run_id=run_id, summary=summary)
        requested = self.config.section("outputs").get("page_markdown") is True and status in SUCCESS_RUN_STATES
        if requested:
            summary["page_markdown"] = {"status": "pending"}
        self._write_pipeline_summary(summary)
        self.state.finish_run(run_id, status, summary)
        if requested:
            # Archive delivery requires a committed terminal snapshot. Never let an
            # optional output error invalidate the already-committed primary run.
            from ..services.page_markdown_stage import try_automatic_delivery
            summary["page_markdown"] = try_automatic_delivery(self.config, self.state, run_id)
            try:
                self._write_pipeline_summary(summary)
            except OSError:
                summary["page_markdown_summary_warning"] = "未能更新摘要文件；请查看运行的数据库回执。"
        if callback:
            callback("completed", summary)
        return summary

    def _write_pipeline_summary(self, summary: dict[str, Any]) -> dict[str, Any]:
        summary_path = self.workspace / "output" / "pipeline_summary.json"
        summary["pipeline_summary"] = str(summary_path)
        # ★ summary 同时进文件、stdout 与回调：写出前整体脱敏（原地替换，
        #   三个面同一份），异常文本/query token 不得随摘要外发。
        redacted = redact_deep(summary)
        summary.clear()
        summary.update(redacted)
        atomic_write(
            summary_path,
            json.dumps(summary, ensure_ascii=False, indent=2, default=str).encode("utf-8"),
        )
        return summary
