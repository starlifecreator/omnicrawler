"""ISSUE-04 回归：单页控制字符不得打死 xlsx 导出、整轮零交付。

第八期 T15：故障页含 \\x00\\x01，xlsx 导出抛 IllegalCharacterError，
已抓记录整轮零交付，jsonl/csv 也未登记交付。三层修复守卫：
1. 清洗：XML 非法字符在 CSV/XLSX 出口清洗并计数报 warning，原文留 jsonl；
2. 格式隔离：任一格式失败只登记 format_failures，其余格式继续交付；
3. 部分交付：坏记录隔离标注（_export_error），summary 必落盘，
   partial_delivery 明示，整轮不得报 succeeded 掩盖（上层据此降 partial）。
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

openpyxl = pytest.importorskip("openpyxl")


def _setup(tmp_path: Path, outputs: str = "{jsonl: true, csv: true, xlsx: true}"):
    from omnicrawler.core.config import load_config
    from omnicrawler.core.models import CrawlRequest, ExtractedRecord
    from omnicrawler.state import StateStore

    config_path = tmp_path / "t.yaml"
    config_path.write_text(
        "project: {name: t, workspace: work}\n"
        'source: {kind: static_html, seeds: ["https://example.com/"]}\n'
        'http: {user_agent: "t@example.com"}\n'
        f"outputs: {outputs}\n",
        encoding="utf-8",
    )
    config = load_config(config_path)
    config.workspace.mkdir(parents=True, exist_ok=True)
    store = StateStore(config.workspace / "state.sqlite3")
    run_id = store.start_run("t", str(config_path))
    store.save_records(
        run_id, CrawlRequest("https://example.com/good"),
        [ExtractedRecord("https://example.com/good", "item",
                         {"title": "good page", "text": "normal"})],
    )
    store.save_records(
        run_id, CrawlRequest("https://example.com/bad"),
        [ExtractedRecord("https://example.com/bad", "item",
                         {"title": "bad\x00\x01page",
                          "text": "ctrl\x00\x01\x0b\x1f end"})],
    )
    return config, store, run_id


def test_issue04_control_chars_cleaned_all_formats_delivered(tmp_path) -> None:
    """控制字符页+正常页混合：jsonl/csv/xlsx 均交付正常记录，坏页清洗标注。"""
    from omnicrawler.pipeline.exporters import export_all

    config, store, run_id = _setup(tmp_path)
    try:
        result = export_all(config, store, run_id)
    finally:
        store.close()

    assert result["format_failures"] == {}
    assert result["partial_delivery"] is False
    for fmt in ("jsonl", "csv", "xlsx", "summary"):
        assert Path(result["files"][fmt]).is_file(), fmt

    # XLSX 可正常打开，控制字符已清洗、正常文本保留
    book = openpyxl.load_workbook(result["files"]["xlsx"])
    values = [[c.value for c in row] for row in book["结构化记录"].iter_rows()]
    flat = [str(v) for row in values for v in row if v is not None]
    assert any("good page" in v for v in flat)
    assert any("badpage" in v for v in flat)
    assert any("ctrl end" in v for v in flat)
    assert not any("\x00" in v or "\x01" in v for v in flat)

    # CSV 无 NUL/控制字符，正常记录在
    csv_text = Path(result["files"]["csv"]).read_text(encoding="utf-8-sig")
    assert "good page" in csv_text and "badpage" in csv_text
    assert "\x00" not in csv_text and "\x01" not in csv_text

    # JSONL 保留原文（JSON 转义），可追溯
    jsonl_text = Path(result["files"]["jsonl"]).read_text(encoding="utf-8")
    assert "\\u0000" in jsonl_text and "good page" in jsonl_text

    # 清洗动作记 warning（按格式分开）+ summary 结构化计数
    warnings = result["warnings"]
    assert any("CSV" in w and "清洗" in w for w in warnings), warnings
    assert any("XLSX" in w and "清洗" in w for w in warnings), warnings
    cleaned = result["delivery"]["cleaned_illegal_chars"]
    assert cleaned["csv"]["cells"] == 2 and cleaned["xlsx"]["cells"] == 2
    assert cleaned["csv"]["chars"] == 6 and cleaned["xlsx"]["chars"] == 6


def test_issue04_xlsx_failure_isolated_other_formats_delivered(tmp_path, monkeypatch) -> None:
    """格式隔离：xlsx 整体失败时 jsonl/csv 照常交付，失败原因明示。"""
    from omnicrawler.pipeline.exporters import export_all

    def boom(*args, **kwargs):
        raise RuntimeError("simulated xlsx failure")

    monkeypatch.setattr(openpyxl, "Workbook", boom)
    config, store, run_id = _setup(tmp_path)
    try:
        result = export_all(config, store, run_id)
    finally:
        store.close()

    assert "xlsx" not in result["files"]
    assert "xlsx" in result["format_failures"]
    assert "simulated xlsx failure" in result["format_failures"]["xlsx"]
    assert result["partial_delivery"] is True
    assert any("xlsx 导出失败" in w for w in result["warnings"])
    for fmt in ("jsonl", "csv", "summary"):
        assert Path(result["files"][fmt]).is_file(), fmt
    assert "good page" in Path(result["files"]["csv"]).read_text(encoding="utf-8-sig")
    # summary.json 落盘且明示失败（整轮状态上层据此降 partial_success）
    summary = json.loads(Path(result["files"]["summary"]).read_text(encoding="utf-8"))
    assert "xlsx" in summary["format_failures"]
    assert summary["partial_delivery"] is True


def test_issue04_jsonl_failure_isolated_csv_xlsx_delivered(tmp_path, monkeypatch) -> None:
    """格式隔离反向：jsonl 失败不拖垮 csv/xlsx。"""
    import omnicrawler.services.atomic_output as atomic_mod
    from omnicrawler.pipeline.exporters import export_all

    real_atomic = atomic_mod.atomic_output

    def flaky(path, options):
        if str(path).endswith("records.jsonl"):
            raise OSError("simulated jsonl publish failure")
        return real_atomic(path, options)

    monkeypatch.setattr(atomic_mod, "atomic_output", flaky)
    config, store, run_id = _setup(tmp_path)
    try:
        result = export_all(config, store, run_id)
    finally:
        store.close()

    assert "jsonl" in result["format_failures"]
    assert result["partial_delivery"] is True
    for fmt in ("csv", "xlsx", "summary"):
        assert Path(result["files"][fmt]).is_file(), fmt


def test_issue04_corrupt_record_isolated_annotated(tmp_path) -> None:
    """部分交付：单条坏记录（data_json 损坏）隔离标注，其余记录照常交付。"""
    from omnicrawler.pipeline.exporters import export_all

    config, store, run_id = _setup(tmp_path)
    try:
        store.conn.execute(
            "INSERT INTO records(record_id, run_id, request_fingerprint, source_url,"
            " record_type, data_json, evidence_json, created_at)"
            " VALUES(?,?,?,?,?,?,?,datetime('now'))",
            ("rec_corrupt", run_id, "fp-corrupt", "https://example.com/corrupt",
             "item", "{not-json", "{}"),
        )
        store.conn.commit()
        result = export_all(config, store, run_id)
    finally:
        store.close()

    assert result["partial_delivery"] is True
    assert [e["record_id"] for e in result["delivery"]["record_errors"]] == ["rec_corrupt"]
    csv_text = Path(result["files"]["csv"]).read_text(encoding="utf-8-sig")
    assert "good page" in csv_text
    assert "_export_error" in csv_text
    assert Path(result["files"]["xlsx"]).is_file()


def test_issue04_excel_safe_strips_illegal_keeps_whitespace() -> None:
    from omnicrawler.core.utils import excel_safe, xml_illegal_char_count

    assert excel_safe("a\x00\x01\x0b\x1fb") == "ab"
    assert excel_safe("a\tb\nc\rd") == "a\tb\nc\rd"
    assert excel_safe("正常中文") == "正常中文"
    assert xml_illegal_char_count("a\x00\x01b") == 2
    assert xml_illegal_char_count(123) == 0


def test_issue04_table_io_writers_clean_and_warn(tmp_path) -> None:
    """第二出口 table_io 同口径：清洗 + warning，不抛 IllegalCharacterError。"""
    from omnicrawler.services import table_io

    rows = [{"title": "good"}, {"title": "bad\x00\x01page"}]
    xlsx_result = table_io.WRITERS[".xlsx"](rows, tmp_path / "out.xlsx", {})
    assert xlsx_result["cleaned_cells"] == 1
    assert any("清洗" in w for w in xlsx_result["warnings"])
    book = openpyxl.load_workbook(tmp_path / "out.xlsx")
    values = [c.value for row in book.active.iter_rows() for c in row]
    assert "badpage" in values

    csv_result = table_io.write_csv(rows, tmp_path / "out.csv", {})
    assert csv_result["cleaned_cells"] == 1
    assert any("清洗" in w for w in csv_result["warnings"])
    assert "\x00" not in (tmp_path / "out.csv").read_text(encoding="utf-8-sig")
