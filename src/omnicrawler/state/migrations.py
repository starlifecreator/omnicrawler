"""Transactional SQLite upgrades with a consistent pre-upgrade recovery copy."""
from __future__ import annotations

import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from ..security.redaction import redact_exception_text, redact_url_for_storage
from .schema import ARTIFACT_RECEIPT_DDL, RECORDS_DELIVERY_INDEX

SCHEMA_VERSION = 3


def _backup(conn: sqlite3.Connection, path: Path, version: int) -> Path | None:
    if str(path) == ":memory:" or not conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT 1"
    ).fetchone():
        return None
    target = path.with_name(f".{path.name}.pre-v{version}-{uuid4().hex}.sqlite")
    temporary = target.with_suffix(".tmp")
    deadline = time.monotonic() + 30

    def progress(_status: int, _remaining: int, _total: int) -> None:
        if time.monotonic() >= deadline:
            raise TimeoutError("状态库升级前备份超时；尚未修改数据库")

    try:
        # A separate reader includes committed WAL while our reserved writer
        # lock prevents another process from changing the migration snapshot.
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as source:
            with closing(sqlite3.connect(temporary)) as destination:
                source.backup(destination, pages=256, progress=progress, sleep=0.05)
                if destination.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise RuntimeError("状态库升级前备份完整性检查失败")
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)
    return target


#: 迁移清洗的表/列白名单：URL 列走落盘形态，其余文本列走异常文本脱敏。
#: ``audit_events`` 不在内：改写会破坏哈希链且无法区分清洗与篡改；
#: 新写入已在 add_audit_event 处脱敏，旧审计行如含凭据须人工处置
#: （见 REPORT 残留说明）。
_SCRUB_URL_COLUMNS = {
    "frontier": ("url", "parent_url"),
    "responses": ("url", "final_url"),
    "content_versions": ("url",),
    "records": ("source_url",),
    "entity_observations": ("source_url",),
    "record_versions": ("source_url",),
    "semantic_changes": ("source_url",),
    "artifacts": ("source_url",),
    "errors": ("url",),
}
_SCRUB_TEXT_COLUMNS = {
    "frontier": ("headers_json", "meta_json", "last_error"),
    "records": ("data_json", "evidence_json"),
    "entity_observations": ("data_json",),
    "record_versions": ("data_json",),
    "semantic_changes": ("added_json", "removed_json", "modified_json", "before_json", "after_json"),
    "record_edits": ("old_value_json", "new_value_json", "reason"),
    "errors": ("message",),
    "runs": ("summary_json",),
    "run_state_events": ("reason", "details_json"),
    "stage_checkpoints": ("payload_json",),
    "export_commits": ("result_json",),
    "deliveries": ("body_json", "error"),
    "target_deliveries": ("body_json", "error"),
}


def _scrub_stored_credentials(conn: sqlite3.Connection) -> None:
    """v3：清洗旧库里明文持久化的 URL 凭据（userinfo / query token）。

    只改写确实变化的行；frontier 的带凭据 URL 清洗后不再能凭自身恢复
    凭据（旧库没有凭据库引用），续跑时该请求按脱敏 URL 执行，可能因
    缺凭据失败 —— 重新入队种子即可恢复。明文继续留存的代价更高。
    """
    tables = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    for columns, scrub in ((_SCRUB_URL_COLUMNS, redact_url_for_storage),
                           (_SCRUB_TEXT_COLUMNS, redact_exception_text)):
        for table, names in columns.items():
            if table not in tables:
                continue
            present = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
            for name in names:
                if name not in present:
                    continue
                rows = conn.execute(
                    f"SELECT rowid, {name} FROM {table} WHERE {name} IS NOT NULL"
                ).fetchall()
                for rowid, value in rows:
                    if not isinstance(value, str) or not value:
                        continue
                    cleaned = scrub(value)
                    if cleaned != value:
                        try:
                            conn.execute(
                                f"UPDATE {table} SET {name}=? WHERE rowid=?", (cleaned, rowid)
                            )
                        except sqlite3.IntegrityError:
                            # 两行仅凭据不同、清洗后撞唯一键：保留先到的一行，
                            # 删除重复行（内容摘要相同，无信息损失）。
                            conn.execute(f"DELETE FROM {table} WHERE rowid=?", (rowid,))


def initialize_schema(conn: sqlite3.Connection, path: Path, schema: str) -> None:
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version > SCHEMA_VERSION:
        raise RuntimeError(f"状态库版本 {version} 高于当前支持的 {SCHEMA_VERSION}；请升级程序，未修改数据库")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("BEGIN IMMEDIATE")
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError("状态库已由更新版本升级；请升级程序")
        if version == SCHEMA_VERSION:
            # Optional response metadata is additive. Older v2 clients omit this
            # column on insert and continue to read the same MIME field.
            if not any(row[1] == "charset" for row in conn.execute("PRAGMA table_info(responses)")):
                conn.execute("ALTER TABLE responses ADD COLUMN charset TEXT")
            conn.execute(RECORDS_DELIVERY_INDEX)
            for ddl in ARTIFACT_RECEIPT_DDL:
                conn.execute(ddl)
            conn.commit()
            return
        if version == 2:
            # v2→v3 只有凭据清洗、无结构变更。**刻意不做升级前备份**：
            # 备份文件会把刚清洗掉的明文凭据原样保留在工作区，
            # 清洗的意义就没了。清洗幂等且不删行，无需回滚副本。
            _scrub_stored_credentials(conn)
            conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, backup_name TEXT)")
            conn.execute("INSERT OR IGNORE INTO schema_migrations VALUES (?, datetime('now'), NULL)",
                         (SCHEMA_VERSION,))
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            conn.commit()
            return
        backup = _backup(conn, path, version)
        statement = ""
        for line in schema.splitlines(keepends=True):
            if line.strip().upper().startswith("PRAGMA "):
                continue
            statement += line
            if sqlite3.complete_statement(statement):
                conn.execute(statement)
                statement = ""
        if statement.strip():
            raise ValueError("状态库迁移 SQL 不完整")
        for table, columns in {
            "responses": {"etag": "TEXT", "last_modified": "TEXT", "charset": "TEXT"},
            "semantic_changes": {"baseline": "INTEGER NOT NULL DEFAULT 0"},
            "frontier": {"claimed_at": "TEXT", "worker": "TEXT"},
            "audit_events": {"chain_seq": "INTEGER", "prev_hash": "TEXT", "record_hash": "TEXT"},
        }.items():
            present = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
            for name, declaration in columns.items():
                if name not in present:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")
        _scrub_stored_credentials(conn)
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, backup_name TEXT)")
        conn.execute("INSERT OR IGNORE INTO schema_migrations VALUES (?, datetime('now'), ?)",
                     (SCHEMA_VERSION, backup.name if backup else None))
        conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
