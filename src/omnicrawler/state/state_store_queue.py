"""StateStore 的「任务队列」域 —— 从 state_store.py 抽出的 Mixin（P1-3 第一批）。

覆盖 BFS/DFS 队列的周期准备、失败重试、入队、认领与终态标记：
``prepare_cycle`` / ``retry_failed`` / ``enqueue`` / ``claim`` / ``_row_to_request`` /
``mark_done`` / ``mark_failed`` / ``pending_count``，以及 ``_CLAIM_ORDER`` 排序表。

以 Mixin 形式保留 ``self`` 语义（宿主 ``conn`` / ``_lock`` 不变），调用点零改动。
"""
from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from ..core.errors import SessionExpiredError
from ..core.models import CrawlRequest
from ..core.utils import canonicalize_url, json_text, redact_headers, utcnow
from ..security.redaction import (
    redact_deep,
    redact_exception_text,
    redact_url_for_storage,
    url_has_credentials,
)

LOGGER = logging.getLogger(__name__)

#: frontier 行 meta 里指向凭据库的引用键。值只是凭据名，不是凭据本身；
#: 认领时解析后立即从请求 meta 移除，防止子请求继承引用。
_URL_SECRET_REF = "_url_secret_ref"


def _seal_url_credentials(fingerprint: str, url: str, meta: dict[str, Any]) -> dict[str, Any]:
    """带凭据的原始 URL 密封进凭据库，meta 只留引用名。

    ★ 状态库只存脱敏 URL（ISSUE-03）：原始种子 URL 整体持久化会让
    query/token/userinfo 明文随状态库备份/迁移扩散。续跑靠凭据库
    引用恢复原始 URL；凭据库不可用时 fail-closed 拒绝入队并给出
    准确原因，绝不回退明文落盘。
    """
    cleaned = redact_deep({k: v for k, v in meta.items() if k != _URL_SECRET_REF})
    if not url_has_credentials(url):
        return cleaned
    from ..core.credentials import seal_secret

    name = f"frontier-url-{fingerprint}"
    try:
        seal_secret(name, url)
    except Exception as exc:
        raise ValueError(
            "URL 含内嵌凭据或敏感参数，但凭据库不可用，已拒绝明文写入状态库；"
            "请安装 security extra 并配置系统凭据库/主口令，或改用 secret:// 凭据配置"
        ) from exc
    cleaned[_URL_SECRET_REF] = name
    return cleaned


def _restore_url_credentials(stored_url: str, meta: dict[str, Any]) -> str:
    """认领时按引用恢复原始 URL；引用失效则回落脱敏 URL 并告警（不泄漏）。"""
    name = meta.pop(_URL_SECRET_REF, None)
    if not name:
        return stored_url
    from ..core.credentials import get_secret

    try:
        return get_secret(str(name))
    except Exception as exc:  # noqa: BLE001 - 凭据失效不应让认领整体崩溃
        LOGGER.warning(
            "frontier URL 凭据引用 %s 无法解析（%s），按脱敏 URL 继续；"
            "该请求可能因缺凭据失败，请重新入队种子或恢复凭据库",
            name, type(exc).__name__,
        )
        return stored_url


@dataclass
class PaginationTurns:
    """Per run, not per worker. Counts non-seed admissions, never available budget."""
    after: int
    since_next: int = 0


_NEXT_SQL = "(json_extract(meta_json,'$._priority_next')=1 OR json_extract(meta_json,'$._api_pagination_generated')=1)"


class QueueMixin:
    """任务队列域：入队 / 认领 / 终态标记。"""

    # ---- 宿主契约：实例属性（由 StateStore.__init__ 建立）----
    conn: sqlite3.Connection
    _lock: Any

    _CLAIM_ORDER: dict[str, str] = {
        "bfs": "priority DESC, depth ASC, id ASC",
        "dfs": "depth DESC, priority DESC, id DESC",
        "priority": "priority DESC, depth ASC, id ASC",
        "random": "RANDOM()",
    }
    def prepare_cycle(
        self,
        *,
        reset_all: bool = False,
        reset_api_pagination: bool = False,
    ) -> None:
        with self._lock, self.conn:
            self.conn.execute("UPDATE frontier SET status='pending', updated_at=? WHERE status='in_progress'", (utcnow(),))
            if reset_api_pagination:
                # 游标子页属于上一轮响应派生出的临时链。新运行必须从种子返回的
                # 当前游标重新建立，否则 done 子页不会复访，后续变化会永久漏掉。
                # resume=False 时才启用；恢复运行仍沿用尚未完成的原链。
                self.conn.execute(
                    "DELETE FROM frontier "
                    "WHERE json_extract(meta_json, '$._api_pagination_generated') = 1"
                )
            if reset_all:
                # 重定向别名只表示“原请求在本周期已取得该最终 URL”。新周期应由
                # 原始请求重新验证重定向，不应把原请求和旧别名一起拉回 pending。
                self.conn.execute(
                    "DELETE FROM frontier "
                    "WHERE json_extract(meta_json, '$._redirect_alias_of') IS NOT NULL"
                )
                self.conn.execute(
                    "UPDATE frontier SET status='pending', attempts=0, last_error=NULL, updated_at=? WHERE status IN ('done','failed','blocked')",
                    (utcnow(),),
                )

    def retry_failed_selected(self, fingerprints: Sequence[str]) -> int:
        """Reset only explicitly selected failures; login recovery remains generation-bound."""
        if not 1 <= len(fingerprints) <= 1000 or any(
                len(value) != 64 or any(char not in "0123456789abcdef" for char in value)
                for value in fingerprints):
            raise ValueError("选择重试需要 1–1000 个有效请求指纹")
        total = 0
        with self._lock, self.conn:
            for fingerprint in dict.fromkeys(fingerprints):
                cursor = self.conn.execute(
                    "UPDATE frontier SET status='pending', attempts=0, last_error=NULL, updated_at=? "
                    "WHERE fingerprint=? AND status='failed' "
                    "AND COALESCE(json_extract(meta_json, '$._auth_failure.code'), '') != 'session_expired'",
                    (utcnow(), fingerprint),
                )
                total += cursor.rowcount
        return total

    def retry_failed(self, limit: int | None = None) -> int:
        """Move dead-letter frontier entries back to pending without resetting completed work.

        S2.5.38：分批拉取（每批 1000），大规模失败场景内存可控。
        """
        total = 0
        batch = 1000
        while True:
            with self._lock, self.conn:
                remaining = None if limit is None else max(0, limit - total)
                if remaining == 0:
                    break
                want = batch if remaining is None else min(batch, remaining)
                rows = self.conn.execute(
                    "SELECT fingerprint FROM frontier WHERE status='failed' ORDER BY updated_at LIMIT ?",
                    (want,),
                ).fetchall()
                if not rows:
                    break
                self.conn.executemany(
                    "UPDATE frontier SET status='pending', attempts=0, last_error=NULL, updated_at=? WHERE fingerprint=?",
                    [(utcnow(), row["fingerprint"]) for row in rows],
                )
            total += len(rows)
            if len(rows) < want:
                break
        return total

    def enqueue(self, request: CrawlRequest, *, force: bool = False) -> bool:
        now = utcnow()
        stored_meta = _seal_url_credentials(request.fingerprint, request.url, request.meta)
        values = (
            request.fingerprint, redact_url_for_storage(request.url), request.method.upper(),
            json_text(redact_headers(request.headers)),
            request.body, request.kind, int(request.render), request.priority, request.depth,
            redact_url_for_storage(request.parent_url) if request.parent_url else None,
            json_text(stored_meta), now, now,
        )
        with self._lock, self.conn:
            cursor = self.conn.execute(
                """
                INSERT OR IGNORE INTO frontier(
                    fingerprint, url, method, headers_json, body, kind, render, priority,
                    depth, parent_url, meta_json, created_at, updated_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                values,
            )
            inserted = cursor.rowcount > 0
            if force and not inserted:
                # S2.5.42：force 重入队不再重置 attempts（保留重试计数），
                # 仅把状态拉回 pending 并清错误
                self.conn.execute(
                    "UPDATE frontier SET status='pending', last_error=NULL, priority=?, updated_at=? WHERE fingerprint=?",
                    (request.priority, now, request.fingerprint),
                )
            # The same fingerprint may be linked normally before another page
            # explicitly identifies it as Next. Keep one row, never revive done work.
            if not inserted and request.meta.get("_priority_next") is True:
                self.conn.execute(
                    "UPDATE frontier SET meta_json=json_set(meta_json,'$._priority_next',1) "
                    "WHERE fingerprint=? AND status='pending'", (request.fingerprint,),
                )
            return inserted

    def mark_redirect_target_done(self, request: CrawlRequest, final_url: str) -> bool:
        """把已成功处理的安全重定向目标登记为同一请求的已完成别名。

        只处理无请求体的 GET/HEAD。目标请求保留原请求的方法、头、类型和渲染语义；
        URL 仅做既有的语法规范化，不合并 ``www``、其它子域、查询参数或路径。
        这样页面随后发现精确的最终 URL 时，frontier 不会再次抓取并重复交付。

        已在执行中的目标不改状态，避免并发请求仍运行时伪报完成。
        """
        if request.method.upper() not in {"GET", "HEAD"} or request.body:
            return False
        target_url = canonicalize_url(request.url, final_url)
        source_url = canonicalize_url(request.url, request.url)
        if target_url is None or target_url == source_url:
            return False

        alias_meta = {
            key: value
            for key, value in request.meta.items()
            if key != "_fingerprint_override"
        }
        alias_meta["_redirect_alias_of"] = request.fingerprint
        alias = CrawlRequest(
            url=target_url,
            method=request.method,
            headers=dict(request.headers),
            body=request.body,
            kind=request.kind,
            render=request.render,
            priority=request.priority,
            depth=request.depth,
            parent_url=request.parent_url,
            meta=alias_meta,
        )
        now = utcnow()
        alias_meta = _seal_url_credentials(alias.fingerprint, alias.url, alias.meta)
        values = (
            alias.fingerprint, redact_url_for_storage(alias.url), alias.method.upper(),
            json_text(redact_headers(alias.headers)), alias.body, alias.kind,
            int(alias.render), alias.priority, alias.depth,
            redact_url_for_storage(alias.parent_url) if alias.parent_url else None,
            json_text(alias_meta), "done", now, now,
        )
        with self._lock, self.conn:
            cursor = self.conn.execute(
                """
                INSERT INTO frontier(
                    fingerprint, url, method, headers_json, body, kind, render, priority,
                    depth, parent_url, meta_json, status, created_at, updated_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    status='done', last_error=NULL, updated_at=excluded.updated_at
                WHERE frontier.status IN ('pending', 'failed', 'blocked')
                """,
                values,
            )
            return cursor.rowcount > 0

    def claim(self, limit: int, strategy: str = "bfs", *,
              domain_capacity: Callable[[str], int] | None = None,
              domain_scope: Callable[[str], str] | None = None,
              worker: str | None = None, pagination: PaginationTurns | None = None) -> list[CrawlRequest]:
        """原子认领 pending 请求为 in_progress。

        A-P3-10：认领只记录 ``claimed_at`` / ``worker`` 在途元数据，**不再递增
        ``attempts``**——attempts 是真实失败计数，仅在 :meth:`mark_failed` 时 +1；
        进程崩溃后 ``prepare_cycle`` 把在途项回 pending，重试额度不被重放扣减。
        """
        if pagination is not None and (strategy != "priority" or type(pagination.after) is not int
                                       or not 1 <= pagination.after <= 1000):
            raise ValueError("分页轮换需要 priority 策略和 1–1000 的整数间隔")
        order = self._CLAIM_ORDER.get(strategy)
        if order is None:
            order = self._CLAIM_ORDER["bfs"]
        claimed: list[sqlite3.Row] = []
        claimed_at = utcnow()
        with self._lock, self.conn:
            recent: dict[str, int] = getattr(self, "_claim_domain_recent", {})
            claimed_by_domain: dict[str, int] = {}
            if domain_capacity is not None and domain_scope is not None:
                self.conn.create_function("claim_scope", 1, domain_scope)
                self.conn.create_function("claim_recent", 1, lambda url: recent.get(domain_scope(url), 0))
                self.conn.create_function("claim_available", 1, lambda url: max(0, domain_capacity(url) - claimed_by_domain.get(domain_scope(url), 0)))
            # S2.5.3：候选先 SELECT 排序，再用条件 UPDATE（WHERE status='pending'）原子认领；
            # 被并发进程抢走的行 UPDATE 影响 0 行，跳过重取，杜绝 SELECT→UPDATE 双重认领。
            next_unavailable = False
            while len(claimed) < limit:
                wanted = limit - len(claimed)
                due = pagination is not None and pagination.since_next >= pagination.after and not next_unavailable
                if due:
                    wanted = 1
                elif pagination is not None and not next_unavailable:
                    wanted = min(wanted, pagination.after - pagination.since_next)
                predicate = "status='pending'" + (f" AND {_NEXT_SQL}" if due else "")
                pick_order = "id ASC" if due else order
                if domain_capacity is not None and domain_scope is not None:
                    query = (f"WITH eligible AS (SELECT *,ROW_NUMBER() OVER(PARTITION BY claim_scope(url) ORDER BY {pick_order}) AS domain_rank "
                             f"FROM frontier WHERE {predicate}) SELECT * FROM eligible WHERE domain_rank<=claim_available(url) "
                             f"ORDER BY domain_rank,claim_recent(url),{pick_order} LIMIT ?")
                else:
                    query = f"SELECT * FROM frontier WHERE {predicate} ORDER BY {pick_order} LIMIT ?"
                rows = self.conn.execute(query, (wanted,)).fetchall()
                if not rows and due:
                    # Capacities can only decrease within this atomic claim. Do
                    # not reserve/idle a slot for an undiscovered or blocked Next.
                    next_unavailable = True
                    continue
                if not rows:
                    break
                for row in rows:
                    cursor = self.conn.execute(
                        "UPDATE frontier SET status='in_progress', claimed_at=?, worker=?, updated_at=? "
                        "WHERE fingerprint=? AND status='pending'",
                        (claimed_at, worker, claimed_at, row["fingerprint"]),
                    )
                    if cursor.rowcount == 1:
                        if domain_scope is not None:
                            scope = domain_scope(row["url"])
                            claimed_by_domain[scope] = claimed_by_domain.get(scope, 0) + 1
                            recent[scope] = max(recent.values(), default=0) + 1
                            if len(recent) > 1000:
                                oldest = min(recent, key=lambda key: recent[key])
                                del recent[oldest]
                            self._claim_domain_recent = recent
                        if pagination is not None:
                            meta = json.loads(row["meta_json"])
                            if meta.get("_priority_next") or meta.get("_api_pagination_generated"):
                                pagination.since_next = 0
                            elif row["depth"] > 0:
                                pagination.since_next = min(pagination.after, pagination.since_next + 1)
                        claimed.append(row)
                        if len(claimed) >= limit:
                            break
        return [self._claimed_request(row) for row in claimed]

    @classmethod
    def _claimed_request(cls, row: sqlite3.Row) -> CrawlRequest:
        """认领出去的请求：**身份取自 frontier 行**，不重算。

        入队落盘的头是脱敏过的（`redact_headers` 会删掉 authorization / cookie /
        ``*-api-key`` 并改写值里的 userinfo 与敏感 query），用它们重算指纹必然与
        行里的 fingerprint 分叉。分叉的后果全部静默：`mark_done` 影响 0 行 ⇒ 行永远
        停在 in_progress ⇒ `prepare_cycle` 每轮把它拉回 pending（每次 resume 重抓
        整站，而运行仍报 succeeded）；`mark_failed` 查不到行 ⇒ 重试预算恒不扣减。

        因此认领时把行身份钉在请求对象上（`CrawlRequest._fingerprint_pin`，
        **不在 meta 里** —— meta 会被发现出的子请求整体继承，钉在 meta 上会让子请求
        全部塌成父请求的指纹）。指纹算法本身不变：既有库里的 fingerprint 全部仍然有效，
        无需任何数据迁移。
        """
        return cls._row_to_request(row).pin_fingerprint(str(row["fingerprint"]))

    @staticmethod
    def _row_to_request(row: sqlite3.Row) -> CrawlRequest:
        meta = json.loads(row["meta_json"])
        return CrawlRequest(
            url=_restore_url_credentials(row["url"], meta),
            method=row["method"], headers=json.loads(row["headers_json"]),
            body=row["body"], kind=row["kind"], render=bool(row["render"]),
            priority=float(row["priority"]), depth=int(row["depth"]),
            parent_url=row["parent_url"], meta=meta,
        )

    def mark_done(self, fingerprint: str, *, status: str = "done", error: str | None = None) -> int:
        """把一个 frontier 行置为终态；返回**实际影响行数**（0 = 没有这一行）。

        返回值是给调用方与守卫用的判据：0 意味着「终态没落库」，此前它完全静默。
        """
        with self._lock, self.conn:
            cursor = self.conn.execute(
                "UPDATE frontier SET status=?, last_error=?, updated_at=? WHERE fingerprint=?",
                (status, redact_exception_text(error) if error else error, utcnow(), fingerprint),
            )
            affected = cursor.rowcount
        if affected != 1:
            # 行不存在（或指纹对不上）时终态会静默丢失：请求会停在 in_progress，
            # 下一轮 prepare_cycle 把它拉回 pending —— 表现为「每次 resume 重抓整站」。
            LOGGER.warning(
                "终态未落库：frontier 没有指纹为 %s 的行（status=%s）", fingerprint, status
            )
        return affected

    def mark_failed(self, request: CrawlRequest, exc: Exception, max_attempts: int, retryable: bool = True) -> int:
        """记录一次真实失败并递增 ``attempts``（A-P3-10：仅失败时扣重试额度）。

        重试预算保持历史口径：``max_attempts`` = 最多尝试次数，允许 ``max_attempts - 1``
        次重试。认领不扣额度，崩溃重放（``prepare_cycle``）不经过本方法，因此不消耗
        重试额度。超过预算置终态 ``failed``，否则回 ``pending`` 等待下一轮认领。

        返回**实际影响行数**（0 = frontier 里没有这个指纹的行）。
        此前这一路完全静默：查不到行 ⇒ ``retry`` 恒 False ⇒ per-URL 重试预算悄悄失效，
        失败记录也无处可查。
        """
        with self._lock, self.conn:
            row = self.conn.execute("SELECT attempts, meta_json FROM frontier WHERE fingerprint=?", (request.fingerprint,)).fetchone()
            previous = int(row["attempts"]) if row else 0
            retry = bool(row and previous < max_attempts - 1 and retryable)
            meta = json.loads(row["meta_json"]) if row else {}
            meta.pop("_auth_failure", None)
            if isinstance(exc, SessionExpiredError):
                retry = False
                meta["_auth_failure"] = {"code": exc.code, "scope": exc.scope}
            cursor = self.conn.execute(
                "UPDATE frontier SET status=?, attempts=attempts+1, last_error=?, meta_json=?, updated_at=? WHERE fingerprint=?",
                ("pending" if retry else "failed", redact_exception_text(str(exc))[:4000], json_text(redact_deep(meta)), utcnow(), request.fingerprint),
            )
            affected = cursor.rowcount
        if affected != 1:
            LOGGER.warning(
                "失败未落库：frontier 没有指纹为 %s 的行（%s）",
                request.fingerprint, redact_exception_text(str(exc)),
            )
        return affected

    def authentication_failures(self, scope: str) -> list[str]:
        with self._lock:
            return [str(row["fingerprint"]) for row in self.conn.execute(
                "SELECT fingerprint FROM frontier WHERE status='failed' "
                "AND json_extract(meta_json, '$._auth_failure.code')='session_expired' "
                "AND json_extract(meta_json, '$._auth_failure.scope')=? ORDER BY id", (scope,),
            )]

    def retry_authentication(self, fingerprints: Sequence[str], *, scope: str, generation: str) -> int:
        """Requeue exact authentication failures at most once per login generation."""
        for digest in (scope, generation, *fingerprints):
            if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
                raise ValueError("认证重试须提供明确的指纹、会话及登录代次摘要")
        total = 0
        with self._lock, self.conn:
            for fingerprint in dict.fromkeys(fingerprints):
                cursor = self.conn.execute(
                    "UPDATE frontier SET status='pending', attempts=0, last_error=NULL, updated_at=?, "
                    "meta_json=json_set(meta_json, '$._auth_retry_generation', ?) "
                    "WHERE fingerprint=? AND status='failed' "
                    "AND json_extract(meta_json, '$._auth_failure.code')='session_expired' "
                    "AND json_extract(meta_json, '$._auth_failure.scope')=? "
                    "AND COALESCE(json_extract(meta_json, '$._auth_retry_generation'), '') != ?",
                    (utcnow(), generation, fingerprint, scope, generation),
                )
                total += cursor.rowcount
        return total

    def pending_count(self) -> int:
        """S2.5.37：轻量单表 COUNT（走 idx_frontier_status 索引），
        替代 stats() 的五表全量聚合——高频循环内不再全表扫描。"""
        with self._lock:
            row = self.conn.execute(
                "SELECT COUNT(*) AS n FROM frontier WHERE status='pending'"
            ).fetchone()
            return int(row["n"])
