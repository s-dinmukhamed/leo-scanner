"""Durable duplicate-operation guard, independent of vulnerability verdicts.

Callers must perform scope and role authorization before claiming an action.
Only hashes of request/context material are persisted. Completion here means an
operation finished, never that its tested surface was CLEAN. Failed or abandoned
operations have uncertain effects and require a deliberate reason to retry.
"""

from __future__ import annotations
import logging

import json
import math
import re
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .memory import EngagementMemory


DEFAULT_LEASE_SECONDS = 120
DEFAULT_RETENTION_DAYS = 14
_LABEL = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_SUMMARY_LABELS = frozenset({
    "status", "state", "outcome", "coverage_status", "error_type", "reason",
    "job_id", "probe_id", "attempt_id", "execution_id",
})
_SUMMARY_NUMBERS = frozenset({
    "ok", "failed", "cancelled", "canceled", "skipped", "http_status", "status_code",
    "findings", "findings_count", "count", "requests", "requests_sent", "probes",
    "probes_count", "endpoints", "endpoints_count", "errors", "elapsed_seconds",
    "duration_seconds", "duration_ms", "response_bytes",
})


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _timestamp(value: str | None) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None
        return parsed.astimezone(timezone.utc) if parsed and parsed.tzinfo else None
    except (ValueError, TypeError):
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return None


def _safe_endpoint(endpoint: str) -> str:
    """Strip URL credentials, fragments and query values, including relative URLs."""
    parsed = urlsplit((endpoint or "").strip())
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    if parsed.port:
        host = f"{host}:{parsed.port}"
    query = "&".join(
        f"{key}=<redacted>"
        for key in sorted({key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)})
    )
    return urlunsplit((parsed.scheme.lower(), host.lower(), parsed.path or "/", query, ""))[:2000]


def _safe_summary(summary: dict) -> dict:
    """Keep a small set of operational counters/labels, never payloads or results.

    Callers supply already-safe summaries. This allowlist additionally prevents
    passing a full tool response from accidentally persisting bodies or secrets.
    PARTIAL/BLOCKED labels are preserved verbatim, with no verdict inference.
    """
    if not isinstance(summary, dict):
        raise TypeError("execution summary must be a dict of safe operational metadata")
    safe = {}
    for key, value in sorted(summary.items(), key=lambda item: str(item[0])):
        if key in _SUMMARY_NUMBERS and isinstance(value, (bool, int, float)):
            if isinstance(value, float) and not math.isfinite(value):
                continue
            # Keep storage bounded even if a caller supplies an enormous integer.
            if isinstance(value, int) and value.bit_length() > 64:
                continue
            safe[key] = value
        elif key in _SUMMARY_LABELS and isinstance(value, str) and _LABEL.fullmatch(value):
            safe[key] = value
        if len(_json(safe).encode("utf-8")) > 2048:
            safe.pop(key, None)
            break
    return safe


class ExecutionLedger:
    """Atomic execution claims in an existing :class:`EngagementMemory` database.

    Completed-action suppression lasts ``retention_days``; history is never
    deleted. Failed/interrupted attempts do not age into automatic retries.
    ``retest_reason`` is an operator's non-secret audit explanation and cannot
    bypass a still-active claim, even in another process.
    """

    def __init__(
        self,
        memory: EngagementMemory,
        *,
        lease_seconds: float = DEFAULT_LEASE_SECONDS,
        retention_days: float = DEFAULT_RETENTION_DAYS,
    ) -> None:
        if not math.isfinite(lease_seconds) or lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive and finite")
        if not math.isfinite(retention_days) or retention_days <= 0:
            raise ValueError("retention_days must be positive and finite")
        self.memory = memory
        self.lease_seconds = lease_seconds
        self.retention_days = retention_days
        with closing(self.memory._connect()) as conn, conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS execution_attempts (
                    id TEXT PRIMARY KEY,
                    eng_id TEXT NOT NULL REFERENCES engagements(id),
                    job_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    method TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    roles_json TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    context_hash TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('running','completed','failed','interrupted')),
                    summary_json TEXT NOT NULL DEFAULT '{}',
                    retest_reason TEXT NOT NULL DEFAULT '',
                    started_at TEXT NOT NULL,
                    lease_expires_at TEXT NOT NULL,
                    completed_at TEXT,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_execution_fingerprint
                    ON execution_attempts(eng_id, fingerprint, started_at DESC);
                CREATE UNIQUE INDEX IF NOT EXISTS idx_execution_running
                    ON execution_attempts(eng_id, fingerprint) WHERE state='running';
                CREATE TABLE IF NOT EXISTS execution_retests (
                    id INTEGER PRIMARY KEY,
                    eng_id TEXT NOT NULL REFERENCES engagements(id),
                    job_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    execution_id TEXT NOT NULL REFERENCES execution_attempts(id),
                    reason TEXT NOT NULL,
                    allowed INTEGER NOT NULL,
                    recorded_at TEXT NOT NULL
                );
            """)

    @staticmethod
    def _prior(row: sqlite3.Row | None) -> dict | None:
        if row is None:
            return None
        return {
            "execution_id": row["id"],
            "job_id": row["job_id"],
            "tool": row["tool"],
            "method": row["method"],
            "endpoint": row["endpoint"],
            "roles": json.loads(row["roles_json"]),
            "state": row["state"],
            "summary": json.loads(row["summary_json"]),
            "started_at": row["started_at"],
            "lease_expires_at": row["lease_expires_at"],
            "completed_at": row["completed_at"],
            "retest_reason": row["retest_reason"],
        }

    def claim(
        self,
        job_id: str,
        tool: str,
        endpoint: str,
        method: str = "",
        roles: Iterable[str] = (),
        request: dict | None = None,
        context: dict | None = None,
        retest_reason: str = "",
    ) -> dict:
        """Atomically decide and reserve an action; scope checks belong to callers."""
        eng_id = self.memory.engagement_for_job(job_id)
        if not eng_id:
            raise ValueError("job must be linked to an engagement before claiming an execution")
        identity = self.memory.build_probe_identity(
            vuln_class=tool, endpoint=endpoint, method=method, roles=roles,
            request=request, context=context,
        )
        explanation = (retest_reason or "").strip()[:1000]
        with closing(self.memory._connect()) as conn, conn:
            # The read, decision, interruption and insert are one write transaction.
            # SQLite serializes this boundary across threads AND separate processes.
            conn.execute("BEGIN IMMEDIATE")
            now = _utcnow()
            now_text = now.isoformat()
            row = conn.execute(
                """SELECT * FROM execution_attempts WHERE eng_id=? AND fingerprint=?
                   ORDER BY (state='running') DESC, rowid DESC LIMIT 1""",
                (eng_id, identity["fingerprint"]),
            ).fetchone()
            allowed, reason = True, "new_action"
            if row is not None and row["state"] == "running":
                expires = _timestamp(row["lease_expires_at"])
                if expires is not None and now < expires:
                    allowed, reason = False, "in_progress"
                else:
                    conn.execute(
                        "UPDATE execution_attempts SET state='interrupted', updated_at=? WHERE id=?",
                        (now_text, row["id"]),
                    )
                    row = conn.execute("SELECT * FROM execution_attempts WHERE id=?", (row["id"],)).fetchone()
            if row is not None and reason != "in_progress":
                if explanation:
                    allowed, reason = True, "deliberate_retest"
                elif row["state"] == "failed":
                    allowed, reason = False, "prior_failed"
                elif row["state"] == "interrupted":
                    allowed, reason = False, "interrupted"
                else:
                    completed = _timestamp(row["completed_at"])
                    expired = completed is not None and now - completed > timedelta(days=self.retention_days)
                    allowed, reason = (True, "stale") if expired else (False, "already_executed")
            prior = self._prior(row)
            execution_id = f"execution-{uuid.uuid4().hex}" if allowed else str(row["id"])
            if allowed:
                conn.execute(
                    """INSERT INTO execution_attempts(
                        id,eng_id,job_id,fingerprint,tool,method,endpoint,roles_json,
                        request_hash,context_hash,state,retest_reason,started_at,lease_expires_at,updated_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        execution_id, eng_id, job_id, identity["fingerprint"], tool,
                        (method or "").upper(), _safe_endpoint(endpoint), identity["roles_json"],
                        identity["request_hash"], identity["context_hash"], "running", explanation,
                        now_text, (now + timedelta(seconds=self.lease_seconds)).isoformat(), now_text,
                    ),
                )
            if explanation:
                conn.execute(
                    """INSERT INTO execution_retests(
                        eng_id,job_id,fingerprint,execution_id,reason,allowed,recorded_at
                    ) VALUES (?,?,?,?,?,?,?)""",
                    (eng_id, job_id, identity["fingerprint"], execution_id, explanation, int(allowed), now_text),
                )
            return {
                "allowed": allowed, "reason": reason, "execution_id": execution_id,
                "engagement_id": eng_id, "fingerprint": identity["fingerprint"], "prior": prior,
            }

    def complete(self, execution_id: str, summary: dict, failed: bool = False) -> bool:
        """Finish a running claim once; return False for unknown/non-running ids.

        Cancellation is uncertain like failure. A late completion cannot overwrite
        a claim already marked interrupted or another deliberate retry's record.
        """
        safe = _safe_summary(summary)
        cancelled = safe.get("cancelled") is True or safe.get("canceled") is True
        cancelled = cancelled or str(safe.get("status", "")).lower() in {"cancelled", "canceled"}
        state = "failed" if failed or cancelled else "completed"
        now = _utcnow().isoformat()
        with closing(self.memory._connect()) as conn, conn:
            cursor = conn.execute(
                """UPDATE execution_attempts SET state=?,summary_json=?,completed_at=?,updated_at=?
                   WHERE id=? AND state='running'""",
                (state, _json(safe), now, now, execution_id),
            )
            return cursor.rowcount == 1
