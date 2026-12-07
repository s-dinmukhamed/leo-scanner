"""Cross-job attack memory backed by the existing engagements SQLite database.

``job.json`` and ``probe_log.jsonl`` deliberately describe one scan job.  Long
engagements need a second index: several jobs may target the same authorized
asset over several days, and an exact probe that already landed or was clean
should not be fired again blindly.

This module is intentionally stdlib-only and opens a short-lived SQLite
connection per operation.  It is safe for the MCP server, CLI workers, and the
web worker to use the same WAL database concurrently.  Raw request bodies,
cookies, authorization headers, and query values are never persisted; only a
SHA-256 request fingerprint is stored.
"""

from __future__ import annotations
import logging

import hashlib
import json
import re
import sqlite3
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


_TERMINAL_RESULTS = frozenset({"clean", "high", "crit"})
_INCONCLUSIVE_RESULTS = frozenset({"blocked", "partial"})
_SENSITIVE_KEY = re.compile(
    r"(?i)(authorization|cookie|token|secret|password|passwd|api[-_]?key|session|credential)"
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _utcnow_str() -> str:
    return _utcnow().isoformat()


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _sha(value: Any) -> str:
    raw = value if isinstance(value, str) else _json(value)
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()


def scope_key_from_tokens(tokens: Iterable[str]) -> str:
    """Return a non-secret fingerprint for the configured authorization context."""
    material = sorted({str(t).strip() for t in tokens if str(t).strip()})
    return _sha(material or ["owner-local"])[:20]


def canonical_target(target: str) -> str:
    """Normalize a target to a stable host[:port] engagement key."""
    raw = (target or "").strip()
    parsed = urlsplit(raw if "://" in raw else f"//{raw}")
    host = (parsed.hostname or raw).strip().lower().rstrip(".")
    if not host:
        return raw.lower()
    port = parsed.port
    if port and port not in (80, 443):
        return f"{host}:{port}"
    return host


def _canonical_request_url(endpoint: str) -> str:
    """Canonical URL used only inside hashes; keeps query values but not fragments."""
    raw = (endpoint or "").strip()
    if "://" not in raw:
        return re.sub(r"\s+", " ", raw)
    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host if not port or default_port else f"{host}:{port}"
    path = re.sub(r"/{2,}", "/", parsed.path or "/")
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)), doseq=True)
    return urlunsplit((scheme, netloc, path, query, ""))


def safe_endpoint(endpoint: str) -> str:
    """Human-readable endpoint with query values removed from persistent storage."""
    raw = (endpoint or "").strip()
    if "://" not in raw:
        return re.sub(r"\s+", " ", raw)[:2000]
    parsed = urlsplit(raw)
    query_keys = sorted({key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)})
    query = "&".join(f"{key}=<redacted>" for key in query_keys)
    return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", query, ""))[:2000]


def _redact(value: Any, key: str = "") -> Any:
    """Remove secret-shaped values before metadata is serialized."""
    if key and _SENSITIVE_KEY.search(key):
        return "***redacted***"
    if isinstance(value, dict):
        return {str(k): _redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_redact(v) for v in value]
    if isinstance(value, str) and len(value) > 2000:
        return value[:2000] + "…"
    return value


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return None


class EngagementMemory:
    """SQLite repository for cross-job probe history and resume decisions."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            # Another worker can be changing journal mode during first startup.
            pass
        return conn

    @staticmethod
    def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
        return {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})")}

    @staticmethod
    def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
        return row is not None

    def _ensure_schema(self) -> None:
        with self._connect() as conn:
            # Compatible with the engagement kernel schema already used by Leo.
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS engagements (
                    id         TEXT PRIMARY KEY,
                    target     TEXT NOT NULL,
                    status     TEXT NOT NULL DEFAULT 'CREATED',
                    job_id     TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_eng_job ON engagements(job_id);

                CREATE TABLE IF NOT EXISTS job_engagements (
                    job_id     TEXT PRIMARY KEY,
                    eng_id     TEXT NOT NULL,
                    target_key TEXT NOT NULL,
                    scope_key  TEXT NOT NULL,
                    linked_at  TEXT NOT NULL,
                    FOREIGN KEY (eng_id) REFERENCES engagements(id)
                );
                CREATE INDEX IF NOT EXISTS idx_job_engagement ON job_engagements(eng_id);

                CREATE TABLE IF NOT EXISTS probe_attempts (
                    id                 TEXT PRIMARY KEY,
                    eng_id             TEXT NOT NULL,
                    job_id             TEXT NOT NULL,
                    fingerprint        TEXT NOT NULL,
                    tool               TEXT NOT NULL,
                    vuln_class         TEXT NOT NULL,
                    method             TEXT NOT NULL DEFAULT '',
                    endpoint           TEXT NOT NULL,
                    endpoint_key       TEXT NOT NULL,
                    roles_json         TEXT NOT NULL DEFAULT '[]',
                    request_hash       TEXT NOT NULL,
                    context_hash       TEXT NOT NULL,
                    result             TEXT NOT NULL,
                    note               TEXT NOT NULL DEFAULT '',
                    metadata_json      TEXT NOT NULL DEFAULT '{}',
                    recorded_at        TEXT NOT NULL,
                    invalidated_at     TEXT,
                    invalidated_reason TEXT,
                    FOREIGN KEY (eng_id) REFERENCES engagements(id)
                );
                CREATE INDEX IF NOT EXISTS idx_probe_eng_time
                    ON probe_attempts(eng_id, recorded_at DESC);
                CREATE INDEX IF NOT EXISTS idx_probe_eng_fingerprint
                    ON probe_attempts(eng_id, fingerprint, recorded_at DESC);
                CREATE INDEX IF NOT EXISTS idx_probe_job ON probe_attempts(job_id);
                """
            )
            # Additive migration for databases created by the earlier kernel.
            columns = self._columns(conn, "engagements")
            if "target_key" not in columns:
                conn.execute("ALTER TABLE engagements ADD COLUMN target_key TEXT NOT NULL DEFAULT ''")
            if "scope_key" not in columns:
                conn.execute("ALTER TABLE engagements ADD COLUMN scope_key TEXT NOT NULL DEFAULT ''")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_eng_target_scope "
                "ON engagements(target_key, scope_key, updated_at DESC)"
            )

    def _event(self, conn: sqlite3.Connection, eng_id: str, event_type: str, payload: dict) -> None:
        if not self._table_exists(conn, "events"):
            return
        conn.execute(
            "INSERT INTO events(eng_id,type,payload,ts) VALUES (?,?,?,?)",
            (eng_id, event_type, _json(_redact(payload)), _utcnow_str()),
        )

    def link_job(
        self,
        target: str,
        job_id: str,
        *,
        scope_key: str,
        new_engagement: bool = False,
    ) -> str:
        """Attach ``job_id`` to the active engagement for target+scope."""
        target_key = canonical_target(target)
        now = _utcnow_str()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT eng_id FROM job_engagements WHERE job_id=?", (job_id,)
            ).fetchone()
            if row:
                return str(row["eng_id"])

            # Adopt an exact legacy job mapping when present.
            row = conn.execute(
                "SELECT id FROM engagements WHERE job_id=? ORDER BY updated_at DESC LIMIT 1",
                (job_id,),
            ).fetchone()
            eng_id = str(row["id"]) if row else ""

            if not eng_id and not new_engagement:
                row = conn.execute(
                    """
                    SELECT id FROM engagements
                    WHERE target_key=? AND scope_key=?
                      AND status IN ('CREATED','ACTIVE','RUNNING','PAUSED')
                    ORDER BY updated_at DESC LIMIT 1
                    """,
                    (target_key, scope_key),
                ).fetchone()
                eng_id = str(row["id"]) if row else ""

            if not eng_id:
                eng_id = f"eng-{uuid.uuid4().hex[:20]}"
                conn.execute(
                    """
                    INSERT INTO engagements(
                        id,target,status,job_id,created_at,updated_at,target_key,scope_key
                    ) VALUES (?,?,?,?,?,?,?,?)
                    """,
                    (eng_id, target, "ACTIVE", job_id, now, now, target_key, scope_key),
                )
                self._event(conn, eng_id, "engagement.created", {"target": target_key})
            else:
                conn.execute(
                    """
                    UPDATE engagements
                    SET updated_at=?, status=CASE WHEN status='CREATED' THEN 'ACTIVE' ELSE status END,
                        target_key=CASE WHEN target_key='' THEN ? ELSE target_key END,
                        scope_key=CASE WHEN scope_key='' THEN ? ELSE scope_key END
                    WHERE id=?
                    """,
                    (now, target_key, scope_key, eng_id),
                )

            conn.execute(
                """
                INSERT OR REPLACE INTO job_engagements(job_id,eng_id,target_key,scope_key,linked_at)
                VALUES (?,?,?,?,?)
                """,
                (job_id, eng_id, target_key, scope_key, now),
            )
            self._event(conn, eng_id, "job.linked", {"job_id": job_id, "target": target_key})
            return eng_id

    def engagement_for_job(self, job_id: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT eng_id FROM job_engagements WHERE job_id=?", (job_id,)
            ).fetchone()
            if row:
                return str(row["eng_id"])
            row = conn.execute(
                "SELECT id FROM engagements WHERE job_id=? ORDER BY updated_at DESC LIMIT 1",
                (job_id,),
            ).fetchone()
            return str(row["id"]) if row else None

    @staticmethod
    def build_probe_identity(
        *,
        vuln_class: str,
        endpoint: str,
        roles: Iterable[str] = (),
        method: str = "",
        request: dict | None = None,
        context: dict | None = None,
    ) -> dict[str, str]:
        role_names = sorted({str(role).strip() or "anonymous" for role in roles})
        canonical_url = _canonical_request_url(endpoint)
        request_material = {
            "method": (method or "").upper(),
            "url": canonical_url,
            "request": request or {},
        }
        request_hash = _sha(request_material)
        context_hash = _sha(context or {})
        fingerprint = _sha({
            "vuln_class": (vuln_class or "manual_probe").strip().lower(),
            "method": (method or "").upper(),
            "endpoint": canonical_url,
            "roles": role_names,
            "request_hash": request_hash,
            "context_hash": context_hash,
        })
        return {
            "fingerprint": fingerprint,
            "request_hash": request_hash,
            "context_hash": context_hash,
            "endpoint_key": _sha(canonical_url),
            "roles_json": _json(role_names),
        }

    def record_probe(
        self,
        *,
        job_id: str,
        tool: str,
        vuln_class: str,
        endpoint: str,
        roles: Iterable[str],
        result: str,
        note: str = "",
        method: str = "",
        request: dict | None = None,
        context: dict | None = None,
        metadata: dict | None = None,
    ) -> dict | None:
        eng_id = self.engagement_for_job(job_id)
        if not eng_id:
            return None
        normalized_result = str(result).strip().lower()
        allowed_results = _TERMINAL_RESULTS | _INCONCLUSIVE_RESULTS
        if normalized_result not in allowed_results:
            raise ValueError(
                f"Unsupported probe result {result!r}; expected one of {sorted(allowed_results)}"
            )
        identity = self.build_probe_identity(
            vuln_class=vuln_class,
            endpoint=endpoint,
            roles=roles,
            method=method,
            request=request,
            context=context,
        )
        attempt_id = f"probe-{uuid.uuid4().hex}"
        now = _utcnow_str()
        safe_meta = _redact(metadata or {})
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO probe_attempts(
                    id,eng_id,job_id,fingerprint,tool,vuln_class,method,endpoint,
                    endpoint_key,roles_json,request_hash,context_hash,result,note,
                    metadata_json,recorded_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    attempt_id, eng_id, job_id, identity["fingerprint"], tool,
                    (vuln_class or "manual_probe").strip().lower(), (method or "").upper(),
                    safe_endpoint(endpoint), identity["endpoint_key"], identity["roles_json"],
                    identity["request_hash"], identity["context_hash"], normalized_result,
                    (note or "")[:2000], _json(safe_meta), now,
                ),
            )
            conn.execute("UPDATE engagements SET updated_at=? WHERE id=?", (now, eng_id))
            self._event(conn, eng_id, "probe.recorded", {
                "job_id": job_id,
                "fingerprint": identity["fingerprint"],
                "tool": tool,
                "vuln_class": vuln_class,
                "result": normalized_result,
            })
        return {
            "engagement_id": eng_id,
            "attempt_id": attempt_id,
            "fingerprint": identity["fingerprint"],
            "result": normalized_result,
            "recorded_at": now,
        }

    @staticmethod
    def _row_to_attempt(row: sqlite3.Row) -> dict:
        try:
            roles = json.loads(row["roles_json"] or "[]")
        except (TypeError, json.JSONDecodeError):
            roles = []
        try:
            metadata = json.loads(row["metadata_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            metadata = {}
        return {
            "attempt_id": row["id"],
            "job_id": row["job_id"],
            "fingerprint": row["fingerprint"],
            "tool": row["tool"],
            "vuln_class": row["vuln_class"],
            "method": row["method"],
            "endpoint": row["endpoint"],
            "roles": roles,
            "result": row["result"],
            "note": row["note"],
            "metadata": metadata,
            "recorded_at": row["recorded_at"],
            "invalidated_at": row["invalidated_at"],
            "invalidated_reason": row["invalidated_reason"],
        }

    def should_retest(
        self,
        *,
        job_id: str,
        vuln_class: str,
        endpoint: str,
        roles: Iterable[str] = (),
        method: str = "",
        request: dict | None = None,
        context: dict | None = None,
        max_age_days: int = 14,
    ) -> dict:
        eng_id = self.engagement_for_job(job_id)
        identity = self.build_probe_identity(
            vuln_class=vuln_class,
            endpoint=endpoint,
            roles=roles,
            method=method,
            request=request,
            context=context,
        )
        base = {"engagement_id": eng_id, "fingerprint": identity["fingerprint"]}
        if not eng_id:
            return {**base, "should_retest": True, "reason": "no_engagement_memory", "prior": None}
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM probe_attempts
                WHERE eng_id=? AND fingerprint=? AND invalidated_at IS NULL
                ORDER BY recorded_at DESC LIMIT 1
                """,
                (eng_id, identity["fingerprint"]),
            ).fetchone()
        if not row:
            return {**base, "should_retest": True, "reason": "not_seen", "prior": None}

        prior = self._row_to_attempt(row)
        recorded = _parse_ts(prior["recorded_at"])
        age_days = None
        if recorded:
            age_days = max(0.0, (_utcnow() - recorded.astimezone(timezone.utc)).total_seconds() / 86400)
        prior["age_days"] = round(age_days, 2) if age_days is not None else None
        if max_age_days > 0 and age_days is not None and age_days > max_age_days:
            return {**base, "should_retest": True, "reason": "stale", "prior": prior}
        if prior["result"] in _TERMINAL_RESULTS:
            reason = "known_hit" if prior["result"] in {"high", "crit"} else "already_tested_clean"
            return {**base, "should_retest": False, "reason": reason, "prior": prior}
        if prior["result"] in _INCONCLUSIVE_RESULTS:
            return {**base, "should_retest": True, "reason": "prior_inconclusive", "prior": prior}
        return {**base, "should_retest": True, "reason": "unknown_prior_result", "prior": prior}

    def invalidate(self, *, job_id: str, fingerprint: str, reason: str) -> dict:
        eng_id = self.engagement_for_job(job_id)
        if not eng_id:
            return {"ok": False, "reason": "no_engagement_memory", "invalidated": 0}
        now = _utcnow_str()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE probe_attempts SET invalidated_at=?, invalidated_reason=?
                WHERE eng_id=? AND fingerprint=? AND invalidated_at IS NULL
                """,
                (now, (reason or "manual invalidation")[:1000], eng_id, fingerprint),
            )
            self._event(conn, eng_id, "probe.invalidated", {
                "fingerprint": fingerprint,
                "reason": reason,
                "count": cur.rowcount,
            })
            return {
                "ok": True,
                "engagement_id": eng_id,
                "fingerprint": fingerprint,
                "invalidated": cur.rowcount,
            }

    def summary(self, *, job_id: str, limit: int = 25, max_age_days: int = 14) -> dict | None:
        eng_id = self.engagement_for_job(job_id)
        if not eng_id:
            return None
        with self._connect() as conn:
            engagement = conn.execute("SELECT * FROM engagements WHERE id=?", (eng_id,)).fetchone()
            jobs = [
                str(row["job_id"])
                for row in conn.execute(
                    "SELECT job_id FROM job_engagements WHERE eng_id=? ORDER BY linked_at", (eng_id,)
                )
            ]
            rows = conn.execute(
                """
                SELECT * FROM probe_attempts
                WHERE eng_id=? AND invalidated_at IS NULL
                ORDER BY recorded_at DESC
                """,
                (eng_id,),
            ).fetchall()
            legacy_observations = 0
            legacy_claims = 0
            if self._table_exists(conn, "observations"):
                legacy_observations = int(conn.execute(
                    "SELECT COUNT(*) FROM observations WHERE eng_id=?", (eng_id,)
                ).fetchone()[0])
            if self._table_exists(conn, "claims"):
                legacy_claims = int(conn.execute(
                    "SELECT COUNT(*) FROM claims WHERE eng_id=?", (eng_id,)
                ).fetchone()[0])

        attempts = [self._row_to_attempt(row) for row in rows]
        latest: dict[str, dict] = {}
        for attempt in attempts:
            latest.setdefault(attempt["fingerprint"], attempt)

        status_counts = Counter()
        coverage: dict[str, Counter] = defaultdict(Counter)
        stale: list[dict] = []
        needs_attention: list[dict] = []
        known_hits: list[dict] = []
        now = _utcnow()
        for attempt in latest.values():
            result = str(attempt["result"])
            status_counts[result] += 1
            coverage[str(attempt["vuln_class"])][result] += 1
            recorded = _parse_ts(attempt["recorded_at"])
            age_days = None
            if recorded:
                age_days = max(0.0, (now - recorded.astimezone(timezone.utc)).total_seconds() / 86400)
            attempt["age_days"] = round(age_days, 2) if age_days is not None else None
            is_stale = bool(max_age_days > 0 and age_days is not None and age_days > max_age_days)
            if is_stale and result in _TERMINAL_RESULTS:
                stale.append(attempt)
            elif result in _INCONCLUSIVE_RESULTS:
                needs_attention.append(attempt)
            if result in {"high", "crit"}:
                known_hits.append(attempt)

        stale.sort(key=lambda item: item["recorded_at"])
        needs_attention.sort(key=lambda item: item["recorded_at"], reverse=True)
        known_hits.sort(key=lambda item: item["recorded_at"], reverse=True)
        recent = attempts[: max(0, min(limit, 200))]
        return {
            "engagement_id": eng_id,
            "target": engagement["target"] if engagement else "",
            "status": engagement["status"] if engagement else "UNKNOWN",
            "created_at": engagement["created_at"] if engagement else None,
            "updated_at": engagement["updated_at"] if engagement else None,
            "jobs": jobs,
            "attempts_total": len(attempts),
            "unique_probes": len(latest),
            "status_counts": dict(status_counts),
            "coverage_by_class": {name: dict(counts) for name, counts in sorted(coverage.items())},
            "stale_count": len(stale),
            "needs_attention_count": len(needs_attention),
            "known_hits_count": len(known_hits),
            "stale": stale[:limit],
            "needs_attention": needs_attention[:limit],
            "known_hits": known_hits[:limit],
            "recent": recent,
            "kernel_observations": legacy_observations,
            "kernel_claims": legacy_claims,
            "resume_rule": (
                "Skip only fresh exact CLEAN/HIGH/CRIT fingerprints. "
                "BLOCKED/PARTIAL and stale records remain UNTESTED and must be re-probed."
            ),
        }

    @staticmethod
    def _route_key(method: str, endpoint: str) -> str:
        raw = safe_endpoint(endpoint)
        if "://" in raw:
            parsed = urlsplit(raw)
            route = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
        else:
            route = raw
        return f"{(method or '*').upper()} {route}"

    def knowledge_graph(
        self,
        *,
        job_id: str,
        expected_classes: Iterable[str] = (),
        class_aliases: dict[str, Iterable[str]] | None = None,
        discovered_endpoints: Iterable[dict] = (),
        target_model: dict | None = None,
        max_age_days: int = 14,
        gap_limit: int = 100,
    ) -> dict | None:
        """Materialize a target knowledge graph from facts in the engagement ledger.

        The graph is derived instead of separately mutated, so it cannot drift away
        from the underlying observations.  Nodes represent target/hosts/endpoints,
        jobs, attack classes, roles, probes, and model-grounded hypotheses. Edges
        describe what was discovered/tested, which identity was used, and the result.
        """
        summary = self.summary(job_id=job_id, limit=max(gap_limit, 25), max_age_days=max_age_days)
        if summary is None:
            return None
        eng_id = summary["engagement_id"]
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM probe_attempts
                WHERE eng_id=? AND invalidated_at IS NULL
                ORDER BY recorded_at DESC
                """,
                (eng_id,),
            ).fetchall()
        attempts = [self._row_to_attempt(row) for row in rows]
        latest: dict[str, dict] = {}
        for attempt in attempts:
            latest.setdefault(attempt["fingerprint"], attempt)

        nodes: dict[str, dict] = {}
        edges: list[dict] = []
        edge_keys: set[tuple[str, str, str]] = set()

        def add_node(node_id: str, kind: str, label: str, **properties: Any) -> None:
            clean = {k: _redact(v, k) for k, v in properties.items() if v not in (None, "", [], {})}
            if node_id in nodes:
                nodes[node_id]["properties"].update(clean)
                return
            nodes[node_id] = {
                "id": node_id,
                "kind": kind,
                "label": label[:180],
                "properties": clean,
            }

        def add_edge(source: str, relation: str, target: str, **properties: Any) -> None:
            key = (source, relation, target)
            if key in edge_keys:
                return
            edge_keys.add(key)
            edges.append({
                "source": source,
                "relation": relation,
                "target": target,
                "properties": {k: _redact(v, k) for k, v in properties.items()
                               if v not in (None, "", [], {})},
            })

        target_key = canonical_target(summary["target"])
        target_id = f"target:{_sha(target_key)[:16]}"
        add_node(target_id, "target", target_key, engagement_id=eng_id)

        if target_model:
            model_id = f"model:{_sha(target_model)[:16]}"
            add_node(model_id, "target_model", "target model", **target_model)
            add_edge(target_id, "HAS_MODEL", model_id)

        for linked_job in summary["jobs"]:
            node_id = f"job:{linked_job}"
            add_node(node_id, "job", linked_job)
            add_edge(target_id, "HAS_JOB", node_id)

        discovered_route_ids: dict[str, str] = {}
        for discovered in discovered_endpoints:
            method = str(discovered.get("method") or "GET").upper()
            endpoint = str(discovered.get("url") or discovered.get("endpoint") or "")
            if not endpoint:
                continue
            display = safe_endpoint(endpoint)
            route_key = self._route_key(method, display)
            endpoint_id = f"endpoint:{_sha(route_key)[:20]}"
            discovered_route_ids[route_key] = endpoint_id
            parsed = urlsplit(display) if "://" in display else None
            host = (parsed.hostname or "") if parsed else ""
            parent = target_id
            if host:
                host_id = f"host:{_sha(host)[:16]}"
                add_node(host_id, "host", host)
                add_edge(target_id, "HAS_HOST", host_id)
                parent = host_id
            add_node(
                endpoint_id,
                "endpoint",
                f"{method} {display}",
                method=method,
                endpoint=display,
                source=discovered.get("source") or "surface",
                discovered=True,
                tested=False,
            )
            add_edge(parent, "EXPOSES", endpoint_id)

        tested_route_keys: set[str] = set()
        now = _utcnow()
        for attempt in latest.values():
            method = str(attempt.get("method") or "").upper()
            endpoint = str(attempt.get("endpoint") or "")
            route_key = self._route_key(method, endpoint)
            tested_route_keys.add(route_key)
            endpoint_id = discovered_route_ids.get(route_key) or f"endpoint:{_sha(route_key)[:20]}"
            parsed = urlsplit(endpoint) if "://" in endpoint else None
            host = (parsed.hostname or "") if parsed else ""
            parent = target_id
            if host:
                host_id = f"host:{_sha(host)[:16]}"
                add_node(host_id, "host", host)
                add_edge(target_id, "HAS_HOST", host_id)
                parent = host_id
            add_node(
                endpoint_id,
                "endpoint",
                f"{method or '*'} {endpoint}",
                method=method or None,
                endpoint=endpoint,
                tested=True,
            )
            add_edge(parent, "EXPOSES", endpoint_id)

            recorded = _parse_ts(attempt.get("recorded_at"))
            age_days = None
            if recorded:
                age_days = max(0.0, (now - recorded.astimezone(timezone.utc)).total_seconds() / 86400)
            stale = bool(max_age_days > 0 and age_days is not None and age_days > max_age_days)
            probe_id = f"probe:{attempt['fingerprint'][:20]}"
            add_node(
                probe_id,
                "probe",
                f"{attempt['vuln_class']} · {attempt['result']}",
                fingerprint=attempt["fingerprint"],
                tool=attempt["tool"],
                result=attempt["result"],
                recorded_at=attempt["recorded_at"],
                stale=stale,
                note=attempt.get("note"),
            )
            attempt_job_id = f"job:{attempt['job_id']}"
            add_node(attempt_job_id, "job", str(attempt["job_id"]))
            add_edge(target_id, "HAS_JOB", attempt_job_id)
            add_edge(attempt_job_id, "RAN", probe_id)
            add_edge(probe_id, "TESTED_ON", endpoint_id, result=attempt["result"])

            class_name = str(attempt["vuln_class"])
            class_id = f"class:{_sha(class_name)[:16]}"
            add_node(class_id, "attack_class", class_name)
            add_edge(probe_id, "TESTED_CLASS", class_id)
            add_edge(target_id, "HAS_COVERAGE", class_id)

            for role in attempt.get("roles") or []:
                role_name = str(role)
                role_id = f"role:{_sha(role_name)[:16]}"
                add_node(role_id, "role", role_name)
                add_edge(probe_id, "AS_ROLE", role_id)

            claim = str((attempt.get("metadata") or {}).get("claim") or "").strip()
            if claim:
                hypothesis_id = f"hypothesis:{_sha(claim)[:20]}"
                add_node(
                    hypothesis_id,
                    "hypothesis",
                    claim,
                    status=(attempt.get("metadata") or {}).get("verdict") or attempt["result"],
                    impact=(attempt.get("metadata") or {}).get("impact"),
                    basis=(attempt.get("metadata") or {}).get("basis"),
                )
                add_edge(target_id, "HAS_HYPOTHESIS", hypothesis_id)
                add_edge(hypothesis_id, "TESTED_BY", probe_id)

            for unlocked in (attempt.get("metadata") or {}).get("unlocks") or []:
                capability = str(unlocked).strip()
                if not capability:
                    continue
                capability_id = f"capability:{_sha(capability)[:20]}"
                add_node(capability_id, "capability", capability)
                add_edge(probe_id, "UNLOCKS", capability_id)

            result = str(attempt["result"])
            relation = (
                "CONFIRMED" if result in {"crit", "high"}
                else "CLEARED" if result == "clean" and not stale
                else "BLOCKED_BY" if result == "blocked"
                else "NEEDS_FOLLOWUP"
            )
            add_edge(probe_id, relation, endpoint_id)

        aliases = {
            str(name): {str(name), *(str(v) for v in values)}
            for name, values in (class_aliases or {}).items()
        }
        class_latest: dict[str, list[dict]] = defaultdict(list)
        for attempt in latest.values():
            class_latest[str(attempt["vuln_class"])].append(attempt)

        untested_classes: list[str] = []
        blind_classes: list[str] = []
        stale_classes: list[str] = []
        for expected in sorted({str(name) for name in expected_classes if str(name)}):
            names = aliases.get(expected, {expected})
            records = [attempt for name in names for attempt in class_latest.get(name, [])]
            status = "UNTESTED"
            if not records:
                untested_classes.append(expected)
            else:
                results = {str(record["result"]) for record in records}
                ages = []
                for record in records:
                    ts = _parse_ts(record.get("recorded_at"))
                    if ts:
                        ages.append((now - ts.astimezone(timezone.utc)).total_seconds() / 86400)
                all_stale = bool(ages and max_age_days > 0 and all(age > max_age_days for age in ages))
                if all_stale:
                    status = "STALE"
                    stale_classes.append(expected)
                elif results & {"crit", "high"}:
                    status = "HIT"
                elif "clean" in results:
                    status = "CLEAN"
                else:
                    status = "BLIND"
                    blind_classes.append(expected)
            class_id = f"class:{_sha(expected)[:16]}"
            add_node(class_id, "attack_class", expected, coverage_status=status)
            add_edge(target_id, "EXPECTS_COVERAGE", class_id, status=status)

        untested_endpoints: list[dict] = []
        for route_key, endpoint_id in discovered_route_ids.items():
            if route_key not in tested_route_keys:
                node = nodes[endpoint_id]
                untested_endpoints.append({
                    "id": endpoint_id,
                    "label": node["label"],
                    "method": node["properties"].get("method"),
                    "endpoint": node["properties"].get("endpoint"),
                })

        open_hypotheses = [
            node for node in nodes.values()
            if node["kind"] == "hypothesis"
            and node["properties"].get("status") in {"not_confirmed", "partial", "blocked"}
        ]
        return {
            "engagement_id": eng_id,
            "target": target_key,
            "nodes": list(nodes.values()),
            "edges": edges,
            "stats": {
                "nodes": len(nodes),
                "edges": len(edges),
                "hosts": sum(1 for node in nodes.values() if node["kind"] == "host"),
                "endpoints": sum(1 for node in nodes.values() if node["kind"] == "endpoint"),
                "probes": sum(1 for node in nodes.values() if node["kind"] == "probe"),
                "hypotheses": sum(1 for node in nodes.values() if node["kind"] == "hypothesis"),
            },
            "gaps": {
                "untested_classes": untested_classes,
                "blind_classes": blind_classes,
                "stale_classes": stale_classes,
                "untested_endpoints": untested_endpoints[:gap_limit],
                "open_hypotheses": open_hypotheses[:gap_limit],
            },
        }
