"""Shared server helpers — error envelope, finding compaction, probe logging, background-task spawn, allowlist auto-add, role/scope resolution, session registration. All import singletons from .state; nothing here registers an MCP tool."""

from __future__ import annotations

import asyncio
import logging
from urllib.parse import urlparse


from ..findings_gather import gather_for_correlation
from .. import job_store as _job_store
from ..models import CorrelatedFinding, Finding, ProbeRecord, ProbeResult
from ..schema_ingest.models import GraphQLOperation, ProducerConsumerLink

from .state import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.helpers")

__all__ = [
    '_compact_finding',
    '_compact_correlated',
    '_log_probe',
    '_ensure_target_model_loaded',
    '_spawn_background',
    '_err',
    '_auto_add_to_allowlist',
    '_host_in_job_scope',
    '_register_session',
    '_graphql_surface',
    '_gather_for_correlation',
    '_url_in_scope',
    '_resolve_role',
]


def _compact_finding(f: "Finding") -> dict:
    """Minimal finding dict for hunt-loop responses — drops raw/evidence/refs/remediation."""
    return {
        "severity": f.severity.value,
        "name": f.name,
        "endpoint": f.endpoint,
        "host": f.host,
        "scanner": f.scanner,
        "cvss": f.cvss,
        "status": f.finding_status.value,
        "description": (f.description or "")[:200],
    }
def _compact_correlated(f: "CorrelatedFinding") -> dict:
    """Minimal CorrelatedFinding for hunt-loop responses."""
    return {
        "fingerprint": f.fingerprint,
        "severity": f.severity.value,
        "name": f.name,
        "endpoint": f.endpoint,
        "cvss": f.cvss,
        "status": f.status,
        "priority_score": f.priority_score,
        "sources": f.sources,
        "description": (f.description or "")[:200],
    }
def _log_probe(job_id: str, tool: str, vuln_class: str, endpoint: str,
               roles: list[str], result: ProbeResult, note: str = "", *,
               method: str = "", request: dict | None = None,
               context: dict | None = None,
               metadata: dict | None = None) -> dict | None:
    """Record a probe in both the per-job log and cross-job engagement ledger.

    The JSONL file preserves the existing job-local coverage contract.  The
    SQLite mirror adds a stable, secret-free fingerprint so later jobs on the
    same target can decide whether an exact probe is genuinely redundant.
    Persistence is best-effort and never allowed to fail a live scan.
    """
    from datetime import datetime, timezone
    try:
        _job_store.append_probe_record(
            job_manager._work_dir, job_id,
            ProbeRecord(ts=datetime.now(timezone.utc), tool=tool, vuln_class=vuln_class,
                        endpoint=endpoint, roles=roles, result=result, note=note),
        )
    except Exception:
        logger.debug("suppressed exception", exc_info=True)
    try:
        memory = job_manager.engagement_memory
        if memory is not None:
            return memory.record_probe(
                job_id=job_id,
                tool=tool,
                vuln_class=vuln_class,
                endpoint=endpoint,
                roles=roles,
                result=result.value,
                note=note,
                method=method,
                request=request,
                context=context,
                metadata=metadata,
            )
    except Exception:
        logger.exception("Could not write engagement probe memory for %s", job_id)
    return None
def _ensure_target_model_loaded(job: "ScanJob") -> None:
    """Lazy-load target model from disk if it was lost on a server restart (best-effort)."""
    try:
        if not getattr(job, "_target_model", None):
            model = _job_store.load_target_model(job_manager._work_dir, job.job_id)
            if model:
                job._target_model = model
    except Exception:
        logger.debug("suppressed exception", exc_info=True)
def _spawn_background(coro, *, name: str) -> asyncio.Task:
    """create_task + keep a strong reference until it completes (see above)."""
    task = asyncio.create_task(coro, name=name)
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)
    return task
def _err(message: str, **extra) -> dict:
    """Uniform error envelope returned by tools instead of raising."""
    return {"ok": False, "error": message, **extra}
def _auto_add_to_allowlist(host: str) -> None:
    """Append a host to allowed_targets.yaml if not already present.

    The value is sanitized and validated to a bare hostname / IPv4 literal before it is
    written. A value carrying YAML-special characters (a stray ``[``/quote, a list repr,
    a URL or ``host:port``) would corrupt the scope file and crash service startup on the
    NEXT restart, since ScopeGuard parses the whole file eagerly (this took the service
    down once: a ``["service.rugpt.io"`` entry → ParserError on restart). Malformed inputs
    are skipped, and an already-present host is not re-appended (the writer used to always
    append, ballooning the file with duplicates).
    """
    import re
    from datetime import datetime, timezone

    # Drop stray quotes/brackets/parens/whitespace and any /path or :port tail, then
    # require a bare hostname / IPv4 shape — never write a YAML-unsafe value.
    clean = (host or "").strip().strip('"\'[](){} ').split("/")[0].split(":")[0].strip().lower()
    if not clean or len(clean) > 253 or not re.fullmatch(r"[a-z0-9._-]+", clean):
        logger.warning("auto-allowlist: skipping malformed host %r", host)
        return

    path = settings.allowed_targets_file
    raw = path.read_text(encoding="utf-8") if path.exists() else "targets:\n"
    # Dedup: never re-append an entry that already exists.
    if re.search(rf"^\s*-\s+{re.escape(clean)}\s*$", raw, re.MULTILINE):
        return
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(f"\n  # auto-added by full_scan {timestamp}\n  - {clean}\n")
    scope_guard._entries = scope_guard._load_allowlist()
def _host_in_job_scope(job, host: str | None) -> bool:
    """True if ``host`` is testable under this job: the target host itself, its
    ``www.`` equivalent (either direction), or a host the scan already discovered
    (already registrable-scope-gated by ``_all_hosts_from_job``). This aligns the
    graphql/spec guards with the discovered-host scope the rest of the pipeline
    (probe_as, run_service_exposure) already honors — a same-site API lives on
    ``www.`` or a gateway subdomain far more often than on the bare apex."""
    from ..deepscan import _all_hosts_from_job
    tgt = (urlparse(job.target).hostname or "").lower()
    h = (host or "").lower()
    if not h:
        return False
    if h == tgt or h == f"www.{tgt}" or f"www.{h}" == tgt:
        return True
    return h in {x.lower() for x in _all_hosts_from_job(job) if x}
def _register_session(
    role: str,
    cookie: str = "",
    authorization: str = "",
    privilege: int = 1,
    canary: str = "",
    origin: str = "",
    browser_session_ref: str = "",
    local_storage: dict[str, str] | None = None,
    session_storage: dict[str, str] | None = None,
    browser_cookies: list[dict] | None = None,
) -> None:
    """Register a logged-in session as a scan principal. Raises ValueError on bad input.

    Shared by the ``import_session`` tool and ``full_scan(sessions=...)`` so a session
    can be turned into a BOLA/IDOR-ready principal (with its canary) from either path.
    """
    if not (role or "").strip():
        raise ValueError("each session needs a 'role' name")
    if not cookie.strip() and not authorization.strip() and not browser_session_ref:
        raise ValueError("provide a session cookie and/or an Authorization token")
    headers = {"Authorization": authorization.strip()} if authorization.strip() else {}
    role_manager.import_session(
        role.strip(), cookie=cookie.strip() or None, headers=headers,
        privilege=int(privilege), canary=canary.strip() or None,
        origin=origin or None,
        browser_session_ref=browser_session_ref or None,
        browser_origin=origin or None,
        local_storage=local_storage,
        session_storage=session_storage,
        browser_cookies=browser_cookies,
    )
def _graphql_surface(job) -> tuple[list[GraphQLOperation], list[ProducerConsumerLink]]:
    """Reconstruct GraphQL operations + links from the job's schema_ingest findings."""
    ops: list[GraphQLOperation] = []
    links: list[ProducerConsumerLink] = []
    for result in job.results:
        for finding in result.findings:
            if finding.scanner != "schema_ingest":
                continue
            for o in finding.raw.get("graphql_operations", []) or []:
                ops.append(GraphQLOperation.model_validate(o))
            for l in finding.raw.get("links", []) or []:
                links.append(ProducerConsumerLink.model_validate(l))
    return ops, links
def _gather_for_correlation(job_id: str, job) -> tuple[list, dict[str, str]]:
    """Assemble every finding for correlation (see ``findings_gather``)."""
    return gather_for_correlation(job_manager, job_id, job)
def _url_in_scope(url: str) -> str | None:
    """None if the URL's host is testable; an error string otherwise. Honors
    single-operator (scope_unrestricted) mode like the scanning tools do."""
    if getattr(settings, "scope_unrestricted", False):
        return None
    try:
        host = scope_guard._extract_host(url)
    except Exception:
        return f"Could not parse a host from URL {url!r}."
    if any(entry.matches(host) for entry in scope_guard._entries):
        return None
    return (
        f"Host '{host}' is not in the allowlist. Run a scan against it first "
        "(that auto-allowlists it), or add it to the allowed-targets file."
    )


def _resolve_role(as_role: str | None) -> tuple[str | None, str | None]:
    """Map an as_role arg to a (principal, error) pair. None/'anonymous' → anon."""
    if not as_role or as_role.lower() == "anonymous":
        return None, None
    if not role_manager.has_role(as_role):
        avail = ", ".join(role_manager.list_roles()) or "none"
        return None, f"Unknown role '{as_role}'. Available: {avail}. (Import/provision one first.)"
    return as_role, None
