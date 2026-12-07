"""Universal-oracle response hook — Layer 1 body oracles wired to every scan response.

Design
------
The ``RoleManager`` exposes a fire-and-forget ``set_response_hook`` slot. The orchestrator
wires :func:`make_hook` to it, so every response leaving the scan (any stage, any role, any
host in scope) is offered to the universal body oracles from :mod:`deepscan.body_oracles`.

The oracles are vertical-agnostic content-shape patterns (no per-target checklist):
- ``magnitude_oracle``    — int > 10K in a total/count/aggregate-shaped key
- ``scale_pagination_oracle`` — .total / .count / .pagination.total > 100K
- ``signature_oracle``    — HLS manifest / PEM key / provider tokens / stack traces / …
- ``cors_wildcard_creds_oracle`` — ``ACAO: *`` + ``ACAC: true`` on the response headers

Hits are collected into ``job._oracle_hits`` (the pass-through storage). At end of scan,
:func:`hits_to_findings` converts each accumulated hit into a :class:`Finding` and the
orchestrator appends them to the deep-scan results — so a magnitude-hit on any recorded
2xx lands in the report even without a dedicated detector for that endpoint.
"""

from __future__ import annotations
import logging

from typing import Callable, TYPE_CHECKING

import httpx

from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from .body_oracles import (
    cors_wildcard_creds_oracle,
    magnitude_oracle,
    scale_pagination_oracle,
    sensitive_field_oracle,
    signature_oracle,
)
from .id_pool import pool_add

if TYPE_CHECKING:
    from ..models import ScanJob
    from ..resilience import BanSentinel


def _hits_bucket(job: "ScanJob") -> list[dict]:
    if job._oracle_hits is None:  # noqa: SLF001 — deliberate private-attr init
        job._oracle_hits = []
    return job._oracle_hits


def make_hook(
    job: "ScanJob", own_ids: list[str] | None = None,
    sentinel: "BanSentinel | None" = None,
) -> Callable[[httpx.Response], None]:
    """Return a response callback that harvests the ID pool AND runs body oracles.

    Wired to ``RoleManager.set_response_hook`` at scan start. Never raises — the caller
    (``RoleManager._fire_response_hook``) already swallows exceptions, but this function
    additionally guards each oracle so one bad response doesn't kill the harvest for the
    rest of the scan.

    When a :class:`~..resilience.BanSentinel` is passed, every response status is fed to
    it so the orchestrator can detect a mid-scan WAF/IP ban LIVE (density-based) instead
    of only post-hoc from failed-stage error strings.
    """
    seen_hit_keys: set[str] = set()

    def _hook(resp: httpx.Response) -> None:
        try:
            body = resp.text
        except Exception:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return
        url = str(resp.url) if resp.url is not None else ""
        # 1. ID pool
        try:
            pool_add(job, body, own_ids=own_ids)
        except Exception:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        # Only trust 2xx bodies for magnitude/scale/signature — a 500 stack trace goes to
        # signature_oracle (which cares about stack-trace patterns), but magnitude on an
        # error body is noise. CORS check runs on any status.
        status = getattr(resp, "status_code", 0) or 0
        # Live ban-density feed: record every response so BanSentinel can flag a
        # mid-scan throttle/ban before a burst gets the egress IP null-routed.
        if sentinel is not None:
            try:
                sentinel.observe_response(status, body)
            except Exception:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        bucket = _hits_bucket(job)
        # 2. CORS wildcard + creds
        try:
            headers = dict(resp.headers)
            if cors_wildcard_creds_oracle(headers):
                _dedup_add(bucket, seen_hit_keys, {
                    "kind": "cors_wildcard_creds", "url": url, "status": status,
                    "severity": "critical", "category": "misconfig",
                    "detail": "Access-Control-Allow-Origin: * WITH Access-Control-Allow-Credentials: true",
                })
        except Exception:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        # 3. Signature oracle (runs on any status — stack traces / SQL errors live in 4xx/5xx)
        try:
            for sig in signature_oracle(body, max_hits=8):
                _dedup_add(bucket, seen_hit_keys, {
                    "kind": f"signature:{sig.name}", "url": url, "status": status,
                    "severity": sig.severity, "category": sig.category,
                    "detail": f"signature '{sig.name}' matched: {sig.excerpt}",
                })
        except Exception:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        if 200 <= status < 300:
            # 4. Magnitude oracle
            try:
                for mag in magnitude_oracle(body, max_hits=8):
                    _dedup_add(bucket, seen_hit_keys, {
                        "kind": "magnitude", "url": url, "status": status,
                        "severity": "critical", "category": "info-disclosure",
                        "detail": f"key {mag.key}={mag.value} at {mag.path} (> 10K)",
                    })
            except Exception:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            # 5. Scale-pagination oracle
            try:
                scale = scale_pagination_oracle(body)
                if scale is not None:
                    _dedup_add(bucket, seen_hit_keys, {
                        "kind": "scale_pagination", "url": url, "status": status,
                        "severity": "critical", "category": "info-disclosure",
                        "detail": f"{scale.path} = {scale.value} (> 100K)",
                    })
            except Exception:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            # 6. Sensitive field-name oracle (correctAnswer, api_key, password, etc.)
            #    + vertical-arsenal extras from set_target_model.sensitive_fields
            #    (fast-p0 Phase 1.9 — the ONE regex per vertical that CRITs a boring 200).
            _extra: "list[str] | None" = None
            _model = getattr(job, "_target_model", None)
            if isinstance(_model, dict):
                raw = _model.get("sensitive_fields") or ""
                if isinstance(raw, str) and raw.strip():
                    _extra = [k.strip() for k in raw.split(",") if k.strip()]
                elif isinstance(raw, list):
                    _extra = [str(k).strip() for k in raw if str(k).strip()]
            try:
                for sfh in sensitive_field_oracle(body, url=url, max_hits=8, extra_keys=_extra):
                    _dedup_add(bucket, seen_hit_keys, {
                        "kind": f"sensitive_field:{sfh.key}", "url": url, "status": status,
                        "severity": sfh.severity, "category": sfh.category,
                        "detail": f"response contains sensitive key '{sfh.key}' = '{sfh.value}'",
                    })
            except Exception:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)

    return _hook


def _dedup_add(bucket: list[dict], seen: set[str], hit: dict) -> None:
    """Add a hit at most once per (kind, url) — repeated calls on the same endpoint
    would otherwise spam identical CRITs (Grafana that gets read 20 times = 1 finding).
    """
    key = f"{hit['kind']}::{hit['url']}"
    if key in seen:
        return
    seen.add(key)
    bucket.append(hit)


# ----------------------------------------------------------------------------
# Finalization — accumulated hits → Finding objects
# ----------------------------------------------------------------------------

_SEV_MAP = {
    "critical": Severity.CRITICAL, "crit": Severity.CRITICAL,
    "high": Severity.HIGH,
    "med": Severity.MEDIUM, "medium": Severity.MEDIUM,
    "info": Severity.INFO, "low": Severity.LOW,
}

_CVSS_BY_SEV = {
    Severity.CRITICAL: 9.1, Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.0, Severity.LOW: 3.0, Severity.INFO: 0.0,
}


def hits_to_findings(job: "ScanJob") -> list[Finding]:
    """Convert accumulated ``_oracle_hits`` into :class:`Finding` objects.

    Called at end of ``run_deep_scan`` so magnitude/scale/signature/CORS hits from
    ANY response the scan observed land in the report. Idempotent — repeat calls
    on the same job re-emit the same findings (caller is responsible for merging
    into the results list once).
    """
    if job._oracle_hits is None:  # noqa: SLF001
        return []
    from urllib.parse import urlparse
    findings: list[Finding] = []
    for hit in job._oracle_hits:
        sev = _SEV_MAP.get(str(hit.get("severity", "high")).lower(), Severity.HIGH)
        url = str(hit.get("url") or "")
        kind = str(hit.get("kind") or "oracle")
        category = str(hit.get("category") or "misconfig")
        detail = str(hit.get("detail") or "")
        status = int(hit.get("status") or 0)
        findings.append(Finding(
            scanner="universal_body_oracle",
            category=category,
            target=job.target,
            host=urlparse(url).hostname or "",
            endpoint=url,
            name=f"[oracle] {kind} on {urlparse(url).path or url}",
            description=(
                f"Universal body-oracle ({kind}) matched on a scan response — Layer 1 "
                f"vertical-agnostic content-shape signal, promotes a boring 2xx/4xx to a "
                f"findable event without a dedicated detector.\n\n"
                f"URL: {url}\nStatus: {status}\nDetail: {detail}"
            ),
            severity=sev,
            cvss=_CVSS_BY_SEV.get(sev, 5.0),
            tags=["universal-oracle", "layer-1", kind.split(":", 1)[0], "poc-confirmed"],
            remediation=(
                "Review whether the flagged content should be reachable at this endpoint / "
                "under this identity. Universal-oracle hits are content-shape signals, not "
                "endpoint-specific rules — a hit means the RESPONSE itself carries "
                "privileged information (mass scale, credential material, misconfig header)."
            ),
            raw={"oracle": kind, "detail": detail, "status": status},
            oracle_type=OracleType.CONTENT,
            finding_status=FindingStatus.CONFIRMED,
            evidence=Evidence(resp_status=status, content_markers=[detail[:200]]),
        ))
    return findings
