"""Deep-scan stage family: idor_bola.

Carved out of ``orchestrator.py``. Self-contained ``_stage_*`` detectors — see
``deepscan.contract`` for the return contract. Pulled into the orchestrator via
``from .stages.idor_bola import *`` (hence the explicit ``__all__``).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import uuid
from typing import TYPE_CHECKING, Optional
from urllib.parse import urlencode, urlparse, urlunparse

import httpx

# Per-process randomized canary marker. Every write-BOLA probe sends this JSON
# key and reads it back to confirm mutation. Static strings across engagements
# let blue-teams grep target logs for a known tag ("_hoola_probe") and
# fingerprint the operator — one random tag per process breaks that.
# Restart-boundary edge case (a scan mid-write during MCP restart) is bounded:
# in-flight scan state already resets on restart.
_PROBE_MARKER = f"_probe_{secrets.token_hex(4)}"
_WRITE_BODY_STR = json.dumps({_PROBE_MARKER: True})

from ...auth import AuthError
from ...bola.oracle import extract_identity, id_echo_check
from ...graphql_bola import GraphQLBolaAgent
from ...models import Evidence, Finding, FindingStatus, OracleType, Severity
from ...readback import classify_readback, confirm_cross_identity

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ...auth import RoleManager
    from ...models import ScanJob

from ..constants import *  # noqa: F401,F403
from ..findings import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.deepscan.stages.idor_bola")

__all__ = [
    '_stage_idor_sweep',
    '_stage_bola_write_escalation',
    '_stage_action_bola_sweep',
    '_stage_query_id_sweep',
    '_stage_admin_diff_sweep',
    '_stage_credential_minting_idor',
    '_stage_subresource_probe',
    '_stage_cross_host_idor',
    '_stage_create_scale',
    '_stage_authz_bypass',
    '_stage_graphql_bola',
    '_stage_param_bola_sweep',
    '_stage_bfla',
    '_stage_canary_create',
    '_stage_pool_foreign_id_sweep',
    '_stage_uuid_v1_bola',
    '_stage_header_identity_spoof',
]

#: Query-param names that mean "the resource is filtered by THIS user id" — the OMEGA
#: pattern for a reference target P0-15 (``?userId=<admin_uuid>`` → 955 admin events). Matching one
#: of these names on any authed 200 endpoint means: iterate the discovered-id pool as
#: attacker input; every foreign response body (different from own) = decisive IDOR.
_USER_ID_PARAM_NAMES = frozenset({
    "userid", "user_id", "user-id",
    "targetuserid", "target_user_id",
    "studentid", "student_id",
    "ownerid", "owner_id",
    "actorid", "actor_id",
    "byuserid", "by_user_id", "by_user",
    "principalid", "principal_id",
    "accountid", "account_id",
    "memberid", "member_id",
    "authorid", "author_id",
    "customerid", "customer_id",
    "tenantid", "tenant_id",
    "workspaceid", "workspace_id",
    "orgid", "org_id", "organizationid", "organization_id",
    "companyid", "company_id",
    "projectid", "project_id",
    "for_user", "foruser", "as_user", "asuser",
    "uid",
})


async def _stage_idor_sweep(job: "ScanJob", endpoint_map) -> tuple[list[Finding], dict]:
    """Unauthenticated sequential-id IDOR sweep (Gap 2).

    For each GET endpoint whose URL ends in a numeric id, fetch the object and its
    neighbours (id±1, id±2) with no auth. If several neighbours return 200 with bodies
    that *differ from each other*, the endpoint hands out different users' objects to an
    anonymous caller by incrementing the id — a decisive horizontal IDOR (not a static
    page, which would return identical bodies). Read-only GET.
    """
    cands = _numeric_id_endpoints(endpoint_map)
    if not cands:
        return [], {"ok": True, "skipped": "no path-ID GET endpoints", "findings": 0}
    findings: list[Finding] = []
    probed = 0
    seen_templates: set[str] = set()
    headers = {"Accept": "application/json", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}

    _MEDIA_PATH_RE = re.compile(
        r"(?:serve|stream|playback|download|media|video|audio|content|file|asset)"
        r"|\.(?:m3u8|mp4|mp3|m4a|webm|ogg|avi|mkv|pdf|zip)$",
        re.I,
    )

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for e, url, base_id, span in cands:  # noqa: B007
            if e.path_template in seen_templates:
                continue
            if len(seen_templates) >= 15:
                break
            seen_templates.add(e.path_template)
            try:
                base_resp = await client.get(url, headers=headers, timeout=10.0)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            # Accept 200 (normal) and successful responses after redirect-follow.
            # Media endpoints (serve/stream/playback/download, .m3u8/.mp4) that return
            # content without auth are HIGH even on non-200 (e.g. 206 Partial Content).
            is_media = bool(_MEDIA_PATH_RE.search(urlparse(url).path))
            if base_resp.status_code not in range(200, 300) and not is_media:
                continue
            if len(base_resp.content or b"") < 16:
                continue
            sigs = {_body_sig(base_resp.content)}
            ok_ids = [base_id]
            for delta in (-2, -1, 1, 2):
                nid = base_id + delta
                if nid < 0 or nid == base_id:
                    continue
                try:
                    r = await client.get(_swap_id(url, span, nid), headers=headers, timeout=10.0)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                probed += 1
                if r.status_code == 200 and len(r.content or b"") >= 16:
                    sigs.add(_body_sig(r.content))
                    ok_ids.append(nid)
            if len(ok_ids) >= 3 and len(sigs) >= 2:
                findings.append(_idor_finding(url, e.path_template, sorted(ok_ids)))
    return findings, {"ok": True, "probed": probed,
                      "templates_tested": len(seen_templates), "findings": len(findings)}
async def _stage_bola_write_escalation(
    job: "ScanJob", existing_findings: list[Finding]
) -> tuple[list[Finding], dict]:
    """Auto-escalate confirmed IDOR/BOLA read findings to write/delete.

    When a read-BOLA is confirmed (idor_sweep / query_id_sweep / access-control
    scanners), the attacker's next move is always: try the same ID with a mutating
    method. A successful write BOLA elevates severity and proves real data impact.

    Strategy:
    - For each confirmed IDOR/BOLA finding, extract the object URL
    - Try PUT/PATCH/DELETE with minimal body (no session — same oracle as the read)
    - 2xx / non-403 on a mutating method = confirmed write BOLA
    - Only fires if we already have a confirmed read BOLA (zero cold-start FPs)
    """
    # deep_findings is a MIXED list — the access_control stage extends it with raw
    # AccessControlFinding objects (no .finding_status/.category/.tags). Only real
    # Finding objects carry the confirmation/tag metadata this filter reads, so guard
    # with isinstance first (same pattern as _stage_attacker_brain) — otherwise the
    # first AccessControlFinding raises AttributeError and kills the whole stage.
    bola_findings = [
        f for f in existing_findings
        if isinstance(f, Finding)
        and f.finding_status == FindingStatus.CONFIRMED
        and f.category in ("access-control",)
        and any(t in f.tags for t in ("idor", "bola", "a01"))
    ]
    if not bola_findings:
        return [], {"ok": True, "skipped": "no confirmed BOLA/IDOR findings to escalate", "findings": 0}

    results: list[Finding] = []
    probed = 0
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    }
    # Minimal sentinel body — enough to trigger write logic without side-effects
    _WRITE_BODY = _WRITE_BODY_STR

    # Cross-call dedup: this stage can be fired twice per pass — once inline right after
    # the read-BOLA batch (SHARK Ring-1, fast feedback) and once at end-of-pass to catch
    # read-BOLAs emitted by later stages (pool_foreign_id_sweep, uuid_v1_bola, escalation).
    # Persist the (method|url) set on the job so the second call never re-probes urls the
    # first already handled.
    seen: set[str] = getattr(job, "_bola_write_escalated_urls", None) or set()
    job._bola_write_escalated_urls = seen  # noqa: SLF001 — deliberate job-scoped state

    async with httpx.AsyncClient(follow_redirects=False, timeout=8.0, verify=False) as client:  # noqa: S501
        for f in bola_findings[:10]:
            url = f.endpoint or f.target
            if not url or url in seen:
                continue
            seen.add(url)

            for method in ("PATCH", "PUT", "DELETE"):
                try:
                    if method == "DELETE":
                        resp = await client.request(method, url, headers=headers, timeout=8.0)
                    else:
                        resp = await client.request(
                            method, url, headers={**headers}, content=_WRITE_BODY.encode(), timeout=8.0
                        )
                    probed += 1
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue

                # Only a 2xx can be an accepted write. The old oracle stamped everything
                # except (401,403,404,405,501) as a CONFIRMED CRITICAL write-BOLA — so a
                # 422 (validation REJECTED the body → no write), a 5xx (server error), or a
                # 3xx (redirect) all forged a fake critical. Require 2xx first.
                if not (200 <= resp.status_code < 300):
                    continue

                # A 2xx is still not proof: the server may accept-and-ignore the sentinel
                # field (mass-assignment protection) and 200 anyway. Read the object back
                # and require evidence the mutation persisted before CONFIRMED CRITICAL.
                # This stage is UNAUTHENTICATED (no RoleManager), so cross-identity
                # confirmation is not meaningful here — a same-request read-back is the
                # only vantage. Shares the pure classifier with every other detector.
                persisted = False
                try:
                    rb = await client.get(url, headers=headers, timeout=8.0)
                    persisted = classify_readback(method, rb.status_code, rb.text or "",
                                                  markers=[_PROBE_MARKER])
                except Exception:
                    persisted = False

                fp = "bola-write-" + hashlib.sha1(f"{method}|{url}".encode()).hexdigest()[:12]
                if persisted:
                    sev, status, cvss = Severity.CRITICAL, FindingStatus.CONFIRMED, 9.8
                    name = f"Write BOLA via {method} on {urlparse(url).path} (persisted)"
                    verdict = (
                        f"a read-back confirmed the {method} persisted on the object"
                        if method != "DELETE" else "a read-back confirmed the object was deleted"
                    )
                    tags = ["bola", "idor", "write-bola", "a01", "broken-access-control", method.lower()]
                else:
                    sev, status, cvss = Severity.HIGH, FindingStatus.POTENTIAL, 7.1
                    name = f"Write endpoint accepts {method} on {urlparse(url).path} (unverified)"
                    verdict = (
                        "a read-back did NOT confirm persistence (the server may "
                        "accept-and-ignore the field, or the write is not reflected) — verify manually"
                    )
                    tags = ["bola", "idor", "write-bola", "unverified", "a01",
                            "broken-access-control", method.lower()]
                results.append(Finding(
                    scanner="bola_write_escalation",
                    category="access-control",
                    target=job.target,
                    host=urlparse(url).hostname or "",
                    endpoint=url,
                    name=name,
                    description=(
                        f"Unauthenticated {method} {url} returned HTTP {resp.status_code} and "
                        f"{verdict}.\n\n"
                        f"Base IDOR (read): {f.name}\n"
                        f"Escalated to write: {method} → {resp.status_code}\n\n"
                        f"Response snippet:\n{resp.text[:300]}"
                    ),
                    severity=sev,
                    cvss=cvss,
                    tags=tags,
                    remediation=(
                        f"Require authentication and ownership check before allowing "
                        f"{method} on this resource. The read BOLA was already confirmed — "
                        "the write path makes this a full data-modification vulnerability."
                    ),
                    raw={
                        "method": method,
                        "url": url,
                        "status_code": resp.status_code,
                        "readback": "confirmed" if persisted else "unconfirmed",
                        "response_snippet": resp.text[:300],
                        "base_finding": f.name,
                    },
                    oracle_type=OracleType.BINARY,
                    finding_status=status,
                    fingerprint=fp,
                ))
                break  # one write result per URL is enough

    return results, {
        "ok": True, "probed": probed, "bola_read_findings": len(bola_findings),
        "write_escalations": len(results), "findings": len(results),
    }
async def _stage_action_bola_sweep(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, target_roles: list[str],
) -> tuple[list[Finding], dict]:
    """Independent action-level BOLA: cross-tenant WRITE on an object with no read twin.

    ``_stage_bola_write_escalation`` only escalates an ALREADY-CONFIRMED read BOLA, so
    the whole action-level class — the 41.7% of BOLA that is a state-changing op
    (POST/PUT/PATCH/DELETE) on another tenant's object with no readable counterpart
    (arxiv 2605.25865) — is invisible to it. This stage enumerates the write surface
    itself: for each id-taking write endpoint, it fires the mutation as the attacker
    against a FOREIGN object id (a sequential neighbour for numeric ids, or a real
    foreign id from the harvested pool for opaque ones).

    Oracle (proof-by-write): a 2xx on the attacker's own request is only
    acknowledgement. The finding is CONFIRMED-CRIT only when an INDEPENDENT identity
    observes the effect (``confirm_cross_identity``). No second identity → HIGH/degraded;
    read-back that does not confirm → HIGH/unverified. Never a CRIT on a bare 2xx.

    Active-gated by the orchestrator (it issues real mutating requests). A minimal
    sentinel body drives the write path without carrying a plausible real payload.
    """
    from ..id_pool import pool_get

    if not target_roles:
        return [], {"ok": True, "skipped": "no roles", "findings": 0}
    attacker = target_roles[0]
    victim = target_roles[1] if len(target_roles) > 1 else None

    cands = _id_taking_write_endpoints(endpoint_map)
    if not cands:
        return [], {"ok": True, "skipped": "no id-taking write endpoints", "findings": 0}

    foreign_int = pool_get(job, kind="int", limit=10)
    foreign_uuid = pool_get(job, kind="uuid", limit=10)
    headers = {"Content-Type": "application/json",
               "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}
    _SENTINEL = _WRITE_BODY_STR.encode()

    findings: list[Finding] = []
    probed = 0
    for e, base_url, swap_fn, base_id, is_numeric in cands[:_ACTION_BOLA_MAX]:
        method = e.method.upper()
        pool = foreign_int if is_numeric else foreign_uuid
        victim_ids = _victim_id_candidates(base_id, is_numeric, pool)
        for vid in victim_ids[:3]:
            target_url = swap_fn(vid)
            try:
                if method == "DELETE":
                    resp = await role_manager.request_as(
                        attacker, method, target_url, headers=headers, timeout=10.0)
                else:
                    resp = await role_manager.request_as(
                        attacker, method, target_url, content=_SENTINEL,
                        headers=headers, timeout=10.0)
            except (httpx.HTTPError, AuthError):
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            # Only a 2xx can be an accepted write; 401/403/404/422/5xx = not a cross-tenant
            # write (auth wall, missing object, validation reject, or server error).
            if not (200 <= resp.status_code < 300):
                continue
            # 2xx = ACK, not proof. Cross-identity observation is the only decisive oracle.
            try:
                rb = await confirm_cross_identity(
                    role_manager, target_url, method,
                    attacker=attacker, victim=victim, markers=[_PROBE_MARKER, str(vid)])
            except Exception:  # noqa: BLE001 — a failed read-back is unconfirmed, not a crash
                logger.debug("action-bola: cross-identity read-back failed for %s", target_url)
                continue
            findings.append(_action_bola_finding(
                target_url, method, str(base_id), str(vid), attacker,
                resp.status_code, rb))
            break  # one confirmed/unverified result per endpoint is enough

    return findings, {
        "ok": True, "probed": probed, "candidates": len(cands),
        "findings": len(findings),
    }
async def _stage_query_id_sweep(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, target_roles: list[str],
) -> tuple[list[Finding], dict]:
    """Authenticated sequential-id IDOR sweep over QUERY-STRING id parameters.

    ``_stage_idor_sweep`` only matches numeric ids in the URL PATH; a resource keyed
    by ``?userId=``/``?studentId=``/etc in the query string (the neurokids.kz NKZ-11
    class: ``GET /api/student/stats?userId={id}`` returns ANOTHER student's full
    profile) is invisible to it. Same neighbour-differential oracle as the path sweep
    (id±1/±2, distinct 200 bodies = real cross-user data) — but AUTHENTICATED, since
    a query-param-scoped resource is typically already behind login, unlike the
    fully-anonymous surface the path sweep targets.
    """
    if not target_roles:
        return [], {"ok": True, "skipped": "no roles", "findings": 0}
    cands = _numeric_query_id_endpoints(endpoint_map)
    if not cands:
        return [], {"ok": True, "skipped": "no query-param-ID GET endpoints", "findings": 0}

    role = target_roles[0]
    findings: list[Finding] = []
    probed = 0
    seen_templates: set[str] = set()

    for e, url, param, base_id in cands:
        key = f"{e.path_template}?{param}"
        if key in seen_templates:
            continue
        if len(seen_templates) >= 15:
            break
        seen_templates.add(key)
        try:
            base_resp = await role_manager.request_as(role, "GET", url, timeout=10.0)
        except (httpx.HTTPError, AuthError):
            logger.debug("suppressed exception", exc_info=True)
            continue
        probed += 1
        if base_resp.status_code != 200 or len(base_resp.content or b"") < 16:
            continue
        sigs = {_body_sig(base_resp.content)}
        ok_ids = [base_id]
        for delta in (-2, -1, 1, 2):
            nid = base_id + delta
            if nid < 0 or nid == base_id:
                continue
            try:
                r = await role_manager.request_as(
                    role, "GET", _swap_query_id(url, param, nid), timeout=10.0
                )
            except (httpx.HTTPError, AuthError):
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if r.status_code == 200 and len(r.content or b"") >= 16:
                sigs.add(_body_sig(r.content))
                ok_ids.append(nid)
        if len(ok_ids) >= 3 and len(sigs) >= 2:
            findings.append(
                _query_idor_finding(url, e.path_template, param, sorted(ok_ids), role)
            )

    return findings, {
        "ok": True, "probed": probed,
        "templates_tested": len(seen_templates), "findings": len(findings), "role": role,
    }


async def _stage_pool_foreign_id_sweep(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, target_roles: list[str],
) -> tuple[list[Finding], dict]:
    """OMEGA capability-chaining probe: iterate foreign UUIDs from the ID pool over any
    endpoint whose query params include a user-id-shaped name.

    ``_stage_query_id_sweep`` only tries ``±1/±2`` integer neighbours around the base id
    in a numeric query param, so a UUID-keyed audit endpoint (``?userId=<uuid>``) that
    accepts ANY foreign user's UUID and returns their private events (a reference target P0-15: 955
    events of the admin, read by a student JWT) is invisible to it.

    This stage:
    1. Reads foreign UUIDs from ``job._discovered_ids["uuid"]`` (populated by the
       ``RoleManager`` response hook from every prior response).
    2. Finds endpoints whose query params include a user-id-shaped name
       (``userId`` / ``targetUserId`` / ``ownerId`` / ``tenantId`` / …).
    3. Replays each endpoint as the low-priv role, substituting foreign UUIDs from the
       pool as the param value. Any 200 that differs from the caller's own response
       (distinct body signature) proves a cross-user read.

    Skipped when the pool is empty (early scans before any read fires) — safe no-op.
    """
    from ..id_pool import pool_get
    from ..body_oracles import magnitude_oracle, scale_pagination_oracle

    if not target_roles:
        return [], {"ok": True, "skipped": "no roles", "findings": 0}
    foreign_uuids = pool_get(job, "uuid", limit=30)
    if not foreign_uuids:
        return [], {"ok": True, "skipped": "id pool empty (no foreign UUIDs harvested yet)",
                    "findings": 0}

    role = min(target_roles, key=lambda r: role_manager.privilege_of(r))
    findings: list[Finding] = []
    probed = 0
    seen_templates: set[str] = set()

    # Walk every recorded GET endpoint; keep those whose EXAMPLES carry a user-id-shaped
    # query param. We use the example URLs (not the templates) so the substitution has a
    # concrete host + path + non-target query state to preserve.
    cands: list[tuple[str, str]] = []
    for e in getattr(endpoint_map, "endpoints", []) or []:
        if str(getattr(e, "method", "GET")).upper() != "GET":
            continue
        for ex in (getattr(e, "examples", []) or []):
            p = urlparse(ex)
            if not p.query:
                continue
            for kv in p.query.split("&"):
                if "=" not in kv:
                    continue
                k, _v = kv.split("=", 1)
                if k.lower() in _USER_ID_PARAM_NAMES:
                    cands.append((ex, k))
                    break
        if len(cands) >= 20:
            break
    if not cands:
        return [], {
            "ok": True,
            "skipped": "no endpoints with user-id-shaped query params",
            "pool_size": len(foreign_uuids),
            "findings": 0,
        }

    for url, param in cands:
        template_key = f"{urlparse(url).path}?{param}"
        if template_key in seen_templates:
            continue
        seen_templates.add(template_key)
        if len(seen_templates) >= 8:
            break
        # Baseline: caller's own response (no substitution) — dedup sig for the diff.
        try:
            base_resp = await role_manager.request_as(role, "GET", url, timeout=10.0)
        except (httpx.HTTPError, AuthError):
            logger.debug("suppressed exception", exc_info=True)
            continue
        probed += 1
        if base_resp.status_code != 200 or len(base_resp.content or b"") < 16:
            continue
        base_sig = _body_sig(base_resp.content)
        distinct_sigs = {base_sig}
        proven_uuids: list[str] = []
        # Cap at 10 foreign UUIDs per endpoint — the goal is decisive proof, not exhaustive
        # coverage. If 10 chosen UUIDs all return the caller's own body, the endpoint is
        # server-side-scoped to auth.uid and the pool doesn't beat it.
        for fuid in foreign_uuids[:10]:
            try:
                r = await role_manager.request_as(
                    role, "GET", _swap_query_id_string(url, param, fuid),
                    timeout=10.0,
                )
            except (httpx.HTTPError, AuthError):
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if r.status_code == 200 and len(r.content or b"") >= 16:
                sig = _body_sig(r.content)
                if sig not in distinct_sigs:
                    distinct_sigs.add(sig)
                    proven_uuids.append(fuid)
        if len(proven_uuids) >= 2:
            # Scale-oracle: if the body carries a `total > 100K` field, upgrade to CRIT
            # even at the single-endpoint level — the mass-dump gate is met.
            evidence_body = r.text or ""
            scale = scale_pagination_oracle(evidence_body)
            mag = magnitude_oracle(evidence_body, max_hits=3)
            findings.append(_pool_foreign_id_finding(
                url, param, role, proven_uuids,
                scale_value=scale.value if scale else None,
                magnitude_hits=[(h.key, h.value) for h in mag],
            ))
    return findings, {
        "ok": True, "probed": probed,
        "templates_tested": len(seen_templates),
        "pool_size": len(foreign_uuids),
        "findings": len(findings), "role": role,
    }


def _swap_query_id_string(url: str, param: str, new_value: str) -> str:
    """Swap query-param ``param``'s value with ``new_value`` — string-typed, UUID-safe.

    ``_swap_query_id`` (used by the integer neighbour sweep) hard-casts ``new_value`` to
    int; UUIDs need the raw string preserved. Keeps every other param untouched.
    """
    from urllib.parse import quote as _q, urlencode as _ue, parse_qsl as _pqsl
    p = urlparse(url)
    kept = [(k, (new_value if k == param else v)) for k, v in _pqsl(p.query, keep_blank_values=True)]
    return urlunparse((p.scheme, p.netloc, p.path, p.params,
                       _ue(kept, quote_via=_q), p.fragment))


def _pool_foreign_id_finding(
    url: str, param: str, role: str, proven_uuids: list[str],
    *, scale_value: Optional[int] = None,
    magnitude_hits: Optional[list[tuple[str, int]]] = None,
) -> Finding:
    """Emit the OMEGA foreign-UUID cross-user read finding.

    Severity: HIGH by default (differential 200s across ≥2 foreign UUIDs). Upgraded to
    CRITICAL when the response body carries a scale-oracle hit (``total > 100K``) or
    a magnitude-oracle hit (``totalXxx > 10K``) — mass-data leak is proven, not just
    single-victim reachability.
    """
    is_crit = bool(scale_value) or bool(magnitude_hits)
    sev = Severity.CRITICAL if is_crit else Severity.HIGH
    cvss = 9.1 if is_crit else 7.5
    magn_str = (
        "\nMagnitude hits: " + ", ".join(f"{k}={v}" for k, v in magnitude_hits)
        if magnitude_hits else ""
    )
    scale_str = f"\nScale total: {scale_value}" if scale_value else ""
    return Finding(
        scanner="pool_foreign_id_sweep",
        category="access-control",
        target=url,
        host=urlparse(url).hostname or "",
        endpoint=url,
        name=(f"Foreign-UUID cross-user read via ?{param}= "
              f"({len(proven_uuids)} foreign identities proven"
              + (" — mass-scale)" if is_crit else ")")),
        description=(
            f"The endpoint returned DISTINCT 200 bodies for {len(proven_uuids)} foreign "
            f"UUIDs harvested from the id-pool (populated by earlier reads on this scan). "
            f"As role '{role}', supplying ``?{param}=<foreign_uuid>`` yields another "
            f"identity's data — a decisive object-level authorization break at the "
            f"query-param level.\n\n"
            f"Endpoint: {url}\n"
            f"Foreign UUIDs proven: {', '.join(proven_uuids[:5])}"
            f"{'...' if len(proven_uuids) > 5 else ''}"
            f"{scale_str}{magn_str}"
        ),
        severity=sev,
        cvss=cvss,
        tags=["idor", "bola", "a01", "access-control", "escalation",
              "pool-foreign-uuid", "poc-confirmed"] + (["mass-pii"] if is_crit else []),
        remediation=(
            f"Filter ``{param}`` server-side to the caller's own ``auth.uid`` — never "
            f"trust a client-supplied user id on a data-returning endpoint. If the "
            f"endpoint intentionally exposes cross-user data, require an explicit "
            f"admin/auditor role scope on the token."
        ),
        raw={"param": param, "role": role,
             "proven_foreign_uuids": proven_uuids,
             "scale_total": scale_value,
             "magnitude_hits": magnitude_hits or []},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=200,
            content_markers=proven_uuids,
        ),
    )
async def _stage_uuid_v1_bola(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, target_roles: list[str],
) -> tuple[list[Finding], dict]:
    """UUIDv1-neighbour BOLA — timestamp-predictable UUID IDOR.

    ``_stage_pool_foreign_id_sweep`` needs a FOREIGN UUID to have already been leaked
    into the pool by an earlier read. That misses the entire class of BOLA where a
    v1 UUID is used as the object id but no other user's id has been observed yet —
    v1 UUIDs are timestamp-based (RFC 4122: 60-bit tick count), so given ONE known
    UUID (my own), the adjacent objects have adjacent UUIDs, always. Any generator
    using ``uuid.uuid1()`` without a hardened clock has this property.

    This stage:
      1. Walks the id pool for v1 UUIDs (own or foreign — both work as seeds).
      2. For each authed GET endpoint whose URL path contains a UUID token,
         generates ± N timestamp-adjacent v1 UUIDs (step sizes 1, 10, 100, 1000)
         and probes each — a distinct 200 body = another user's object.
    """
    from ..id_pool import pool_get, uuid_v1_neighbours, is_uuid_v1
    from ..body_oracles import magnitude_oracle

    if not target_roles:
        return [], {"ok": True, "skipped": "no roles", "findings": 0}

    all_uuids = pool_get(job, "uuid", limit=50)
    v1_seeds = [u for u in all_uuids if is_uuid_v1(u)]
    if not v1_seeds:
        return [], {"ok": True, "skipped": "no v1 UUIDs in pool (v4 = unpredictable, "
                                            "OK to skip)", "findings": 0}

    # Endpoints whose path template contains a UUID slot are the swap surface.
    uuid_re = re.compile(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I,
    )
    candidates: list[tuple[str, str]] = []  # (url, seed_uuid_found_in_url)
    seen_templates: set[str] = set()
    for e in getattr(endpoint_map, "endpoints", []) or []:
        if str(getattr(e, "method", "GET")).upper() != "GET":
            continue
        template = getattr(e, "path_template", "") or ""
        if template in seen_templates:
            continue
        for ex in getattr(e, "examples", []) or []:
            m = uuid_re.search(ex)
            if not m:
                continue
            uid = m.group(0).lower()
            if not is_uuid_v1(uid):
                continue
            seen_templates.add(template)
            candidates.append((ex, uid))
            break
        if len(candidates) >= 8:
            break

    if not candidates:
        return [], {"ok": True, "skipped": "no v1-UUID-shaped endpoints in surface",
                    "findings": 0}

    role = min(target_roles, key=lambda r: role_manager.privilege_of(r))
    findings: list[Finding] = []
    probed = 0

    for url, seed_uid in candidates:
        # Baseline as the caller — establishes the sig we diff foreign responses against.
        try:
            base_resp = await role_manager.request_as(role, "GET", url, timeout=10.0)
        except (httpx.HTTPError, AuthError):
            logger.debug("suppressed exception", exc_info=True)
            continue
        probed += 1
        if base_resp.status_code != 200 or len(base_resp.content or b"") < 16:
            continue
        base_sig = _body_sig(base_resp.content)
        distinct_sigs = {base_sig}
        proven_neighbours: list[str] = []

        # Walk multiple step sizes — different generators mint at very different
        # rates. Step=1 catches back-to-back mints (single-threaded burst); step=100
        # catches ~10µs-spaced mints (typical); step=1000+ catches ms-scale.
        cand_neighbours: list[str] = []
        for step in (1, 10, 100, 1000, 10000):
            cand_neighbours.extend(uuid_v1_neighbours(seed_uid, count=6, step=step))
        # Cap total probes per endpoint to keep the stage bounded — 20 candidates catches
        # every generator this class of BOLA lives in.
        for candidate in cand_neighbours[:20]:
            neighbour_url = url.replace(seed_uid, candidate)
            if neighbour_url == url:
                continue
            try:
                r = await role_manager.request_as(
                    role, "GET", neighbour_url, timeout=10.0,
                )
            except (httpx.HTTPError, AuthError):
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if r.status_code == 200 and len(r.content or b"") >= 16:
                sig = _body_sig(r.content)
                if sig not in distinct_sigs:
                    distinct_sigs.add(sig)
                    proven_neighbours.append(candidate)
                    if len(proven_neighbours) >= 3:
                        break
        if len(proven_neighbours) >= 2:
            evidence_body = r.text or ""
            mag = magnitude_oracle(evidence_body, max_hits=3)
            findings.append(_uuid_v1_bola_finding(
                url, seed_uid, proven_neighbours, role,
                magnitude_hits=[(h.key, h.value) for h in mag],
            ))
    return findings, {
        "ok": True, "probed": probed,
        "endpoints_tested": len(candidates),
        "v1_seeds_available": len(v1_seeds),
        "findings": len(findings), "role": role,
    }


def _uuid_v1_bola_finding(
    url: str, seed_uid: str, proven_neighbours: list[str], role: str,
    *, magnitude_hits: Optional[list[tuple[str, int]]] = None,
) -> Finding:
    is_crit = bool(magnitude_hits) or len(proven_neighbours) >= 3
    sev = Severity.CRITICAL if is_crit else Severity.HIGH
    cvss = 9.1 if is_crit else 7.5
    mag_str = (
        "\nMagnitude hits: " + ", ".join(f"{k}={v}" for k, v in (magnitude_hits or []))
        if magnitude_hits else ""
    )
    return Finding(
        scanner="uuid_v1_bola",
        category="access-control",
        target=url,
        host=urlparse(url).hostname or "",
        endpoint=url,
        name=(f"UUIDv1 timestamp-adjacent BOLA at {urlparse(url).path} "
              f"({len(proven_neighbours)} neighbours proven)"),
        description=(
            f"The endpoint's object id is a UUIDv1 (timestamp-based). Starting from "
            f"the caller's own UUID ``{seed_uid}``, adjacent timestamp values yield "
            f"DISTINCT 200 bodies as role '{role}' — the generator's ordering leaks "
            f"other users' object ids without any prior harvest. UUIDv1 IDs are "
            f"predictable by design; using them as the object-authz key defeats the "
            f"whole point of an opaque identifier.\n\n"
            f"Endpoint: {url}\n"
            f"Proven neighbours: {', '.join(proven_neighbours[:5])}"
            f"{'...' if len(proven_neighbours) > 5 else ''}"
            f"{mag_str}"
        ),
        severity=sev,
        cvss=cvss,
        tags=["idor", "bola", "a01", "access-control", "uuid-v1", "predictable-id",
              "poc-confirmed"] + (["mass-pii"] if is_crit else []),
        remediation=(
            "Replace UUIDv1 with UUIDv4 (or another cryptographically random 128-bit "
            "id) for any object identifier. If the generator cannot be changed, add a "
            "per-object owner-scope check that verifies the caller's ``auth.uid`` "
            "matches the object's owner column before returning any data — the id "
            "itself must never grant access."
        ),
        raw={"seed_uuid": seed_uid, "proven_neighbours": proven_neighbours,
             "role": role, "magnitude_hits": magnitude_hits or []},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=200,
            content_markers=proven_neighbours,
        ),
    )
async def _stage_header_identity_spoof(
    job: "ScanJob", endpoint_map, role_manager: "RoleManager", target_roles: list[str],
    *, client: "httpx.AsyncClient | None" = None,
) -> tuple[list[Finding], dict]:
    """Proxy-trust identity-header auth bypass (a reference target P0-01).

    A back-end that sits behind a trusted gateway sometimes reads the CALLER'S IDENTITY
    from a plain request header (``X-User-Id`` / ``X-Auth-User`` / ``X-Forwarded-User``)
    that the gateway is *supposed* to set — but forgets to strip the client-supplied copy.
    An attacker who sends that header directly is then treated as whoever they name, with
    no JWT at all.

    Decisive signal (low FP): an endpoint that DENIES the anonymous request (401/403) but
    RETURNS 200 user-data once the identity header is added. Strengthened by
    ``echo_identity_oracle`` — if the 200 body echoes the injected victim id back as an
    owner field, the server assigned identity from the header, which is proof.

    Victim ids come from the id-pool (foreign ids the target already handed out on earlier
    reads). Skipped when the pool is empty. Read-only GET; never sends a literal placeholder.
    """
    from ..id_pool import pool_get
    from ..body_oracles import echo_identity_oracle

    # Victim identities to impersonate: foreign ids the target itself leaked earlier.
    victims = pool_get(job, "uuid", limit=6) or pool_get(job, "int", limit=6) \
        or pool_get(job, "prefixed", limit=6)
    if not victims:
        return [], {"ok": True, "skipped": "id pool empty (no foreign ids to impersonate)",
                    "findings": 0}

    findings: list[Finding] = []
    probed = 0
    seen_templates: set[str] = set()
    ua = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Accept": "application/json"}

    # Candidate endpoints: authed GET endpoints that return user-scoped data. We probe them
    # ANONYMOUSLY (no JWT) — the whole point is that the header alone authenticates.
    cands: list[str] = []
    for e in getattr(endpoint_map, "endpoints", []) or []:
        if str(getattr(e, "method", "GET")).upper() != "GET":
            continue
        for ex in (getattr(e, "examples", []) or []):
            if ex not in cands:
                cands.append(ex)
            break
        if len(cands) >= 25:
            break

    _own_client = client is None
    if client is None:
        client = httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=False)  # noqa: S501
    try:
        for url in cands:
            tkey = urlparse(url).path
            if tkey in seen_templates:
                continue
            seen_templates.add(tkey)
            if len(seen_templates) > 12:
                break
            # 1) Anonymous baseline — must be DENIED for this to be an identity bug.
            try:
                anon = await client.get(url, headers=ua)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if anon.status_code not in (401, 403):
                continue  # public or already-open endpoint → not a header-identity bug
            # 2) Add each identity header with a real victim id; first that flips to 200+data wins.
            victim = victims[0]
            hit_header = None
            hit_body = ""
            for hname in _IDENTITY_SPOOF_HEADERS:
                try:
                    r = await client.get(url, headers={**ua, hname: str(victim)})
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                probed += 1
                if r.status_code == 200 and len(r.content or b"") >= 16:
                    hit_header = hname
                    hit_body = r.text or ""
                    break
            if hit_header is None:
                continue
            # 3) Strengthen / disconfirm: does the body echo the injected id as an owner field,
            #    OR does a SECOND distinct victim id yield a DISTINCT body (proves per-id data,
            #    not a static 200)? Either is decisive; a static same-body-for-all is refuted.
            echoed_key = echo_identity_oracle(hit_body, str(victim))
            distinct = False
            if not echoed_key and len(victims) > 1:
                try:
                    r2 = await client.get(url, headers={**ua, hit_header: str(victims[1])})
                    probed += 1
                    if r2.status_code == 200 and _body_sig(r2.content) != _body_sig(hit_body.encode()):
                        distinct = True
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
            if not echoed_key and not distinct:
                # 200 for the header but identical body regardless of victim → could be a
                # generic page, not identity-scoped. Report as HIGH (auth bypass reachable),
                # not CRIT (cross-identity data not proven).
                findings.append(_header_identity_finding(
                    url, hit_header, str(victim), echoed_key=None, confirmed=False))
                continue
            findings.append(_header_identity_finding(
                url, hit_header, str(victim), echoed_key=echoed_key, confirmed=True))
    finally:
        if _own_client:
            await client.aclose()

    return findings, {
        "ok": True, "probed": probed,
        "templates_tested": len(seen_templates),
        "pool_size": len(victims),
        "findings": len(findings),
    }


def _header_identity_finding(
    url: str, header: str, victim: str, *, echoed_key: Optional[str], confirmed: bool,
) -> Finding:
    """Emit the proxy-trust identity-header bypass finding.

    CRIT when the header authenticated us AND the response is identity-scoped (echoed the
    victim id, or returned a distinct body per victim). HIGH when the header flips a
    401/403 to 200 but the body is not proven identity-scoped (auth bypass reachable,
    cross-identity data not demonstrated).
    """
    sev = Severity.CRITICAL if confirmed else Severity.HIGH
    proof = (
        f"the response body echoed the injected id back as ``{echoed_key}``"
        if echoed_key else
        "a second victim id returned a distinct body (per-identity data)"
    ) if confirmed else "response is 200 but identity-scoping is not proven"
    return Finding(
        scanner="header_identity_spoof",
        category="access-control",
        target=url,
        host=urlparse(url).hostname or "",
        endpoint=url,
        name=f"Proxy-trust identity-header auth bypass via {header}",
        description=(
            f"An anonymous request to {url} is denied (401/403), but adding the header "
            f"``{header}: {victim}`` returns HTTP 200 with content — the back-end trusts a "
            f"client-supplied identity header as authentication, with no JWT. "
            f"Confirmation: {proof}.\n\n"
            f"An attacker can impersonate any user id by naming it in ``{header}``, with no "
            f"credential — a full authentication bypass."
        ),
        severity=sev,
        cvss=9.8 if confirmed else 7.5,
        tags=["auth-bypass", "identity-header", "proxy-trust", "a01", "access-control",
              "broken-access-control"] + (["poc-confirmed"] if confirmed else []),
        remediation=(
            f"Strip inbound ``{header}`` (and every identity-trust header) at the edge/gateway "
            f"before proxying. Derive the caller's identity only from a verified session/JWT, "
            f"never from a request header the client can set."
        ),
        raw={"url": url, "header": header, "victim_id": victim, "echoed_key": echoed_key},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED if confirmed else FindingStatus.POTENTIAL,
        evidence=Evidence(
            resp_status=200,
            content_markers=[f"{header}: {victim}", f"echoed={echoed_key}" if echoed_key else "401/403→200"],
        ),
    )
async def _stage_admin_diff_sweep(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, target_roles: list[str],
) -> tuple[list[Finding], dict]:
    """Differential admin-surface sweep with a content-aware oracle (see block above)."""
    from difflib import SequenceMatcher

    cands = _admin_privileged_get_endpoints(endpoint_map)
    if not cands:
        return [], {"ok": True, "skipped": "no privileged GET endpoints", "findings": 0}

    # Identities: anonymous first (so an unauth hit pre-empts a BFLA on the same URL),
    # then the lowest-privilege live role (provisioned prov_a or an imported user).
    identities: list[tuple[Optional[str], str]] = [(None, "anonymous")]
    if target_roles:
        low = min(target_roles, key=lambda r: role_manager.privilege_of(r))
        identities.append((low, low))

    base = endpoint_map.base_url.rstrip("/")
    # SPA catch-all calibration (anonymous): a bogus path's 200 shell to diff against.
    # Capture the FULL shell (not just [:600] — a per-route <title> lives in the first
    # few hundred bytes and would dominate a short-window diff, letting /admin & /dashboard
    # slip past catch-all rejection). Also record whether the shell ITSELF trips the
    # admin-marker regex: a client-rendered SPA ships nav/i18n vocab ("dashboard",
    # "logout", "пользователи", "управление") to every route, so those HTML markers are
    # non-discriminating and only an admin-shaped JSON body may fire.
    catchall = ""
    catchall_markers = False
    try:
        bogus = f"{base}/zz-{uuid.uuid4().hex[:12]}-noexist"
        r = await role_manager.request_as(None, "GET", bogus, timeout=8.0)
        if r.status_code == 200:
            catchall = r.text
            catchall_markers = bool(_ADMIN_SWEEP_DASH_RE.search(catchall))
    except (httpx.HTTPError, AuthError):
        logger.debug("suppressed exception", exc_info=True)

    findings: list[Finding] = []
    probed = 0
    for e, url in cands:
        anon_open = False
        for principal, label in identities:
            try:
                resp = await role_manager.request_as(principal, "GET", url, timeout=10.0)
            except (httpx.HTTPError, AuthError):
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if resp.status_code not in (200, 201):
                continue
            body = resp.text
            if _ADMIN_SWEEP_LOGIN_RE.search(body[:4000]):
                continue  # gated behind a login form — not open
            if catchall and SequenceMatcher(
                None, body[:4000], catchall[:4000]
            ).quick_ratio() > 0.9:
                continue  # SPA catch-all shell, not real content
            if not _is_admin_content(resp, body, html_markers_ok=not catchall_markers):
                continue
            if label == "anonymous":
                anon_open = True
                findings.append(_admin_sweep_finding(url, e.path_template, "anonymous", unauth=True))
            elif not anon_open:
                findings.append(_admin_sweep_finding(url, e.path_template, label, unauth=False))

    return findings, {
        "ok": True, "probed": probed, "endpoints_tested": len(cands),
        "identities": [lbl for _, lbl in identities], "findings": len(findings),
    }
async def _stage_credential_minting_idor(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map,
    target_roles: list[str], role_own_ids: dict[str, list[str]],
) -> tuple[list[Finding], dict]:
    """Test whether a credential-minting POST honors the CALLER's own id but ALSO
    mints a valid artifact when passed a DIFFERENT, real user's id (Phase 1.4).

    Needs >=2 roles with a resolved own-id (from ``_seed_owned_object_urls``'s
    ``raw_ids_out`` — JWT claims / profile-me / canary) to run a genuine
    differential test; with only one resolvable identity this stage has nothing
    to compare against and skips. Read-only from the TARGET's perspective in the
    sense that it never writes state — it only requests artifacts already meant
    to be issued by design; it does not use/redeem them.
    """
    cands = _credential_mint_endpoints(endpoint_map)
    if not cands:
        return [], {"ok": True, "skipped": "no credential-minting endpoints in surface",
                    "findings": 0}
    ided_roles = [r for r in target_roles if role_own_ids.get(r)]
    if len(ided_roles) < 2:
        return [], {"ok": True,
                    "skipped": "fewer than 2 roles with a resolved own-id", "findings": 0}

    role_a, role_b = ided_roles[0], ided_roles[1]
    id_a, id_b = role_own_ids[role_a][0], role_own_ids[role_b][0]
    findings: list[Finding] = []
    probed = 0

    for e in cands[:10]:  # bounded — credential-mint hints are already narrow
        url = e.examples[0]
        for field in _ID_BODY_FIELD_NAMES:
            # Control: role_a asking for its OWN id must actually mint an artifact,
            # or this endpoint/field-name pair isn't the credential-minting class at
            # all (avoids flagging an unrelated 200 that happens to contain "token").
            try:
                control = await role_manager.request_as(
                    role_a, "POST", url, json={field: id_a}, timeout=10.0,
                )
            except (httpx.HTTPError, AuthError):
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if control.status_code >= 400 or not control.text:
                continue
            if not _CREDENTIAL_ARTIFACT_RE.search(control.text):
                continue  # not a minting endpoint for this field name — try the next

            # Test: role_a asking for role_b's id. If it ALSO mints an artifact,
            # role_a just obtained a working credential for role_b's account.
            try:
                test = await role_manager.request_as(
                    role_a, "POST", url, json={field: id_b}, timeout=10.0,
                )
            except (httpx.HTTPError, AuthError):
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if test.status_code < 400 and test.text and _CREDENTIAL_ARTIFACT_RE.search(test.text):
                findings.append(_credential_minting_finding(url, field, role_a, role_b))
            break  # this field name identified the minting shape either way — stop trying others

    return findings, {
        "ok": True, "probed": probed, "findings": len(findings),
        "endpoints_tried": len(cands[:10]), "role_a": role_a, "role_b": role_b,
    }
async def _stage_subresource_probe(job: "ScanJob", endpoint_map) -> tuple[list[Finding], dict]:
    """Discover forgotten sub-routes hanging off an object id (Gap 5).

    After an object endpoint ``/api/{res}/{id}`` is known, probe ``/{id}/{sub}`` for a
    list of common business sub-routes (payment/order/checkout/...). A 404 means absent;
    a 200 without auth is a hidden unauthenticated read; a 405 means the route exists with
    other (write) methods — a hidden surface worth flagging. Read-only GET.
    """
    cands = _numeric_id_endpoints(endpoint_map)
    if not cands:
        return [], {"ok": True, "skipped": "no numeric-id GET endpoints", "findings": 0}
    findings: list[Finding] = []
    probed = 0
    seen_templates: set[str] = set()
    headers = {"Accept": "application/json", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for e, url, _base_id, span in cands:
            if e.path_template in seen_templates:
                continue
            if len(seen_templates) >= 6:
                break
            seen_templates.add(e.path_template)
            obj_base = url[:span[1]]  # up to and including the id
            for sub in _SUBRESOURCES:
                suburl = obj_base + "/" + sub
                try:
                    r = await client.get(suburl, headers=headers, timeout=10.0)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                probed += 1
                st = r.status_code
                if st == 404:
                    continue
                if st == 200 and len(r.content or b"") >= 8:
                    findings.append(_subresource_finding(suburl, st, unauth_read=True))
                elif st == 405:
                    findings.append(_subresource_finding(suburl, st, unauth_read=False))
                # 401/403 → exists but correctly protected: not a finding
    return findings, {"ok": True, "probed": probed,
                      "objects_tested": len(seen_templates), "findings": len(findings)}
async def _stage_cross_host_idor(job: "ScanJob", endpoint_map) -> tuple[list[Finding], dict]:
    """A dev/staging object reachable on its prod twin too = WAF bypass / shared DB (Gap 8).

    For object endpoints served on a dev/staging host, derive the prod host (strip the
    dev marker) and fetch the same path. If prod also returns the object, the prod WAF is
    bypassed for this route (same backing store, two front doors). Read-only GET.
    """
    cands = _numeric_id_endpoints(endpoint_map)
    findings: list[Finding] = []
    probed = 0
    pairs_tested = 0
    seen: set[str] = set()
    headers = {"Accept": "application/json", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for e, url, _id, _span in cands:
            parts = urlparse(url)
            host = parts.hostname or ""
            prod = _prod_host(host)
            if not prod or prod == host:
                continue
            if "/api/" not in parts.path and not _NUMERIC_ID_RE.search(parts.path):
                continue
            dedup = f"{host}->{prod}{parts.path}"
            if dedup in seen:
                continue
            if pairs_tested >= 20:
                break
            seen.add(dedup)
            pairs_tested += 1
            try:
                dev_r = await client.get(url, headers=headers, timeout=10.0)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if dev_r.status_code != 200 or len(dev_r.content or b"") < 16:
                continue
            prod_url = urlunparse(parts._replace(netloc=prod))
            try:
                prod_r = await client.get(prod_url, headers=headers, timeout=10.0)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if prod_r.status_code == 200 and len(prod_r.content or b"") >= 16:
                same = _body_sig(dev_r.content) == _body_sig(prod_r.content)
                findings.append(_cross_host_finding(url, prod_url, same))
    return findings, {"ok": True, "probed": probed,
                      "pairs_tested": pairs_tested, "findings": len(findings)}
async def _stage_create_scale(job: "ScanJob", endpoint_map) -> tuple[list[Finding], dict]:
    """Unauth object creation reveals the max id = scale of an IDOR (Gap 9).

    ACTIVE: POSTs an empty body to a collection endpoint, which *creates* an object, so it
    runs only with ``active``. The id returned bounds a sequential IDOR (812k carts on
    a reference target), turning a single IDOR into a quantified mass-exposure.
    """
    eps = _collection_post_endpoints(endpoint_map)
    if not eps:
        return [], {"ok": True, "skipped": "no unauth collection POST endpoints", "findings": 0}
    findings: list[Finding] = []
    probed = 0
    headers = {"Content-Type": "application/json", "Accept": "application/json",
               "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for e in eps[:15]:
            url = e.examples[0]
            try:
                r = await client.post(url, content=b"{}", headers=headers, timeout=10.0)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if r.status_code not in (200, 201):
                continue
            try:
                data = r.json()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            if not isinstance(data, dict):
                continue
            new_id = None
            for f in _ID_FIELDS:
                v = data.get(f)
                if isinstance(v, int) and v > 0:
                    new_id = v
                    break
            if new_id is not None:
                findings.append(_create_scale_finding(url, new_id, list(data.keys())[:10]))
    return findings, {"ok": True, "probed": probed,
                      "endpoints_tested": min(len(eps), 15), "findings": len(findings)}
async def _stage_authz_bypass(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Try to defeat a 401/403 on a route with path-normalization and header tricks.

    For every GET endpoint that denies anonymous access (401/403), retries the request
    with mutations that frequently slip past a front proxy / WAF ACL while the origin
    serves the resource anyway: trailing-dot/double-slash/encoded-traversal paths and
    rewrite/forwarding headers (X-Original-URL, X-Forwarded-For, ...). A status flip from
    401/403 to a substantive 2xx is a decisive broken-access-control bypass ("обход").

    Read-only GET probes only.
    """
    get_eps = [
        e for e in endpoint_map.endpoints
        if e.method.upper() == "GET" and e.examples
    ]
    if not get_eps:
        return [], {"ok": True, "skipped": "no GET endpoints in surface", "findings": 0}

    findings: list[Finding] = []
    base_headers = {"Accept": "*/*", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}
    probed = 0
    denied = 0
    candidates = 0

    def _is_bypass(resp) -> bool:
        # A real bypass: protected route now serves a substantive 2xx body.
        return 200 <= resp.status_code < 300 and len(resp.content or b"") >= 16

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for ep in get_eps:
            if candidates >= _MAX_BYPASS_ENDPOINTS:
                break
            url = ep.examples[0]
            try:
                base = await client.get(url, headers=base_headers, timeout=10.0)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if base.status_code not in (401, 403):
                continue
            denied += 1
            candidates += 1
            path = urlparse(url).path or "/"
            hit: tuple[str, str, int] | None = None  # (kind, technique, status)

            # 1) path-normalization mutations
            for suffix in _BYPASS_PATH_SUFFIXES:
                try:
                    resp = await client.get(url + suffix, headers=base_headers, timeout=10.0)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if _is_bypass(resp):
                    hit = ("path", f"{path}{suffix}", resp.status_code)
                    break

            # 2) header tricks (only if path mutations didn't already win)
            if hit is None:
                for tmpl in _BYPASS_HEADERS:
                    hdrs = {**base_headers,
                            **{k: (path if v == "__PATH__" else v) for k, v in tmpl.items()}}
                    try:
                        resp = await client.get(url, headers=hdrs, timeout=10.0)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                        continue
                    if _is_bypass(resp):
                        hit = ("header", ", ".join(tmpl.keys()), resp.status_code)
                        break

            # 3) HTTP verb tampering — some frameworks authorize GET but forget HEAD/OPTIONS.
            #    HEAD is equivalent to GET semantically; OPTIONS triggers CORS/method listing.
            if hit is None:
                for verb in ("HEAD", "OPTIONS"):
                    try:
                        resp = await client.request(verb, url, headers=base_headers, timeout=10.0)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                        continue
                    # HEAD may return 0-length body; check status only.
                    # OPTIONS 200 with Allow header listing GET = the resource exists.
                    if resp.status_code in (200, 204):
                        allow = resp.headers.get("allow", "")
                        if verb == "HEAD" or (verb == "OPTIONS" and "GET" in allow.upper()):
                            hit = ("verb", verb, resp.status_code)
                            break

            if hit is not None:
                kind, technique, status = hit
                findings.append(_authz_bypass_finding(url, base.status_code, kind, technique, status))

    return findings, {
        "ok": True,
        "probed": probed,
        "denied_endpoints": denied,
        "candidates_tested": candidates,
        "findings": len(findings),
    }
async def _stage_graphql_bola(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, target_roles: list[str],
    timeout: int,
) -> tuple[list, dict]:
    """Cross-principal GraphQL BOLA over an ingested schema (read-only GET-class reads)."""
    if len(target_roles) < 2:
        return [], {"ok": True, "skipped": "need >=2 identities", "findings": 0}
    graphql_url = _detect_graphql_url(endpoint_map)
    if not graphql_url:
        return [], {"ok": True, "skipped": "no graphql endpoint discovered", "findings": 0}
    ops, links = _graphql_surface_from_job(job)
    if not ops or not links:
        return [], {
            "ok": True,
            "skipped": "no ingested graphql schema with producer->consumer links "
                       "(call ingest_schema with the introspection result)",
            "findings": 0,
        }
    report = await GraphQLBolaAgent(role_manager).run(
        job.job_id, graphql_url=graphql_url, operations=ops, links=links,
        principal_a=target_roles[0], principal_b=target_roles[1], timeout=timeout,
    )
    return list(report.findings), {
        "ok": True, "findings": len(report.findings),
        "graphql_url": graphql_url, "principals": target_roles[:2],
    }
async def _stage_param_bola_sweep(
    job: "ScanJob", endpoint_map, role_manager: "RoleManager", target_roles: list[str]
) -> tuple[list[Finding], dict]:
    """Sweep all POST/PATCH/PUT/DELETE endpoints for BOLA via ID params.

    For each endpoint that accepts a body/query parameter matching an object-ID
    pattern, substitute IDs belonging to other accounts (or neighbors of the
    authenticated user's own IDs) and compare responses. A different non-error
    body proves broken object-level authorization.
    """
    if len(target_roles) < 1:
        return [], {"ok": True, "skipped": "no authenticated role"}

    findings: list[Finding] = []
    client = httpx.AsyncClient(timeout=10, verify=False, follow_redirects=True)
    checked = 0

    try:
        role = target_roles[0]
        sess = await role_manager.get_session(role)
        auth = sess.as_scan_auth()
        auth_headers: dict = dict(auth.headers or {})
        if auth.cookies:
            auth_headers["Cookie"] = "; ".join(
                f"{k}={v}" for k, v in (auth.cookies or {}).items()
            )

        # Attacker identity for the id-echo oracle: the caller's own id values (from the
        # JWT + its registered canaries). A GET that echoes a FOREIGN id back is a proven
        # cross-user read; knowing our own ids lets is_foreign exclude /users/{me}.
        _token = _bearer_token_from_headers(auth_headers) or getattr(sess, "token", None)
        _own_canaries = [m for m in role_manager.canaries().get(role, []) if m]
        identity = extract_identity(_token, extra=_own_canaries)

        for ep in endpoint_map.endpoints:
            if ep.method.upper() not in ("POST", "PUT", "PATCH", "DELETE", "GET"):
                continue
            # The Endpoint model exposes ``examples`` (concrete observed URLs) + a
            # ``path_template``; it has no ``.url``/``.parameters`` — referencing those
            # (as the original code did) threw on every endpoint and made this whole stage
            # a silent no-op. Build the URL from the first example, else base_url+template.
            url = str(
                (ep.examples[0] if getattr(ep, "examples", None) else None)
                or (endpoint_map.base_url.rstrip("/") + ep.path_template)
            )

            # Gather candidate ID params from the endpoint's known parameters (Param.name).
            id_params = []
            for param in (getattr(ep, "params", None) or []):
                pname = getattr(param, "name", "") or (
                    param.get("name", "") if isinstance(param, dict) else str(param))
                if pname and (_ID_PARAM_PAT.search(pname) or _GENERIC_ID_PAT.search(pname)):
                    id_params.append(pname)

            # Also check path for {id} placeholders
            path_id_params = re.findall(r'\{(\w*id\w*)\}', ep.path_template or "", re.IGNORECASE)
            id_params = list(set(id_params + path_id_params))
            if not id_params:
                continue

            # Probe with 5 neighboring IDs that don't belong to this role
            neighbor_ids = list(range(1, 20, 4)) + [100, 500, 1000, 9999]
            for test_id in neighbor_ids[:6]:
                try:
                    data = {p: str(test_id) for p in id_params}
                    probe_url = re.sub(r'\{[^}]+\}', str(test_id), url)
                    # Concrete URL the object actually lives at — used as the finding
                    # endpoint so the escalation seed has a REAL id to sweep (a raw
                    # ``{id}`` template can't be swept). If the id went into the path the
                    # substitution already made it concrete; otherwise put it in the query.
                    concrete_url = probe_url
                    if probe_url == url and data:
                        sep = "&" if "?" in concrete_url else "?"
                        concrete_url = concrete_url + sep + urlencode(data)

                    if ep.method.upper() in ("GET", "DELETE"):
                        resp = await client.request(
                            ep.method.upper(), probe_url,
                            params=data if ep.method.upper() == "GET" else None,
                            headers=auth_headers, timeout=8,
                        )
                    else:
                        resp = await client.request(
                            ep.method.upper(), probe_url,
                            json=data, headers=auth_headers, timeout=8,
                        )
                    checked += 1
                    method = ep.method.upper()

                    if resp.status_code not in (200, 201, 204):
                        continue
                    body = resp.text[:2000]

                    if method == "GET":
                        # ID-ECHO ORACLE (replaces the old "200 + non-empty body" heuristic):
                        # a read is a CONFIRMED cross-user leak only when the response echoes
                        # the FOREIGN id we requested (ok ∧ valid-object ∧ id(resp)==req ∧
                        # req is not our own id). That is the differential that rules out a
                        # 200 returning an own-scoped/placeholder object. CONFIRMED so
                        # _bola_read_seeds picks it up and the mass-PII ladder escalates it.
                        try:
                            parsed = resp.json()
                        except Exception:
                            parsed = None
                        if parsed is None:
                            continue
                        echo = id_echo_check(str(test_id), identity, parsed)
                        if not (echo.echoed and echo.is_foreign):
                            continue  # no id-echo → not a proven read (B5 PII fallback covers the rest)
                        findings.append(Finding(
                            scanner="param_bola_sweep",
                            category="access-control",
                            name=f"BOLA via {', '.join(id_params)} parameter ({urlparse(url).path})",
                            description=(
                                f"GET {url} with {data} as role '{role}' returned HTTP "
                                f"{resp.status_code} for a FOREIGN object id (id-echo: the "
                                f"response object's own id == the requested id {test_id}, which "
                                f"is not this caller's id). The server did not verify object "
                                f"ownership — an authenticated user reads any other user's "
                                f"object by supplying their id."
                            ),
                            severity=Severity.CRITICAL,
                            cvss=Severity.CRITICAL.baseline_cvss,
                            target=endpoint_map.base_url,
                            host=urlparse(url).hostname or "",
                            endpoint=concrete_url,
                            finding_status=FindingStatus.CONFIRMED,
                            tags=["bola", "idor", "a01", "broken-access-control"],
                            remediation=(
                                "Validate that the authenticated user owns or is authorized "
                                "to access the requested object ID before returning it."
                            ),
                            raw={"url": concrete_url, "params": data, "status": resp.status_code,
                                 "method": "GET", "response_id": echo.response_id,
                                 "response_snippet": body[:200], "role": role},
                            oracle_type=OracleType.DIFFERENTIAL,
                            evidence=Evidence(content_markers=[
                                f"requested_id={test_id}", f"response_id={echo.response_id}",
                                f"status={resp.status_code}"]),
                        ))
                        break  # one finding per endpoint
                    else:
                        # WRITE-method param BOLA (POST/PUT/PATCH/DELETE). A 2xx is only
                        # ACKNOWLEDGEMENT — attempt cross-identity read-back (proof-by-write).
                        if len(body.strip()) > 10 and body.strip() not in ("{}", "[]", "null"):
                            # Attempt proof-by-write: read back as victim/observer
                            xres = None
                            try:
                                xres = await confirm_cross_identity(
                                    role_manager, url, method,
                                    attacker=role,
                                    markers=[str(test_id)],
                                    timeout=8.0,
                                )
                            except Exception:
                                logger.debug("suppressed exception", exc_info=True)

                            if xres and xres.confirmed:
                                sev = Severity.CRITICAL
                                status_tag = FindingStatus.CONFIRMED
                                desc_suffix = (
                                    f"Cross-identity read-back CONFIRMED the write took effect "
                                    f"(observer={xres.observer}, status={xres.status})."
                                )
                                readback_raw = "confirmed"
                            else:
                                sev = Severity.HIGH
                                status_tag = FindingStatus.POTENTIAL
                                note = xres.note if xres else "readback not attempted"
                                desc_suffix = (
                                    f"Execution is UNVERIFIED (2xx is acknowledgement, not proof). "
                                    f"Readback: {note}"
                                )
                                readback_raw = "unconfirmed"

                            findings.append(Finding(
                                scanner="param_bola_sweep",
                                category="access-control",
                                name=f"Write-BOLA via {', '.join(id_params)} parameter ({urlparse(url).path})",
                                description=(
                                    f"{method} {url} with {data} as role '{role}' returned "
                                    f"HTTP {resp.status_code} for a foreign object id. "
                                    f"{desc_suffix}"
                                ),
                                severity=sev,
                                cvss=sev.baseline_cvss,
                                target=endpoint_map.base_url,
                                host=urlparse(url).hostname or "",
                                endpoint=concrete_url,
                                finding_status=status_tag,
                                tags=["bola", "idor", "a01", "broken-access-control", "write-bola"],
                                remediation=(
                                    "Validate that the authenticated user owns or is authorized "
                                    "to modify the requested object ID before processing the write."
                                ),
                                raw={"url": url, "params": data, "status": resp.status_code,
                                     "method": method, "response_snippet": body[:200], "role": role,
                                     "readback": readback_raw},
                                oracle_type=OracleType.BINARY,
                                evidence=Evidence(content_markers=[
                                    f"id={test_id}", f"status={resp.status_code}",
                                    f"readback={readback_raw}"]),
                            ))
                            break  # one finding per endpoint
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
    except Exception:
        logger.debug("suppressed exception", exc_info=True)
    finally:
        await client.aclose()

    return findings, {
        "ok": True, "checked": checked, "findings": len(findings),
    }
async def _stage_bfla(role_manager, job, endpoint_map, settings, staging):
    """L4 — BFLA (function-level authz). Read functions always; writes only with staging."""
    if len(role_manager.list_roles()) < 2:
        return [], {"ok": True, "skipped": "needs a privilege gradient (>=2 roles)", "findings": 0}
    from ...access_control import BflaAgent
    from ...access_control.models import AccessControlConfig
    from ...correlation import finding_from_access_control

    cfg = settings.access_control_config() if hasattr(settings, "access_control_config") \
        else AccessControlConfig()
    report = await BflaAgent(role_manager, cfg).run(
        endpoint_map, staging=staging, timeout=getattr(settings, "scan_timeout", 300))
    findings = [finding_from_access_control(f) for f in report.findings]
    return findings, {"ok": True, "findings": len(findings), "staging": staging}
async def _stage_canary_create(role_manager, job, endpoint_map, settings):
    """L5 — owner-field-less BOLA via canary-CREATE. Active (writes) → callers gate on active."""
    if len(role_manager.list_roles()) < 2:
        return [], {"ok": True, "skipped": "needs two identities", "findings": 0}
    from ...access_control import CanaryCreateAgent
    from ...access_control.models import AccessControlConfig
    from ...correlation import finding_from_access_control

    cfg = settings.access_control_config() if hasattr(settings, "access_control_config") \
        else AccessControlConfig()
    report = await CanaryCreateAgent(role_manager, cfg).run(
        endpoint_map, staging=True, timeout=getattr(settings, "scan_timeout", 300))
    findings = [finding_from_access_control(f) for f in report.findings]
    return findings, {"ok": True, "findings": len(findings)}
