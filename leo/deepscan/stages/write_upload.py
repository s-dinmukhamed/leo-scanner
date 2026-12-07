"""Deep-scan stage family: write_upload.

Carved out of ``orchestrator.py``. Self-contained ``_stage_*`` detectors — see
``deepscan.contract`` for the return contract. Pulled into the orchestrator via
``from .stages.write_upload import *`` (hence the explicit ``__all__``).
"""
from __future__ import annotations

import hashlib
import logging
import uuid
from typing import TYPE_CHECKING
from urllib.parse import urlparse

import httpx

from ...massassign import MassAssignConfig, MassAssignScanner
from ...models import Finding
from ...admin_recon import _SPA_SHELL_RE

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ...auth import RoleManager
    from ...models import ScanJob

from ..constants import *  # noqa: F401,F403
from ..findings import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.deepscan.stages.write_upload")

__all__ = [
    '_stage_unauth_write',
    '_stage_file_upload',
    '_stage_massassign',
    '_stage_upload_path_traversal',
    '_stage_upload_content_type_trust',
]


async def _stage_unauth_write(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Probe write endpoints (PATCH/POST/PUT/DELETE) without any authentication token.

    A correctly protected endpoint returns 401 or 403. Any other 2xx or 422 response
    means the server accepted the request without verifying identity — BOLA write /
    Broken Function-Level Authorization class. 422 (Unprocessable Entity) counts because
    it means the server validated the payload (reached business logic) without auth.

    Probes are minimal and non-destructive: a small sentinel JSON body is sent.
    The sentinel key (__vulnscan__) is not a real field on any known schema.
    """
    all_write_eps = [
        e for e in endpoint_map.endpoints
        if e.method.upper() in _WRITE_METHODS and e.examples
    ]
    # Drop auth/onboarding/public-intake endpoints — they are *meant* to accept an
    # anonymous write, so a 2xx there is by design, not broken access control.
    write_eps = [
        e for e in all_write_eps
        if not _is_auth_or_onboarding_path(urlparse(e.examples[0]).path)
    ]
    exempted = len(all_write_eps) - len(write_eps)
    if not write_eps:
        return [], {
            "ok": True,
            "skipped": "no write endpoints in surface",
            "auth_onboarding_exempted": exempted,
            "findings": 0,
        }

    findings: list[Finding] = []
    probed = 0
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    }

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for ep in write_eps[:_MAX_UNAUTH_WRITE_ENDPOINTS]:
            url = ep.examples[0]
            method = ep.method.upper()
            probed += 1
            try:
                if method == "DELETE":
                    resp = await client.request(method, url, headers=headers, timeout=10.0)
                else:
                    resp = await client.request(
                        method, url, content=_WRITE_SENTINEL, headers=headers, timeout=10.0
                    )
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue

            # 401/403 = properly protected — skip
            if resp.status_code in (401, 403):
                continue
            # 404/405/301/302 = route doesn't exist / method not allowed / redirect — skip
            if resp.status_code in (404, 405) or resp.status_code >= 500:
                if resp.status_code == 500:
                    # 500 on write without auth = server reached business logic → notable
                    findings.append(_unauth_write_finding(method, url, resp.status_code,
                                                          "server returned 500 (reached business logic before auth check)"))
                continue
            # 2xx or 422 = auth not required! ...unless the response is the client-side
            # SPA app-shell (Next.js/React/Nuxt/Remix/Angular serve the identical shell
            # for EVERY method on a page route — the server never dispatched this as a
            # write at all). Caught live: quick-offer.ru returned 200 text/html (the
            # Next.js shell, __NEXT_DATA__ present) for a POST to /profession/list, a
            # client-side browse-by-letter route, not a write API — 13 fake CRITICALs.
            body_sample = (resp.text or "")[:2000]
            if _SPA_SHELL_RE.search(body_sample):
                continue
            if 200 <= resp.status_code < 300 or resp.status_code == 422:
                note = (
                    "validation error (server processed the request without auth check)"
                    if resp.status_code == 422
                    else "server accepted the write without any authentication"
                )
                findings.append(_unauth_write_finding(method, url, resp.status_code, note))

    return findings, {
        "ok": True,
        "probed": probed,
        "findings": len(findings),
        "write_endpoints_in_surface": len(write_eps),
        "auth_onboarding_exempted": exempted,
    }
async def _stage_file_upload(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Probe upload sinks for insecure file upload (RCE / stored XSS / unrestricted).

    ACTIVE stage: it uploads small, benign, marker-only PoC files. Oracle is a
    read-back — a finding is emitted only when the stored file is fetched and the
    server is shown to execute it (RCE), render it (stored XSS), or serve it back
    verbatim (unrestricted upload). No read-back → no finding (zero-FP).
    """
    candidates = [
        e for e in endpoint_map.endpoints
        if e.method.upper() in _UPLOAD_METHODS and e.examples and (
            _UPLOAD_HINT_RE.search(urlparse(e.examples[0]).path)
            or any(_UPLOAD_HINT_RE.search(p.name) for p in e.params)
        )
    ]
    if not candidates:
        return [], {"ok": True, "skipped": "no upload-looking endpoints in surface",
                    "findings": 0}

    base_url = endpoint_map.base_url or job.target
    findings: list[Finding] = []
    attempts = 0
    probed_endpoints = 0
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Accept": "*/*"}

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=15.0, verify=False  # noqa: S501
    ) as client:
        for ep in candidates[:_MAX_UPLOAD_ENDPOINTS]:
            if attempts >= _MAX_UPLOAD_ATTEMPTS:
                break
            url = ep.examples[0]
            probed_endpoints += 1
            marker = hashlib.sha1(
                f"{job.job_id}|{url}".encode()
            ).hexdigest()[:10]
            payloads = _upload_payloads(marker)
            for p in payloads:
                p["marker"] = marker
            ep_confirmed = False
            for field in _upload_field_names(ep):
                if ep_confirmed or attempts >= _MAX_UPLOAD_ATTEMPTS:
                    break
                for payload in payloads:
                    if attempts >= _MAX_UPLOAD_ATTEMPTS:
                        break
                    attempts += 1
                    filename = f"tmp{marker}{payload['ext']}"
                    files = {field: (filename, payload["body"], payload["ct"])}
                    try:
                        up = await client.post(
                            url, files=files, headers=headers, timeout=15.0
                        )
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                        continue
                    if not (200 <= up.status_code < 300):
                        continue
                    stored_urls = _upload_candidate_urls(up, base_url, marker)
                    for stored_url in stored_urls:
                        try:
                            got = await client.get(
                                stored_url, headers=headers, timeout=15.0,
                                follow_redirects=True,
                            )
                        except Exception:
                            logger.debug("suppressed exception", exc_info=True)
                            continue
                        if got.status_code >= 400:
                            continue
                        finding = _file_upload_finding(url, stored_url, field, payload, got)
                        if finding is not None:
                            findings.append(finding)
                            ep_confirmed = True
                            break
                    if ep_confirmed:
                        break

    return findings, {
        "ok": True,
        "upload_endpoints_in_surface": len(candidates),
        "endpoints_probed": probed_endpoints,
        "upload_attempts": attempts,
        "findings": len(findings),
    }
async def _stage_massassign(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, target_roles: list[str],
) -> tuple[list, dict]:
    """Mass-assignment privilege escalation on a self-account update endpoint (ACTIVE write)."""
    if not target_roles:
        return [], {"ok": True, "skipped": "no roles", "findings": 0}
    pair = _detect_profile_update_pair(endpoint_map)
    if pair is None:
        return [], {"ok": True, "skipped": "no self-profile update endpoint detected", "findings": 0}
    profile_url, update_url = pair
    findings: list = []
    per_role: dict = {}
    for role in target_roles:
        hit = 0
        for marker in _MASSASSIGN_MARKERS:
            cfg = MassAssignConfig(
                update_url=update_url, profile_url=profile_url, marker_field=marker,
                active=True, staging=True,
            )
            try:
                result = await MassAssignScanner(role_manager, cfg).run(job.job_id, role)
            except Exception as exc:  # defensive: one role/marker must not abort the stage
                logger.exception("deep_scan: mass-assign failed for role %s", role)
                per_role[role] = f"error: {exc}"
                break
            if result.findings:
                findings.extend(result.findings)
                hit += len(result.findings)
                break  # privesc confirmed for this role — stop probing markers
        per_role.setdefault(role, hit)
    return findings, {
        "ok": True, "findings": len(findings),
        "profile_url": profile_url, "update_url": update_url, "roles": per_role,
    }
async def _stage_upload_path_traversal(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Path traversal via the uploaded file's FILENAME (Phase 1.6, ACTIVE write).

    Distinct from Content-Type trust (Phase 2.2): this targets the ``filename``
    a client controls in a multipart upload — e.g. ``../../../../etc/passwd`` or
    ``../uploads/other-user-file.jpg`` — rather than the MIME type. Reuses the
    exact LFI payload matrix + zero-FP file-signature oracle already proven for
    query-param LFI (``webinject.payloads``): if the traversed filename causes
    the server to ECHO a system file's content back, that's decisive. A pure
    write-side traversal (silently overwriting another user's file with no
    readback) is NOT provable this way — only the read-confirmable case.
    """
    from ...webinject.payloads import lfi_confirms, lfi_probes

    cands = _upload_endpoints(endpoint_map)
    if not cands:
        return [], {"ok": True, "skipped": "no upload endpoints in surface", "findings": 0}

    probes = lfi_probes()
    findings: list[Finding] = []
    probed = 0
    async with httpx.AsyncClient(
        follow_redirects=True, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for e in cands[:5]:  # bounded — upload endpoints are rare on a real surface
            url = e.examples[0]
            for probe in probes:
                probed += 1
                try:
                    resp = await client.post(
                        url, files={"file": (probe.payload, b"test-content\n",
                                              "text/plain")},
                    )
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if resp.status_code >= 500:
                    continue
                if lfi_confirms(resp.text, probe):
                    findings.append(_upload_traversal_finding(url, probe.payload))
                    break  # one confirmed traversal per endpoint is enough
    return findings, {
        "ok": True, "probed": probed, "endpoints_tried": len(cands[:5]),
        "findings": len(findings),
    }
async def _stage_upload_content_type_trust(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Upload an .html file with ``Content-Type: text/html`` and check whether the
    server serves it back with that same, unsandboxed Content-Type (Phase 2.2,
    ACTIVE write). Distinct from Phase 1.6 (filename path traversal): here the
    filename is safe, only the client-declared MIME type is malicious.
    """
    cands = _upload_endpoints(endpoint_map)
    if not cands:
        return [], {"ok": True, "skipped": "no upload endpoints in surface", "findings": 0}

    base = endpoint_map.base_url or job.target
    findings: list[Finding] = []
    probed = 0
    async with httpx.AsyncClient(
        follow_redirects=True, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for e in cands[:5]:  # bounded — upload endpoints are rare on a real surface
            probed += 1
            url = e.examples[0]
            token = uuid.uuid4().hex[:12]
            filename = f"probe-{token}.html"
            html = f"<html><body>{token}</body></html>"
            try:
                resp = await client.post(
                    url, files={"file": (filename, html.encode(), "text/html")},
                )
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            if resp.status_code >= 400:
                continue
            upload_url = _extract_upload_url(base, resp.text, token) or _extract_upload_url(
                base, resp.text, filename
            )
            if not upload_url:
                continue
            try:
                served = await client.get(upload_url)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            content_type = served.headers.get("content-type", "")
            if served.status_code == 200 and "text/html" in content_type.lower():
                findings.append(_upload_content_type_finding(url, upload_url, content_type))
    return findings, {"ok": True, "probed": probed, "endpoints_tried": len(cands[:5]),
                      "findings": len(findings)}
