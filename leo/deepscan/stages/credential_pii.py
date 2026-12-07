"""Deep-scan stage family: credential_pii.

Carved out of ``orchestrator.py``. Self-contained ``_stage_*`` detectors — see
``deepscan.contract`` for the return contract. Pulled into the orchestrator via
``from .stages.credential_pii import *`` (hence the explicit ``__all__``).
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Optional
from urllib.parse import urlparse

import httpx

from ...auth import AuthError
from ...models import Evidence, Finding, FindingStatus, OracleType, Severity
from ...js_config_recon import _SCRIPT_SRC_RE

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ...auth import RoleManager
    from ...models import ScanJob

from ..constants import *  # noqa: F401,F403
from ..findings import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.deepscan.stages.credential_pii")

__all__ = [
    '_stage_credential_scan',
    '_stage_authed_credential_scan',
    '_stage_secret_chain',
    '_stage_otp_disclosure',
]


async def _stage_credential_scan(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """GET-probe endpoints and scan response bodies for credential + bulk-PII exposure.

    Three oracles over one read-only GET pass:
      1. Bulk credential dump — many password/hash fields = a user-table dump
         (VAmPI /users/v1/_debug; example.com C3).
      2. Bulk PII table — many personal-data records with NO credential material
         (a reference target /api-public/teachers/ + /invite/history/). The credential
         patterns miss these; the PII field-key counter catches them.
      3. Credential material — VK silent_tokens, JWTs, API keys, DB URIs, etc.
         embedded in an unauthenticated response ("token returned via IDOR").

    Read-only GET probes only. Response bodies are scanned for patterns then discarded —
    only the finding (pattern type + endpoint + hit count) is retained, never raw values.
    """
    get_eps = [
        e for e in endpoint_map.endpoints
        if e.method.upper() == "GET" and e.examples
    ]

    findings: list[Finding] = []
    probed = 0
    CRED_CAP = 80  # max surface endpoints to probe (keep this stage bounded)

    # Probe the crawled GET surface PLUS a curated set of config/system JSON APIs on the
    # origin, so a secret shipped in a config body is caught even when discovery never
    # linked the path (a reference target C4/C6). Config paths are appended after the surface.
    base = (getattr(endpoint_map, "base_url", "") or getattr(job, "target", "") or "").rstrip("/")
    origin = ""
    if base:
        pr = urlparse(base if "://" in base else f"https://{base}")
        origin = f"{pr.scheme}://{pr.netloc}"
    config_urls = [origin + p for p in _CONFIG_API_PATHS] if origin else []
    probe_urls: list[str] = []
    for u in [e.examples[0] for e in get_eps[:CRED_CAP]] + config_urls:
        if u not in probe_urls:
            probe_urls.append(u)
    if not probe_urls:
        return [], {"ok": True, "skipped": "no GET endpoints in surface", "findings": 0}

    # De-dupe emitted findings by (kind, host): one leak of a given kind per host is
    # enough signal, and it stops the config-path wordlist from N-plicating one finding
    # when several paths alias the same body.
    emitted: set[tuple[str, str]] = set()

    def _emit(kind: str, finding: Finding) -> None:
        key = (kind, finding.host or "")
        if key not in emitted:
            emitted.add(key)
            findings.append(finding)

    headers = {"Accept": "application/json", "User-Agent": _LIVENESS_UA}

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for url in probe_urls:
            probed += 1
            try:
                resp = await client.get(url, headers=headers, timeout=10.0)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            if resp.status_code != 200:
                continue
            body = resp.text
            if not body:
                continue
            if not _is_credential_scannable(url, resp):
                continue  # static JS/CSS artifact — i18n strings false-positive the oracles
            # Sentry DSN — cheap, high-value, event-injection class (checked first).
            if _SENTRY_DSN_RE.search(body):
                _emit("sentry", _sentry_dsn_finding(url))
            # Bulk user-table dump (many password fields) — highest signal.
            pw_records = len(_BULK_CRED_RE.findall(body))
            if pw_records >= _BULK_CRED_MIN:
                _emit("bulk_cred", _bulk_credential_dump_finding(url, pw_records))
                continue
            # Bulk PII table (many personal-data records, no credential material) — the
            # /api-public/teachers/ + /invite/history/ class the credential patterns miss.
            pii_hits = len(_PII_FIELD_RE.findall(body))
            if pii_hits >= _BULK_PII_MIN:
                _emit("bulk_pii", _bulk_pii_dump_finding(
                    url, pii_hits, bool(_PII_NATIONAL_ID_RE.search(body))
                ))
                continue
            matched: list[str] = []
            for pat in _CRED_PATTERNS:
                if pat.search(body):
                    matched.append(pat.pattern[:60])
            if not matched:
                continue
            host = urlparse(url).hostname or ""
            _emit("cred_material", Finding(
                scanner="credential_scan",
                category="pii-exposure",
                target=url,
                host=host,
                endpoint=url,
                name=f"Credential/token material in unauthenticated response: {urlparse(url).path}",
                description=(
                    f"The unauthenticated response from {url} contains patterns that match "
                    "credential material (OAuth tokens, JWTs, API keys). "
                    "The raw values are NOT stored — only the pattern match is reported."
                ),
                severity=Severity.CRITICAL,
                cvss=9.1,
                tags=["credential-exposure", "pii", "unauthenticated", "idor"],
                remediation=(
                    "Do not store OAuth tokens, JWTs, or API keys in database fields that "
                    "are returned via API responses. Apply authentication to this endpoint. "
                    "Rotate any exposed credentials immediately."
                ),
                raw={"url": url, "patterns_matched": matched},
                oracle_type=OracleType.CONTENT,
                finding_status=FindingStatus.CONFIRMED,
                evidence=Evidence(content_markers=matched[:5]),
            ))

    return findings, {
        "ok": True,
        "probed": probed,
        "findings": len(findings),
        "get_endpoints_scanned": len(get_eps[:CRED_CAP]),
        "config_paths_probed": len(config_urls),
    }
async def _stage_authed_credential_scan(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, target_roles: list[str],
) -> tuple[list[Finding], dict]:
    """AUTHENTICATED variant of credential_scan (Phase 1.1 + 1.3 partial).

    _stage_credential_scan only ever probes anonymously, so a plaintext password
    field or bulk PII table visible ONLY to a logged-in caller (the neurokids.kz
    /api/admin/users 'passwordString' class) was invisible — the anonymous probe
    gets a 401/403 and never sees the body. This stage re-probes the same GET
    surface AS each configured role and applies the same bulk-dump pattern oracles,
    plus a NEW single-occurrence plaintext-password check (a role legitimately
    seeing many records in bulk is not itself the bug; a raw, non-hash password
    VALUE being present in any API response always is, regardless of scale).

    Read-only GET using an already-authenticated session — no write side effects,
    so this runs unconditionally (not active-gated), same as access_control/bola.
    """
    if not target_roles:
        return [], {"ok": True, "skipped": "no roles", "findings": 0}

    get_eps = [e for e in endpoint_map.endpoints if e.method.upper() == "GET" and e.examples]
    if not get_eps:
        return [], {"ok": True, "skipped": "no GET endpoints in surface", "findings": 0}

    CRED_CAP = 40  # bounded per role — this stage probes once per role, keep it cheap
    probe_urls: list[str] = []
    for u in [e.examples[0] for e in get_eps[:CRED_CAP]]:
        if u not in probe_urls:
            probe_urls.append(u)

    roles_checked = target_roles[:3]  # bounded — don't multiply cost by every role
    findings: list[Finding] = []
    emitted: set[tuple[str, str, str]] = set()  # (kind, host, role)

    def _emit(kind: str, role: str, finding: Finding) -> None:
        key = (kind, finding.host or "", role)
        if key not in emitted:
            emitted.add(key)
            findings.append(finding)

    probed = 0
    for role in roles_checked:
        for url in probe_urls:
            probed += 1
            try:
                resp = await role_manager.request_as(role, "GET", url, timeout=10.0)
            except (httpx.HTTPError, AuthError):
                logger.debug("suppressed exception", exc_info=True)
                continue
            if resp.status_code != 200:
                continue
            body = resp.text
            if not body:
                continue
            if not _is_credential_scannable(url, resp):
                continue  # static JS/CSS artifact — i18n strings false-positive the oracles

            for m in _PASSWORD_FIELD_VALUE_RE.finditer(body):
                if _is_plaintext_password_value(m.group(1)):
                    _emit("plaintext_password", role, _plaintext_password_finding(url, role))
                    break

            pw_records = len(_BULK_CRED_RE.findall(body))
            if pw_records >= _BULK_CRED_MIN:
                _emit("bulk_cred", role,
                      _bulk_credential_dump_finding(url, pw_records, role=role))
                continue
            pii_hits = len(_PII_FIELD_RE.findall(body))
            if pii_hits >= _BULK_PII_MIN:
                _emit("bulk_pii", role, _bulk_pii_dump_finding(
                    url, pii_hits, bool(_PII_NATIONAL_ID_RE.search(body)), role=role,
                ))

    return findings, {
        "ok": True,
        "probed": probed,
        "findings": len(findings),
        "roles_checked": roles_checked,
        "get_endpoints_scanned": len(probe_urls),
    }
async def _stage_secret_chain(
    job: "ScanJob", endpoint_map,
    role_manager: "Optional[RoleManager]" = None,
    target_roles: "Optional[list[str]]" = None,
) -> tuple[list[Finding], dict]:
    """JS-leaked credential → forge/use → confirm real access (Gap: JWT/OAuth chain).

    Fetches the target's homepage and JS bundles, extracts JWT signing keys and OAuth
    client_secrets using dedicated patterns, then attempts a BINARY access oracle:

      - JWT signing key: forge an HS256 token, GET authed surface endpoints.
        CONFIRMED if HTTP 200 + body ≥ 20 bytes.
      - OAuth client_secret: POST client_credentials to the target's token endpoint.
        CONFIRMED if an access_token is returned.

    Active-gated: only runs when active=True (sends forged JWTs to the TARGET).
    Only emits CONFIRMED findings; unconfirmed keys are left to jsrecon's static
    finding. Secret values are never stored; outputs are masked.
    """
    from ...jsrecon.secret_chain import (
        chain_jwt_key,
        chain_oauth_secret,
        chain_raw_bearer,
        chain_supabase_signup,
        extract_bearer_candidates,
        extract_jwt_key_candidates,
        extract_oauth_credentials,
        extract_supabase_config,
    )

    base = endpoint_map.base_url.rstrip("/")
    parsed_base = urlparse(base)
    base_host = parsed_base.hostname or ""
    scheme = parsed_base.scheme or "https"
    findings: list[Finding] = []
    fetch_headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                     "Accept": "text/html,application/javascript"}

    # Collect GET surface URLs for JWT probe (authed API endpoints)
    surface_urls: list[str] = [
        e.examples[0]
        for e in endpoint_map.endpoints
        if e.method.upper() == "GET" and e.examples
    ]

    js_texts: list[str] = []
    async with httpx.AsyncClient(
        follow_redirects=True, timeout=12.0, verify=False  # noqa: S501
    ) as client:
        # Fetch homepage and up to 5 JS bundles
        try:
            home = await client.get(base, headers=fetch_headers, timeout=10.0)
            html = home.text
        except Exception:
            return [], {"ok": True, "skipped": "homepage unreachable", "findings": 0}
        js_texts.append(html)
        fetched = 0
        for m in _SCRIPT_SRC_RE.finditer(html):
            if fetched >= 5:
                break
            src = m.group(1)
            if src.startswith("//"):
                src = f"{scheme}:{src}"
            elif src.startswith("/"):
                src = f"{scheme}://{parsed_base.netloc}{src}"
            elif not src.startswith("http"):
                src = f"{base}/{src}"
            src_host = urlparse(src).hostname or ""
            if src_host != base_host:
                continue
            try:
                resp = await client.get(src, headers=fetch_headers, timeout=10.0)
                if resp.status_code == 200:
                    js_texts.append(resp.text)
                    fetched += 1
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue

        # Extract candidates from all fetched text
        seen_jwt: set[str] = set()
        seen_oauth: set[str] = set()
        seen_bearer: set[str] = set()
        seen_supa: set[tuple[str, str]] = set()
        jwt_candidates: list[str] = []
        oauth_candidates: list[tuple[str, str]] = []
        bearer_candidates: list[str] = []
        supabase_configs: list[tuple[str, str]] = []
        for text in js_texts:
            for val in extract_jwt_key_candidates(text):
                if val not in seen_jwt:
                    seen_jwt.add(val)
                    jwt_candidates.append(val)
            for cid, csec in extract_oauth_credentials(text):
                if csec not in seen_oauth:
                    seen_oauth.add(csec)
                    oauth_candidates.append((cid, csec))
            for tok in extract_bearer_candidates(text):
                if tok not in seen_bearer:
                    seen_bearer.add(tok)
                    bearer_candidates.append(tok)
            for u, k in extract_supabase_config(text):
                if (u, k) not in seen_supa:
                    seen_supa.add((u, k))
                    supabase_configs.append((u, k))

        if not (jwt_candidates or oauth_candidates or bearer_candidates or supabase_configs):
            return [], {"ok": True, "jwt_candidates": 0, "oauth_candidates": 0,
                        "bearer_candidates": 0, "supabase_configs": 0, "findings": 0}

        confirmed = 0
        seated: list[str] = []
        # JWT chain
        for value in jwt_candidates[:6]:
            try:
                result = await chain_jwt_key(client, value, surface_urls)
            except Exception as exc:
                logger.debug("secret_chain jwt_key error: %s", exc)
                continue
            if result.confirmed:
                findings.append(_secret_chain_finding(result, base, base_host))
                confirmed += 1
                seat = _seat_chain_role(role_manager, target_roles, result, base_host)
                if seat:
                    seated.append(seat)
                    findings.append(_seated_session_finding(seat, result, base, base_host))

        # OAuth chain
        for cid, csec in oauth_candidates[:4]:
            try:
                result = await chain_oauth_secret(client, cid, csec, base)
            except Exception as exc:
                logger.debug("secret_chain oauth error: %s", exc)
                continue
            if result.confirmed:
                findings.append(_secret_chain_finding(result, base, base_host))
                confirmed += 1
                seat = _seat_chain_role(role_manager, target_roles, result, base_host)
                if seat:
                    seated.append(seat)
                    findings.append(_seated_session_finding(seat, result, base, base_host))

        # Raw-bearer chain: a leaked live session / service_role JWT replayed against the
        # target's authed surface (differential-guarded — 200 with it, not-200 without).
        for tok in bearer_candidates[:6]:
            try:
                result = await chain_raw_bearer(client, tok, surface_urls)
            except Exception as exc:
                logger.debug("secret_chain raw_bearer error: %s", exc)
                continue
            if result.confirmed:
                findings.append(_secret_chain_finding(result, base, base_host))
                confirmed += 1
                seat = _seat_chain_role(role_manager, target_roles, result, base_host)
                if seat:
                    seated.append(seat)
                    findings.append(_seated_session_finding(seat, result, base, base_host))

        # Supabase anon-key chain: GoTrue self-signup at the project URL → a minted user
        # session. Egress goes to the Supabase project, not the target base.
        for supa_url, anon_key in supabase_configs[:3]:
            try:
                result = await chain_supabase_signup(client, supa_url, anon_key)
            except Exception as exc:
                logger.debug("secret_chain supabase error: %s", exc)
                continue
            if result.confirmed:
                findings.append(_secret_chain_finding(result, base, base_host))
                confirmed += 1
                seat = _seat_chain_role(role_manager, target_roles, result, base_host)
                if seat:
                    seated.append(seat)
                    findings.append(_seated_session_finding(seat, result, base, base_host))

    return findings, {
        "ok": True,
        "jwt_candidates": len(jwt_candidates),
        "oauth_candidates": len(oauth_candidates),
        "bearer_candidates": len(bearer_candidates),
        "supabase_configs": len(supabase_configs),
        "confirmed": confirmed,
        "seated_roles": seated,
        "findings": len(findings),
    }
async def _stage_otp_disclosure(
    job: "ScanJob", endpoint_map, role_manager: "RoleManager", target_roles: list[str]
) -> tuple[list[Finding], dict]:
    """Probe POST/PUT endpoints that look like OTP generators; flag secret-code-in-response."""
    findings: list[Finding] = []
    client = httpx.AsyncClient(timeout=10, verify=False, follow_redirects=True)
    checked = 0
    try:
        for ep in endpoint_map.endpoints:
            if ep.method.upper() not in ("POST", "PUT", "GET"):
                continue
            path = (ep.path_template or "").lower()
            # Only probe paths that look like OTP/auth/verify flows
            if not any(kw in path for kw in (
                "otp", "code", "verify", "confirm", "token", "sms", "email",
                "auth", "login", "register", "signup", "reset", "activate",
                "link", "connect", "bind",
            )):
                continue
            url = (ep.examples[0] if ep.examples else endpoint_map.base_url.rstrip("/") + ep.path_template)
            try:
                # Try unauthenticated first
                for role in ([None] + (target_roles or [])):
                    headers: dict = {}
                    if role:
                        try:
                            sess = await role_manager.get_session(role)
                            auth = sess.as_scan_auth()
                            headers = dict(auth.headers or {})
                            if auth.cookies:
                                headers["Cookie"] = "; ".join(
                                    f"{k}={v}" for k, v in (auth.cookies or {}).items()
                                )
                        except Exception:
                            logger.debug("suppressed exception", exc_info=True)
                            continue
                    resp = await client.request(
                        ep.method.upper(), url, headers=headers,
                        data={"phone": "70000000001"} if ep.method.upper() == "POST" else None,
                        timeout=8,
                    )
                    checked += 1
                    if resp.status_code not in (200, 201):
                        continue
                    try:
                        body = resp.json()
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                        continue

                    # Walk all keys in the JSON response
                    leaked: list[tuple[str, str]] = []
                    def _walk(obj, depth=0):
                        if depth > 8:
                            return
                        if isinstance(obj, dict):
                            for k, v in obj.items():
                                if _OTP_RESPONSE_KEYS.search(str(k)):
                                    val = str(v) if not isinstance(v, (dict, list)) else ""
                                    if val and _OTP_VALUE_PAT.match(val) and not _NOT_OTP.match(val):
                                        leaked.append((k, val))
                                _walk(v, depth + 1)
                        elif isinstance(obj, list):
                            for item in obj[:5]:
                                _walk(item, depth + 1)
                    _walk(body)

                    if leaked:
                        key_names = ", ".join(f'"{k}"' for k, _ in leaked)
                        findings.append(Finding(
                            scanner="otp_disclosure",
                            category="broken-auth",
                            name=f"OTP / secret-code disclosed in API response ({urlparse(url).path})",
                            description=(
                                f"The endpoint {url} returns {key_names} in the HTTP response body. "
                                f"Sample value(s): {leaked[:2]}. "
                                "An attacker who can invoke this endpoint (or intercept the response) "
                                "can use the disclosed code to verify/activate/bypass a step they should "
                                "not control — leading to account takeover, OTP bypass, or privilege "
                                "escalation without the user's device or inbox."
                            ),
                            severity=Severity.CRITICAL,
                            cvss=Severity.CRITICAL.baseline_cvss,
                            target=endpoint_map.base_url,
                            host=urlparse(url).hostname or urlparse(endpoint_map.base_url).hostname or "",
                            endpoint=url,
                            finding_status=FindingStatus.CONFIRMED,
                            tags=["otp-disclosure", "account-takeover", "a07", "broken-auth"],
                            remediation=(
                                "Never return OTP codes, verification tokens, or activation links "
                                "in the HTTP response. Send them out-of-band only (SMS, email). "
                                "The server should return only a success/failure status."
                            ),
                            raw={"url": url, "leaked_keys": leaked, "role": role},
                            oracle_type=OracleType.CONTENT,
                            evidence=Evidence(content_markers=[f"{k}={v}" for k, v in leaked[:3]]),
                        ))
                        break  # one finding per endpoint is enough
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
    finally:
        await client.aclose()
    return findings, {
        "ok": True, "checked": checked,
        "findings": len(findings),
    }
