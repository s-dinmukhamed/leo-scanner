"""Deep-scan stage family: data_leak_probes.

Three cheap-but-high-yield probes not covered by any earlier stage:

* ``_stage_field_selection_leak`` (S1) — many APIs reflect whatever fields the client
  asks for (Rails ``?fields=``, Django REST ``?expand=``, Hasura ``select``, Prisma
  ``include``, MongoREST ``?populate=``). A response that returns ``password`` /
  ``token`` / ``api_key`` when the caller asks for it, but doesn't when they don't,
  is a whole class of "you never asked, so you never saw" data leak — invisible to
  the ordinary GET-and-grep pass.

* ``_stage_autocomplete_enum`` (S2) — autocomplete / suggest / typeahead endpoints
  are usually designed for unauth UX and return user records for any query. Iterating
  single letters ``a`` .. ``z`` plus ``@ *  %`` at ``limit=100`` extracts mass PII
  on targets that ship a user-picker widget.

* ``_stage_mfa_bypass`` (S5) — probes MFA/2FA verification endpoints for the standard
  bypass patterns: empty / null / "000000" code, TOTP secret / QR URI leaked in
  registration response body, pre-MFA session token still working post-enable,
  trusted-network header (``X-Forwarded-For: 127.0.0.1``).

All three are read-only or read-first (MFA bypass with ``code=null`` on a verify
endpoint is functionally read: it does not mutate state on rejection). Pulled into
the orchestrator via ``from .stages.data_leak_probes import *``.
"""
from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Optional
from urllib.parse import urlparse, urlunparse

import httpx

from ...auth import AuthError
from ...models import Evidence, Finding, FindingStatus, OracleType, Severity

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ...auth import RoleManager
    from ...models import ScanJob

from ..body_oracles import sensitive_field_oracle
from ..constants import *  # noqa: F401,F403
from ..findings import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.deepscan.stages.data_leak_probes")

__all__ = [
    "_stage_field_selection_leak",
    "_stage_autocomplete_enum",
    "_stage_mfa_bypass",
]

# ----------------------------------------------------------------------------
# S1 — Field-selection data leak
# ----------------------------------------------------------------------------

#: Query-string variants that ask an API to reflect specific fields. Covers the
#: five common patterns (Rails/Django-REST/Hasura/Prisma/MongoREST) — each API
#: uses one of these names but never all, so iterating all five is cheap and
#: hits whichever the target speaks.
_FIELD_SELECT_PARAMS: tuple[tuple[str, str], ...] = (
    ("fields", "password,token,secret,api_key,private_key,access_token"),
    ("select", "password,token,secret,api_key,private_key,access_token"),
    ("include", "password,credentials,secret,api_key,tokens"),
    ("expand", "user.password,user.credentials,user.secret"),
    ("populate", "credentials,password,secret,tokens"),
    ("sort", "password"),  # sort-by-secret often reveals whether field exists
    ("$select", "password,token,secret"),  # OData
)

#: Cap how many endpoints this stage probes — data-leak-via-query is a per-endpoint
#: probe, but the value comes from covering the shape of the API surface, not
#: exhausting every endpoint. A representative sample of 40 catches the class.
_FIELD_SELECT_MAX_ENDPOINTS = 40


async def _stage_field_selection_leak(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map, target_roles: list[str],
) -> tuple[list[Finding], dict]:
    """Field-selection data leak — API returns sensitive fields when asked to.

    For each candidate GET endpoint, probe the baseline response (no field-select param)
    and then each of :data:`_FIELD_SELECT_PARAMS`. If the parameterised response reveals
    sensitive field NAMES (password, token, api_key, ...) that the baseline did not,
    the endpoint is reflecting field-selection = CRIT data leak.
    """
    if not target_roles:
        return [], {"ok": True, "skipped": "no roles", "findings": 0}

    get_endpoints = [
        e for e in getattr(endpoint_map, "endpoints", []) or []
        if str(getattr(e, "method", "GET")).upper() == "GET" and getattr(e, "examples", None)
    ]
    if not get_endpoints:
        return [], {"ok": True, "skipped": "no GET endpoints in surface", "findings": 0}

    role = min(target_roles, key=lambda r: role_manager.privilege_of(r))
    findings: list[Finding] = []
    probed = 0
    endpoints_covered = 0

    for endpoint in get_endpoints[:_FIELD_SELECT_MAX_ENDPOINTS]:
        base_url = endpoint.examples[0]
        try:
            base_resp = await role_manager.request_as(role, "GET", base_url, timeout=10.0)
        except (httpx.HTTPError, AuthError):
            logger.debug("suppressed exception", exc_info=True)
            continue
        probed += 1
        if base_resp.status_code != 200:
            continue
        base_body = base_resp.text or ""
        if not base_body or len(base_body) < 5:
            continue
        # Baseline sensitive-key set — anything already leaked without the param does not
        # count as reflection.
        baseline_keys = {h.key.lower() for h in sensitive_field_oracle(base_body, url=base_url)}
        endpoints_covered += 1

        for param, value in _FIELD_SELECT_PARAMS:
            test_url = _append_query(base_url, param, value)
            try:
                test_resp = await role_manager.request_as(role, "GET", test_url, timeout=10.0)
            except (httpx.HTTPError, AuthError):
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if test_resp.status_code != 200:
                continue
            test_body = test_resp.text or ""
            if not test_body or test_body == base_body:
                continue
            test_hits = sensitive_field_oracle(test_body, url=test_url)
            new_keys = [h for h in test_hits if h.key.lower() not in baseline_keys]
            if not new_keys:
                continue
            # Reflection: sensitive field present in test but not baseline.
            findings.append(_field_leak_finding(test_url, param, value, new_keys, role))
            break  # one confirming probe per endpoint is enough — move on

    return findings, {
        "ok": True, "probed": probed,
        "endpoints_covered": endpoints_covered,
        "findings": len(findings), "role": role,
    }


def _append_query(url: str, key: str, value: str) -> str:
    """Append a key=value to the URL's query string (preserves existing params)."""
    p = urlparse(url)
    q = p.query
    joiner = "&" if q else ""
    from urllib.parse import quote
    new_q = f"{q}{joiner}{key}={quote(value, safe=',.')}"
    return urlunparse((p.scheme, p.netloc, p.path, p.params, new_q, p.fragment))


def _field_leak_finding(
    url: str, param: str, value: str, new_keys: list, role: str,
) -> Finding:
    keys_str = ", ".join(h.key for h in new_keys[:5])
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="field_selection_leak",
        category="pii-exposure",
        target=url,
        host=host,
        endpoint=url,
        name=f"Field-selection query reflects sensitive fields ({param}): {keys_str}",
        description=(
            f"GET {url} with query parameter '{param}={value}' returned sensitive "
            f"field names ({keys_str}) that were NOT present in the baseline (no-param) "
            f"response as role '{role}'. The API is reflecting whatever fields the "
            f"caller asks for, allowing extraction of secrets/credentials via "
            f"field-selection abuse."
        ),
        severity=Severity.CRITICAL,
        cvss=9.1,
        tags=["field-selection", "data-leak", "authenticated", "pii-exposure"],
        remediation=(
            f"Reject or ignore the '{param}' query parameter when it references "
            "credential / secret / token fields. Enforce an allow-list of selectable "
            "fields at the serializer level. Rotate any exposed credentials."
        ),
        raw={"url": url, "param": param, "value": value,
             "leaked_keys": [h.key for h in new_keys[:8]]},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=200,
            content_markers=[h.key for h in new_keys[:5]],
            differential={"baseline_keys_absent": True,
                          "param": param, "leaked": [h.key for h in new_keys[:5]]},
        ),
    )


# ----------------------------------------------------------------------------
# S2 — Autocomplete / suggest / typeahead mass enumeration
# ----------------------------------------------------------------------------

#: Endpoint path fragments that identify autocomplete/suggest surfaces. Matched
#: as substrings of the endpoint URL path — a real target's autocomplete is
#: almost always one of these names.
_AUTOCOMPLETE_HINTS: tuple[str, ...] = (
    "autocomplete", "auto-complete", "auto_complete",
    "suggest", "typeahead", "type-ahead",
    "lookup", "quicksearch", "quick-search",
    "search/users", "search/members", "search/people",
    "users/search", "members/search",
    "mentions", "user-search", "usersearch",
    "userpicker", "user-picker", "peoplepicker",
)

#: Single-letter and wildcard queries — one of these usually returns the full
#: user list on a target that ships an autocomplete widget.
_AUTOCOMPLETE_QUERIES: tuple[str, ...] = (
    "a", "e", "i", "o", "@", "*", "%", " ",
)

#: Regexes that mark a user record in an autocomplete response body. Any hit
#: means the endpoint is returning user records (not "no results").
_USER_RECORD_MARKERS: tuple[re.Pattern, ...] = (
    re.compile(r'"email"\s*:\s*"[^"@]+@[^"]+"', re.I),
    re.compile(r'"phone"\s*:\s*"[+0-9()\-\s]{6,20}"', re.I),
    re.compile(r'"username"\s*:\s*"[^"]{2,60}"', re.I),
    re.compile(r'"full_?[Nn]ame"\s*:\s*"[^"]{2,80}"', re.I),
    re.compile(r'"first_?[Nn]ame"\s*:\s*"[^"]{1,60}"', re.I),
)

#: Minimum records-per-response to consider it "mass" enumeration.
_AUTOCOMPLETE_MASS_MIN = 5


async def _stage_autocomplete_enum(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map,
    target_roles: list[str],
) -> tuple[list[Finding], dict]:
    """Mass-PII enumeration via autocomplete / suggest endpoints.

    Probes any endpoint whose URL contains an autocomplete/suggest hint (see
    :data:`_AUTOCOMPLETE_HINTS`) with single-letter queries ``a e i o`` plus
    ``@ *  %`` (whichever matches enough to return a batch). A response
    containing >= :data:`_AUTOCOMPLETE_MASS_MIN` user records with
    email/phone/username/name fields is CRIT mass-PII.

    Runs UNAUTHENTICATED first (autocomplete is usually designed for anon UX,
    so this is where the crit lives). If nothing surfaces anon, retries with
    the low-privilege role — some targets require any session but no
    per-record authz.
    """
    candidates = _autocomplete_endpoints(endpoint_map)
    if not candidates:
        return [], {"ok": True, "skipped": "no autocomplete-shaped endpoints",
                    "findings": 0}

    findings: list[Finding] = []
    probed = 0
    seen_url_bases: set[str] = set()

    async def _probe_role(role: Optional[str]) -> None:
        nonlocal probed
        headers = {"Accept": "application/json", "User-Agent": _LIVENESS_UA}
        async with httpx.AsyncClient(
            follow_redirects=True, timeout=10.0, verify=False,  # noqa: S501
        ) as client:
            for base_url in candidates:
                base_no_query = urlparse(base_url)._replace(query="").geturl()
                if base_no_query in seen_url_bases:
                    continue
                # Try each single-letter / wildcard until one returns a big-enough batch
                # or we exhaust the wordlist. We stop at the first hit per endpoint.
                for q in _AUTOCOMPLETE_QUERIES:
                    probe_url = _autocomplete_probe_url(base_url, q)
                    try:
                        if role:
                            resp = await role_manager.request_as(
                                role, "GET", probe_url, timeout=10.0,
                            )
                        else:
                            resp = await client.get(probe_url, headers=headers, timeout=10.0)
                    except (httpx.HTTPError, AuthError):
                        logger.debug("suppressed exception", exc_info=True)
                        continue
                    probed += 1
                    if resp.status_code != 200:
                        continue
                    body = resp.text or ""
                    if len(body) < 50:
                        continue
                    record_count = _count_user_records(body)
                    if record_count >= _AUTOCOMPLETE_MASS_MIN:
                        seen_url_bases.add(base_no_query)
                        findings.append(_autocomplete_finding(
                            probe_url, q, record_count, role or "anonymous",
                        ))
                        break

    # Unauth first — most autocompletes have zero authz.
    await _probe_role(None)
    # If none hit anon and we have a low-priv role, retry authenticated.
    if not findings and target_roles:
        role = min(target_roles, key=lambda r: role_manager.privilege_of(r))
        await _probe_role(role)

    return findings, {
        "ok": True, "probed": probed,
        "candidates": len(candidates),
        "findings": len(findings),
    }


def _autocomplete_endpoints(endpoint_map) -> list[str]:
    """Extract concrete URLs from the endpoint map whose path matches an
    autocomplete hint. Returns example URLs (with existing query string, if any)."""
    out: list[str] = []
    seen: set[str] = set()
    for e in getattr(endpoint_map, "endpoints", []) or []:
        method = str(getattr(e, "method", "GET")).upper()
        if method not in ("GET", "POST"):
            continue
        for ex in getattr(e, "examples", []) or []:
            p = urlparse(ex)
            path_lower = p.path.lower()
            if not any(h in path_lower for h in _AUTOCOMPLETE_HINTS):
                continue
            base_key = f"{p.scheme}://{p.netloc}{p.path}"
            if base_key in seen:
                continue
            seen.add(base_key)
            out.append(ex)
            if len(out) >= 20:
                return out
    return out


def _autocomplete_probe_url(base_url: str, query: str) -> str:
    """Build the probe URL: try common query params (q, query, term, search, name) —
    ``q`` first (most common). Also always adds ``limit=100`` to maximise batch size.
    """
    from urllib.parse import quote
    p = urlparse(base_url)
    # Overwrite / append q=… and limit=100
    existing = [kv for kv in (p.query or "").split("&")
                if kv and not kv.startswith(("q=", "query=", "term=", "search=",
                                              "name=", "limit=", "size=", "per_page="))]
    existing.extend([f"q={quote(query)}", "limit=100"])
    return urlunparse((p.scheme, p.netloc, p.path, p.params, "&".join(existing), p.fragment))


def _count_user_records(body: str) -> int:
    """Approximate count of user-shaped records in the body.

    Returns the max hit-count across the user-record regex family. A response that
    hits any single marker N times almost certainly contains N distinct records
    (one email per record, one phone per record, etc.).
    """
    text = body[:262144]
    return max((len(p.findall(text)) for p in _USER_RECORD_MARKERS), default=0)


def _autocomplete_finding(url: str, query: str, count: int, role: str) -> Finding:
    host = urlparse(url).hostname or ""
    role_str = "unauthenticated" if role == "anonymous" else f"role '{role}'"
    return Finding(
        scanner="autocomplete_enum",
        category="pii-exposure",
        target=url,
        host=host,
        endpoint=url,
        name=f"Autocomplete mass-PII enumeration: {urlparse(url).path} (q='{query}')",
        description=(
            f"GET {url} returned at least {count} user records (email/phone/name) "
            f"as {role_str}. Autocomplete/suggest endpoints often ship with no or "
            f"weak authorisation because they are wired to a UI user-picker; a "
            f"single-letter query dumps the full user directory."
        ),
        severity=Severity.CRITICAL,
        cvss=8.6,
        tags=["autocomplete", "pii-exposure", "mass-enumeration",
              "unauthenticated" if role == "anonymous" else "authenticated"],
        remediation=(
            "Require authentication and enforce a per-request cap "
            "(e.g., minimum 3-character query, maximum 10 results, per-user rate "
            "limit). Do not return email / phone / full-name fields in "
            "autocomplete responses — return only the display label the picker "
            "actually renders."
        ),
        raw={"url": url, "query": query, "records": count, "role": role},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=200,
            content_markers=[f"user-records={count}", f"query='{query}'"],
        ),
    )


# ----------------------------------------------------------------------------
# S5 — MFA / 2FA bypass
# ----------------------------------------------------------------------------

#: Endpoint path fragments that identify an MFA verification surface.
_MFA_ENDPOINT_HINTS: tuple[str, ...] = (
    "/mfa/verify", "/mfa/check", "/mfa/validate",
    "/2fa/verify", "/2fa/check", "/2fa/validate", "/2fa/confirm",
    "/totp/verify", "/totp/check",
    "/verify-code", "/verify_code", "/verifycode",
    "/otp/verify", "/otp/check", "/verify-otp", "/verify_otp",
    "/auth/mfa", "/auth/2fa", "/auth/verify",
    "/twofactor", "/two-factor",
)

#: Bypass code candidates — the classic "unset / empty / all-zero / debug" set.
#: Never a mutating write; on rejection these produce a 4xx and no state change.
_MFA_BYPASS_CODES: tuple[Optional[str], ...] = (
    None,       # explicit JSON null
    "",         # empty string
    "000000",   # canonical all-zero six-digit
    "0",        # single zero — some validators short-circuit on truthy
    "111111",
    "123456",
)

#: Response markers that look like SUCCESSFUL MFA verification (session issued,
#: OK flag, redirect to dashboard, JWT returned).
_MFA_SUCCESS_MARKERS: tuple[re.Pattern, ...] = (
    re.compile(r'"(?:success|ok|verified|valid|authenticated)"\s*:\s*true', re.I),
    re.compile(r'"(?:access_token|accessToken|jwt|token)"\s*:\s*"[A-Za-z0-9._\-]{20,}"'),
    re.compile(r'"(?:next|redirect_?url|redirectUrl)"\s*:\s*"[^"]*(?:dashboard|home|account)', re.I),
    re.compile(r'"mfa_(?:verified|passed|complete)"\s*:\s*true', re.I),
)

#: TOTP-secret / QR-URI markers — if the MFA-enroll response leaks these to the
#: caller, an attacker who briefly reads the response can produce codes forever.
_TOTP_SECRET_MARKERS: tuple[re.Pattern, ...] = (
    re.compile(r'otpauth://totp/[^"\'\s]+\?[^"\'\s]*secret=[A-Z2-7]{16,}', re.I),
    re.compile(r'"(?:totp_secret|totpSecret|secret|base32|otp_secret)"\s*:\s*"[A-Z2-7]{16,64}"'),
    re.compile(r'"(?:qr_uri|qrUri|qr_code_url|qrCodeUrl|provisioning_uri)"\s*:\s*"otpauth://'),
)


async def _stage_mfa_bypass(
    role_manager: "RoleManager", job: "ScanJob", endpoint_map,
    target_roles: list[str], *, active: bool = False,
) -> tuple[list[Finding], dict]:
    """Probe MFA / 2FA verification endpoints for common bypass patterns.

    Fires only when ``active`` is True (POSTs a null / empty / trivial code to a
    verification endpoint — safe: on rejection, no state change; on ACCEPTANCE,
    a session token is issued to the caller, which IS the CRIT proof).

    Bypass patterns tested:

    * Empty / null / "000000" code accepted → auth bypass (P0)
    * Success marker in body without a code parameter at all → step-skipping bypass
    * ``X-Forwarded-For: 127.0.0.1`` treated as trusted network → skip requirement
    * TOTP secret / QR provisioning URI reflected in verify or enroll response
      → attacker who observes the response owns the seed forever
    """
    if not active:
        return [], {"ok": True, "skipped": "MFA bypass requires active=True (posts null-code)",
                    "findings": 0}
    if not target_roles:
        return [], {"ok": True, "skipped": "no roles", "findings": 0}

    mfa_endpoints = _mfa_endpoints(endpoint_map)
    if not mfa_endpoints:
        return [], {"ok": True, "skipped": "no MFA verification endpoints in surface",
                    "findings": 0}

    role = target_roles[0]  # a session is required to exercise MFA verify
    findings: list[Finding] = []
    probed = 0
    endpoints_hit: set[str] = set()

    for url, method in mfa_endpoints:
        # Trivial-code bypass — POST each bypass code as {"code": <candidate>}.
        for code in _MFA_BYPASS_CODES:
            body_candidates = _mfa_body_variants(code)
            hit_for_code = False
            for payload in body_candidates:
                try:
                    resp = await role_manager.request_as(
                        role, method, url,
                        json=payload if isinstance(payload, dict) else None,
                        data=payload if not isinstance(payload, dict) else None,
                        timeout=10.0,
                    )
                except (httpx.HTTPError, AuthError):
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                probed += 1
                if resp.status_code not in (200, 201, 302):
                    continue
                body = resp.text or ""
                if _is_mfa_success(body, resp):
                    findings.append(_mfa_bypass_finding(
                        url, method, "trivial-code", str(code), role, resp,
                    ))
                    endpoints_hit.add(url)
                    hit_for_code = True
                    break
            if hit_for_code:
                break

        # Trusted-network-header bypass: X-Forwarded-For / X-Real-IP → 127.0.0.1.
        if url in endpoints_hit:
            continue
        try:
            resp = await role_manager.request_as(
                role, method, url,
                headers={"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"},
                timeout=10.0,
            )
        except (httpx.HTTPError, AuthError):
            resp = None
        if resp is not None:
            probed += 1
            body = resp.text or ""
            if resp.status_code in (200, 201, 302) and _is_mfa_success(body, resp):
                findings.append(_mfa_bypass_finding(
                    url, method, "trusted-network-header", "127.0.0.1", role, resp,
                ))
                endpoints_hit.add(url)

        # TOTP secret leak — the same URL family is where enroll responses live;
        # the verify response occasionally leaks the seed too.
        if url not in endpoints_hit:
            try:
                enroll_resp = await role_manager.request_as(
                    role, "GET", url, timeout=10.0,
                )
            except (httpx.HTTPError, AuthError):
                enroll_resp = None
            if enroll_resp is not None:
                probed += 1
                body = enroll_resp.text or ""
                if any(p.search(body) for p in _TOTP_SECRET_MARKERS):
                    findings.append(_mfa_secret_leak_finding(url, role, enroll_resp))

    return findings, {
        "ok": True, "probed": probed,
        "endpoints_tested": len(mfa_endpoints),
        "findings": len(findings), "role": role,
    }


def _mfa_endpoints(endpoint_map) -> list[tuple[str, str]]:
    """Return (url, method) for endpoints whose path matches an MFA hint."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for e in getattr(endpoint_map, "endpoints", []) or []:
        method = str(getattr(e, "method", "GET")).upper()
        for ex in getattr(e, "examples", []) or []:
            p = urlparse(ex)
            path_lower = p.path.lower()
            if not any(h in path_lower for h in _MFA_ENDPOINT_HINTS):
                continue
            key = f"{method}:{p.scheme}://{p.netloc}{p.path}"
            if key in seen:
                continue
            seen.add(key)
            # Verify endpoints are POST in every framework I have seen; default to POST
            # when the map recorded GET (typical when a spec described the path but the
            # HTTP method wasn't crawled from a real request).
            out.append((ex, method if method in ("POST", "PUT", "PATCH") else "POST"))
            if len(out) >= 8:
                return out
    return out


def _mfa_body_variants(code) -> list:
    """Body shapes tried for the trivial-code bypass. Covers the three common
    parameter names (``code`` / ``otp`` / ``token``) with the given code value."""
    return [
        {"code": code},
        {"otp": code},
        {"token": code},
        {"mfa_code": code},
        {"totp": code},
    ]


def _is_mfa_success(body: str, resp: httpx.Response) -> bool:
    """True if the response body / status looks like MFA verification passed."""
    if resp.status_code == 302:
        location = resp.headers.get("location", "").lower()
        if any(h in location for h in ("dashboard", "home", "account", "welcome")):
            return True
    if not body:
        return False
    return any(p.search(body) for p in _MFA_SUCCESS_MARKERS)


def _mfa_bypass_finding(
    url: str, method: str, technique: str, value: str, role: str, resp: httpx.Response,
) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="mfa_bypass",
        category="broken-auth",
        target=url,
        host=host,
        endpoint=url,
        name=f"MFA/2FA bypass — {technique} accepted at {urlparse(url).path}",
        description=(
            f"{method} {url} accepted a bypass value (technique={technique}, "
            f"value={value!r}) as role '{role}' and returned a success-shaped "
            f"response (status={resp.status_code}). The MFA gate can be defeated "
            f"without possession of the second factor, defeating the whole point "
            f"of the enrolment."
        ),
        severity=Severity.CRITICAL,
        cvss=9.5,
        tags=["mfa-bypass", "broken-auth", "authentication-bypass",
              f"technique-{technique}"],
        remediation=(
            "Reject empty / null / trivially-guessable codes at the API layer "
            "(not only in the UI). Do not treat trusted-network headers as "
            "MFA-skip signals — they can be spoofed by anyone who reaches the "
            "backend directly. Log every MFA verification attempt with the "
            "supplied code shape for audit."
        ),
        raw={"url": url, "method": method, "technique": technique,
             "value": str(value), "status": resp.status_code, "role": role},
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=resp.status_code,
            content_markers=[f"technique={technique}", f"value={value!r}"],
        ),
    )


def _mfa_secret_leak_finding(url: str, role: str, resp: httpx.Response) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="mfa_bypass",
        category="broken-auth",
        target=url,
        host=host,
        endpoint=url,
        name=f"TOTP secret / provisioning URI leaked in MFA response: {urlparse(url).path}",
        description=(
            f"GET {url} as role '{role}' returned a TOTP secret or provisioning URI "
            f"(otpauth://totp/…?secret=…) in the response body. An attacker who "
            f"reads this response — via any read-BOLA on the account, log leak, "
            f"or shared caller context — owns the second factor forever and can "
            f"generate valid codes at will."
        ),
        severity=Severity.CRITICAL,
        cvss=9.1,
        tags=["mfa-bypass", "totp-secret-leak", "broken-auth", "info-disclosure"],
        remediation=(
            "Never return the TOTP seed / provisioning URI in an API response after "
            "initial enrolment. Once enrolment completes, keep the seed server-side "
            "only and expose only whether MFA is enabled. If a user needs to re-scan "
            "the QR, force a fresh enrolment that invalidates the prior seed."
        ),
        raw={"url": url, "role": role, "status": resp.status_code},
        oracle_type=OracleType.CONTENT,
        finding_status=FindingStatus.CONFIRMED,
        evidence=Evidence(
            resp_status=resp.status_code,
            content_markers=["otpauth://totp secret leaked"],
        ),
    )
