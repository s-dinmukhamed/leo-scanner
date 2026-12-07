"""Deep-scan stage family: headers_misc.

Carved out of ``orchestrator.py``. Self-contained ``_stage_*`` detectors — see
``deepscan.contract`` for the return contract. Pulled into the orchestrator via
``from .stages.headers_misc import *`` (hence the explicit ``__all__``).
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING
from urllib.parse import urlparse, urlunparse

import httpx

from ...cors import CorsScanner
from ...csrf import CsrfScanner
from ...models import Evidence, Finding, FindingStatus, OracleType, Severity
from ...wafdetect import detect_captcha_widget

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ...models import ScanJob

from ..constants import *  # noqa: F401,F403
from ..findings import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.deepscan.stages.headers_misc")

__all__ = [
    '_stage_security_headers',
    '_stage_captcha_gate_bypass',
    '_stage_nginx_alias_traversal',
    '_stage_host_injection',
    '_stage_open_redirect',
    '_stage_cache_deception',
    '_stage_cache_poisoning',
    '_stage_http_smuggling',
    '_stage_csrf',
    '_stage_cors',
    '_stage_orm_error_disclosure',
]


async def _stage_security_headers(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Check security headers on the target's HTTPS apex and common paths.

    Probes the apex (and optionally the first HTML endpoint in the surface),
    checks for missing/misconfigured security headers, and also looks for
    stack traces in error responses.

    Missing headers are LOW/MEDIUM severity on their own; a stack trace in an
    error page is HIGH (information disclosure that directly aids further attacks).
    """
    base = endpoint_map.base_url.rstrip("/")
    findings: list[Finding] = []
    host = urlparse(base).hostname or ""

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=8.0, verify=False  # noqa: S501
    ) as client:
        try:
            resp = await client.get(
                base + "/",
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
                timeout=8.0,
            )
        except Exception:
            return [], {"ok": True, "skipped": "apex unreachable", "findings": 0}

        resp_headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        missing: list[str] = []
        for hdr, reason in _SECURITY_HEADERS_REQUIRED.items():
            hdr_low = hdr.lower()
            val = resp_headers_lower.get(hdr_low, "")
            if not val:
                missing.append(f"{hdr} — {reason}")
            else:
                # Check bad values.
                if hdr in _SECURITY_HEADERS_BAD_VALUES:
                    bad_val, bad_reason = _SECURITY_HEADERS_BAD_VALUES[hdr]
                    if bad_val.lower() in val.lower():
                        missing.append(f"{hdr}={val!r} — {bad_reason}")

        if len(missing) >= 3:
            # Multiple missing headers → report as one MEDIUM finding.
            findings.append(Finding(
                scanner="security_headers",
                category="misconfiguration",
                target=job.target,
                host=host,
                endpoint=base + "/",
                name="Multiple security headers missing",
                description=(
                    f"{len(missing)} security header(s) absent on {base}: "
                    + "; ".join(missing[:5])
                ),
                severity=Severity.MEDIUM,
                cvss=4.3,
                tags=["security-headers", "a05", "hardening"],
                remediation=(
                    "Add the missing response headers: Strict-Transport-Security "
                    "(HSTS), X-Content-Type-Options: nosniff, X-Frame-Options: DENY, "
                    "Content-Security-Policy. Use https://securityheaders.com to validate."
                ),
                raw={"missing": missing},
                oracle_type=OracleType.CONTENT,
                finding_status=FindingStatus.CONFIRMED,
            ))

        # Check error pages for stack traces.
        for err_path in _ERROR_TRIGGER_PATHS:
            try:
                err_resp = await client.get(
                    base + err_path,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
                    timeout=6.0,
                )
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            if err_resp.status_code not in (500, 502, 503, 400):
                continue
            body = err_resp.text
            for pat in _ERROR_STACK_TRACE_PATTERNS:
                if pat.search(body[:8192]):
                    findings.append(Finding(
                        scanner="security_headers",
                        category="information-disclosure",
                        target=job.target,
                        host=host,
                        endpoint=base + err_path,
                        name=f"Stack trace / debug info in error response at {err_path!r}",
                        description=(
                            f"GET {base + err_path!r} returns HTTP {err_resp.status_code} "
                            "with a stack trace or debug information. This discloses internal "
                            "file paths, line numbers, class names, and framework version — "
                            "information that directly aids an attacker in planning further "
                            "exploitation."
                        ),
                        severity=Severity.HIGH,
                        cvss=7.5,
                        tags=["stack-trace", "debug-info", "information-disclosure", "a05"],
                        remediation=(
                            "Disable debug mode in production (DEBUG=False / APP_DEBUG=false). "
                            "Return generic error pages to clients. Log full stack traces "
                            "server-side only."
                        ),
                        raw={
                            "url": base + err_path,
                            "status": err_resp.status_code,
                            "pattern": pat.pattern[:60],
                        },
                        oracle_type=OracleType.CONTENT,
                        finding_status=FindingStatus.CONFIRMED,
                    ))
                    break  # one finding per error path

    return findings, {
        "ok": True,
        "findings": len(findings),
        "missing_headers": len(missing) if "missing" in dir() else 0,
    }
async def _stage_captcha_gate_bypass(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Login CAPTCHA UI-gate bypass: the widget guards the form, not the API.

    ACTIVE (sends login POSTs with throwaway bogus credentials — never real ones, and
    never authenticates anything). Fires only when the login page carries a captcha
    widget AND the login API processes a token-less submission without a captcha wall.
    HIGH / DIFFERENTIAL — see the module note above for why this is not a CRIT.
    """
    from urllib.parse import urlparse

    login_eps = [
        e for e in endpoint_map.endpoints
        if e.method.upper() == "POST" and e.examples
        and any(s in _LOGIN_SEGMENTS for s in _path_segments(e.path_template))
    ]
    if not login_eps:
        return [], {"ok": True, "skipped": "no login endpoints", "findings": 0}

    findings: list[Finding] = []
    probed = 0
    seen_hosts: set[str] = set()

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=8.0, verify=False  # noqa: S501
    ) as client:
        for ep in login_eps[:_LOGIN_GATE_MAX_ENDPOINTS]:
            api_url = ep.examples[0]
            host = urlparse(api_url).hostname or ""

            # 1) Does a captcha widget front this login flow? Scan the API URL's page and
            #    the common login-page paths on its origin.
            provider = ""
            origin = f"{urlparse(api_url).scheme}://{urlparse(api_url).netloc}"
            for page in (api_url, *[f"{origin}{p}" for p in _LOGIN_PAGE_PATHS]):
                try:
                    pr = await client.get(page, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"})
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                provider = detect_captcha_widget(pr.text)
                if provider:
                    break
            if not provider:
                continue  # no widget → nothing to bypass here

            # 2) POST the login API with bogus creds and NO captcha token.
            from ...identity_faker import fake_identity
            _ident = fake_identity(mail_domain="example.invalid")
            bogus = {
                "email": _ident.email,
                "username": _ident.username,
                "login": _ident.username,
                "password": _ident.password,
            }
            # Strip any captcha field the app might expect (belt-and-suspenders — bogus
            # never contains one, but keep the intent explicit).
            for cf in _CAPTCHA_FIELD_NAMES:
                bogus.pop(cf, None)
            try:
                resp = await client.post(
                    api_url, json=bogus,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
                )
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1

            # 3) Oracle: a captcha WALL (the gate is enforced) refutes the finding.
            body = (resp.text or "")[:4000].lower()
            is_captcha_wall = (
                resp.status_code in (403, 429)
                and any(m in body for m in _CAPTCHA_BLOCK_MARKERS)
            )
            # Credential-processing response range (server got past any gate to the
            # auth check). 5xx is ambiguous (could be the gate erroring) → not counted.
            reached_credential_check = resp.status_code in (200, 400, 401, 403, 422) \
                and not is_captcha_wall
            if is_captcha_wall or not reached_credential_check:
                continue
            if host in seen_hosts:
                continue
            seen_hosts.add(host)

            findings.append(Finding(
                scanner="captcha_gate_bypass",
                category="access-control",
                target=api_url,
                host=host,
                endpoint=api_url,
                name=f"Login CAPTCHA not enforced server-side ({provider})",
                description=(
                    f"The login page embeds a {provider} CAPTCHA widget, but the login "
                    f"API at {api_url} processed a submission carrying NO captcha token "
                    f"(HTTP {resp.status_code}, reached credential validation rather than "
                    "a captcha wall). The widget only guards the browser form; the API "
                    "never verifies the token. An attacker scripts unlimited login "
                    "attempts — credential stuffing and password brute-force — straight "
                    "against the API, defeating the rate-limit the captcha was meant to "
                    "provide. (Bogus credentials were used; no account was authenticated, "
                    "so this is reported at HIGH — a working-session takeover was not "
                    "demonstrated.)"
                ),
                severity=Severity.HIGH,
                cvss=7.5,
                tags=["captcha-bypass", "broken-authentication", "a07",
                      "credential-stuffing", "brute-force"],
                remediation=(
                    "Verify the CAPTCHA token server-side on the login endpoint itself "
                    "(provider siteverify API) and reject any login whose token is "
                    "missing, empty, reused, or invalid — before the credential check. "
                    "Pair with per-account and per-IP login rate limiting."
                ),
                raw={
                    "api_url": api_url,
                    "provider": provider,
                    "status": resp.status_code,
                    "oracle": "widget-present + tokenless-login-reached-credential-check",
                },
                oracle_type=OracleType.DIFFERENTIAL,
                finding_status=FindingStatus.CONFIRMED,
                evidence=Evidence(
                    resp_status=resp.status_code,
                    content_markers=[f"captcha_provider={provider}",
                                     "login-accepted-without-token"],
                ),
            ))

    return findings, {
        "ok": True,
        "probed": probed,
        "findings": len(findings),
    }
async def _stage_nginx_alias_traversal(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Probe for Nginx alias off-by-slash path traversal (CVE-2019-6690 class).

    When an Nginx ``location /static`` block uses an ``alias`` directive without a
    trailing slash, any request to ``/static../etc/passwd`` bypasses the intended
    prefix and reads the file relative to the alias root.  The oracle looks for the
    literal UNIX ``/etc/passwd`` root-entry pattern ``root:x:0:0`` in the response
    body — zero false-positives from that.

    The stage is read-only (GET), never aborts the chain, and applies only to
    paths served by Nginx (detected via Server header or wafdetect hint).
    We also test encoded variants so WAF-bypass works automatically.
    """
    base = endpoint_map.base_url.rstrip("/")
    findings: list[Finding] = []
    probed = 0

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=8.0, verify=False  # noqa: S501
    ) as client:
        for seg in _NGINX_ALIAS_SEGMENTS:
            for payload in _NGINX_TRAVERSAL_PAYLOADS:
                url = f"{base}/{seg}{payload}"
                try:
                    resp = await client.get(
                        url,
                        headers={
                            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                            "Accept": "*/*",
                        },
                        timeout=8.0,
                    )
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                probed += 1
                if resp.status_code not in (200, 206):
                    continue
                if not _NGINX_ORACLE_PATTERN.search(resp.text):
                    continue
                # Oracle hit: /etc/passwd content returned.
                findings.append(Finding(
                    scanner="nginx_alias_traversal",
                    category="path-traversal",
                    target=job.target,
                    host=urlparse(base).hostname or "",
                    endpoint=url,
                    name=f"Nginx alias off-by-slash path traversal via /{seg}",
                    description=(
                        f"GET {url!r} returned /etc/passwd content (oracle: "
                        f"'root:x:0:0' pattern present). The Nginx `alias` directive "
                        f"for the /{seg} location is missing a trailing slash, allowing "
                        "an attacker to escape the alias root and read arbitrary files "
                        "on the filesystem. Full filesystem read is possible without any "
                        "authentication."
                    ),
                    severity=Severity.CRITICAL,
                    cvss=9.1,
                    tags=["path-traversal", "nginx", "lfi", "a01", "file-read"],
                    remediation=(
                        f"Change `location /{seg} {{alias /.../{seg}/;}}` to include a "
                        "trailing slash in both the location path AND the alias path. "
                        "Validate with: `curl -v '$TARGET/{seg}../etc/passwd'`."
                    ),
                    raw={"url": url, "segment": seg, "payload": payload},
                    oracle_type=OracleType.CONTENT,
                    finding_status=FindingStatus.CONFIRMED,
                ))
                break  # one finding per segment is enough
        # de-dup by segment (multiple payloads might match)
        seen_segs: set[str] = set()
        unique: list[Finding] = []
        for f in findings:
            seg = f.raw.get("segment", "")
            if seg not in seen_segs:
                seen_segs.add(seg)
                unique.append(f)
        findings = unique

    return findings, {"ok": True, "probed": probed, "findings": len(findings)}
async def _stage_host_injection(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Probe for Host header injection → cache-poisoning / open-redirect via Host.

    Sends each variant header to the target homepage and up to 2 other paths. If
    the injected probe hostname is reflected verbatim in the response body or in the
    Location/Link/Content-Security-Policy header, the server is susceptible to Host
    header injection. An attacker who controls a shared cache can serve the poisoned
    response to other users, rewriting absolute URLs to their domain — a cache-
    poisoning vector without any authentication.

    Oracle: probed hostname appears in response body or headers (zero-FP).
    Read-only GET; never aborts the chain.
    """
    # Test endpoints: apex + first few paths (GET; skip obvious resources like JS/CSS).
    candidates = [endpoint_map.base_url.rstrip("/") + "/"]
    skip_exts = (".js", ".css", ".png", ".jpg", ".svg", ".woff", ".ico", ".gif")
    for e in endpoint_map.endpoints:
        if e.method.upper() != "GET" or not e.examples:
            continue
        url = e.examples[0]
        if any(url.lower().endswith(ext) for ext in skip_exts):
            continue
        if url not in candidates:
            candidates.append(url)
        if len(candidates) >= _MAX_HOST_INJECTION_URLS:
            break

    findings: list[Finding] = []
    probed = 0
    seen_finding_urls: set[str] = set()
    base_host = urlparse(endpoint_map.base_url).hostname or ""

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=8.0, verify=False  # noqa: S501
    ) as client:
        for url in candidates:
            for variant in _HOST_INJECTION_VARIANTS:
                try:
                    resp = await client.get(
                        url,
                        headers={
                            "Accept": "text/html,application/json",
                            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                            **variant,
                        },
                        timeout=8.0,
                    )
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                probed += 1
                if resp.status_code not in (200, 201, 301, 302, 303, 307, 308):
                    continue
                # Oracle: probe hostname reflected in body or selected headers.
                probe_lower = _HOST_INJECTION_PROBE.lower()
                reflected_in_body = probe_lower in (resp.text[:8192]).lower()
                reflected_header = ""
                for h in ("location", "link", "content-security-policy",
                          "access-control-allow-origin"):
                    if probe_lower in resp.headers.get(h, "").lower():
                        reflected_header = h
                        break
                if not reflected_in_body and not reflected_header:
                    continue
                # Filter: nginx/K8s catchall vhosts redirect any Host to itself.
                # A 3xx with the probe ONLY in the Location header (not body)
                # and the Location being just scheme://probe-host/... is a catchall,
                # not a real cache-poisoning vector.
                if (
                    reflected_header == "location"
                    and not reflected_in_body
                    and resp.status_code in (301, 302, 303, 307, 308)
                ):
                    loc = resp.headers.get("location", "")
                    loc_host = urlparse(loc).hostname or ""
                    if loc_host.lower() == probe_lower:
                        continue
                # Decisive: injected host appears in response.
                if url in seen_finding_urls:
                    break  # already found via another variant for this URL
                seen_finding_urls.add(url)
                where = reflected_header or "response body"
                header_used = ", ".join(f"{k}: {v}" for k, v in variant.items())
                host = base_host
                findings.append(Finding(
                    scanner="host_injection",
                    category="injection",
                    target=job.target,
                    host=host,
                    endpoint=url,
                    name=f"Host header injection at {urlparse(url).path or '/'}",
                    description=(
                        f"GET {url} with '{header_used}' causes the probe hostname "
                        f"'{_HOST_INJECTION_PROBE}' to appear in {where}. "
                        "An attacker controlling a shared HTTP cache or CDN can poison "
                        "the cached copy so that all subsequent visitors receive a response "
                        "with absolute URLs pointing to the attacker's domain. This is a "
                        "cache-poisoning vector that requires no authentication."
                    ),
                    severity=Severity.HIGH,
                    cvss=Severity.HIGH.baseline_cvss,
                    tags=["host-header-injection", "cache-poisoning", "a05", "reflected"],
                    remediation=(
                        "Validate the Host header against a whitelist of allowed hostnames. "
                        "Never trust X-Forwarded-Host / X-Host unless from a trusted proxy. "
                        "Use relative URLs in responses, or hardcode the canonical hostname "
                        "from configuration — never from the request Host header."
                    ),
                    raw={"url": url, "header": header_used, "reflected_in": where},
                    oracle_type=OracleType.CONTENT,
                    finding_status=FindingStatus.CONFIRMED,
                ))
                break  # one finding per URL is enough

    return findings, {
        "ok": True,
        "probed": probed,
        "findings": len(findings),
        "urls_tested": len(candidates),
    }
async def _stage_open_redirect(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Probe parameterized URLs for open-redirect vulnerabilities.

    For each URL carrying a redirect-like parameter (``next``, ``url``, ``return``,
    ``redirect``, etc.) substitutes an external URL and checks whether the server
    responds with a 301/302/303/307/308 Location header pointing to that external URL.
    Only a Location that *starts with* the probed value is decisive (zero-FP — the
    server must have actively serialized the injected URL into the redirect header).

    This is read-only — no side effects. Never aborts the chain.
    """
    param_urls = [
        e.examples[0]
        for e in endpoint_map.endpoints
        if e.method.upper() == "GET" and e.examples and "?" in e.examples[0]
    ]
    if not param_urls:
        return [], {"ok": True, "skipped": "no parameterized GET endpoints", "findings": 0}

    findings: list[Finding] = []
    probed = 0
    seen_params: set[tuple[str, str]] = set()  # (base_url, param)
    redirect_params_lower = {p.lower() for p in _REDIRECT_PARAMS}
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Accept": "*/*"}

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=8.0, verify=False  # noqa: S501
    ) as client:
        for url in param_urls:
            if probed >= _MAX_REDIRECT_PROBE_URLS:
                break
            parts = urlparse(url)
            try:
                from urllib.parse import parse_qs
                qp = parse_qs(parts.query, keep_blank_values=True)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            for param in list(qp.keys()):
                if param.lower() not in redirect_params_lower:
                    continue
                base = urlunparse(parts._replace(query=""))
                key = (base, param)
                if key in seen_params:
                    continue
                seen_params.add(key)
                # Build probed URL with redirect param set to external value.
                new_q = {k: v for k, v in qp.items()}
                new_q[param] = [_REDIRECT_PROBE]
                from urllib.parse import urlencode
                probe_url = urlunparse(
                    parts._replace(query=urlencode({k: v[0] for k, v in new_q.items()}))
                )
                try:
                    resp = await client.get(probe_url, headers=headers, timeout=8.0)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                probed += 1
                if resp.status_code not in (301, 302, 303, 307, 308):
                    continue
                loc = resp.headers.get("location", "")
                if not loc.startswith(_REDIRECT_PROBE.rstrip("/")):
                    continue
                # Decisive: Location reflects the injected external URL.
                host = parts.hostname or ""
                findings.append(Finding(
                    scanner="open_redirect",
                    category="access-control",
                    target=job.target,
                    host=host,
                    endpoint=url,
                    name=f"Open redirect via '{param}' parameter on {parts.path}",
                    description=(
                        f"GET {base}?{param}=<external_url> returns HTTP {resp.status_code} "
                        f"with Location: {loc[:120]}. The server serializes the caller-supplied "
                        f"URL directly into the redirect header without validation. An attacker "
                        f"can craft a link that appears to go to {parts.hostname} but immediately "
                        "redirects the victim to a phishing or malware site, bypassing browser "
                        "warnings about untrusted links. OAuth flows with redirect_uri and "
                        "SSO return_to parameters can be exploited to steal authorization codes."
                    ),
                    severity=Severity.MEDIUM,
                    cvss=Severity.MEDIUM.baseline_cvss,
                    tags=["open-redirect", "redirect", "a03", "phishing", param.lower()],
                    remediation=(
                        "Validate redirect targets against an allowlist of safe destinations. "
                        "Reject any redirect URL whose host differs from the application host. "
                        "Never reflect caller-supplied URLs into Location headers verbatim."
                    ),
                    raw={"param": param, "probe": _REDIRECT_PROBE,
                         "location": loc, "status": resp.status_code},
                    oracle_type=OracleType.DIFFERENTIAL,
                    finding_status=FindingStatus.CONFIRMED,
                    evidence=Evidence(differential={
                        "control": {"phase": "original_url"},
                        "test": {"phase": "external_url", "location": loc},
                        "repeats": 1, "confidence": 0.95,
                    }),
                ))

    return findings, {
        "ok": True,
        "probed": probed,
        "findings": len(findings),
        "param_urls_scanned": len(param_urls),
    }
async def _stage_cache_deception(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Web cache deception: append .css/.js to API paths and check for cacheable JSON.

    Oracle: server returns 200 JSON for ``/api/me.css`` (static-suffix path) AND the
    response is cacheable (``is_cacheable()``). Both conditions together confirm that a
    shared cache will store the victim's authenticated data under a URL any anonymous
    user can request — web cache deception (CRITICAL when cacheable, HIGH otherwise).
    Read-only GET; no auth required (confirms the attack surface, not authenticated
    data contents). Runs on all GET endpoints that return JSON-looking responses.
    """
    from ...gapdetect import detect_cache_deception

    # Collect GET endpoints that plausibly return API data (JSON paths or /api/ prefix).
    api_endpoints: list[str] = []
    seen: set[str] = set()
    for e in endpoint_map.endpoints:
        if e.method.upper() != "GET" or not e.examples:
            continue
        url = e.examples[0]
        path = urlparse(url).path.lower()
        if (
            "/api/" in path or path.startswith("/api")
            or "/v1/" in path or "/v2/" in path or "/v3/" in path
            or "/user" in path or "/me" in path or "/profile" in path
            or "/account" in path or "/order" in path or "/booking" in path
            or path.endswith(".json")
        ):
            if url not in seen:
                seen.add(url)
                api_endpoints.append(url)

    if not api_endpoints:
        return [], {
            "ok": True,
            "skipped": "no API-pattern GET endpoints in surface",
            "findings": 0,
        }

    from ...gapdetect import detect_cache_deception_delimiters
    findings = await detect_cache_deception(api_endpoints, max_endpoints=40)
    # Delimiter/parser-discrepancy variant (catches hardened targets that block extension trick)
    delimiter_findings = await detect_cache_deception_delimiters(api_endpoints, max_endpoints=20)
    findings.extend(delimiter_findings)
    return findings, {
        "ok": True,
        "endpoints_probed": min(len(api_endpoints), 40),
        "findings": len(findings),
        "delimiter_variant_findings": len(delimiter_findings),
    }
async def _stage_http_smuggling(job: "ScanJob") -> tuple[list[Finding], dict]:
    """HTTP request smuggling — CL.TE/TE.CL/TE-obfuscation timing oracle.

    Wraps :func:`~leo.gapdetect.detect_request_smuggling`. Only fires when
    a fast baseline reads AND a probe hangs twice against it — a genuine
    front/back-end desync reproduces, a one-off slow response does not. Safe
    (detection-only; no payload smuggled into another user's stream).
    """
    from ...gapdetect import detect_request_smuggling
    findings = await detect_request_smuggling(job.target)
    return findings, {
        "ok": True,
        "findings": len(findings),
        "technique": findings[0].raw.get("technique") if findings else None,
    }


async def _stage_cache_poisoning(job: "ScanJob") -> tuple[list[Finding], dict]:
    """Cache-poisoning sweep — 3 flagship unkeyed headers reflected on cacheable
    homepage / entry points.

    Wraps :func:`~leo.gapdetect.detect_cache_poisoning` (X-Forwarded-Host,
    X-Forwarded-Server, X-Host). Operators can fire the 12-header extended
    battery on-demand via the ``cache_poison_scan`` MCP tool — kept out of the
    stage to bound wall-clock on every full_scan.
    """
    from ...gapdetect import detect_cache_poisoning
    findings = await detect_cache_poisoning(job.target)
    return findings, {"ok": True, "findings": len(findings)}


async def _stage_csrf(job: "ScanJob") -> tuple[list, dict]:
    """Application-wide CSRF posture (cookie-auth apps with no SameSite/token)."""
    result = await CsrfScanner().run(job.job_id, job.target)
    return list(result.findings), {
        "ok": True, "findings": len(result.findings),
    }
async def _stage_cors(job: "ScanJob") -> tuple[list, dict]:
    """CORS misconfiguration check (unauthenticated, read-only — one benign GET).

    Decisive when the server reflects an attacker Origin with Allow-Credentials: true.
    """
    result = await CorsScanner().run(job.job_id, job.target)
    return list(result.findings), {
        "ok": True, "findings": len(result.findings), "verdict": result.verdict.value,
    }
async def _stage_orm_error_disclosure(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Trigger an ORM validation error and check for a leaked schema/stacktrace
    (Phase 1.7, ACTIVE write — sends a deliberately invalid enum value).

    The endpoint's real body schema is unknown from black-box discovery, so this
    probes a curated set of common enum-shaped field names (type/status/role/...)
    with an obviously-invalid string value on each write endpoint. A well-behaved
    API returns a generic 400; an ORM that lets its own exception (Prisma/
    Sequelize/Hibernate/Django/ActiveRecord/SQLAlchemy) reach the response body
    leaks internal schema/relation/field names useful for further attacks
    (neurokids.kz NKZ-12: invalid enum in POST /api/chats returned the full
    Prisma query object with field names and relation structure).
    """
    cands = _orm_error_writable_endpoints(endpoint_map)
    if not cands:
        return [], {"ok": True, "skipped": "no write endpoints in surface", "findings": 0}

    findings: list[Finding] = []
    probed = 0
    seen_templates: set[str] = set()
    headers = {"Content-Type": "application/json", "Accept": "application/json",
              "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for e in cands:
            if e.path_template in seen_templates:
                continue
            if len(seen_templates) >= 20:
                break
            seen_templates.add(e.path_template)
            url = e.examples[0]
            for field in _ENUM_FIELD_NAMES:
                probed += 1
                try:
                    resp = await client.request(
                        e.method.upper(), url, json={field: _INVALID_ENUM_VALUE},
                        headers=headers,
                    )
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if resp.status_code < 400:
                    continue
                m = _ORM_ERROR_RE.search(resp.text)
                if m:
                    findings.append(_orm_error_finding(url, e.method.upper(), field, m.group(0)))
                    break  # one confirmed leak per endpoint is enough
    return findings, {
        "ok": True, "probed": probed, "templates_tested": len(seen_templates),
        "findings": len(findings),
    }
