"""OAuth / OIDC misconfiguration audit engine.

Read-only. Two signals:

  1. ``_redirect_uri_check`` — the account-takeover primitive. A single GET to the
     authorization endpoint with an attacker-controlled (``.invalid``) ``redirect_uri``;
     if the server *honors* it (302 Location → the marker host), the OAuth response
     would be delivered to the attacker. We never follow the redirect or send creds.
  2. ``_metadata_findings`` — parses the published ``.well-known`` authorization-server
     document for deprecated/loose config (implicit flow, no PKCE, cleartext endpoints,
     ``none`` client auth).

The ``httpx`` client is injectable, so the whole engine is unit-tested without a
network (``httpx.MockTransport``).
"""

from __future__ import annotations

import json
import logging
import time
from typing import Optional
from urllib.parse import urlparse

import httpx

from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from .models import OauthAuditConfig, OauthAuditResult

logger = logging.getLogger("leo.oauthaudit")


class OauthAuditor:
    """Audits an OAuth/OIDC deployment for redirect_uri and metadata misconfiguration."""

    def __init__(
        self, config: Optional[OauthAuditConfig] = None, client: Optional[httpx.AsyncClient] = None
    ) -> None:
        self._config = config or OauthAuditConfig()
        self._client = client
        self._owns_client = client is None

    async def run(
        self, job_id: str, target: str, *,
        authorize_url: Optional[str] = None, client_id: Optional[str] = None,
        registered_redirect_uri: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> OauthAuditResult:
        started = time.monotonic()
        client = self._client or httpx.AsyncClient(
            timeout=timeout or self._config.request_timeout, follow_redirects=False
        )
        findings: list[Finding] = []
        meta_found = False
        redirect_checked = False
        try:
            meta = await self._fetch_metadata(client, target)
            if meta is not None:
                meta_found = True
                findings += self._metadata_findings(target, meta)
            az = authorize_url or (meta or {}).get("authorization_endpoint")
            if az and client_id:
                redirect_checked = True
                f = await self._redirect_uri_check(client, az, client_id, registered_redirect_uri)
                if f is not None:
                    findings.append(f)
        except httpx.HTTPError as exc:
            logger.debug("oauthaudit %s failed: %s", target, exc)
            return OauthAuditResult(job_id=job_id, target=target, skipped_reason=str(exc))
        finally:
            if self._owns_client:
                await client.aclose()

        return OauthAuditResult(
            job_id=job_id, target=target, findings=findings,
            stats={
                "metadata_found": meta_found, "redirect_uri_checked": redirect_checked,
                "findings": len(findings),
                "duration_s": round(time.monotonic() - started, 3),
            },
            skipped_reason=("" if (meta_found or redirect_checked)
                            else "no OAuth metadata and no authorize_url+client_id to probe"),
        )

    # -- metadata ----------------------------------------------------------

    async def _fetch_metadata(self, client: httpx.AsyncClient, target: str) -> Optional[dict]:
        parsed = urlparse(target)
        origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else target.rstrip("/")
        for path in self._config.well_known_paths:
            url = f"{origin}/{path}"
            try:
                resp = await client.get(url)
            except httpx.HTTPError:
                logger.debug("suppressed exception", exc_info=True)
                continue
            if 200 <= resp.status_code < 300:
                try:
                    doc = resp.json()
                except (json.JSONDecodeError, ValueError):
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if isinstance(doc, dict) and doc:
                    return doc
        return None

    def _metadata_findings(self, target: str, meta: dict) -> list[Finding]:
        out: list[Finding] = []
        response_types = _strs(meta.get("response_types_supported"))
        implicit = sorted(rt for rt in response_types if "token" in rt.lower())
        if implicit:
            out.append(self._finding(
                target, "oauth-implicit-flow", "OAuth implicit flow enabled (token in URL)",
                Severity.MEDIUM, OracleType.CONTENT, ["implicit-flow"],
                f"The authorization server advertises token-returning response type(s) "
                f"({', '.join(implicit)}). The implicit flow puts access/ID tokens in the URL "
                "fragment, where they leak via browser history, referrer and logs.",
                "Disable the implicit flow; use authorization code + PKCE.",
                markers=[f"response_types={implicit}"],
            ))

        pkce = _strs(meta.get("code_challenge_methods_supported"))
        if not any(m.upper() == "S256" for m in pkce):
            out.append(self._finding(
                target, "oauth-no-pkce", "OAuth PKCE (S256) not advertised",
                Severity.LOW, OracleType.CONTRACT, ["pkce"],
                "The metadata does not advertise the S256 PKCE method, so public clients are "
                "exposed to authorization-code interception.",
                "Require PKCE with S256 for all public clients.",
                markers=[f"code_challenge_methods={pkce or 'none'}"],
            ))

        cleartext = sorted(
            k for k, v in meta.items()
            if k.endswith("_endpoint") and isinstance(v, str) and v.startswith("http://")
        )
        if cleartext:
            out.append(self._finding(
                target, "oauth-cleartext-endpoint", "OAuth endpoint served over cleartext HTTP",
                Severity.HIGH, OracleType.CONTENT, ["cleartext"],
                f"Authorization-server endpoint(s) {', '.join(cleartext)} are published as "
                "http:// — tokens and codes would transit in cleartext.",
                "Serve every OAuth endpoint over HTTPS only.",
                markers=[f"http_endpoints={cleartext}"],
            ))

        auth_methods = _strs(meta.get("token_endpoint_auth_methods_supported"))
        if any(m.lower() == "none" for m in auth_methods):
            out.append(self._finding(
                target, "oauth-public-client", "OAuth token endpoint allows 'none' client auth",
                Severity.LOW, OracleType.CONTRACT, ["client-auth"],
                "The token endpoint advertises 'none' authentication, so a client secret is not "
                "required — acceptable only for PKCE public clients, risky otherwise.",
                "Require client authentication for confidential clients; pair 'none' with PKCE.",
                markers=["token_endpoint_auth=none"],
            ))
        return out

    # -- redirect_uri validation ------------------------------------------

    #: Human labels for each evasion technique in the fuzz matrix.
    _TECHNIQUES = {
        "attacker-host": "a fully attacker-controlled redirect_uri",
        "userinfo-confusion": "userinfo confusion (https://trusted@attacker) — the browser "
                              "navigates to the attacker host after the '@', fooling a validator "
                              "that string-matches the registered prefix",
        "subdomain-suffix": "a subdomain of the attacker host prefixed with the trusted host "
                            "(https://trusted.attacker) — fooling a validator that only checks "
                            "the value startswith the registered host",
        "query-smuggle": "the trusted host smuggled into the query string of an attacker redirect_uri "
                         "(https://attacker/cb?x=trusted) — fooling a validator that only checks the "
                         "value contains the registered host",
    }

    def _attacker_host(self) -> str:
        return urlparse(self._config.attacker_marker).hostname or ""

    def _is_attacker_host(self, host: str) -> bool:
        """Decisive across every bypass shape: the browser-effective host of every variant is
        the attacker marker host itself or a subdomain of it, so a Location landing on either
        proves the server delivered the flow to attacker-controlled ground."""
        m = self._attacker_host()
        return bool(host) and bool(m) and (host == m or host.endswith("." + m))

    def _redirect_variants(
        self, authorize_url: str, registered_redirect_uri: Optional[str]
    ) -> list[tuple[str, str]]:
        """Attacker redirect_uri evasion matrix — ``(technique, evil_uri)`` pairs.

        Every variant's *browser-effective* host is attacker-controlled (== the marker host
        or a subdomain of it), so :meth:`_is_attacker_host` stays a decisive oracle regardless
        of which validator weakness the variant targets. The 'trusted' label is the registered
        redirect host when known, else the authorization endpoint's own host (a plausible
        allowlisted value) — so the matrix works with no extra input on the common call.
        """
        marker = self._config.attacker_marker           # https://<mhost>/cb
        mhost = self._attacker_host()
        reg_host = urlparse(registered_redirect_uri).hostname if registered_redirect_uri else None
        trusted = reg_host or urlparse(authorize_url).hostname or "example.com"
        variants = [
            ("attacker-host", marker),                            # baseline (tried first)
            ("userinfo-confusion", f"https://{trusted}@{mhost}/cb"),
            ("subdomain-suffix", f"https://{trusted}.{mhost}/cb"),
            ("query-smuggle", f"https://{mhost}/cb?trusted={trusted}"),
        ]
        seen: set[str] = set()
        out: list[tuple[str, str]] = []
        for tech, uri in variants:
            if uri not in seen:
                seen.add(uri)
                out.append((tech, uri))
        return out

    async def _redirect_uri_check(
        self, client: httpx.AsyncClient, authorize_url: str, client_id: str,
        registered_redirect_uri: Optional[str] = None,
    ) -> Optional[Finding]:
        first_reflected: Optional[tuple[str, str]] = None
        for technique, evil in self._redirect_variants(authorize_url, registered_redirect_uri):
            params = {
                "client_id": client_id, "response_type": "code", "scope": "openid",
                "state": "vulnscan-audit", "redirect_uri": evil,
            }
            resp = await client.get(authorize_url, params=params)
            location = resp.headers.get("location", "")
            honored = self._is_attacker_host(urlparse(location).hostname or "")
            if honored:
                return self._finding(
                    authorize_url, "oauth-redirect-uri-takeover",
                    "OAuth authorization endpoint honors an unregistered redirect_uri (account takeover)",
                    Severity.HIGH, OracleType.BINARY,
                    ["account-takeover", "redirect-uri", "oauth-confirmed", "a01"],
                    "The authorization endpoint redirected the OAuth flow to an attacker-controlled "
                    "redirect_uri that is not registered for the client, via "
                    f"{self._TECHNIQUES.get(technique, technique)}. An attacker can capture the "
                    "issued authorization code/token and take over victim accounts.",
                    "Strictly allowlist exact redirect_uris per client; reject any non-registered value "
                    "(no prefix/substring/wildcard/regex matching, and parse the value before comparing).",
                    markers=["redirect_uri-honored", f"technique={technique}",
                             f"location_host={urlparse(location).hostname}"],
                    extra={"redirect_honored": True, "technique": technique, "redirect_uri": evil},
                )
            if first_reflected is None and (evil in location or evil in _safe_text(resp)):
                first_reflected = (technique, evil)

        if first_reflected is not None:
            technique, evil = first_reflected
            return self._finding(
                authorize_url, "oauth-redirect-uri-reflected",
                "OAuth authorization endpoint reflects an unregistered redirect_uri (deferred validation)",
                Severity.MEDIUM, OracleType.BINARY, ["redirect-uri", "oauth-advisory", "a01"],
                "The authorization endpoint echoed an attacker-controlled redirect_uri (e.g. into a "
                "login redirect) rather than rejecting it outright. Validation may be deferred to "
                "post-authentication — a likely account-takeover lever needing an authenticated check.",
                "Validate redirect_uri against the client's exact registered values before login.",
                markers=["redirect_uri-reflected", f"technique={technique}"],
                extra={"redirect_honored": False, "technique": technique, "redirect_uri": evil},
            )
        return None

    # -- finding construction ---------------------------------------------

    def _finding(
        self, endpoint: str, tid: str, name: str, severity: Severity,
        oracle: OracleType, extra_tags: list[str], description: str, remediation: str,
        *, markers: list[str], extra: Optional[dict] = None,
    ) -> Finding:
        host = urlparse(endpoint).hostname or ""
        return Finding(
            scanner="oauthaudit", category="oauth", target=endpoint, host=host, endpoint=endpoint,
            name=name, description=description, severity=severity, cvss=severity.baseline_cvss,
            tags=["oauth"] + extra_tags,
            remediation=remediation,
            raw={"template-id": tid, **(extra or {})},
            oracle_type=oracle,
            finding_status=FindingStatus.POTENTIAL,
            evidence=Evidence(content_markers=markers),
        )


def _strs(value: object) -> list[str]:
    """Coerce a metadata field into a list of strings (tolerant of bad/missing data)."""
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    if isinstance(value, str):
        return [value]
    return []


def _safe_text(resp: httpx.Response) -> str:
    try:
        return resp.text
    except (UnicodeDecodeError, httpx.HTTPError):
        logger.debug("suppressed exception", exc_info=True)
        return ""
