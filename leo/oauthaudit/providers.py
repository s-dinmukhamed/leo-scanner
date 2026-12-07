"""OAuth authorize-URL mining: own-IdP discovery + third-party scope audit.

Pure text analysis (no network) so it unit-tests without a transport. Two jobs:

  1. :func:`own_authorize` — recover the application's OWN authorization endpoint
     (+ ``client_id``) from its JS/HTML, so the redirect_uri-takeover probe can fire
     even when the IdP lives on a separate SSO / ADFS subdomain the metadata probe on
     the apex never reaches. Third-party provider hosts (VK/Google/...) are explicitly
     excluded — we never probe someone else's IdP.
  2. :func:`third_party_findings` — flag third-party social-login buttons that ship an
     over-broad ``scope`` (email + friends + wall + offline ...). The ``client_id`` is
     public by design; the finding is the *permission surface* an attacker can drive a
     consent-phishing flow against, plus the client_id needed to build it.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

from ..models import Evidence, Finding, FindingStatus, OracleType, Severity

#: Authorize-endpoint URL shapes: generic ``/oauth/authorize`` + provider specials
#: (Google ``/o/oauth2/v2/auth``, Apple ``/auth/authorize``). Stops at the first
#: quote / whitespace / angle-bracket so it survives being embedded in JS/HTML.
_AUTHORIZE_URL_RE = re.compile(
    r"""https?://[a-z0-9.\-]+ (?:/[^\s"'<>()\\]*?)?
        (?: /oauth2?/authorize | /authorize
          | /o/oauth2/(?:v2/)?auth | /auth/authorize )
        \b [^\s"'<>()\\]*""",
    re.I | re.X,
)

#: host-substring → canonical third-party provider name.
_THIRD_PARTY: dict[str, str] = {
    "oauth.vk.com": "VK", "id.vk.com": "VK", "vk.com": "VK", "vk.ru": "VK",
    "accounts.google.com": "Google", "google.com": "Google",
    "appleid.apple.com": "Apple",
    "oauth.yandex.ru": "Yandex", "yandex.ru": "Yandex",
    "facebook.com": "Facebook",
    "github.com": "GitHub",
    "login.microsoftonline.com": "Microsoft",
}

#: Scopes that expand a social-login consent well past "who is this user" — reading
#: the friend graph, posting to the wall, or a long-lived offline token.
_SENSITIVE_SCOPES: frozenset[str] = frozenset({
    "friends", "wall", "offline", "groups", "photos", "docs", "video", "stories",
    "messages", "notify", "market", "pages", "phone", "contacts", "manage_pages",
    "publish", "user_friends", "user_posts", "repo", "read:org", "gist",
})


def _provider_for(host: str) -> str | None:
    host = host.lower()
    for needle, name in _THIRD_PARTY.items():
        if host == needle or host.endswith("." + needle) or host.endswith(needle):
            return name
    return None


def _split_scope(raw: str) -> list[str]:
    """Split a ``scope`` param on the usual separators (space, comma, plus)."""
    return [s for s in re.split(r"[\s,+]+", raw.strip()) if s]


def extract_authorize_urls(text: str) -> list[str]:
    """Return every distinct OAuth authorize URL literal in ``text`` (order-preserving)."""
    seen: list[str] = []
    for m in _AUTHORIZE_URL_RE.finditer(text):
        url = m.group(0).rstrip(".,);\"'\\")
        if url not in seen:
            seen.append(url)
    return seen


def _registrable(host: str) -> str:
    parts = (host or "").lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else (host or "").lower()


def own_authorize(bodies: list[str], target_host: str) -> tuple[str, str] | None:
    """Best-effort ``(authorize_url, client_id)`` for the app's OWN IdP, or ``None``.

    A URL qualifies as "own" when its host shares the target's registrable domain, or
    when it is an org identity host (``sso.`` / ``id.`` / ``auth.`` / ``login.`` / an
    ``/adfs/`` path). Third-party provider hosts are never returned — we don't probe them.
    """
    reg = _registrable(target_host)
    for body in bodies:
        for url in extract_authorize_urls(body):
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            if _provider_for(host):
                continue  # someone else's IdP — out of scope for the redirect probe
            qs = parse_qs(parsed.query)
            client_id = (qs.get("client_id") or [""])[0].strip()
            if not client_id:
                continue
            is_own_domain = _registrable(host) == reg
            is_identity_host = bool(
                re.match(r"^(sso|id|auth|login|account|idp|adfs)\.", host)
                or "/adfs/" in parsed.path.lower()
            )
            if is_own_domain or is_identity_host:
                base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                return base, client_id
    return None


def third_party_findings(bodies: list[str], target: str) -> list[Finding]:
    """Flag third-party social logins shipping an over-broad ``scope`` (read-only)."""
    target_host = urlparse(target).hostname or urlparse(f"//{target}").hostname or target
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for body in bodies:
        for url in extract_authorize_urls(body):
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            provider = _provider_for(host)
            if not provider:
                continue
            qs = parse_qs(parsed.query)
            client_id = (qs.get("client_id") or [""])[0].strip()
            scopes = _split_scope((qs.get("scope") or [""])[0])
            sensitive = sorted(s for s in scopes if s.lower() in _SENSITIVE_SCOPES)
            broad = bool(sensitive) or len(scopes) >= 3
            if not (client_id and broad):
                continue
            key = (provider, client_id)
            if key in seen:
                continue
            seen.add(key)
            reason = (
                f"the sensitive scope(s) {', '.join(sensitive)}"
                if sensitive else f"{len(scopes)} scopes"
            )
            out.append(Finding(
                scanner="oauthaudit", category="oauth",
                target=target, host=target_host, endpoint=url,
                name=f"{provider} social login requests broad OAuth scope",
                description=(
                    f"The site's {provider} login (client_id {client_id!r}) requests "
                    f"{reason}: {', '.join(scopes) or '(none)'}. A broad consent scope lets "
                    "an attacker who lures a victim through the app's own consent screen read "
                    "or act on far more of the victim's account than sign-in requires — the "
                    "client_id needed to build that flow is shipped in the client."
                ),
                severity=Severity.MEDIUM, cvss=Severity.MEDIUM.baseline_cvss,
                tags=["oauth", "third-party", "scope", f"provider-{provider.lower()}"],
                remediation=(
                    f"Request only the minimal {provider} scope needed to authenticate "
                    "(e.g. an email/openid scope); drop friend-graph / wall / offline scopes."
                ),
                raw={
                    "template-id": "oauth-thirdparty-broad-scope",
                    "provider": provider, "client_id": client_id, "scopes": scopes,
                },
                oracle_type=OracleType.CONTENT,
                finding_status=FindingStatus.POTENTIAL,
                evidence=Evidence(content_markers=[f"provider={provider}", f"scope={scopes}"]),
            ))
    return out
