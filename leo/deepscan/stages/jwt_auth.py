"""Deep-scan stage family: jwt_auth.

Carved out of ``orchestrator.py``. Self-contained ``_stage_*`` detectors — see
``deepscan.contract`` for the return contract. Pulled into the orchestrator via
``from .stages.jwt_auth import *`` (hence the explicit ``__all__``).
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Optional
from urllib.parse import urlparse


from ...jwtaudit import JwtAuditor
from ...models import Finding
from ...oauthaudit import OauthAuditor

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ...auth import RoleManager
    from ...models import ScanJob

from ..constants import *  # noqa: F401,F403
from ..findings import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.deepscan.stages.jwt_auth")

__all__ = [
    '_stage_jwt',
    '_stage_jwt_algo_confusion',
    '_stage_oauth',
]


async def _stage_jwt(
    role_manager: "RoleManager", target_roles: list[str]
) -> tuple[list, dict]:
    """Audit configured roles' JWTs for forgeability (offline, read-only, zero-FP crack)."""
    if not target_roles:
        return [], {"ok": True, "skipped": "no roles", "findings": 0}
    report = await JwtAuditor(role_manager).audit()
    return list(report.findings), {
        "ok": True, "findings": len(report.findings),
        "audited_roles": report.audited_roles,
    }
async def _stage_jwt_algo_confusion(
    job: "ScanJob", endpoint_map, role_manager=None
) -> tuple[list[Finding], dict]:
    """JWT RS256 → HS256 algorithm confusion attack.

    Discovers the JWKS endpoint, extracts the RSA public key, forges an HS256 token
    signed with the public key as the HMAC secret, and tests it on protected endpoints.
    CRITICAL oracle: forged token accepted (server trusts `alg` header from token).
    Active-gated (sends forged authentication tokens).
    """
    from ...gapdetect import detect_jwt_algo_confusion

    # Collect existing session tokens from role_manager for better claim copying.
    existing_token: str | None = None
    if role_manager is not None:
        try:
            for role in getattr(role_manager, "roles", []):
                creds = getattr(role_manager, "get_credentials", lambda r: None)(role)
                if creds and hasattr(creds, "token") and creds.token:
                    existing_token = creds.token
                    break
        except Exception:
            logger.debug("suppressed exception", exc_info=True)

    protected = [
        e.examples[0] for e in endpoint_map.endpoints
        if e.method.upper() == "GET" and e.examples
        and any(kw in e.path_template for kw in ("/admin", "/me", "/user", "/profile",
                                                  "/account", "/manage", "/dashboard"))
    ]

    findings = await detect_jwt_algo_confusion(
        job.target, existing_token=existing_token, protected_endpoints=protected or None
    )
    return findings, {"ok": True, "findings": len(findings)}
async def _stage_oauth(job: "ScanJob") -> tuple[list, dict]:
    """Audit OAuth/OIDC config for the account-takeover class (read-only).

    Mines the shipped JS/HTML for the app's OWN authorize endpoint + client_id — so the
    redirect_uri-takeover probe fires even when the IdP is a separate SSO/ADFS host the
    apex metadata probe never reaches — audits published metadata, and flags third-party
    social logins (VK/Google/…) shipping an over-broad OAuth scope. All benign GETs.
    """
    from ...oauthaudit import providers as _oauth_providers

    target_host = urlparse(job.target).hostname or ""
    bodies = await _fetch_home_and_js(job.target)
    third_party = _oauth_providers.third_party_findings(bodies, job.target) if bodies else []

    authorize_url: Optional[str] = None
    client_id = _discover_oauth_client_id(job)
    own = _oauth_providers.own_authorize(bodies, target_host) if bodies else None
    if own:
        authorize_url, own_cid = own
        client_id = client_id or own_cid

    result = await OauthAuditor().run(
        job.job_id, job.target, authorize_url=authorize_url, client_id=client_id or None,
    )
    findings = list(result.findings) + third_party
    return findings, {
        "ok": True, "findings": len(findings),
        "client_id_discovered": bool(client_id),
        "authorize_url_discovered": bool(authorize_url),
        "third_party_scope_findings": len(third_party),
    }
