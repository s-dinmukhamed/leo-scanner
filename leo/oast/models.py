"""Models and config for the OAST (out-of-band application security testing) layer.

OAST is the only oracle that can *confirm* blind classes — blind RCE, command
injection, SSRF, SSTI, XXE, OOB-SQLi, blind XSS — because the proof is a callback
to **our** collector carrying a unique per-request token the vulnerable server
itself emitted. It cannot be forged.

SECURITY: the collector must be **self-hosted** (a private interactsh-server on a
domain we control). We refuse to point at the public ``oast.*`` / ``interact.sh``
servers, because that would leak target names and interaction data to a third party.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator

#: Public interactsh collectors — using these would leak target traffic/names to a
#: third party, so an *enabled* OAST config pointing at any of them is rejected.
PUBLIC_OAST_HOSTS: frozenset[str] = frozenset(
    {
        "oast.pro", "oast.live", "oast.site", "oast.fun",
        "oast.me", "oast.online", "interact.sh", "interactsh.com",
    }
)


def _host_of(server: str) -> str:
    """Extract a bare hostname from a server url/host, lowercased."""
    s = (server or "").strip()
    if not s:
        return ""
    if "://" not in s:
        s = "//" + s  # let urlparse treat a bare host:port correctly
    return (urlparse(s).hostname or "").lower()


def is_public_oast(server: str) -> bool:
    """True if ``server`` resolves to a known public OAST collector (or subdomain)."""
    host = _host_of(server)
    if not host:
        return False
    return any(host == pub or host.endswith("." + pub) for pub in PUBLIC_OAST_HOSTS)


class OastConfig(BaseModel):
    """Configuration for a self-hosted OAST collector.

    The token is supplied from the environment/secret store, never inline in
    ``projects.yaml``. When ``enabled`` is true a non-empty, non-public
    ``server_url`` is mandatory.
    """

    enabled: bool = False
    server_url: str = Field(
        default="",
        description="Self-hosted interactsh server, e.g. https://oast.corp.internal",
    )
    token: str = Field(default="", description="interactsh -itoken auth (from secret store).")
    poll_timeout: float = Field(default=30.0, gt=0)

    @field_validator("server_url")
    @classmethod
    def _reject_public(cls, v: str) -> str:
        # Always reject a public collector, even if disabled, so a stray config
        # can never accidentally leak target data when later enabled.
        if v and is_public_oast(v):
            raise ValueError(
                f"OAST server '{v}' is a public collector; only a self-hosted "
                "interactsh server is allowed (target privacy)."
            )
        return v

    def require_ready(self) -> None:
        """Raise if enabled but not usable (no self-hosted server configured)."""
        if not self.enabled:
            return
        if not self.server_url:
            raise ValueError("OAST is enabled but no self-hosted server_url is configured.")
        if is_public_oast(self.server_url):  # defence in depth
            raise ValueError(f"OAST server '{self.server_url}' is public; refusing.")


@dataclass(frozen=True)
class Interaction:
    """One out-of-band callback observed by the collector (masked, no payload bytes)."""

    correlation_id: str
    protocol: str               # dns | http | smtp | ldap
    timestamp: str = ""
    remote_address: str = ""    # masked source IP (indicator only)
