"""OAST correlator — turns an out-of-band callback into a confirmed finding.

Two entry points:

* :func:`nuclei_interaction` — extract an OOB interaction that *nuclei* already
  correlated internally (when run with ``-iserver``) out of its JSONL record.
* :class:`OastCorrelator` — for standalone engines (reset-poisoning, SSRF→metadata):
  mint a token, inject its payload domain into a probe, then :meth:`confirm` by
  polling the self-hosted collector.

The correlator only ever *stamps evidence*; promotion to ``confirmed`` is still the
verification gate's job (an OAST finding with a correlation id is confirmed by
:class:`~leo.verification.rules.OastRule`).
"""

from __future__ import annotations

from typing import Optional

from ..models import Finding, FindingStatus, OracleType
from .client import OastClient
from .models import Interaction


def nuclei_interaction(record: dict) -> Optional[Interaction]:
    """Extract an OOB interaction from a nuclei JSONL record, if it confirmed one.

    Nuclei attaches an ``interaction`` object (or ``interactsh_protocol`` field)
    to a finding when the template fired and the server called back to ``-iserver``.
    """
    inter = record.get("interaction")
    if isinstance(inter, dict):
        cid = inter.get("unique-id") or inter.get("full-id") or inter.get("id")
        proto = inter.get("protocol") or "dns"
        if cid:
            return Interaction(
                correlation_id=str(cid), protocol=str(proto).lower(),
                timestamp=str(inter.get("timestamp", "")),
                remote_address=_mask_ip(str(inter.get("remote-address", ""))),
            )
    # Flat-field form some nuclei versions emit.
    proto = record.get("interactsh_protocol") or record.get("interactsh-protocol")
    cid = record.get("interactsh_id") or record.get("interactsh-id")
    if proto:
        return Interaction(correlation_id=str(cid or "nuclei-oob"), protocol=str(proto).lower())
    return None


def stamp_oast(finding: Finding, interaction: Interaction) -> Finding:
    """Mark a finding as OAST-proved: set oracle, evidence, and lift to potential.

    Status is left at ``potential`` here; only the verification gate may promote
    it to ``confirmed``. (A correlation id present is what the gate keys on.)
    """
    finding.oracle_type = OracleType.OAST
    finding.evidence.oast_correlation_id = interaction.correlation_id
    finding.evidence.oast_protocol = interaction.protocol
    if finding.finding_status is FindingStatus.CANDIDATE:
        finding.finding_status = FindingStatus.POTENTIAL
    if "oast" not in finding.tags:
        finding.tags.append("oast")
    return finding


class OastCorrelator:
    """Mint OOB tokens and confirm callbacks for standalone (non-nuclei) engines."""

    def __init__(self, client: OastClient) -> None:
        self._client = client

    def new_probe(self) -> tuple[str, str]:
        """Return ``(token, payload_domain)`` to inject into a single probe."""
        token = self._client.new_token()
        return token, self._client.payload_domain(token)

    def payload_url(self, token: str) -> str:
        return self._client.payload_url(token)

    async def confirm(self, token: str) -> Optional[Interaction]:
        """Poll the collector; return the first interaction seen for ``token``."""
        hits = await self._client.poll(token)
        return hits[0] if hits else None

    async def stamp_if_called_back(self, finding: Finding, token: str) -> Finding:
        """If a callback arrived for ``token``, stamp the finding with OAST evidence."""
        hit = await self.confirm(token)
        if hit is not None:
            stamp_oast(finding, hit)
        return finding


def _mask_ip(ip: str) -> str:
    """Mask the last octet of an IPv4 address (indicator only, not full PII)."""
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3] + ["0"])
    return ip[:12] if ip else ""
