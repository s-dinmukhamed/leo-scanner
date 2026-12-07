"""Self-hosted OAST (out-of-band) confirmation layer.

Public surface:
  * :class:`OastConfig` — config for the self-hosted collector (rejects public servers).
  * :class:`OastClient` / :class:`MockOastClient` — token minting + callback polling.
  * :class:`InteractshClient` / :func:`build_oast_client` — live subprocess-backed
    collector against a self-hosted interactsh server (degrades to None cleanly).
  * :class:`OastCorrelator`, :func:`nuclei_interaction`, :func:`stamp_oast` — turn a
    callback into OAST evidence on a finding.
"""

from .client import MockOastClient, OastClient
from .correlator import OastCorrelator, nuclei_interaction, stamp_oast
from .interactsh import InteractshClient, build_oast_client
from .models import Interaction, OastConfig, is_public_oast

__all__ = [
    "OastConfig",
    "OastClient",
    "MockOastClient",
    "InteractshClient",
    "build_oast_client",
    "OastCorrelator",
    "Interaction",
    "nuclei_interaction",
    "stamp_oast",
    "is_public_oast",
]
