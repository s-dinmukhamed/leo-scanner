"""Access-control testing agent (broken access control / IDOR — OWASP A01).

Generic, signature-based scanners (Nuclei, ZAP, etc.) miss this entire class of
bug: there is no payload or banner to match. Broken access control is *relative*
— the same request is fine for one principal and a violation for another — so it
can only be found by replaying requests across authenticated roles and diffing
the responses. That is exactly what this module does, and why it is the core of
the product.

Safety is non-negotiable and encoded explicitly in the agent: allowlist-only,
GET-only / idempotent probing, no destructive or writing actions, and from
another principal's data we record *only the fact of access* (status, length, a
similarity ratio) — never the content.
"""

from .agent import AccessControlAgent
from .ai import AccessControlAI, DeterministicAI, IDORCandidate
from .bfla import BflaAgent
from .canary_create import CanaryCreateAgent
from .inventory import ObjectInventory, harvest_inventory
from .models import (
    AccessControlConfig,
    AccessControlFinding,
    AccessControlReport,
    AccessControlType,
)

__all__ = [
    "AccessControlAgent",
    "BflaAgent",
    "CanaryCreateAgent",
    "AccessControlAI",
    "DeterministicAI",
    "IDORCandidate",
    "ObjectInventory",
    "harvest_inventory",
    "AccessControlConfig",
    "AccessControlFinding",
    "AccessControlReport",
    "AccessControlType",
]
