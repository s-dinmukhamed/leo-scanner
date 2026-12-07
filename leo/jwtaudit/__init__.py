"""JWT auditing: weak-secret cracking, alg=none, and token hygiene.

Apps that sign JWTs with a guessable HMAC secret (``secret``, ``password``, the
classic ``your-256-bit-secret`` from copy-pasted tutorials) are trivially forgeable
— an attacker mints an admin token. That is a *binary, high-precision* auth bypass,
and the weak-secret check is done **offline** (re-sign and compare), so it needs no
requests and has no false positives.
"""

from .auditor import JwtAuditor, audit_token, crack_hmac_secret, decode_jwt
from .models import JwtAuditReport

__all__ = [
    "JwtAuditor",
    "JwtAuditReport",
    "audit_token",
    "crack_hmac_secret",
    "decode_jwt",
]
