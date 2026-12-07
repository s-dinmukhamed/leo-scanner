"""GraphQL engine: introspection (binary) + query-batching (active, staging).

Introspection enabled is a deterministic yes/no (``__schema`` returns types) — a
BINARY oracle. Query batching (an array request answered with an array of results)
lets an attacker bypass rate limits / amplify cost — a BINARY oracle too, but the
probe sends an amplified request, so it is gated behind ``active`` + ``staging``.

Read-only by default; only the batching probe is active and bounded.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Optional

import httpx

from ..auth import AuthError, RoleManager
from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from .models import GraphqlConfig, GraphqlResult

logger = logging.getLogger("leo.graphql")

INTROSPECTION_QUERY = (
    "query{__schema{queryType{name} mutationType{name} "
    "types{name kind}}}"
)
_BENIGN_QUERY = "query{__typename}"

#: Deliberately-bogus root fields whose edit-distance to real fields makes graphql-js
#: emit "Did you mean …" suggestions that leak the actual schema names even with
#: introspection disabled (clairvoyance / field-suggestion recon).
_CLAIRVOYANCE_TOKENS: tuple[str, ...] = ("usr", "nam", "idd", "objct", "queryy", "nod", "edg")
_SUGGESTION_RE = re.compile(r"[Dd]id you mean (.+?)(?:\?|$)")
_SUGGESTED_NAME_RE = re.compile(r'"([A-Za-z_][A-Za-z0-9_]*)"')


class GraphqlScanner:
    """Probes a GraphQL endpoint for introspection and batching."""

    def __init__(self, roles: RoleManager, config: GraphqlConfig | None = None) -> None:
        self._roles = roles
        self._config = config or GraphqlConfig()

    async def run(
        self, job_id: str, target: str, endpoint: str, role: str = "anonymous"
    ) -> GraphqlResult:
        started = time.monotonic()
        principal = None if role in ("anonymous", "", None) else role
        findings: list[Finding] = []

        # 0) Is this actually a GraphQL endpoint?
        probe = await self._post(principal, endpoint, {"query": _BENIGN_QUERY})
        is_graphql = probe is not None and self._looks_graphql(probe)
        if not is_graphql:
            return GraphqlResult(job_id=job_id, target=target, endpoint=endpoint, role=role,
                                 is_graphql=False,
                                 stats={"duration_s": round(time.monotonic() - started, 3)})

        # 1) Introspection (read-only, BINARY).
        intro = await self._post(principal, endpoint, {"query": INTROSPECTION_QUERY})
        types = self._schema_types(intro) if intro is not None else None
        recovered: set[str] = set()
        if types is not None:
            findings.append(self._introspection_finding(endpoint, len(types)))
        else:
            # Introspection disabled → try field-suggestion clairvoyance (read-only): the
            # server may still leak real schema names in "Did you mean" errors, defeating
            # the hardening. Only worth it when introspection is actually off.
            recovered = await self._field_suggestion_recon(principal, endpoint)
            if recovered:
                findings.append(self._clairvoyance_finding(endpoint, recovered))

        # 2) Query batching (active, staging only).
        if self._config.active_enabled:
            if await self._batching_accepted(principal, endpoint):
                findings.append(self._batching_finding(endpoint))

        return GraphqlResult(
            job_id=job_id, target=target, endpoint=endpoint, role=role, is_graphql=True,
            findings=findings,
            stats={"introspection": types is not None,
                   "clairvoyance_fields": len(recovered),
                   "batching_tested": self._config.active_enabled,
                   "duration_s": round(time.monotonic() - started, 3)},
        )

    async def _field_suggestion_recon(
        self, principal: Optional[str], endpoint: str
    ) -> set[str]:
        """Recover real schema field names from 'Did you mean' suggestions.

        Negative control: the bogus token we injected is never accepted as a recovered
        name, so a server that merely echoes our input produces nothing. Only names the
        server volunteers as suggestions (i.e. real schema members) are kept.
        """
        recovered: set[str] = set()
        for token in _CLAIRVOYANCE_TOKENS:
            if len(recovered) >= self._config.clairvoyance_max_fields:
                break
            resp = await self._post(principal, endpoint, {"query": "query{%s}" % token})
            if resp is None:
                continue
            try:
                errors = resp.json().get("errors") or []
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            for err in errors:
                msg = err.get("message", "") if isinstance(err, dict) else ""
                for phrase in _SUGGESTION_RE.findall(msg):
                    for name in _SUGGESTED_NAME_RE.findall(phrase):
                        if name != token and not name.startswith("__"):
                            recovered.add(name)
        return recovered

    # -- internals ---------------------------------------------------------

    async def _post(self, principal: Optional[str], endpoint: str, payload) -> httpx.Response | None:
        try:
            return await self._roles.request_as(
                principal, "POST", endpoint, json=payload,
                timeout=self._config.request_timeout,
            )
        except (httpx.HTTPError, AuthError) as exc:
            logger.debug("graphql POST %s failed: %s", endpoint, exc)
            return None

    @staticmethod
    def _looks_graphql(resp: httpx.Response) -> bool:
        try:
            data = resp.json()
        except Exception:
            return False
        return isinstance(data, dict) and ("data" in data or "errors" in data)

    @staticmethod
    def _schema_types(resp: httpx.Response) -> Optional[list]:
        try:
            schema = (resp.json().get("data") or {}).get("__schema")
        except Exception:
            logger.debug("suppressed exception", exc_info=True)
            return None
        if isinstance(schema, dict) and isinstance(schema.get("types"), list) and schema["types"]:
            return schema["types"]
        return None

    async def _batching_accepted(self, principal: Optional[str], endpoint: str) -> bool:
        """Send an array of N benign queries; True if answered with an array of N."""
        batch = [{"query": _BENIGN_QUERY} for _ in range(self._config.batch_size)]
        resp = await self._post(principal, endpoint, batch)
        if resp is None:
            return False
        try:
            data = resp.json()
        except Exception:
            return False
        return isinstance(data, list) and len(data) == self._config.batch_size

    def _introspection_finding(self, endpoint: str, type_count: int) -> Finding:
        return Finding(
            scanner="graphql", category="api", target=endpoint, host="", endpoint=endpoint,
            name="GraphQL introspection enabled",
            description=(
                f"The GraphQL endpoint answers introspection ({type_count} types exposed). "
                "Attackers can map the entire schema — every query, mutation and field — "
                "which seeds BOLA/injection/data-exposure attacks."
            ),
            severity=Severity.MEDIUM, cvss=Severity.MEDIUM.baseline_cvss,
            tags=["graphql", "introspection", "api9", "information-disclosure"],
            remediation="Disable introspection in production; allowlist persisted queries.",
            raw={"template-id": "graphql-introspection", "introspection": True,
                 "type_count": type_count},
            oracle_type=OracleType.BINARY,
            finding_status=FindingStatus.POTENTIAL,
            evidence=Evidence(content_markers=[f"types={type_count}"]),
        )

    def _clairvoyance_finding(self, endpoint: str, fields: set[str]) -> Finding:
        shown = sorted(fields)[:12]
        return Finding(
            scanner="graphql", category="api", target=endpoint, host="", endpoint=endpoint,
            name="GraphQL schema disclosure via field-suggestion (introspection disabled but leaky)",
            description=(
                f"Introspection is disabled, but the endpoint leaks valid schema names through "
                f"'Did you mean' error suggestions. Recovered {len(fields)} name(s) "
                f"(e.g. {', '.join(shown[:6])}) — an attacker reconstructs the schema anyway, "
                "re-enabling the BOLA/injection/data-exposure recon that disabling introspection "
                "was meant to prevent."
            ),
            severity=Severity.MEDIUM, cvss=Severity.MEDIUM.baseline_cvss,
            tags=["graphql", "clairvoyance", "field-suggestion", "api9", "information-disclosure"],
            remediation=(
                "Strip field-suggestion hints in production (graphql-js: add a validation rule "
                "that drops 'Did you mean' suggestions); prefer persisted/allowlisted queries."
            ),
            raw={"template-id": "graphql-field-suggestion", "introspection": False,
                 "recovered_fields": shown, "recovered_count": len(fields)},
            oracle_type=OracleType.CONTENT,
            finding_status=FindingStatus.POTENTIAL,
            evidence=Evidence(content_markers=[f"fields={shown[:8]}"]),
        )

    def _batching_finding(self, endpoint: str) -> Finding:
        return Finding(
            scanner="graphql", category="api", target=endpoint, host="", endpoint=endpoint,
            name="GraphQL query batching enabled (rate-limit bypass / DoS)",
            description=(
                "The endpoint accepts batched (array) queries and answers each — an attacker "
                "can pack many operations into one request to bypass per-request rate limits "
                "(e.g. brute-force OTP) or amplify server cost."
            ),
            severity=Severity.HIGH, cvss=Severity.HIGH.baseline_cvss,
            tags=["graphql", "batching", "api4", "rate-limit-bypass", "staging"],
            remediation="Disable array batching or cap batch size; add query cost/depth limits.",
            raw={"template-id": "graphql-batching", "introspection": False},
            oracle_type=OracleType.BINARY,
            finding_status=FindingStatus.POTENTIAL,
            evidence=Evidence(content_markers=[f"batch={self._config.batch_size}"]),
        )
