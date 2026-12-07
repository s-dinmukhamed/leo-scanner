"""GraphQL BOLA replay: capture one principal's object ids, replay them as another.

GraphQL has no per-object URL, so the GET-only access-control agent can't reach it.
This engine speaks GraphQL's actual shape — ``POST {"query": ...}`` — and walks the
producer→consumer links the schema ingester derived:

    1. As principal **A**, run the *producer* operation → capture A's real object ids.
    2. As principal **B**, run the same producer → capture B's own ids (to exclude).
    3. For each id A has that B does not own, run the *consumer* operation as B with
       that id substituted in. A non-error, non-null result means B read A's object.

The oracle is canary-first (decisive, zero-FP): if A registered a canary (its email /
a planted nonce) and B's response contains it, that is *proof* of cross-user access
(confirmed). Without a canary, a successful B-read of A's excluded id is reported as
*potential*. Every probe is bounded; ids are masked in findings (never stored raw).
"""

from __future__ import annotations

import json
import logging
import time

import httpx

from ..auth import RoleManager
from ..canary import mask_marker, markers_in
from ..models import Evidence, Finding, OracleType, Severity
from ..schema_ingest.graphql import collect_id_values, substitute_arg
from ..schema_ingest.models import GraphQLOperation, ProducerConsumerLink
from .models import GraphQLBolaConfig, GraphQLBolaReport

logger = logging.getLogger("leo.graphql_bola")

_NUMERIC_BASES = ("Int", "Float")


class GraphQLBolaAgent:
    """Cross-principal GraphQL object-authorization tester."""

    def __init__(self, roles: RoleManager, config: GraphQLBolaConfig | None = None) -> None:
        self._roles = roles
        self._config = config or GraphQLBolaConfig()
        self._requests = 0
        self._deadline = 0.0

    async def run(
        self,
        job_id: str,
        *,
        graphql_url: str,
        operations: list[GraphQLOperation],
        links: list[ProducerConsumerLink],
        principal_a: str,
        principal_b: str,
        timeout: int | None = None,
    ) -> GraphQLBolaReport:
        started = time.monotonic()
        budget = self._config.total_timeout if timeout is None else min(self._config.total_timeout, timeout)
        self._deadline = started + budget
        self._requests = 0

        canaries_a = self._roles.canaries().get(principal_a, [])
        op_by_sig = {f"{o.kind} {o.name}": o for o in operations}

        findings: list[Finding] = []
        links_tested = 0
        for link in links[: self._config.max_links]:
            if self._exhausted():
                break
            prod = op_by_sig.get(link.producer)
            cons = op_by_sig.get(link.consumer)
            if prod is None or cons is None:
                continue
            links_tested += 1
            new = await self._test_link(
                graphql_url, prod, cons, link, principal_a, principal_b, canaries_a
            )
            findings.extend(new)

        return GraphQLBolaReport(
            job_id=job_id, target=graphql_url,
            principal_a=principal_a, principal_b=principal_b,
            findings=findings,
            stats={
                "links_tested": links_tested, "requests": self._requests,
                "canary_known": bool(canaries_a),
                "duration_s": round(time.monotonic() - started, 3),
            },
        )

    # -- internals ---------------------------------------------------------

    async def _test_link(
        self, graphql_url, prod, cons, link, principal_a, principal_b, canaries_a
    ) -> list[Finding]:
        # 1) A's object ids (producer as A); 2) B's own ids (producer as B) to exclude.
        a_body = await self._post(principal_a, graphql_url, prod.document)
        if a_body is None:
            return []
        ids_a = collect_id_values(a_body.get("data"), prod.returns_id_fields)
        if not ids_a:
            return []
        b_body = await self._post(principal_b, graphql_url, prod.document)
        ids_b = set(collect_id_values(b_body.get("data"), prod.returns_id_fields)) if b_body else set()
        targets = [v for v in ids_a if v not in ids_b][: self._config.max_ids_per_link]

        numeric = any(a.name == link.param and a.type.strip("[]!") in _NUMERIC_BASES
                      for a in cons.args)
        out: list[Finding] = []
        for value in targets:
            if self._exhausted():
                break
            doc = substitute_arg(cons.document, link.param, value, numeric=numeric)
            text, body = await self._post_raw(principal_b, graphql_url, doc)
            if body is None or body.get("errors"):
                continue  # B denied / operation failed -> no leak
            field = (body.get("data") or {}).get(cons.name)
            if field is None:
                continue  # B got null -> object not accessible -> no leak
            hits = markers_in(canaries_a, text)
            out.append(self._finding(
                graphql_url, cons, link, value, principal_a, principal_b,
                decisive=bool(hits), marker=hits[0] if hits else None,
            ))
        return out

    def _finding(
        self, graphql_url, cons, link, value, principal_a, principal_b, *, decisive, marker
    ) -> Finding:
        sig = f"{cons.kind} {cons.name}"
        if decisive:
            severity, note = Severity.CRITICAL, (
                f"Principal '{principal_b}' received '{principal_a}'s canary marker in the "
                f"response — provably reading another user's object (zero false positive)."
            )
        else:
            severity, note = Severity.HIGH, (
                f"Principal '{principal_b}' got a non-null, error-free result for an object id "
                f"owned by '{principal_a}' (and not present in B's own data) — likely cross-user "
                f"access. Register a canary for '{principal_a}' to confirm decisively."
            )
        return Finding(
            scanner="graphql_bola", category="access-control", target=graphql_url,
            host=httpx.URL(graphql_url).host, endpoint=sig,
            name="GraphQL broken object authorization (IDOR)",
            description=(
                f"The GraphQL operation `{sig}(... {link.param}: <id>)` returned data for an "
                f"object id captured from principal '{principal_a}' when called as principal "
                f"'{principal_b}'. {note}"
            ),
            severity=severity, cvss=severity.baseline_cvss,
            tags=["graphql", "bola", "idor", "broken-access-control", "a01"]
                 + (["canary-confirmed"] if decisive else []),
            remediation=(
                "Enforce per-object ownership/authorization in the resolver for "
                f"`{cons.name}` (check the object belongs to the authenticated principal "
                "before returning it)."
            ),
            raw={
                "template-id": f"graphql-bola-{cons.kind}-{cons.name}",
                "operation": cons.name, "kind": cons.kind, "arg": link.param,
                "producer": link.producer, "id_sample": mask_marker(str(value)),
                "principal_a": principal_a, "principal_b": principal_b,
            },
            oracle_type=OracleType.DIFFERENTIAL,
            evidence=Evidence(content_markers=[mask_marker(marker)] if marker else []),
        )

    async def _post(self, principal, url, document):
        """POST a GraphQL document as ``principal``; return the parsed body or None."""
        _text, body = await self._post_raw(principal, url, document)
        return body

    async def _post_raw(self, principal, url, document):
        """POST a GraphQL document; return ``(text, parsed_body)`` (body None on failure)."""
        if self._exhausted():
            return None, None
        self._requests += 1
        try:
            resp = await self._roles.request_as(
                principal, "POST", url,
                json={"query": document}, timeout=self._config.request_timeout,
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            logger.debug("graphql_bola POST %s failed: %s", url, exc)
            return None, None
        text = resp.text[: self._config.max_body_bytes]
        try:
            body = json.loads(text)
        except (ValueError, json.JSONDecodeError):
            return text, None
        return text, body if isinstance(body, dict) else None

    def _exhausted(self) -> bool:
        return self._requests >= self._config.max_requests or time.monotonic() >= self._deadline
