"""L5 — canary-CREATE BOLA: prove a cross-tenant read on an OWNER-FIELD-LESS endpoint.

The ownership oracle (bola/oracle.py) needs an owner field echoed in the response; many APIs
return an object with no user_id/email, so it goes silent (no_owner_field) and misses the crit.
This closes that gap statefully: as identity B, CREATE an object carrying a unique canary;
capture its id; then as identity A, read that id. If A's response contains B's canary, A read
B's freshly-created private object — a decisive cross-tenant read that needs NO owner field.

Active (it writes), so it is ``staging``-gated. The created objects are marked with a random
canary and are the tool's own — no third-party data is touched.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from urllib.parse import urlparse

import httpx

from ..auth import RoleManager
from ..canary import extract_object_id, markers_in, mask_marker
from ..models import Severity
from . import heuristics as H
from .models import (
    AccessControlConfig,
    AccessControlFinding,
    AccessControlReport,
    AccessControlStats,
    AccessControlType,
)

logger = logging.getLogger("leo.canary_create")

_ANON = "anonymous"
_NAME_FIELDS = ("name", "title", "content", "body", "text", "description",
                "note", "label", "subject", "message", "comment")

# Plausible dummy values keyed by field-name substring, so the API doesn't
# reject the body before it even reaches the authz check.
_FIELD_DEFAULTS: dict[str, object] = {
    "email": "test@example.com",
    "phone": "+79001234567",
    "url": "https://example.com",
    "link": "https://example.com",
    "age": 25,
    "count": 1,
    "amount": 100,
    "price": 100,
    "quantity": 1,
    "limit": 10,
    "offset": 0,
    "page": 1,
    "status": "active",
    "type": "default",
    "category": "general",
    "priority": 1,
    "order": 1,
    "color": "#ffffff",
    "size": "medium",
    "lang": "ru",
    "locale": "ru_RU",
    "date": "2024-01-01",
    "time": "12:00:00",
    "enabled": True,
    "active": True,
    "public": False,
    "visible": True,
}


def _typed_dummy(field_name: str) -> object:
    """Return a plausible dummy value for a field so the API validates the body."""
    low = field_name.lower()
    for key, val in _FIELD_DEFAULTS.items():
        if key in low:
            return val
    return "test"


class CanaryCreateAgent:
    """Create-as-B then read-as-A to confirm cross-tenant reads without an owner field."""

    def __init__(self, roles: RoleManager, config: AccessControlConfig | None = None) -> None:
        self._roles = roles
        self._config = config or AccessControlConfig()
        self._requests = 0
        self._deadline = 0.0
        self._base_host: str | None = None

    async def run(self, emap, staging: bool = False, timeout: int | None = None) -> AccessControlReport:
        started = time.monotonic()
        budget = self._config.total_timeout
        if timeout is not None:
            budget = min(budget, timeout)
        self._deadline = started + budget
        self._requests = 0
        self._base_host = urlparse(emap.base_url).hostname

        roles = self._roles.list_roles()
        findings: list[AccessControlFinding] = []
        tested = 0
        truncated = False
        pairs = self._collection_pairs(emap)

        # Needs two distinct identities (creator B, reader A) and active staging.
        if staging and len(roles) >= 2:
            creator, reader = roles[0], roles[1]
            for post_ep, get_ep in pairs:
                if self._exhausted():
                    truncated = True
                    break
                tested += 1
                canary = "cnry" + uuid.uuid4().hex[:12]
                created_id = await self._create(creator, post_ep, canary)
                if not created_id:
                    continue
                # If the object's id is DERIVED from the canary (a slug / Location = the name),
                # the read URL itself carries the canary — an endpoint that echoes the requested
                # id would reflect it, indistinguishable from a real leak. Skip: not provable.
                if canary.lower() in created_id.lower():
                    continue
                read_url = self._read_url(get_ep, created_id)
                if not read_url or not self._in_scope(read_url):
                    continue
                # Public object (anon can read it + sees the canary) → not a cross-tenant issue.
                anon_body = await self._read(None, read_url)
                if anon_body is not None and markers_in([canary], anon_body):
                    continue
                reader_body = await self._read(reader, read_url)
                if reader_body and markers_in([canary], reader_body):
                    findings.append(self._finding(post_ep, get_ep, read_url,
                                                  creator, reader, canary))

        if self._exhausted():
            truncated = True
        by_type = {AccessControlType.IDOR.value: len(findings)} if findings else {}
        logger.info("Canary-create BOLA job %s: %d finding(s) in %d request(s).",
                    emap.job_id, len(findings), self._requests)
        return AccessControlReport(
            job_id=emap.job_id, target=emap.base_url, principals=[_ANON, *roles],
            findings=findings,
            stats=AccessControlStats(
                endpoints_tested=tested, requests_made=self._requests,
                truncated=truncated, duration_s=round(time.monotonic() - started, 3),
                by_type=by_type,
            ),
        )

    # -- internals ---------------------------------------------------------

    def _collection_pairs(self, emap) -> list[tuple]:
        """Pair a POST collection (/api/notes) with its GET-by-id sibling (/api/notes/{id})."""
        posts = {e.path_template.rstrip("/"): e
                 for e in emap.endpoints if e.method.upper() == "POST"}
        pairs = []
        for g in emap.endpoints:
            if g.method.upper() != "GET" or not H.template_dynamic_indices(g.path_template):
                continue
            parent = "/".join(g.path_template.rstrip("/").split("/")[:-1])
            if parent in posts:
                pairs.append((posts[parent], g))
        return pairs[: self._config.max_endpoints]

    def _create_body(self, ep, canary: str) -> dict:
        body: dict = {}
        # Start from example_body when available — real field values pass validation.
        if getattr(ep, "example_body", None):
            body = dict(ep.example_body)

        params = [p.name for p in getattr(ep, "params", [])]
        if params:
            for p in params:
                if p not in body:
                    body[p] = canary if p.lower() in _NAME_FIELDS else _typed_dummy(p)
            if canary not in body.values():
                body[params[0]] = canary
        elif not body:
            body = {"name": canary, "title": canary, "content": canary}
        else:
            # example_body present but no named params — inject canary into first str field.
            for k, v in body.items():
                if isinstance(v, str):
                    body[k] = canary
                    break
            else:
                body["_canary"] = canary
        return body

    async def _create(self, principal: str, post_ep, canary: str) -> str | None:
        url = post_ep.examples[0] if post_ep.examples else \
            f"https://{self._base_host}{post_ep.path_template}"
        if not self._in_scope(url):
            return None
        self._requests += 1
        try:
            resp = await self._roles.request_as(
                principal, "POST", url, timeout=self._config.request_timeout,
                json=self._create_body(post_ep, canary), follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            logger.debug("canary-create POST %s failed: %s", url, exc)
            return None
        if not (200 <= resp.status_code < 300):
            return None
        return self._extract_id(resp)

    @staticmethod
    def _extract_id(resp: httpx.Response) -> str | None:
        try:
            data = resp.json()
        except Exception:
            data = None
        return extract_object_id(data, resp.headers)

    def _read_url(self, get_ep, oid: str) -> str | None:
        if not self._base_host:
            return None
        path = re.sub(r"\{[^/}]+\}", oid, get_ep.path_template)
        scheme = urlparse(get_ep.examples[0]).scheme if get_ep.examples else "https"
        return f"{scheme or 'https'}://{self._base_host}{path}"

    async def _read(self, principal: str | None, url: str) -> str | None:
        self._requests += 1
        try:
            resp = await self._roles.request_as(
                principal, "GET", url, timeout=self._config.request_timeout,
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            logger.debug("canary-create GET %s failed: %s", url, exc)
            return None
        if 200 <= resp.status_code < 300:
            return resp.text[: self._config.max_compare_bytes]
        return None

    def _finding(self, post_ep, get_ep, read_url, creator, reader, canary) -> AccessControlFinding:
        return AccessControlFinding(
            id=uuid.uuid4().hex[:12],
            type=AccessControlType.IDOR,
            severity=Severity.CRITICAL,
            method="GET",
            endpoint=get_ep.path_template,
            url_tested=read_url,
            accessing_principal=reader,
            privileged_principal=creator,
            involved_principals=sorted({creator, reader}),
            expected="403/404 when reading another principal's freshly-created object",
            observed_status=200,
            observed_length=0,
            canary_confirmed=True,
            canary_marker=mask_marker(canary),
            confidence=0.98,
            indicator=(
                f"'{reader}' read an object created by '{creator}' via POST "
                f"{post_ep.path_template} — the planted canary appeared in the response, "
                f"proving a cross-tenant read with NO owner field on the object"
            ),
            description=(
                f"'{creator}' created an object at '{post_ep.path_template}' carrying a unique "
                f"canary; '{reader}' then read it back at '{get_ep.path_template}' and the "
                f"response contained that canary. '{reader}' can read '{creator}'s private object "
                f"by direct reference (IDOR / horizontal broken access control), proven by the "
                f"planted marker even though the object echoes no owner field. [active, staging]"
            ),
            recommendation=(
                "Enforce per-object ownership on read: verify the caller owns (or is authorized "
                "for) the specific object id, not merely that they are authenticated."
            ),
        )

    def _in_scope(self, url: str) -> bool:
        ok = urlparse(url).hostname == self._base_host
        if not ok:
            logger.warning("canary-create: skipping out-of-scope URL %s", url)
        return ok

    def _exhausted(self) -> bool:
        return self._requests >= self._config.max_requests or time.monotonic() >= self._deadline
