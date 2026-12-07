"""The access-control / IDOR testing agent.

Given the endpoint map from discovery, it replays requests across principals and
diffs the responses to surface broken access control:

* **Vertical** — a less-privileged principal reaches a privileged endpoint.
* **Horizontal / IDOR** — a principal reads a protected object that belongs to a
  different principal (object reachable by direct reference).

SAFETY CONSTRAINTS (enforced in code, not just documented):
  1. Allowlist only — every probed URL must be on the seed host (already
     scope-validated upstream); off-host URLs are skipped.
  2. Read-only / idempotent — probes are GET only; never POST/PUT/PATCH/DELETE.
  3. No exfiltration — from another principal's response we keep only indicators
     (status, length, a similarity ratio); response bodies are never stored.
  4. Bounded — endpoint count, request budget and a wall-clock deadline.
  5. Logged — every probe and finding is logged.
"""

from __future__ import annotations

import json
import logging
import re
import time
import uuid
from dataclasses import dataclass
from difflib import SequenceMatcher
from urllib.parse import urlparse

import httpx

from ..auth import RoleManager
from ..auth.role_manager import ANONYMOUS_PRIVILEGE
from ..canary import mask_marker, markers_in
from ..discovery.models import Endpoint, EndpointMap
from ..models import Severity
from . import heuristics as H
from .ai import AccessControlAI, DeterministicAI
from .inventory import ObjectInventory, harvest_inventory
from .models import (
    AccessControlConfig,
    AccessControlFinding,
    AccessControlReport,
    AccessControlStats,
    AccessControlType,
)

logger = logging.getLogger("leo.accesscontrol")

_ANON = "anonymous"


@dataclass
class _Probe:
    """Transient result of one GET probe. The body is used then discarded."""

    status: int
    length: int
    body: str  # kept only in-memory for similarity; never persisted

    @property
    def is_2xx(self) -> bool:
        return 200 <= self.status < 300


class AccessControlAgent:
    """Replays requests across roles to detect broken access control."""

    def __init__(
        self,
        roles: RoleManager,
        config: AccessControlConfig | None = None,
        ai: AccessControlAI | None = None,
    ) -> None:
        self._roles = roles
        self._config = config or AccessControlConfig()
        self._ai = ai or DeterministicAI(
            max_candidates=self._config.max_candidates_per_endpoint,
            neighbor_probe=self._config.id_neighbor_probe,
        )
        self._requests = 0
        self._deadline = 0.0
        self._base_host: str | None = None
        self._probe_cache: dict[tuple[str, str], _Probe | None] = {}
        #: Effective per-principal canary markers for the current run (config + roles).
        self._canary_markers: dict[str, list[str]] = {}
        #: L1 object-ownership inventory for the current run (cross-identity refs).
        self._inventory: ObjectInventory = ObjectInventory()

    # -- entry point -------------------------------------------------------

    async def run(self, emap: EndpointMap, timeout: int | None = None) -> AccessControlReport:
        """Run vertical + horizontal/IDOR tests over ``emap`` and return findings."""
        started = time.monotonic()
        budget = self._config.total_timeout
        if timeout is not None:
            budget = min(budget, timeout)
        self._deadline = started + budget
        self._requests = 0
        self._probe_cache = {}
        self._base_host = urlparse(emap.base_url).hostname
        # Canaries from the config plus any registered on the role manager (e.g. via
        # import_session) so imported-session principals get decisive IDOR confirmation.
        self._canary_markers = {**self._config.canary_markers, **self._roles.canaries()}

        principals = self._principals()
        authed = [p for p in principals if p != _ANON]
        # Per-principal token from the cached session — its JWT id claims
        # (tenant_id/org_id/sub) seed the cross-tenant substitution pool. Sessions are
        # already established by the authed re-crawl that runs before this stage.
        principal_tokens: dict[str, str] = {}
        for p in authed:
            sess = self._roles.peek_session(p)
            tok = getattr(sess, "token", "") if sess is not None else ""
            if tok:
                principal_tokens[p] = tok
        # Response-emitted ids: sample each principal's collection/list GET endpoints and
        # mine id-like response fields — the real object refs a producer endpoint lists,
        # which URL-only harvesting never sees on a contract-less SPA. Only worth it with
        # >=2 identities (the cross-tenant pool); bounded + budget-aware (cached _get).
        response_samples: dict[str, list] = {}
        if len(authed) >= 2:
            collections = [
                e for e in emap.endpoints
                if e.method.upper() == "GET" and "{" not in e.path_template and e.examples
            ]
            for p in authed:
                bodies: list = []
                for e in collections[: self._config.max_endpoints][:8]:
                    if self._exhausted():
                        break
                    probe = await self._get(p, e.examples[0])
                    if probe is not None and 200 <= probe.status < 300 and probe.body:
                        try:
                            bodies.append(json.loads(probe.body))
                        except Exception:
                            logger.debug("suppressed exception", exc_info=True)
                if bodies:
                    response_samples[p] = bodies
        # L1: harvest each identity's real owned object refs so horizontal probes can
        # request the VICTIM's object (what numeric-neighbour sweeps never do).
        self._inventory = harvest_inventory(
            emap, authed, self._roles.canaries(),
            principal_tokens=principal_tokens, response_samples=response_samples,
        )
        get_endpoints = [e for e in emap.endpoints if e.method.upper() == "GET"]
        ordered = self._ai.prioritize_endpoints(get_endpoints)[: self._config.max_endpoints]

        findings: list[AccessControlFinding] = []
        truncated = False
        tested = 0
        for endpoint in ordered:
            if self._exhausted():
                truncated = True
                break
            tested += 1
            findings.extend(await self._test_vertical(endpoint, principals))
            findings.extend(await self._test_horizontal(endpoint, principals))

        if self._exhausted():
            truncated = True

        # L1 substitutes a victim's real owned ref (which may be PII — an email / IIN used
        # as an object key) into the probed URL, so that ref can land verbatim in a
        # finding's url_tested/indicator/description. Redact every known canary marker from
        # the stored strings — the masked marker + template + principals still identify it.
        findings = [self._redact_finding(f) for f in findings]

        by_type: dict[str, int] = {}
        for f in findings:
            by_type[f.type.value] = by_type.get(f.type.value, 0) + 1

        logger.info(
            "Access-control scan for job %s: %d finding(s) in %d request(s).",
            emap.job_id, len(findings), self._requests,
        )
        return AccessControlReport(
            job_id=emap.job_id,
            target=emap.base_url,
            principals=principals,
            findings=findings,
            stats=AccessControlStats(
                endpoints_tested=tested,
                requests_made=self._requests,
                truncated=truncated,
                duration_s=round(time.monotonic() - started, 3),
                by_type=by_type,
            ),
        )

    # -- vertical ----------------------------------------------------------

    async def _test_vertical(
        self, endpoint: Endpoint, principals: list[str]
    ) -> list[AccessControlFinding]:
        """Flag less-privileged principals that reach a privileged endpoint."""
        findings: list[AccessControlFinding] = []
        example = endpoint.examples[0] if endpoint.examples else None
        if not example or not self._in_scope(example):
            return findings

        if not H.is_privileged_path(endpoint.path_template):
            # Without a privileged path signal, vertical escalation is too noisy
            # to assert here; horizontal/IDOR handles the data-access cases.
            return findings

        # Probe every principal once and see who reaches this privileged path.
        max_priv = max(self._priv(p) for p in principals)
        reachers: list[str] = []
        for principal in principals:
            if self._exhausted():
                break
            probe = await self._get(principal, example)
            if probe is not None and probe.is_2xx:
                reachers.append(principal)

        # The legitimate owner is the most-privileged *authenticated* reacher;
        # anonymous never legitimately owns a privileged path, so it is excluded
        # from owner selection (and is itself always a finding below).
        owner = max((r for r in reachers if r != _ANON), key=self._priv, default=None)
        for principal in reachers:
            # The most-privileged authenticated principal(s) are expected to use
            # admin paths. Anonymous, the privilege floor, must never reach a
            # privileged surface — so it is always flagged, even when it is the
            # only principal (the unauthenticated broken-access-control case).
            if principal != _ANON and self._priv(principal) >= max_priv:
                continue
            probe = self._probe_cache.get((principal, example))
            if probe is None:
                continue
            findings.append(
                self._vertical_finding(endpoint, example, principal, owner, reachers, probe)
            )
        return findings

    def _vertical_finding(
        self, endpoint, example, principal, owner, reachers, probe
    ) -> AccessControlFinding:
        is_anon = principal == _ANON
        severity = Severity.CRITICAL if is_anon else Severity.HIGH
        confidence = 0.85 if is_anon else 0.7
        return AccessControlFinding(
            id=uuid.uuid4().hex[:12],
            type=AccessControlType.VERTICAL,
            severity=severity,
            method="GET",
            endpoint=endpoint.path_template,
            url_tested=example,
            accessing_principal=principal,
            privileged_principal=owner,
            involved_principals=sorted({principal, *(r for r in reachers)}),
            expected="401/403 for a non-privileged principal",
            observed_status=probe.status,
            observed_length=probe.length,
            confidence=confidence,
            indicator=f"{principal} received HTTP {probe.status} on a privileged path",
            description=(
                f"The privileged endpoint '{endpoint.path_template}' is reachable by "
                f"'{principal}', which is less privileged than the roles expected to "
                f"use it. This is a vertical privilege-escalation (broken access "
                f"control) candidate."
            ),
            recommendation=(
                "Enforce server-side authorization on this endpoint; verify the "
                "caller's role/permission before serving privileged functionality."
            ),
        )

    # -- horizontal / IDOR -------------------------------------------------

    async def _test_horizontal(
        self, endpoint: Endpoint, principals: list[str]
    ) -> list[AccessControlFinding]:
        """Flag protected objects reachable by direct reference across principals."""
        findings: list[AccessControlFinding] = []
        candidates = self._ai.idor_candidates(endpoint, self._inventory)
        authed = [p for p in principals if p != _ANON]
        if not candidates or len(authed) < 1:
            return findings

        has_canary = bool(self._canary_markers)
        similarity_fallback: AccessControlFinding | None = None
        for cand in candidates:
            if self._exhausted():
                break
            if not self._in_scope(cand.url):
                continue

            # An object that anonymous can read is public, not an IDOR.
            anon_probe = await self._get(_ANON, cand.url) if self._config.include_anonymous else None
            if anon_probe is not None and anon_probe.is_2xx:
                continue

            # Which authenticated principals can read this specific object?
            readers: dict[str, _Probe] = {}
            for principal in authed:
                if self._exhausted():
                    break
                probe = await self._get(principal, cand.url)
                if probe is not None and probe.is_2xx:
                    readers[principal] = probe

            # Decisive path: a peer's response carries another principal's unique canary
            # => that peer is reading the victim's private data (zero-FP). It beats the
            # similarity heuristic, so with canaries we keep scanning ids for it.
            if has_canary:
                canary = self._canary_idor(endpoint, cand, readers)
                if canary is not None:
                    findings.append(canary)
                    break
                if similarity_fallback is None and len(readers) >= 2:
                    similarity_fallback = self._idor_finding(endpoint, cand, readers)
                continue

            # No canaries configured: two same-privilege peers reading near-identical
            # protected bodies is enough; one object reference flags the endpoint.
            if len(readers) >= 2:
                finding = self._idor_finding(endpoint, cand, readers)
                if finding is not None:
                    findings.append(finding)
                    break

        if not findings and similarity_fallback is not None:
            findings.append(similarity_fallback)
        return findings

    def _canary_idor(self, endpoint, cand, readers: dict[str, _Probe]):
        """Confirm IDOR decisively: a reader's body contains another principal's canary."""
        markers = self._canary_markers
        if not markers:
            return None
        # The id WE substituted into this probe (L1 cross-identity uses a victim's real ref,
        # which may itself be a canary marker like an email/username). A marker hit that is
        # just the endpoint ECHOING our injected id is reflection, not a cross-tenant read —
        # discount it, so confirmation rests on a DISTINCT marker in the victim's record.
        injected = (getattr(cand, "value", "") or "").lower()
        # Lowest-privilege reader first = most suspicious cross-access.
        for reader in sorted(readers, key=self._priv):
            probe = readers[reader]
            for owner, owner_markers in markers.items():
                if owner == reader or not owner_markers:
                    continue
                # A MORE-privileged principal reading a lower one's object is expected
                # (e.g. admin reads everyone); only flag a peer-or-lower accessor.
                if self._priv(reader) > self._priv(owner):
                    continue
                hits = [h for h in markers_in(owner_markers, probe.body)
                        if not (injected and h.lower() in injected)]
                if hits:
                    return self._canary_finding(
                        endpoint, cand, reader, owner, probe, hits[0], sorted(readers)
                    )
        return None

    def _canary_finding(
        self, endpoint, cand, accessor, owner, probe, hit, names
    ) -> AccessControlFinding:
        masked = mask_marker(hit)
        return AccessControlFinding(
            id=uuid.uuid4().hex[:12],
            type=AccessControlType.IDOR,
            severity=Severity.CRITICAL,
            method="GET",
            endpoint=endpoint.path_template,
            url_tested=cand.url,
            accessing_principal=accessor,
            privileged_principal=owner,
            involved_principals=names,
            expected="403/404 when requesting another principal's object",
            observed_status=probe.status,
            observed_length=probe.length,
            canary_confirmed=True,
            canary_marker=masked,
            confidence=0.98,
            indicator=(
                f"'{accessor}' received '{owner}'s private canary ({masked}) in the "
                f"response to '{cand.value}' (param {cand.param}) — confirmed cross-user "
                f"data access"
            ),
            description=(
                f"Requesting '{cand.param}={cand.value}' on '{endpoint.path_template}' as "
                f"'{accessor}' returned data containing '{owner}'s unique canary marker. "
                f"'{accessor}' is reading '{owner}'s private object by direct reference "
                f"(IDOR / horizontal broken access control), proved by the victim's "
                f"distinctive marker appearing in the attacker's response."
            ),
            recommendation=(
                "Enforce per-object ownership checks: verify the authenticated principal "
                "owns (or is authorized for) the specific object id, not merely that they "
                "are authenticated."
            ),
        )

    def _idor_finding(self, endpoint, cand, readers: dict[str, _Probe]):
        # A higher-privileged role (e.g. admin) legitimately reading everyone's
        # object is expected; a genuine horizontal/IDOR violation needs two
        # *peers* (same privilege level) both reading the same protected object.
        by_priv: dict[int, list[str]] = {}
        for name in readers:
            by_priv.setdefault(self._priv(name), []).append(name)
        peers: list[str] | None = None
        for level in sorted(by_priv):  # lowest privilege first = most suspicious
            if len(by_priv[level]) >= 2:
                peers = sorted(by_priv[level])
                break
        if peers is None:
            return None

        accessor, owner = peers[0], peers[1]
        ratio = self._similarity(readers[accessor].body, readers[owner].body)
        if ratio < self._config.similarity_threshold:
            # Different bodies => each peer likely sees their own object.
            return None
        names = sorted(readers)
        return AccessControlFinding(
            id=uuid.uuid4().hex[:12],
            type=AccessControlType.IDOR,
            severity=Severity.HIGH,
            method="GET",
            endpoint=endpoint.path_template,
            url_tested=cand.url,
            accessing_principal=accessor,
            privileged_principal=owner,
            involved_principals=names,
            expected="403/404 when requesting another principal's object",
            observed_status=readers[accessor].status,
            observed_length=readers[accessor].length,
            baseline_status=readers[owner].status if owner else None,
            similarity=round(ratio, 3),
            confidence=round(min(0.9, 0.5 + ratio / 2), 3),
            indicator=(
                f"object '{cand.value}' (param {cand.param}) returned near-identical "
                f"responses to {', '.join(names)} (similarity {ratio:.2f}); "
                f"anonymous was denied"
            ),
            description=(
                f"The protected object referenced by '{cand.param}={cand.value}' on "
                f"'{endpoint.path_template}' was readable by multiple principals "
                f"({', '.join(names)}) with near-identical responses, while anonymous "
                f"access was denied. A principal can reach another's object by direct "
                f"reference (IDOR / horizontal broken access control)."
            ),
            recommendation=(
                "Enforce per-object ownership checks: verify the authenticated "
                "principal is authorized for the specific object id, not merely "
                "authenticated."
            ),
        )

    # -- probing -----------------------------------------------------------

    async def _get(self, principal: str, url: str) -> _Probe | None:
        """Perform a single GET as ``principal`` (cached, bounded, GET-only)."""
        key = (principal, url)
        if key in self._probe_cache:
            return self._probe_cache[key]
        if self._exhausted():
            return None

        who = None if principal == _ANON else principal
        self._requests += 1
        try:
            resp = await self._roles.request_as(
                who,
                "GET",  # SAFETY: read-only / idempotent only.
                url,
                timeout=self._config.request_timeout,
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            logger.debug("Access-control probe error %s %s: %s", principal, url, exc)
            self._probe_cache[key] = None
            return None

        body = resp.text[: self._config.max_compare_bytes]
        probe = _Probe(status=resp.status_code, length=len(resp.content), body=body)
        logger.debug("Probe %s GET %s -> %s", principal, url, resp.status_code)
        self._probe_cache[key] = probe
        return probe

    # -- helpers -----------------------------------------------------------

    def _principals(self) -> list[str]:
        principals: list[str] = []
        if self._config.include_anonymous:
            principals.append(_ANON)
        principals.extend(self._roles.list_roles())
        return principals

    def _priv(self, principal: str) -> int:
        if principal == _ANON:
            return ANONYMOUS_PRIVILEGE
        return self._roles.privilege_of(principal)

    def _redact_finding(self, f: AccessControlFinding) -> AccessControlFinding:
        """Mask every known canary marker in the finding's free-text fields, so a
        victim PII marker used as an object key never lands verbatim in the report.

        Floor is 3 (not canary.MIN_MARKER_LEN=6): the inventory substitutes markers of
        ANY length into probed URLs, so redaction must cover every one it can plant —
        the 6-char body-search FP threshold does not transfer to masking our own text.
        A tiny floor still avoids a pathological 1-2 char marker corrupting the string."""
        markers = [m for ms in self._canary_markers.values() for m in ms if m and len(m) >= 3]
        if not markers:
            return f

        def red(s: str | None) -> str | None:
            if not s:
                return s
            for m in markers:
                s = re.sub(re.escape(m), mask_marker(m), s, flags=re.IGNORECASE)
            return s

        f.url_tested = red(f.url_tested) or f.url_tested
        f.indicator = red(f.indicator) or f.indicator
        f.description = red(f.description) or f.description
        return f

    def _in_scope(self, url: str) -> bool:
        """SAFETY: never probe a host other than the (allowlisted) seed host."""
        ok = urlparse(url).hostname == self._base_host
        if not ok:
            logger.warning("Access-control: skipping out-of-scope URL %s", url)
        return ok

    def _exhausted(self) -> bool:
        return self._requests >= self._config.max_requests or time.monotonic() >= self._deadline

    @staticmethod
    def _similarity(a: str, b: str) -> float:
        return SequenceMatcher(None, a, b).quick_ratio()
