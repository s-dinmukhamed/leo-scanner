"""L4 — BFLA (broken function-level authorization, OWASP API5).

Object-level tests (IDOR) ask "can I read another user's OBJECT?". Function-level tests
ask "can a lower-privilege role invoke a privileged FUNCTION at all?" — /api/users/export,
POST /api/payouts, DELETE /api/users/{id}, POST /api/users/{id}/promote. Calibration showed
this class going dark (massassign's update-pair autodetect picked the wrong endpoint); the
decisive, model-free signal is a privilege GRADIENT: a strictly-lower-privilege role gets a
2xx on a sensitive function that anonymous is denied and a higher role is meant to own.

Read-only (GET) probes always run; state-changing methods (POST/PUT/PATCH/DELETE) require
``staging=True`` (authorized active testing) and send a minimal body — authz is decided
before body validation, so an empty body is enough to test the gate.
"""

from __future__ import annotations

import logging
import time
import uuid
from difflib import SequenceMatcher
from urllib.parse import urlparse

import httpx

from ..auth import RoleManager
from ..auth.role_manager import ANONYMOUS_PRIVILEGE
from ..models import Severity
from . import heuristics as H
from .models import (
    AccessControlConfig,
    AccessControlFinding,
    AccessControlReport,
    AccessControlStats,
    AccessControlType,
)

logger = logging.getLogger("leo.bfla")

_ANON = "anonymous"
_WRITE = {"POST", "PUT", "PATCH", "DELETE"}
# Basic-user privilege ceiling. Auto-provisioned throwaway accounts and the default
# RoleConfig both sit at privilege==1 (anonymous is -1). A reacher at or below this bar is
# a non-administrative user; a genuine imported admin sits strictly above it. Used to relax
# the offender gate on privileged paths when no privilege gradient exists (all same-priv).
_BASIC_USER_PRIV = 1


class BflaAgent:
    """Replays sensitive functions across roles to detect broken function-level authz."""

    def __init__(self, roles: RoleManager, config: AccessControlConfig | None = None) -> None:
        self._roles = roles
        self._config = config or AccessControlConfig()
        self._requests = 0
        self._deadline = 0.0
        self._base_host: str | None = None

    async def run(
        self, emap, staging: bool = False, timeout: int | None = None,
        extra_function_tokens: set[str] | None = None,
    ) -> AccessControlReport:
        started = time.monotonic()
        budget = self._config.total_timeout
        if timeout is not None:
            budget = min(budget, timeout)
        self._deadline = started + budget
        self._requests = 0
        self._base_host = urlparse(emap.base_url).hostname

        roles = self._roles.list_roles()
        # A gradient needs a top reference role; the ceiling is the max configured privilege.
        max_priv = max((self._priv(r) for r in roles), default=ANONYMOUS_PRIVILEGE)

        candidates = [
            e for e in emap.endpoints
            if H.is_sensitive_function(e.path_template, e.method, extra_function_tokens)
        ]
        # Privileged paths + writes first — highest-value functions.
        candidates.sort(
            key=lambda e: (H.is_privileged_path(e.path_template), e.method.upper() in _WRITE),
            reverse=True,
        )

        findings: list[AccessControlFinding] = []
        truncated = False
        tested = 0
        for e in candidates[: self._config.max_endpoints]:
            if self._exhausted():
                truncated = True
                break
            method = e.method.upper()
            if method in _WRITE and not staging:
                continue  # active state change — authorized-staging only
            url = self._concrete_url(e)
            if not url or not self._in_scope(url):
                continue
            tested += 1

            # A function anonymous can already invoke is public, not a BFLA.
            anon_st, _ = await self._probe(None, method, url)
            if anon_st is not None and 200 <= anon_st < 300:
                continue

            # Which roles can invoke it, and the body each got back (for read-similarity).
            bodies: dict[str, str] = {}
            for role in sorted(roles, key=self._priv):  # lowest privilege first
                if self._exhausted():
                    break
                st, body = await self._probe(role, method, url)
                if st is not None and 200 <= st < 300:
                    bodies[role] = body or ""
            reachers = list(bodies)
            offender = next((r for r in sorted(reachers, key=self._priv)
                             if self._priv(r) < max_priv), None)
            priv_path = H.is_privileged_path(e.path_template)
            if offender is None:
                # No privilege gradient among the roles we hold. With auto-provisioned
                # throwaway accounts (all privilege==1) there is no role strictly below the
                # ceiling, so the gradient test can NEVER fire — the single biggest reason
                # BFLA stays dark on an autonomous run. But a BASIC authenticated user
                # reaching a PRIVILEGED-path function (/admin, /analytics, …; anonymous was
                # already excluded above) is itself a function-level authz break. On a
                # privileged path, treat the lowest-priv basic reacher as the offender.
                # FP-guard: only when that reacher is a basic user (<= _BASIC_USER_PRIV) —
                # never flag when the operator imported a genuine higher-priv admin session.
                if priv_path and reachers:
                    low = min(reachers, key=self._priv)
                    if self._priv(low) <= _BASIC_USER_PRIV:
                        offender = low
                if offender is None:
                    continue  # no gradient and not a basic-user-on-privileged-path → skip

            write = method in _WRITE
            if not priv_path:
                # Off a privileged path, a BFLA needs a REAL, OBSERVED privilege gradient — a
                # strictly-HIGHER-priv role that also reaches the function (proving it is used
                # across privilege levels with no role check). The configured ceiling is not
                # evidence; the higher role must actually have reached it this run.
                higher = next((r for r in reachers if self._priv(r) > self._priv(offender)), None)
                if higher is None:
                    continue
                # Reads also need near-identical bodies (flat authz → same privileged view).
                # Different bodies = each role sees its OWN scope (/users/me) → NOT a BFLA.
                if not write and self._similarity(bodies[offender], bodies[higher]) \
                        < self._config.similarity_threshold:
                    continue

            # PROOF-BY-WRITE: a write function returning 2xx has proven ACKNOWLEDGEMENT, not
            # execution (a queue-ack / silent no-op also returns 2xx). Confirm the mutation
            # from an INDEPENDENT identity — DELETE → the object is gone on re-read; other
            # writes → a planted marker is reflected. Only an observed effect keeps CRITICAL;
            # an unconfirmed write is downgraded to HIGH ("execution unverified").
            write_confirmed, readback_note = False, ""
            if method in _WRITE:
                write_confirmed, readback_note = await self._confirm_write(url, method, offender)
            findings.append(self._finding(
                e, url, offender, reachers, method, staging, priv_path,
                write_confirmed, readback_note))

        if self._exhausted():
            truncated = True
        by_type = {AccessControlType.BFLA.value: len(findings)} if findings else {}
        logger.info("BFLA scan job %s: %d finding(s) in %d request(s).",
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

    def _finding(self, e, url, offender, reachers, method, staging, priv_path,
                 write_confirmed: bool = False, readback_note: str = "") -> AccessControlFinding:
        write = method in _WRITE
        # Severity by PROOF, not by 2xx:
        #  * write CONFIRMED cross-identity → CRITICAL (proven cross-role mutation);
        #  * write UNCONFIRMED → HIGH (2xx is acknowledgement only, execution unverified);
        #  * privileged-path READ (body observed) → CRITICAL; flat-authz read → HIGH.
        if write:
            sev = Severity.CRITICAL if write_confirmed else Severity.HIGH
        else:
            sev = Severity.CRITICAL if priv_path else Severity.HIGH
        proof_txt = ""
        if write:
            proof_txt = (
                "  Cross-identity read-back CONFIRMED the mutation (an independent identity "
                "observed the effect)." if write_confirmed else
                "  Execution UNVERIFIED: the 2xx is acknowledgement only and an independent "
                "read-back did not observe the effect — reported as HIGH, not a proven CRIT."
            )
            if readback_note:
                proof_txt += f" [{readback_note}]"
        return AccessControlFinding(
            id=uuid.uuid4().hex[:12],
            type=AccessControlType.BFLA,
            severity=sev,
            method=method,
            endpoint=e.path_template,
            url_tested=url,
            accessing_principal=offender,
            privileged_principal=max(reachers, key=self._priv, default=None),
            involved_principals=sorted(reachers),
            expected="401/403 for a role without the function-level permission",
            observed_status=200,
            observed_length=0,
            confidence=(0.9 if write_confirmed else 0.6) if write else 0.7,
            indicator=(
                f"'{offender}' (priv {self._priv(offender)}) invoked {method} "
                f"{e.path_template} — a privileged function anonymous was denied"
            ),
            description=(
                f"The {'state-changing ' if write else ''}function '{method} "
                f"{e.path_template}' was invoked successfully by '{offender}', a role below the "
                f"privilege ceiling, while anonymous was denied. Authorization checks that the "
                f"caller is authenticated but NOT that they hold the function-level permission "
                f"(broken function-level authorization / BFLA, OWASP API5)."
                + ("  [active probe, staging]" if write and staging else "")
                + proof_txt
            ),
            recommendation=(
                "Enforce a server-side role/permission check on this function, not merely "
                "authentication; deny by default and grant the specific privilege explicitly."
            ),
        )

    async def _confirm_write(self, url: str, method: str, offender: str) -> tuple[bool, str]:
        """Cross-identity proof-by-write for a BFLA write. Returns (confirmed, note).

        Reuses the shared :func:`readback.confirm_cross_identity` oracle: an INDEPENDENT
        identity re-reads ``url`` and classifies whether the write took (DELETE → gone;
        PUT/PATCH/POST → a planted marker reflected). Never raises — any error is a
        not-confirmed (the finding then stays HIGH), never a crash.
        """
        try:
            from ..readback import confirm_cross_identity
            rb = await confirm_cross_identity(
                self._roles, url, method, attacker=offender,
                timeout=self._config.request_timeout,
            )
            return bool(rb.confirmed), rb.note or ""
        except Exception as exc:  # noqa: BLE001 — proof failure must not abort the scan
            logger.debug("BFLA write read-back failed for %s %s: %s", method, url, exc)
            return False, f"read-back error: {exc}"

    def _concrete_url(self, e) -> str | None:
        if e.examples:
            return e.examples[0]
        # Build from the template — substitute a benign placeholder for id slots.
        path = e.path_template
        for token in ("{id}", "{uuid}", "{hash}", "{username}", "{slug}"):
            path = path.replace(token, "1")
        # any remaining {x} -> 1
        import re
        path = re.sub(r"\{[^/}]+\}", "1", path)
        base = self._base_host
        if not base:
            return None
        scheme = urlparse(e.examples[0]).scheme if e.examples else "https"
        return f"{scheme or 'https'}://{base}{path if path.startswith('/') else '/' + path}"

    async def _probe(self, principal: str | None, method: str, url: str) -> tuple[int | None, str]:
        """One probe → (status, body). Body kept only in-memory for read-similarity; the
        finding never stores another principal's content (only status/indicator)."""
        if self._exhausted():
            return None, ""
        self._requests += 1
        kwargs: dict = {"timeout": self._config.request_timeout, "follow_redirects": False}
        if method in _WRITE:
            kwargs["json"] = {}  # minimal body — authz is decided before body validation
        try:
            resp = await self._roles.request_as(principal, method, url, **kwargs)
        except httpx.HTTPError as exc:
            logger.debug("BFLA probe error %s %s %s: %s", principal, method, url, exc)
            return None, ""
        return resp.status_code, resp.text[: self._config.max_compare_bytes]

    @staticmethod
    def _similarity(a: str, b: str) -> float:
        return SequenceMatcher(None, a, b).quick_ratio()

    def _priv(self, principal: str | None) -> int:
        if principal is None or principal == _ANON:
            return ANONYMOUS_PRIVILEGE
        return self._roles.privilege_of(principal)

    def _in_scope(self, url: str) -> bool:
        ok = urlparse(url).hostname == self._base_host
        if not ok:
            logger.warning("BFLA: skipping out-of-scope URL %s", url)
        return ok

    def _exhausted(self) -> bool:
        return self._requests >= self._config.max_requests or time.monotonic() >= self._deadline
