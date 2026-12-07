"""Mass-assignment on update endpoints.

Reads the caller's own privilege marker (control), then PATCHes the update endpoint
smuggling an admin field, then re-reads the marker (test). If the marker flipped from
non-privileged to privileged, the server bound client input to a privilege attribute
— a self-service privilege escalation (DIFFERENTIAL oracle).

This WRITES to the caller's own object, so it runs only with ``active`` + ``staging``.
"""

from __future__ import annotations

import logging
import time

import httpx

from ..auth import AuthError, RoleManager
from ..auth.role_manager import dig
from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from .models import MassAssignConfig, MassAssignResult

logger = logging.getLogger("leo.massassign")


class MassAssignScanner:
    """Tests an update endpoint for mass-assignment privilege escalation."""

    def __init__(self, roles: RoleManager, config: MassAssignConfig) -> None:
        self._roles = roles
        self._config = config

    async def run(self, job_id: str, role: str) -> MassAssignResult:
        started = time.monotonic()
        if not self._config.active_enabled:
            return MassAssignResult(
                job_id=job_id, target=self._config.update_url, role=role,
                skipped_reason="mass-assignment writes; requires active=true + staging=true",
            )

        marker = self._config.marker_field
        control = await self._read_marker(role, marker)
        findings: list[Finding] = []
        requests = 0

        # Baseline for the behavioral fallback: which privileged endpoints deny us NOW,
        # before any smuggle. Only these can later prove an un-echoed privilege flip.
        denied_before = await self._behavioral_baseline(role)

        behavioral_confirmed = False
        for field in self._config.smuggle_fields:
            ok = await self._update(role, {field: self._config.marker_admin_value})
            requests += 1
            if not ok:
                continue
            test = await self._read_marker(role, marker)
            if test and not control:
                findings.append(self._finding(role, field, marker, control, test))
                self._promote(role)
                break
            # Un-echoed blind spot: the smuggle returned OK but the marker isn't readable
            # via profile_url. Confirm BEHAVIORALLY — did a previously-denied privileged
            # endpoint just open up for us?
            if not test and denied_before and not behavioral_confirmed:
                opened = await self._behavioral_confirm(role, denied_before)
                if opened:
                    findings.append(self._behavioral_finding(role, field, marker, opened))
                    self._promote(role)
                    behavioral_confirmed = True
                    break

        # Generic value-reflection: smuggle a sentinel into money/role/flag fields and
        # see if the caller's own object reflects it back — catches balance/credit/plan
        # mass-assignment that a boolean privilege flip would miss.
        reflected = 0
        for field, sentinel in self._config.value_probes.items():
            before = await self._read_value(role, field)
            if before is not None and str(before) == str(sentinel):
                continue  # already that value — can't prove we set it
            ok = await self._update(role, {field: sentinel})
            requests += 1
            if not ok:
                continue
            after = await self._read_value(role, field)
            if after is not None and str(after) == str(sentinel) and str(after) != str(before):
                findings.append(self._value_finding(field, before, after, sentinel))
                reflected += 1

        return MassAssignResult(
            job_id=job_id, target=self._config.update_url, role=role, findings=findings,
            stats={"requests": requests,
                   "fields_tried": len(self._config.smuggle_fields),
                   "value_fields_tried": len(self._config.value_probes),
                   "value_reflections": reflected,
                   "duration_s": round(time.monotonic() - started, 3)},
        )

    # -- internals ---------------------------------------------------------

    async def _update(self, role: str, smuggle: dict) -> bool:
        body = {**self._config.base_body, **smuggle}
        kwargs = {"json": body} if self._config.fmt == "json" else {"data": body}
        try:
            resp = await self._roles.request_as(
                role, self._config.update_method, self._config.update_url,
                timeout=self._config.request_timeout, **kwargs,
            )
        except (httpx.HTTPError, AuthError) as exc:
            logger.debug("massassign update failed: %s", exc)
            return False
        return resp.status_code < 400

    async def _read_marker(self, role: str, marker: str):
        try:
            resp = await self._roles.request_as(role, "GET", self._config.profile_url,
                                                timeout=self._config.request_timeout)
        except (httpx.HTTPError, AuthError):
            logger.debug("suppressed exception", exc_info=True)
            return None
        try:
            data = resp.json()
        except Exception:
            logger.debug("suppressed exception", exc_info=True)
            return None
        return bool(dig(data, marker) if "." in marker else (data or {}).get(marker))

    async def _read_value(self, role: str, field: str):
        """Read the *raw* value of ``field`` from the caller's own object (no bool cast)."""
        try:
            resp = await self._roles.request_as(role, "GET", self._config.profile_url,
                                                timeout=self._config.request_timeout)
        except (httpx.HTTPError, AuthError):
            logger.debug("suppressed exception", exc_info=True)
            return None
        try:
            data = resp.json()
        except Exception:
            logger.debug("suppressed exception", exc_info=True)
            return None
        if not isinstance(data, dict):
            return None
        return dig(data, field) if "." in field else data.get(field)

    async def _probe_status(self, role: str, url: str):
        try:
            resp = await self._roles.request_as(
                role, "GET", url, timeout=self._config.request_timeout, follow_redirects=False,
            )
        except (httpx.HTTPError, AuthError):
            logger.debug("suppressed exception", exc_info=True)
            return None
        return resp.status_code

    async def _behavioral_baseline(self, role: str) -> set[str]:
        """Privileged URLs that DENY the caller now (401/403) — the only ones a later 2xx
        can prove were opened by the smuggle."""
        denied: set[str] = set()
        for url in self._config.behavioral_probe_urls[:5]:
            st = await self._probe_status(role, url)
            if st in (401, 403):
                denied.add(url)
        return denied

    async def _behavioral_confirm(self, role: str, denied: set[str]):
        """A previously-denied privileged URL that now returns 2xx = the un-echoed
        privilege flip took effect. Returns the first such URL, else ``None``."""
        for url in denied:
            st = await self._probe_status(role, url)
            if st is not None and 200 <= st < 300:
                return url
        return None

    def _behavioral_finding(self, role: str, field: str, marker: str, opened_url: str) -> Finding:
        return Finding(
            scanner="massassign", category="access-control", target=self._config.update_url,
            host="", endpoint=self._config.update_url,
            name="Mass assignment → privilege escalation (behavioral confirm)",
            description=(
                f"Sending '{field}' to {self._config.update_method} {self._config.update_url} did "
                f"not reflect back through '{marker}' (un-echoed flag), but a privileged endpoint "
                f"that DENIED the caller before the smuggle ({opened_url}) returned 2xx AFTER it. "
                "The mutation granted privilege even though no readable field echoes it — a "
                "self-service privilege escalation confirmed by behavior, not by read-back."
            ),
            severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
            tags=["mass-assignment", "privesc", "broken-access-control", "a01", "bopla",
                  "behavioral-confirm", "staging"],
            remediation=(
                "Bind only an explicit allowlist of updatable fields (strong-params/DTO); "
                "never let client input reach privilege/role attributes."
            ),
            raw={"template-id": f"massassign-behavioral-{field}", "field": field,
                 "marker": marker, "opened_url": opened_url},
            oracle_type=OracleType.DIFFERENTIAL,
            finding_status=FindingStatus.CONFIRMED,
            evidence=Evidence(
                hijacked_role=role,
                content_markers=["denied_before=401/403", f"reachable_after=2xx:{opened_url}"],
                differential={"control": {"phase": "before", "privileged_url": "denied"},
                              "test": {"phase": "after", "privileged_url": "reachable"},
                              "repeats": 1, "confidence": 0.9},
            ),
        )

    def _finding(self, role: str, field: str, marker: str, control, test) -> Finding:
        return Finding(
            scanner="massassign", category="access-control", target=self._config.update_url,
            host="", endpoint=self._config.update_url,
            name="Mass assignment → privilege escalation on update endpoint",
            description=(
                f"Sending '{field}' to {self._config.update_method} {self._config.update_url} "
                f"flipped the caller's own '{marker}' from {bool(control)} to {bool(test)}. "
                "A user can self-grant privileges by smuggling an unexpected field."
            ),
            severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
            tags=["mass-assignment", "privesc", "broken-access-control", "a01", "bopla", "staging"],
            remediation=(
                "Bind only an explicit allowlist of updatable fields (strong-params/DTO); "
                "never let client input reach privilege/role attributes."
            ),
            raw={"template-id": f"massassign-update-{field}", "field": field, "marker": marker},
            oracle_type=OracleType.DIFFERENTIAL,
            finding_status=FindingStatus.POTENTIAL,
            evidence=Evidence(
                hijacked_role=role,
                differential={
                    "control": {"phase": "before", marker: bool(control)},
                    "test": {"phase": "after", marker: bool(test)},
                    "repeats": 1, "confidence": 0.95,
                },
            ),
        )

    def _promote(self, role: str, *, to_privilege: int = 9) -> None:
        """Bump ``role``'s own privilege in-place after a confirmed self-escalation.

        Reuses the already-cached session (no re-login, no new account) — it is the
        SAME account, now demonstrably privileged. Downstream authz-sensitive stages
        (access_control) read the RoleManager live, so they pick this up on their next
        run without any extra wiring. This never creates or impersonates a THIRD-PARTY
        identity — only ever raises the privilege we already legitimately hold.
        """
        try:
            cfg = self._roles.role_config(role)
        except AuthError:
            logger.debug("suppressed exception", exc_info=True)
            return
        if cfg.privilege >= to_privilege:
            return
        promoted = cfg.model_copy(update={"privilege": to_privilege})
        self._roles.add_role(promoted, session=None, overwrite=True)
        logger.info(
            "massassign: promoted role '%s' privilege %d -> %d after confirmed self-escalation.",
            role, cfg.privilege, to_privilege,
        )

    def _value_finding(self, field: str, before, after, sentinel) -> Finding:
        money = field in ("balance", "wallet", "credit", "credits", "money",
                          "points", "bonus", "amount")
        what = "account balance / funds" if money else "a privileged attribute"
        return Finding(
            scanner="massassign", category="access-control", target=self._config.update_url,
            host="", endpoint=self._config.update_url,
            name=f"Mass assignment → self-set {field} on update endpoint",
            description=(
                f"Sending '{field}={sentinel!r}' to {self._config.update_method} "
                f"{self._config.update_url} made the caller's own '{field}' reflect that value "
                f"(was {before!r}, now {after!r}). The server bound unexpected client input to "
                f"{what} — a user can self-assign it (e.g. top up their own balance or grant a tier)."
            ),
            severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
            tags=["mass-assignment", "bopla", "broken-access-control", "a01", "staging"]
                 + (["business-logic", "funds"] if money else ["privesc"]),
            remediation=(
                "Bind only an explicit allowlist of updatable fields (strong-params/DTO); "
                f"never let client input reach '{field}'. Server-side authority for balances "
                "and tiers must come from transactions/admin actions, not the update payload."
            ),
            raw={"template-id": f"massassign-value-{field}", "field": field,
                 "sentinel": sentinel, "before": before, "after": after,
                 "cleanup": f"reset {field} on the test account (set during active scan)"},
            oracle_type=OracleType.DIFFERENTIAL,
            finding_status=FindingStatus.POTENTIAL,
            evidence=Evidence(differential={
                "control": {"phase": "before", field: before},
                "test": {"phase": "after", field: after},
                "repeats": 1, "confidence": 0.97,
            }),
        )
