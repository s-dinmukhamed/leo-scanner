"""The verification orchestrator.

Collects findings from every source, runs each through the first applicable
:class:`VerificationRule` using a single bounded, allowlist-fenced, GET-only probe
function, and assembles a :class:`VerificationReport` with confirmed / potential /
false-positive findings kept apart.
"""

from __future__ import annotations

import logging
import time
from typing import Optional
from urllib.parse import urlparse

import httpx

from ..access_control.models import AccessControlFinding
from ..auth import RoleManager
from ..models import Finding, FindingStatus, OracleType
from .models import (
    VerificationReport,
    VerificationStats,
    VerificationStatus,
    VerifiedFinding,
    VerifyConfig,
)
from .rules import (
    _AC_SOURCES,
    _WRITE_METHODS,
    DEFAULT_RULES,
    Candidate,
    Outcome,
    Probe,
    VerificationRule,
    VerifyContext,
)

logger = logging.getLogger("leo.verification")


class Verifier:
    """Safely re-checks findings and classifies them."""

    def __init__(
        self,
        roles: RoleManager,
        config: VerifyConfig | None = None,
        rules: list[VerificationRule] | None = None,
    ) -> None:
        self._roles = roles
        self._config = config or VerifyConfig()
        self._rules = rules if rules is not None else DEFAULT_RULES
        self._requests = 0
        self._deadline = 0.0
        self._base_host: str | None = None
        #: Every in-scope host a probe may touch — the scan target plus every host a
        #: finding was actually observed on. Fencing to ONLY the base target silently
        #: dropped findings on sibling/origin/microservice hosts (their re-probe went
        #: out-of-scope → None → potential → gate capped the CRIT).
        self._scope_hosts: set[str] = set()

    async def verify(
        self,
        job_id: str,
        target: str,
        findings: list[Finding],
        access_control_findings: list[AccessControlFinding] | None = None,
        timeout: int | None = None,
        active: bool = False,
    ) -> VerificationReport:
        """Verify all findings for a job and return a classified report.

        ``active`` lifts the read-only restriction: rules MAY re-issue a finding's own
        (state-changing) method to prove exploitation — e.g. reproduce a write/delete
        BOLA — instead of settling for a GET. Off = the historical GET-only verifier.
        """
        started = time.monotonic()
        budget = self._config.total_timeout
        if timeout is not None:
            budget = min(budget, timeout)
        self._deadline = started + budget
        self._requests = 0
        self._base_host = urlparse(target).hostname

        candidates = self._collect(findings, access_control_findings or [])
        # In-scope = base target + every host a finding was actually seen on.
        self._scope_hosts = {h for h in (
            {self._base_host} | {urlparse(c.url).hostname for c in candidates if c.url}
        ) if h}
        ctx = VerifyContext(
            config=self._config,
            probe=self._probe,
            active=active,
            active_probe=self._active_probe if active else None,
        )

        report = VerificationReport(job_id=job_id, target=target)
        truncated = False
        for candidate in candidates:
            if self._exhausted():
                # Budget gone: classify the rest as potential (unverified), honestly.
                truncated = True
                verified = self._unverified(candidate)
            else:
                verified = await self._verify_one(candidate, ctx)
            self._file(report, verified)

        report.stats = VerificationStats(
            total=len(candidates),
            confirmed=len(report.confirmed),
            potential=len(report.potential),
            false_positive=len(report.false_positives),
            requests_made=self._requests,
            truncated=truncated or self._exhausted(),
            duration_s=round(time.monotonic() - started, 3),
        )
        logger.info(
            "Verification for job %s: %d confirmed, %d potential, %d false-positive "
            "(%d findings, %d requests).",
            job_id, report.stats.confirmed, report.stats.potential,
            report.stats.false_positive, report.stats.total, self._requests,
        )
        return report

    # -- internals ---------------------------------------------------------

    async def _verify_one(self, candidate: Candidate, ctx: VerifyContext) -> VerifiedFinding:
        rule = next((r for r in self._rules if r.applies(candidate)), self._rules[-1])
        try:
            outcome = await rule.verify(candidate, ctx)
        except Exception as exc:  # a rule must never break the whole run
            logger.warning("Verification rule %s failed: %s", rule.name, exc)
            return self._unverified(candidate, note=f"rule error: {exc}")

        # Hard gate: CONTRACT oracle findings can never reach confirmed.
        # This is the FP→0 backbone: if the scanner only proved a schema violation,
        # a human must confirm before it can gate a build.
        if (
            candidate.oracle_type is OracleType.CONTRACT
            and outcome.status is VerificationStatus.CONFIRMED
        ):
            outcome = Outcome(
                VerificationStatus.POTENTIAL,
                min(outcome.confidence, 0.6),
                f"[oracle=contract] Capped to potential: {outcome.explanation}",
                outcome.checks,
            )

        return VerifiedFinding(
            finding_id=candidate.finding_id,
            source=candidate.source,
            title=candidate.title,
            kind=candidate.kind,
            severity=candidate.severity,
            endpoint=candidate.url,
            method=candidate.method,
            status=outcome.status,
            confidence=outcome.confidence,
            explanation=outcome.explanation,
            checks=outcome.checks,
            involved_principals=candidate.extra.get("involved_principals"),
        )

    @staticmethod
    def _unverified(candidate: Candidate, note: str = "request budget exhausted") -> VerifiedFinding:
        # Budget/ordering must NOT silently cap a decisively-proven CRIT to HIGH. Mirror the
        # DefaultRule backstop: a source-confirmed finding with a decisive (non-CONTRACT)
        # oracle keeps CONFIRMED even when the re-probe budget ran out before its turn —
        # EXCEPT a write with no independent observation (the 200-ok-ack false-CRIT class),
        # which stays potential. Without this, a datastore-loot / JWT / secret-chain CRIT
        # ordered after the 300-request budget was downgraded purely by verify order.
        ex = candidate.extra or {}
        method = (candidate.method or "GET").upper()
        has_independent = bool(ex.get("canary_confirmed") or ex.get("readback_confirmed"))
        decisive = bool(ex.get("source_confirmed")) and candidate.oracle_type is not OracleType.CONTRACT
        if decisive and not (method in _WRITE_METHODS and not has_independent):
            return VerifiedFinding(
                finding_id=candidate.finding_id,
                source=candidate.source,
                title=candidate.title,
                kind=candidate.kind,
                severity=candidate.severity,
                endpoint=candidate.url,
                method=candidate.method,
                status=VerificationStatus.CONFIRMED,
                confidence=0.8,
                explanation=(
                    f"Not re-probed ({note}) but the source scanner confirmed this via a "
                    f"decisive {candidate.oracle_type.value} oracle at detection — trusting the "
                    "detection-time proof rather than capping it by verify order/budget."
                ),
                checks=["source-confirmed-decisive-budget-exhausted"],
                involved_principals=candidate.extra.get("involved_principals"),
            )
        return VerifiedFinding(
            finding_id=candidate.finding_id,
            source=candidate.source,
            title=candidate.title,
            kind=candidate.kind,
            severity=candidate.severity,
            endpoint=candidate.url,
            method=candidate.method,
            status=VerificationStatus.POTENTIAL,
            confidence=0.3,
            explanation=f"Not verified ({note}); left as potential.",
            checks=[],
            involved_principals=candidate.extra.get("involved_principals"),
        )

    @staticmethod
    def _file(report: VerificationReport, vf: VerifiedFinding) -> None:
        if vf.status is VerificationStatus.CONFIRMED:
            report.confirmed.append(vf)
        elif vf.status is VerificationStatus.FALSE_POSITIVE:
            report.false_positives.append(vf)
        else:
            report.potential.append(vf)

    @staticmethod
    def _collect(
        findings: list[Finding], ac_findings: list[AccessControlFinding]
    ) -> list[Candidate]:
        candidates: list[Candidate] = []
        for f in findings:
            extra: dict = {}
            if f.raw.get("sig_id"):
                extra["sig_id"] = f.raw["sig_id"]
            if f.evidence.oast_correlation_id:
                extra["oast_correlation_id"] = f.evidence.oast_correlation_id
            if f.evidence.differential:
                extra["differential"] = f.evidence.differential
            if f.raw.get("verdict"):  # service_exposure: carry the probe verdict
                extra["verdict"] = f.raw["verdict"]
                extra["indicator"] = f.raw.get("indicator", {})
            if f.evidence.content_markers:  # ssrf_metadata: carry matched markers
                extra["content_markers"] = list(f.evidence.content_markers)
            if "introspection" in f.raw:  # graphql: carry the binary verdict
                extra["introspection"] = f.raw["introspection"]
            if f.scanner == "admin_diff_sweep":  # carry the offending identity to re-probe
                extra["identity"] = f.raw.get("identity")
                extra["unauth"] = f.raw.get("unauth", False)
            if f.scanner == "attacker_brain":
                extra["disconfirm_ran"] = f.raw.get("disconfirm_ran", False)
                extra["disconfirm_kills"] = f.raw.get("disconfirm_kills", False)
                extra["disconfirm_description"] = f.raw.get("disconfirm_description", "")
            # Did the SOURCE scanner already confirm this (with its own oracle)? Drives the
            # DefaultRule decisive backstop + the write-authz "don't FP on a GET" branch.
            extra["source_confirmed"] = f.finding_status is FindingStatus.CONFIRMED
            method = "GET"
            # Access-control family (main agent → converted "access-control", plus bfla /
            # canary_create_bola) reaches us as a Finding whose rich evidence lives in raw.
            # Carry it so AccessControlRule can confirm from the canary and re-issue the
            # ORIGINAL (possibly write) method in active mode.
            if f.scanner in _AC_SOURCES or f.category in ("access-control", "access_control"):
                extra["canary_confirmed"] = bool(f.raw.get("canary_confirmed"))
                extra["canary_marker"] = f.raw.get("canary_marker")
                extra["accessing_principal"] = f.raw.get("accessing_principal")
                extra["involved_principals"] = f.raw.get("involved_principals") or []
                if f.raw.get("request_body") is not None:
                    extra["request_body"] = f.raw.get("request_body")
                method = str(f.raw.get("method") or "GET")
            candidates.append(
                Candidate(
                    source=f.scanner,
                    finding_id=f.dedup_key(),
                    title=f.name,
                    kind=f.category,
                    severity=f.severity,
                    url=f.endpoint,
                    method=method,
                    tags=list(f.tags),
                    extra=extra,
                    oracle_type=f.oracle_type,
                )
            )
        for f in ac_findings:
            candidates.append(
                Candidate(
                    source="access_control",
                    finding_id=f.id,
                    title=f"{f.type.value}: {f.endpoint}",
                    kind=f.type.value,
                    severity=f.severity,
                    url=f.url_tested,
                    method=f.method,
                    extra={
                        "accessing_principal": f.accessing_principal,
                        "involved_principals": f.involved_principals,
                        "canary_confirmed": f.canary_confirmed,
                        "canary_marker": f.canary_marker,
                        "source_confirmed": bool(f.canary_confirmed),
                        "request_body": getattr(f, "request_body", None) or getattr(f, "body", None),
                    },
                    oracle_type=OracleType.DIFFERENTIAL,
                )
            )
        return candidates

    async def _probe(self, principal: Optional[str], url: str) -> Probe | None:
        """A single safe GET re-check (bounded, in-scope, read-only)."""
        if self._exhausted() or not url:
            return None
        if urlparse(url).hostname not in self._scope_hosts:
            logger.warning("Verification: skipping out-of-scope URL %s", url)
            return None
        self._requests += 1
        try:
            resp = await self._roles.request_as(
                principal,
                "GET",  # SAFETY: verification is read-only / idempotent.
                url,
                timeout=self._config.request_timeout,
                follow_redirects=False,
            )
        except httpx.HTTPError as exc:
            logger.debug("Verification probe error %s %s: %s", principal, url, exc)
            return None
        body = resp.text[: self._config.max_compare_bytes]
        headers = {k.lower(): v for k, v in resp.headers.items()}
        return Probe(status=resp.status_code, length=len(resp.content), body=body, headers=headers)

    async def _active_probe(
        self,
        principal: Optional[str],
        method: str,
        url: str,
        *,
        json=None,
        content=None,
        headers=None,
    ) -> Probe | None:
        """A single ACTIVE re-check: re-issue ``method`` (possibly state-changing) as
        ``principal``, bounded and in-scope. Only wired when the run is active — this is
        how a rule proves a write/delete BOLA by reproducing the write itself, rather than
        settling for a read-only GET. In-scope fencing still applies (never write to a host
        that merely leaked in a body)."""
        if self._exhausted() or not url:
            return None
        if urlparse(url).hostname not in self._scope_hosts:
            logger.warning("Verification(active): skipping out-of-scope URL %s", url)
            return None
        self._requests += 1
        kwargs: dict = {"timeout": self._config.request_timeout, "follow_redirects": False}
        if json is not None:
            kwargs["json"] = json
        if content is not None:
            kwargs["content"] = content
        if headers:
            kwargs["headers"] = headers
        try:
            resp = await self._roles.request_as(principal, method, url, **kwargs)
        except httpx.HTTPError as exc:
            logger.debug("Active verification probe error %s %s %s: %s", method, principal, url, exc)
            return None
        body = resp.text[: self._config.max_compare_bytes]
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        return Probe(status=resp.status_code, length=len(resp.content), body=body, headers=hdrs)

    def _exhausted(self) -> bool:
        return self._requests >= self._config.max_requests or time.monotonic() >= self._deadline
