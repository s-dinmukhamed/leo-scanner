"""Correlation engine.

Individual findings often look benign; together they form a real attack path.
This engine:

* **deduplicates** identical findings reported by multiple scanners,
* **groups** related findings by host/endpoint,
* **builds attack chains** from modular, declarative rules, and
* **prioritizes** with ``severity x exploitability x asset_value`` rather than
  raw CVSS alone.

The chain logic is intentionally modular (a list of :class:`ChainRule`) and there
is an :class:`CorrelationHook` extension point so the rule engine can be swapped
for — or augmented by — an LLM call without touching the rest of the system.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable, Protocol, runtime_checkable
from urllib.parse import urlparse

from .access_control.models import AccessControlFinding
from .models import (
    AttackChain,
    CorrelatedFinding,
    CorrelationResult,
    Finding,
    FindingStatus,
    OracleType,
    Severity,
)

logger = logging.getLogger("leo.correlation")


def finding_from_access_control(ac: AccessControlFinding) -> Finding:
    """Adapt an :class:`AccessControlFinding` into a core :class:`Finding`.

    This lets the correlation engine treat access-control issues uniformly with
    scanner findings — deduped, grouped, prioritized, and used as strong links in
    attack chains. The original access-control id is preserved in ``raw`` so the
    verification status can be mapped back.
    """
    kind = ac.type.value  # vertical | horizontal | idor
    # A canary-confirmed IDOR is decisively proven: the agent read another principal's
    # object carrying THAT principal's unique marker. Carry it as CONFIRMED so the
    # severity gate keeps it critical even when the (optional) Verifier pass never ran.
    confirmed = bool(getattr(ac, "canary_confirmed", False))
    # Key on (host, endpoint template, type) — not the unique finding id — so the
    # same flaw observed for several principals collapses to one record.
    return Finding(
        scanner="access-control",
        category="access-control",
        target=ac.url_tested,
        host=urlparse(ac.url_tested).hostname or "",
        endpoint=ac.endpoint,
        name=f"Broken access control ({kind}): {ac.endpoint}",
        description=ac.description,
        severity=ac.severity,
        cvss=ac.severity.baseline_cvss,
        tags=["broken-access-control", "access-control", "a01", kind],
        remediation=ac.recommendation,
        raw={
            "template-id": f"ac-{kind}",
            "access_control_id": ac.id,
            "type": kind,
            "url_tested": ac.url_tested,
            "canary_confirmed": confirmed,
            # Preserve the evidence the verifier needs to (a) confirm from the canary and
            # (b) re-issue the ORIGINAL method in active mode — a converted finding that
            # dropped these silently forced every write-BOLA/BFLA into a read-only GET
            # re-check it could never reproduce.
            "canary_marker": getattr(ac, "canary_marker", None),
            "method": getattr(ac, "method", "GET") or "GET",
            "accessing_principal": getattr(ac, "accessing_principal", None),
            "involved_principals": list(getattr(ac, "involved_principals", None) or []),
            "request_body": getattr(ac, "request_body", None) or getattr(ac, "body", None),
        },
        oracle_type=OracleType.DIFFERENTIAL,
        finding_status=FindingStatus.CONFIRMED if confirmed else FindingStatus.CANDIDATE,
    )

# Tag/keyword vocabularies used to estimate exploitability and match chain roles.
_HIGH_IMPACT_TAGS = {
    "rce", "sqli", "ssrf", "lfi", "rfi", "xxe", "deserialization",
    "default-login", "auth-bypass", "injection", "ssti", "upload",
}
_DISCLOSURE_TAGS = {"exposure", "disclosure", "misconfig", "tech", "default-page"}


# ---------------------------------------------------------------------------
# Predicates over findings (used to define chain "roles")
# ---------------------------------------------------------------------------


def _text(f: Finding) -> str:
    return f"{f.name} {f.description} {' '.join(f.tags)}".lower()


def is_recon(f: Finding) -> bool:
    """A pure surface-map artifact, not a vulnerability.

    Passive subdomains (subfinder), live hosts (httpx), open ports (naabu),
    crawled endpoints (katana) and JS route dumps (jsrecon) are how we *find*
    attack surface — they are not findings. On real targets they were ~87% of
    the priority table (POSTMORTEM §3), which is why operators stopped trusting
    the auto output. They still feed attack-chain building and the endpoint map,
    but must not inflate ``total_raw_findings`` or the priority table. Real
    signal from these scanners (e.g. a leaked secret from jsrecon) is tagged
    ``secret``/``exposure`` at HIGH+ and is deliberately kept.
    """
    return f.severity.rank < Severity.HIGH.rank and "recon" in set(f.tags)


def is_info_leak(f: Finding) -> bool:
    """Version/banner/tech disclosure or any exposure-tagged finding."""
    t = _text(f)
    return bool(_DISCLOSURE_TAGS & set(f.tags)) or any(
        kw in t for kw in ("version", "banner", "server header", "x-powered-by", "tech")
    )


def is_missing_security_header(f: Finding) -> bool:
    """Missing/weak security header (HSTS, CSP, X-Frame-Options, ...)."""
    t = _text(f)
    return any(
        kw in t
        for kw in (
            "security header", "hsts", "strict-transport", "content-security-policy",
            "csp", "x-frame-options", "clickjacking", "x-content-type",
        )
    )


def is_exposed_endpoint(f: Finding) -> bool:
    """An endpoint surfaced by content discovery or an exposed-panel template."""
    t = _text(f)
    return f.category == "fuzzing" or any(
        kw in t for kw in ("exposed", "exposure", "panel", "directory", "listing")
    )


def has_known_cve(f: Finding) -> bool:
    """The finding carries a CVE id or a meaningful CVSS score."""
    return bool(f.cve_ids) or f.effective_cvss >= 7.0


def is_high_impact(f: Finding) -> bool:
    """The finding maps to a high-impact vulnerability class."""
    return bool(_HIGH_IMPACT_TAGS & set(f.tags)) or any(
        kw in _text(f) for kw in _HIGH_IMPACT_TAGS
    )


def is_access_control(f: Finding) -> bool:
    """A broken-access-control finding from the access-control agent."""
    return f.category == "access-control" or "broken-access-control" in f.tags


def is_vertical_ac(f: Finding) -> bool:
    """A vertical privilege-escalation access-control finding."""
    return is_access_control(f) and "vertical" in f.tags


def is_idor_ac(f: Finding) -> bool:
    """A horizontal / IDOR access-control finding."""
    return is_access_control(f) and ("idor" in f.tags or "horizontal" in f.tags)


# ---------------------------------------------------------------------------
# Declarative chain rules
# ---------------------------------------------------------------------------


@dataclass
class ChainRule:
    """A rule that fires when each of its ``roles`` is satisfied on one host.

    Each role is a predicate; the rule matches a host when *every* role is
    satisfied by *at least one* finding on that host. Add a new rule by appending
    one to :data:`DEFAULT_RULES` — no engine changes required.
    """

    rule_id: str
    name: str
    severity: Severity
    roles: list[Callable[[Finding], bool]]
    narrative: str
    recommendation: str

    def match(self, host: str, findings: list[Finding]) -> AttackChain | None:
        """Return an :class:`AttackChain` if this rule fires for ``host``.

        Each role must be satisfied by a *distinct* finding (greedy assignment),
        so the resulting chain has one step per role rather than one finding
        standing in for several.
        """
        matched: list[Finding] = []
        for role in self.roles:
            hit = next((f for f in findings if role(f) and f not in matched), None)
            if hit is None:
                return None
            matched.append(hit)
        # Score the chain off its strongest contributing finding, nudged up for depth.
        base = max(f.effective_cvss for f in matched)
        score = round(min(10.0, base + 0.5 * (len(self.roles) - 1)), 2)
        return AttackChain(
            chain_id=f"{self.rule_id}@{host}",
            name=self.name,
            host=host,
            severity=self.severity,
            score=score,
            narrative=self.narrative.format(host=host),
            steps=[f.name for f in matched],
            fingerprints=[f.dedup_key() for f in matched],
            recommendation=self.recommendation,
        )


DEFAULT_RULES: list[ChainRule] = [
    ChainRule(
        rule_id="recon-to-foothold",
        name="Recon → exposed surface → weak hardening",
        severity=Severity.HIGH,
        roles=[is_info_leak, is_exposed_endpoint, is_missing_security_header],
        narrative=(
            "On {host}, service/version information is disclosed, an additional "
            "endpoint is reachable, and security headers are missing. Together "
            "these let an attacker fingerprint the stack, locate extra attack "
            "surface, and exploit it (e.g. clickjacking/MITM) with little friction."
        ),
        recommendation=(
            "Suppress version banners, restrict or authenticate the exposed "
            "endpoint, and add the missing security headers (HSTS, CSP, "
            "X-Frame-Options)."
        ),
    ),
    ChainRule(
        rule_id="known-vuln-on-exposed-service",
        name="Known CVE on an exposed service",
        severity=Severity.CRITICAL,
        roles=[has_known_cve, is_exposed_endpoint],
        narrative=(
            "On {host}, a component with a known CVE is reachable through an "
            "exposed endpoint. A public exploit could be pointed directly at it."
        ),
        recommendation=(
            "Patch/upgrade the affected component immediately and remove public "
            "exposure of the endpoint until remediated."
        ),
    ),
    ChainRule(
        rule_id="leak-enables-impact",
        name="Information leak enabling a high-impact bug",
        severity=Severity.HIGH,
        roles=[is_info_leak, is_high_impact],
        narrative=(
            "On {host}, leaked information (paths, versions, config) lowers the "
            "bar for a high-impact vulnerability already present on the host."
        ),
        recommendation=(
            "Fix the high-impact issue first, then close the information leak that "
            "makes it easier to weaponize."
        ),
    ),
    # --- access-control findings as strong chain links -------------------
    ChainRule(
        rule_id="surface-to-broken-access",
        name="Mapped surface → broken access control",
        severity=Severity.CRITICAL,
        roles=[is_exposed_endpoint, is_access_control],
        narrative=(
            "On {host}, an attacker can enumerate reachable endpoints and at "
            "least one of them is missing proper authorization — letting them "
            "reach data or functions across users or privilege levels. The access-"
            "control flaw is the payload; the exposed surface is how it's found."
        ),
        recommendation=(
            "Enforce server-side authorization (role checks AND per-object "
            "ownership) on every reachable endpoint, not just the obvious ones."
        ),
    ),
    ChainRule(
        rule_id="disclosure-to-idor",
        name="Information disclosure → object access (IDOR)",
        severity=Severity.HIGH,
        roles=[is_info_leak, is_idor_ac],
        narrative=(
            "On {host}, leaked identifiers/metadata combine with broken object-"
            "level access control: an attacker reads other principals' objects by "
            "direct reference using the disclosed ids."
        ),
        recommendation=(
            "Stop leaking object identifiers and enforce per-object ownership "
            "checks on every object-by-id endpoint."
        ),
    ),
    ChainRule(
        rule_id="access-control-breakdown",
        name="Systemic broken access control (vertical + horizontal)",
        severity=Severity.CRITICAL,
        roles=[is_vertical_ac, is_idor_ac],
        narrative=(
            "On {host}, both vertical (privilege escalation) and horizontal (IDOR) "
            "access-control failures are present — authorization is not consistently "
            "enforced, so an attacker can both reach privileged functions and read "
            "other users' data."
        ),
        recommendation=(
            "Introduce a central authorization layer enforced on every request: "
            "verify the caller's role and their ownership of the specific object."
        ),
    ),
]


# ---------------------------------------------------------------------------
# AI extension point
# ---------------------------------------------------------------------------


@runtime_checkable
class CorrelationHook(Protocol):
    """Pluggable post-processor for correlation results.

    Implement this to enrich or replace the rule-based chains with an LLM. The
    engine calls :meth:`enrich` with the finished result and the deduped findings;
    return a (possibly modified) result.
    """

    def enrich(
        self, result: CorrelationResult, findings: list[CorrelatedFinding]
    ) -> CorrelationResult:  # pragma: no cover - interface only
        ...


# ---------------------------------------------------------------------------
# Severity gate — the single precision control
# ---------------------------------------------------------------------------

#: When the Verifier re-probed a finding and could NOT confirm it (status ==
#: "potential"), this is the highest severity it may still DISPLAY, by oracle
#: strength. Note this applies ONLY to verifier-downgraded findings — an un-verified
#: finding with a real oracle keeps its declared severity (see effective_severity
#: branch 4); capping those would silently weaken every report where verification
#: hasn't run, which is the regression we must avoid.
_ORACLE_POTENTIAL_CAP: dict[OracleType, Severity] = {
    OracleType.OAST: Severity.HIGH,
    OracleType.DIFFERENTIAL: Severity.HIGH,
    OracleType.MATH: Severity.HIGH,
    OracleType.CONTENT: Severity.MEDIUM,
    OracleType.BINARY: Severity.MEDIUM,
    OracleType.CONTRACT: Severity.LOW,
}


def effective_severity(finding: Finding, status: str | None) -> Severity:
    """The severity a finding may DISPLAY, gated by how well it is proven.

    Conservative by design — it only DEMOTES, and only with cause, so it tightens
    precision without weakening recall:

    1. **Confirmed** (Verifier ``status == "confirmed"``, or the scanner self-attested
       CONFIRMED on a decisive non-CONTRACT oracle, e.g. a canary-confirmed IDOR) →
       keep the declared severity.
    2. **CONTRACT** (schema/spec/static-match guess — it can never be confirmed, the
       same hard rule ``verification/verifier.py`` enforces) → cap at LOW. This is the
       fake-critical class (webhook 500-guess, untriaged SCA) the gate is built to kill.
    3. **Verifier said "potential"** (it actively re-probed and could not confirm) →
       cap by oracle strength (:data:`_ORACLE_POTENTIAL_CAP`).
    4. **No verdict yet** on a real oracle (verification not run / not reached) → TRUST
       the scanner's declared severity. A nuclei/sqlmap/BOLA/JWT critical is not
       demoted just because the optional Verifier pass hasn't run.
    """
    declared = finding.severity

    # 1) Decisively proven.
    if status == "confirmed" or (
        finding.finding_status is FindingStatus.CONFIRMED
        and finding.oracle_type is not OracleType.CONTRACT
    ):
        return declared

    # 2) CONTRACT-grade guess: never above LOW.
    if finding.oracle_type is OracleType.CONTRACT:
        return declared if declared.rank <= Severity.LOW.rank else Severity.LOW

    # 3) Verifier re-probed and could not confirm: cap by oracle strength.
    if status == "potential":
        cap = _ORACLE_POTENTIAL_CAP.get(finding.oracle_type, Severity.LOW)
        return declared if declared.rank <= cap.rank else cap

    # 4) Not yet verified, real oracle: trust the scanner (no recall regression).
    return declared


# Write verbs whose cross-tenant CRIT needs an independent observation to be real — a
# 200/201/422 ack is acknowledgement, not execution (the salebot proof-by-write trap).
# Mirrors verification/rules.py:_WRITE_METHODS.
_FP_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def fp_preflight(finding: Finding) -> str | None:
    """No-network likely-false-positive flag for a CRIT/HIGH, from EXISTING fields only.

    DIAGNOSTIC — it never changes severity (``verify_findings`` owns capping). It tells the
    operator, at glance time before they trust the raw count, WHICH crits are shaky and WHY, so
    a fake CRIT does not reach the deliverable unnoticed (a false CRIT kills client trust — the
    salebot 4/5-refuted lesson). Returns a short reason string, or ``None`` if the finding looks
    trustworthy. Only CRIT/HIGH are considered (lower severities are not headline-count risk).

    Flags the three structural FP shapes the audit identified:
      * ack-only write CRIT — a write-verb finding marked CONFIRMED whose evidence is only a
        2xx/ack with no independent observation (no read-back, no canary, non-differential
        oracle): the proof-by-write trap (AccessControlRule/WebhookAuditRule confirm on status
        alone).
      * contract-only — ``oracle_type`` CONTRACT: a schema/static guess that can never be
        confirmed (``verify_findings`` caps it to LOW).
      * unproven CRIT/HIGH — declared severe but still CANDIDATE/POTENTIAL (never proven).
    A write CRIT with a real read-back / canary / differential observation is NOT flagged.
    """
    if finding.severity.rank < Severity.HIGH.rank:
        return None
    raw = finding.raw or {}
    method = str(raw.get("method", "")).upper()
    readback = str(raw.get("readback", "")).lower()

    # (a) ack-only write CRIT — the proof-by-write trap. A DIFFERENTIAL/OAST oracle, a
    # "confirmed" read-back, or a canary IS the independent observation → not flagged.
    proven_write = (
        readback == "confirmed"
        or bool(raw.get("canary_confirmed"))
        or finding.oracle_type in (OracleType.DIFFERENTIAL, OracleType.OAST)
    )
    if (
        finding.finding_status is FindingStatus.CONFIRMED
        and method in _FP_WRITE_METHODS
        and not proven_write
    ):
        return (
            f"write-class {finding.severity.value} confirmed on a {method} ack only — no "
            "independent read-back/canary/differential observation (proof-by-write trap): a "
            "200/201/422 is acknowledgement, not execution. Confirm from a second identity."
        )

    # (b) contract-only guess — can never be confirmed.
    if finding.oracle_type is OracleType.CONTRACT:
        return (
            "contract-only oracle (schema/static guess, never actively confirmed) — "
            "verify_findings caps this to LOW; treat as a lead, not a proven crit."
        )

    # (c) unproven high/crit — declared severe, never proven.
    if finding.finding_status in (FindingStatus.CANDIDATE, FindingStatus.POTENTIAL):
        return (
            f"{finding.severity.value} declared but status is {finding.finding_status.value} "
            "— unproven; run verify_findings / dig one more layer before trusting the count."
        )

    return None


def crit_trust_tally(findings) -> dict:
    """Split CRIT/HIGH counts into total vs likely-FP for a trust-tiered tally
    ("3 CRIT (2 proven · 1 flagged)"). Diagnostic; uses :func:`fp_preflight`. Pure."""
    out = {"crit": {"total": 0, "flagged": 0}, "high": {"total": 0, "flagged": 0}}
    for f in findings:
        if f.severity is Severity.CRITICAL:
            key = "crit"
        elif f.severity is Severity.HIGH:
            key = "high"
        else:
            continue
        out[key]["total"] += 1
        if fp_preflight(f) is not None:
            out[key]["flagged"] += 1
    return out


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class CorrelationEngine:
    """Turns a flat list of findings into deduped, grouped, prioritized output."""

    def __init__(
        self,
        rules: list[ChainRule] | None = None,
        ai_hook: CorrelationHook | None = None,
        asset_values: dict[str, float] | None = None,
    ) -> None:
        self.rules = rules if rules is not None else DEFAULT_RULES
        self.ai_hook = ai_hook
        self.asset_values = asset_values or {}

    def correlate(
        self,
        job_id: str,
        findings: list[Finding],
        status_by_id: dict[str, str] | None = None,
    ) -> CorrelationResult:
        """Run the full correlation pipeline for one job.

        ``status_by_id`` maps a finding fingerprint (``Finding.dedup_key()``) to a
        verification status (``confirmed`` / ``potential``); it is overlaid onto
        the deduplicated findings so the report can lead with what's confirmed.
        """
        status_by_id = status_by_id or {}
        # Recon artifacts (subdomains/hosts/ports/crawled endpoints) are surface-map
        # data, not vulnerabilities. Keep them out of the counted/prioritized set so
        # they can't drown the signal, but still feed them to chain-building (the
        # recon→foothold rule needs them).
        signal = [f for f in findings if not is_recon(f)]
        recon = [f for f in findings if is_recon(f)]
        deduped = self._dedup(signal, status_by_id)
        groups = self._group(signal)
        chains = self._build_chains(findings)
        prioritized = sorted(
            deduped, key=lambda c: c.priority_score, reverse=True
        )

        result = CorrelationResult(
            job_id=job_id,
            total_raw_findings=len(signal),
            recon_artifacts=len(recon),
            deduped_findings=prioritized,
            attack_chains=sorted(chains, key=lambda c: c.score, reverse=True),
            groups=groups,
        )

        # --- AI hook -----------------------------------------------------
        # Swap in an LLM here to summarize chains, infer novel multi-step paths,
        # or re-rank findings with business context. The default is a no-op.
        if self.ai_hook is not None:
            try:
                result = self.ai_hook.enrich(result, prioritized)
            except Exception as exc:  # never let enrichment break correlation
                logger.error("Correlation AI hook failed: %s", exc)

        return result

    # -- pipeline steps ----------------------------------------------------

    def _dedup(
        self, findings: list[Finding], status_by_id: dict[str, str]
    ) -> list[CorrelatedFinding]:
        """Collapse findings sharing a fingerprint into one scored record."""
        buckets: dict[str, list[Finding]] = {}
        for f in findings:
            buckets.setdefault(f.dedup_key(), []).append(f)

        out: list[CorrelatedFinding] = []
        for fp, group in buckets.items():
            status = status_by_id.get(fp, "unverified")
            # Gate each contributing finding by how well it is proven, then represent
            # the bucket by its strongest EFFECTIVE finding — not the loudest
            # self-declared one — so an unproven 'critical' can't win the bucket.
            eff = {id(f): effective_severity(f, status) for f in group}
            primary = max(group, key=lambda f: (eff[id(f)].rank, f.effective_cvss))
            sources = sorted({f.scanner for f in group})
            tags = sorted({t for f in group for t in f.tags})
            out.append(
                self._score(
                    fp, primary, eff[id(primary)], sources, tags, len(group), status
                )
            )
        return out

    def _score(
        self,
        fingerprint: str,
        finding: Finding,
        eff_severity: Severity,
        sources: list[str],
        tags: list[str],
        occurrences: int,
        status: str = "unverified",
    ) -> CorrelatedFinding:
        """Apply the ``severity x exploitability x asset_value`` priority formula.

        ``eff_severity`` is the gated (proof-capped) severity from
        :func:`effective_severity`; both the displayed severity and the priority are
        computed from it, so an unconfirmed finding can never out-rank a confirmed one.
        """
        # When the gate capped the severity below what the scanner declared, pull the
        # CVSS down to the capped band too, so priority reflects the real evidence.
        if eff_severity.rank < finding.severity.rank:
            eff_cvss = min(finding.effective_cvss, eff_severity.baseline_cvss)
        else:
            eff_cvss = finding.effective_cvss
        severity_score = eff_cvss / 10.0
        exploitability = self._exploitability(finding)
        asset_value = self.asset_values.get(finding.host, 0.7)
        priority = round(severity_score * exploitability * asset_value * 100, 1)

        return CorrelatedFinding(
            fingerprint=fingerprint,
            name=finding.name,
            host=finding.host,
            endpoint=finding.endpoint,
            severity=eff_severity,
            cvss=round(eff_cvss, 1),
            sources=sources,
            occurrences=occurrences,
            status=status,
            oracle_type=finding.oracle_type,
            description=finding.description,
            remediation=finding.remediation,
            tags=tags,
            severity_score=round(severity_score, 3),
            exploitability=round(exploitability, 3),
            asset_value=round(asset_value, 3),
            priority_score=priority,
            priority_label=self._priority_label(priority),
        )

    @staticmethod
    def _exploitability(f: Finding) -> float:
        """Estimate how readily a finding can be weaponized, in ``[0.1, 1.0]``."""
        score = 0.3
        tagset = set(f.tags)
        # A demonstrated broken-access-control issue is directly exploitable.
        if is_access_control(f):
            score += 0.5
        if _HIGH_IMPACT_TAGS & tagset or is_high_impact(f):
            score += 0.4
        if _DISCLOSURE_TAGS & tagset or f.category == "fuzzing":
            score += 0.2
        if has_known_cve(f):
            score += 0.2
        # A directly reachable resource is easier to hit than a protected one.
        if any(t == "status-200" for t in f.tags):
            score += 0.1
        return max(0.1, min(1.0, score))

    @staticmethod
    def _priority_label(score: float) -> str:
        """Map a numeric priority (0..100) to a human band."""
        if score >= 70:
            return "critical"
        if score >= 40:
            return "high"
        if score >= 20:
            return "medium"
        if score >= 8:
            return "low"
        return "info"

    @staticmethod
    def _group(findings: list[Finding]) -> dict[str, list[str]]:
        """Group fingerprints by host then endpoint for the report's structure."""
        groups: dict[str, list[str]] = {}
        for f in findings:
            key = f"{f.host}{f.endpoint and ' ' + f.endpoint or ''}".strip() or f.target
            groups.setdefault(key, [])
            fp = f.dedup_key()
            if fp not in groups[key]:
                groups[key].append(fp)
        return groups

    def _build_chains(self, findings: list[Finding]) -> list[AttackChain]:
        """Apply every chain rule per host and collect the ones that fire."""
        by_host: dict[str, list[Finding]] = {}
        for f in findings:
            by_host.setdefault(f.host or f.target, []).append(f)

        chains: list[AttackChain] = []
        for host, host_findings in by_host.items():
            for rule in self.rules:
                chain = rule.match(host, host_findings)
                if chain is not None:
                    chains.append(chain)
        return chains
