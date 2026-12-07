"""Pydantic models shared across the orchestrator.

These are the normalized data structures every scanner adapter emits and every
downstream layer (job manager, correlation engine, reporting) consumes.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, PrivateAttr, model_validator

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class OracleType(str, Enum):
    """How a finding was proved — determines what status verification may assign.

    The gate rule: CONTRACT findings can never reach ``confirmed``; every other
    oracle type CAN reach ``confirmed`` once the corresponding verification rule
    fires on its threshold.
    """

    OAST = "oast"               # out-of-band callback (blind RCE/SSRF/SQLi/XSS)
    DIFFERENTIAL = "differential"  # behavioural diff (BOLA ownership, access-ctrl)
    MATH = "math"               # arithmetic / cryptographic invariant (JWT crack)
    CONTENT = "content"         # content-verified (regex in body, verified secret)
    BINARY = "binary"           # deterministic yes/no (path found, .git/HEAD present)
    CONTRACT = "contract"       # schema/spec violation only → max status = potential


class FindingStatus(str, Enum):
    """Lifecycle status of a finding (set by scanner; updated by verification)."""

    CANDIDATE = "candidate"          # just emitted by a scanner, not yet verified
    POTENTIAL = "potential"          # plausible but not oracle-confirmed
    CONFIRMED = "confirmed"          # passed the oracle gate in verification
    FALSE_POSITIVE = "false_positive"  # disproven by verification re-check


class Evidence(BaseModel):
    """Machine-readable proof artifact attached to a finding (PII-stripped on record)."""

    req_fingerprint: Optional[str] = Field(
        default=None, description="Hash of the probe request (method+url+marker), not raw payload."
    )
    resp_status: Optional[int] = None
    resp_len: Optional[int] = None
    resp_hash: Optional[str] = Field(
        default=None, description="Hash of the response body — proves identity without storing it."
    )
    oast_correlation_id: Optional[str] = None
    oast_protocol: Optional[str] = Field(
        default=None, description="OOB interaction protocol (dns / http / smtp)."
    )
    differential: Optional[dict[str, Any]] = None  # {control, test, repeats, confidence}
    timing_samples: Optional[list[float]] = None
    content_markers: list[str] = Field(
        default_factory=list,
        description="Regex patterns matched in body; any PII must be removed before storing.",
    )
    hijacked_role: Optional[str] = Field(
        default=None,
        description=(
            "Set when this finding proved a role's OWN privilege increased (e.g. a "
            "confirmed mass-assignment self-escalation). The pipeline uses this as the "
            "signal to re-run authz-sensitive stages against the now-elevated identity."
        ),
    )


class Severity(str, Enum):
    """Normalized severity levels (aligned with the common DAST vocabulary)."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"

    @classmethod
    def from_str(cls, value: str | None) -> "Severity":
        """Coerce an arbitrary scanner severity string into a :class:`Severity`."""
        if not value:
            return cls.UNKNOWN
        key = value.strip().lower()
        aliases = {
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "medium": cls.MEDIUM,
            "moderate": cls.MEDIUM,
            "low": cls.LOW,
            "info": cls.INFO,
            "informational": cls.INFO,
            "information": cls.INFO,
            "none": cls.INFO,
        }
        return aliases.get(key, cls.UNKNOWN)

    @property
    def rank(self) -> int:
        """Integer ordering, higher is worse. Useful for sorting."""
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
            Severity.UNKNOWN: 0,
        }[self]

    @property
    def baseline_cvss(self) -> float:
        """A representative CVSS score when a scanner reports severity but no score."""
        return {
            Severity.CRITICAL: 9.5,
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.0,
            Severity.LOW: 3.0,
            Severity.INFO: 0.0,
            Severity.UNKNOWN: 0.0,
        }[self]


class ProbeResult(str, Enum):
    """Outcome of a tested attack class / endpoint combination."""

    CRIT    = "crit"
    HIGH    = "high"
    CLEAN   = "clean"    # tested, nothing found
    BLOCKED = "blocked"  # 403 / auth wall — authz present but bypass not found
    PARTIAL = "partial"  # interesting signal, not enough to confirm


class ProbeRecord(BaseModel):
    """One entry in the per-job coverage log (what was tested, not just what was found)."""

    ts:         Optional[datetime] = None  # set on creation; Optional avoids forward-ref to _utcnow
    tool:       str       # MCP tool name: "run_bola_scan", "probe_as", "run_bfla_scan" …
    vuln_class: str       # normalized class: "bola_read", "bfla", "jwt_audit", "massassign" …
    endpoint:   str       # URL pattern or endpoint description
    roles:      list[str] = Field(default_factory=list)
    result:     ProbeResult
    note:       str = ""  # one-line outcome: "3 crit confirmed" / "all 403"


class ScannerStatus(str, Enum):
    """Outcome of a single scanner invocation."""

    DONE = "done"
    FAILED = "failed"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"  # not installed / adapter not implemented


class JobStatus(str, Enum):
    """Lifecycle of an orchestrated scan job."""

    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slug(value: str) -> str:
    """Lowercase slug used to build scanner-agnostic fingerprints."""
    return _SLUG_RE.sub("-", value.strip().lower()).strip("-")


def _normalize_endpoint(endpoint: str | None) -> str:
    """Strip scheme and trailing slash so endpoints compare equal across scanners."""
    if not endpoint:
        return ""
    no_scheme = re.sub(r"^[a-zA-Z]+://", "", endpoint)
    return no_scheme.rstrip("/")


class Finding(BaseModel):
    """A single normalized finding emitted by a scanner adapter."""

    scanner: str = Field(description="Name of the scanner that produced this finding.")
    category: str = Field(description="Scanner category, e.g. 'dast', 'fuzzing'.")
    target: str = Field(description="Original scan target the finding belongs to.")
    host: str = Field(default="", description="Host the finding applies to.")
    endpoint: Optional[str] = Field(default=None, description="Affected URL / path.")
    name: str = Field(description="Short human-readable title of the issue.")
    description: str = Field(default="", description="Longer description of the issue.")
    severity: Severity = Field(default=Severity.UNKNOWN)
    cvss: Optional[float] = Field(default=None, description="CVSS score if reported.")
    cve_ids: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    remediation: Optional[str] = Field(default=None)
    raw: dict[str, Any] = Field(
        default_factory=dict, description="Raw scanner record for traceability."
    )
    oracle_type: OracleType = Field(
        default=OracleType.CONTRACT,
        description=(
            "Proof oracle used by the scanner. Drives the verification gate: "
            "CONTRACT findings can never reach status=confirmed."
        ),
    )
    finding_status: FindingStatus = Field(
        default=FindingStatus.CANDIDATE,
        description="Lifecycle status; updated to confirmed/potential/fp by verification.",
    )
    evidence: Evidence = Field(
        default_factory=Evidence,
        description="Machine-readable proof artifact (PII stripped).",
    )
    escalation_paths: list[str] = Field(
        default_factory=list,
        description=(
            "New capabilities this finding grants — 'auth.refresh_tokens accessible via same RPC → "
            "universal ATO', 'vault.decrypted_secrets → platform secrets', 'integration tables → "
            "3rd-party API keys'. A finding is a new capability, not a destination — this field "
            "makes the chain explicit so the hunt does not stop at the first door. Terminal "
            "recording without escalation_paths is a scanner-mode failure the report re-surfaces "
            "as an actionable next step, not a completed test."
        ),
    )

    @property
    def effective_cvss(self) -> float:
        """CVSS score, falling back to a severity-derived baseline."""
        if self.cvss is not None:
            return self.cvss
        return self.severity.baseline_cvss

    def dedup_key(self) -> str:
        """A scanner-agnostic key so the same issue from two tools collapses to one.

        Intentionally conservative: it keys on host, normalized endpoint and the
        issue identity, so genuinely different vulnerabilities never merge.
        """
        identity = _slug(self.name)
        # Prefer a stable template/plugin id from the raw record when present.
        for id_field in ("template-id", "templateID", "template_id", "pluginId"):
            if id_field in self.raw and self.raw[id_field]:
                identity = _slug(str(self.raw[id_field]))
                break
        material = f"{_slug(self.host)}|{_normalize_endpoint(self.endpoint)}|{identity}"
        return hashlib.sha1(material.encode()).hexdigest()


class ScannerResult(BaseModel):
    """The outcome of running one scanner against the target."""

    scanner: str
    category: str
    status: ScannerStatus
    findings: list[Finding] = Field(default_factory=list)
    error: Optional[str] = Field(default=None)
    summary: Optional[str] = Field(
        default=None, description="Short human note (e.g. discovery endpoint count)."
    )
    duration_s: float = 0.0
    command: list[str] = Field(default_factory=list)


class ContinuationState(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    DEFERRED = "deferred"
    BLOCKED = "blocked"
    FAILED = "failed"


class ContinuationTask(BaseModel):
    """One resumable recon action with explicit input and principal identity."""

    task_id: str = ""
    action: str  # page | js_asset | schema_reference | principal_state
    object_ref: str
    collector: str = "recon"
    host_key: str = ""
    request_mode: str = "fetch"  # analysis_only tasks may only read a stored artifact
    artifact_ref: Optional[str] = None
    principal_ref: Optional[str] = None
    auth_context: dict[str, str] = Field(default_factory=dict)
    input_version: str
    parent_ref: Optional[str] = None
    artifact_kind: Optional[str] = None
    body_ref: Optional[str] = None
    source_map_bundle_ref: Optional[str] = None
    source_map_depth: int = 0
    source_map_section_path: str = ""
    source_map_ancestry: list[str] = Field(default_factory=list)
    state: ContinuationState = ContinuationState.PENDING
    attempts: int = 0
    max_attempts: int = Field(default=3, ge=1, le=10)
    stop_reason: Optional[str] = None
    uncertain_outcome: bool = False
    result_refs: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @model_validator(mode="before")
    @classmethod
    def _assign_identity(cls, value):
        if not isinstance(value, dict):
            return value
        data = dict(value)
        if not data.get("task_id"):
            identity = {
                "action": str(data.get("action") or "").strip().lower(),
                "object_ref": str(data.get("object_ref") or "").strip(),
                "collector": str(data.get("collector") or "recon").strip().lower(),
                "request_mode": str(data.get("request_mode") or "fetch").strip().lower(),
                "artifact_ref": data.get("artifact_ref"),
                "principal_ref": data.get("principal_ref"),
                "auth_context": data.get("auth_context") or {},
                "input_version": str(data.get("input_version") or ""),
            }
            if data.get("source_map_bundle_ref"):
                identity["source_map_bundle_ref"] = data.get("source_map_bundle_ref")
                identity["source_map_section_path"] = data.get("source_map_section_path") or ""
            digest = hashlib.sha256(json.dumps(
                identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            ).encode()).hexdigest()
            data["task_id"] = f"continuation-{digest}"
        return data

    @model_validator(mode="after")
    def _validate_action_context(self):
        allowed_actions = {"page", "js_asset", "schema_reference", "principal_state"}
        if self.action not in allowed_actions:
            raise ValueError(f"unsupported continuation action: {self.action}")
        if self.request_mode not in {"fetch", "analysis_only"}:
            raise ValueError("request_mode must be fetch or analysis_only")
        if self.request_mode == "analysis_only" and not self.artifact_ref:
            raise ValueError("analysis_only work requires artifact_ref")
        if not self.object_ref.strip() or not self.input_version.strip():
            raise ValueError("continuation object_ref and input_version are required")
        if self.action == "principal_state" and not self.principal_ref:
            raise ValueError("principal_state work requires principal_ref")
        allowed_context = {"role", "principal", "auth_state", "session_ref", "tenant_ref"}
        if set(self.auth_context) - allowed_context:
            raise ValueError("auth_context may contain only non-secret identity labels/references")
        if self.attempts < 0 or self.attempts > self.max_attempts:
            raise ValueError("attempts must be within the configured retry limit")
        return self


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScanJob(BaseModel):
    """State for one orchestrated scan job across multiple scanners."""

    job_id: str
    target: str
    scanners: list[str]
    # Per-scanner extra kwargs passed through to ``BaseScanner.run`` (e.g.
    # ``{"nuclei": {"dast": True}}`` to enable active fuzzing in the active profile).
    scanner_options: dict[str, dict] = Field(default_factory=dict)
    status: JobStatus = JobStatus.QUEUED
    created_at: datetime = Field(default_factory=_utcnow)
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    completed_scanners: int = 0
    total_scanners: int = 0
    results: list[ScannerResult] = Field(default_factory=list)
    # Named per-stage outcomes (including errors) are persisted alongside results.
    # Default keeps older job.json files readable.
    stages: dict[str, dict[str, Any]] = Field(default_factory=dict)
    continuation_tasks: list[ContinuationTask] = Field(default_factory=list)
    continuation_result_refs: list[str] = Field(default_factory=list)
    continuation_fair_cursor: int = 0
    error: Optional[str] = None

    # Scratch cache (not serialized): OSINT origin IPs computed once per deep scan and
    # shared by the service-exposure and origin-exposure stages instead of re-fetched.
    _osint_origin_cache: Optional[set[str]] = PrivateAttr(default=None)

    # The operator's target MODEL, stated as DATA before hunting (set by set_target_model).
    # Model-first is enforced, not exhorted: hunt_hypothesis gates on this existing, so the
    # first move of a scan is articulating what this specific business is and where its value
    # is gated — not firing the identical floor fan-out. Not serialized (session-scoped).
    _target_model: Optional[dict] = PrivateAttr(default=None)

    # Cross-stage ID pool. Any stage that parses a JSON response body harvests id-shaped
    # tokens (UUIDv4, high-cardinality ints, hex hashes) into these sets; later stages
    # consume them as ATTACKER INPUT — foreign UUIDs get replayed into ``?userId=`` sweeps,
    # body identity-spoof fields, audit-forgery ``user_id`` values. This is the OMEGA
    # capability-chaining primitive at data-flow level: any UUID this target hands out
    # becomes the next probe's parameter, so 1 read-IDOR that dumps 100 UUIDs feeds N
    # chained cross-user probes without a per-target checklist. Not serialized.
    _discovered_ids: Optional[dict[str, set[str]]] = PrivateAttr(default=None)

    # Universal body-oracle hits collected during a scan by the ``RoleManager`` response
    # hook (deepscan.body_oracles). Each entry: ``{url, kind, key, value, severity,
    # category}``. At end of ``run_deep_scan`` these are converted to Finding objects
    # so a magnitude-hit / scale-hit / signature-hit / CORS-hit on ANY response the scan
    # observed lands in the report — even if the specific endpoint has no dedicated
    # detector. Layer 1 vertical-agnostic; no per-target checklist. Not serialized.
    _oracle_hits: Optional[list[dict]] = PrivateAttr(default=None)

    @property
    def progress(self) -> float:
        """Fraction of scanners finished, in ``[0.0, 1.0]``."""
        if self.total_scanners == 0:
            return 0.0
        return round(self.completed_scanners / self.total_scanners, 3)

    def all_findings(self) -> list[Finding]:
        """Flatten findings from every scanner result."""
        return [f for r in self.results for f in r.findings]


# ---------------------------------------------------------------------------
# Correlation output
# ---------------------------------------------------------------------------


class CorrelatedFinding(BaseModel):
    """A deduplicated finding enriched with priority scoring and provenance."""

    fingerprint: str
    name: str
    host: str
    endpoint: Optional[str]
    severity: Severity
    cvss: float
    sources: list[str] = Field(description="Scanners that reported this issue.")
    occurrences: int = 1
    status: str = Field(
        default="unverified",
        description="Verification status: confirmed / potential / unverified.",
    )
    oracle_type: OracleType = Field(
        default=OracleType.CONTRACT,
        description="Strongest oracle type among contributing findings.",
    )
    description: str = ""
    remediation: Optional[str] = None
    tags: list[str] = Field(default_factory=list)
    # Priority decomposition (severity x exploitability x asset_value).
    severity_score: float = 0.0
    exploitability: float = 0.0
    asset_value: float = 0.0
    priority_score: float = 0.0
    priority_label: str = "info"


class AttackChain(BaseModel):
    """A human-readable correlation of several findings into a plausible attack path."""

    chain_id: str
    name: str
    host: str
    severity: Severity
    score: float
    narrative: str = Field(description="Plain-language description of the chain.")
    steps: list[str] = Field(
        default_factory=list, description="Ordered finding titles forming the path."
    )
    fingerprints: list[str] = Field(
        default_factory=list, description="Fingerprints of the contributing findings."
    )
    recommendation: str = ""


class CorrelationResult(BaseModel):
    """Full output of the correlation engine for a job."""

    job_id: str
    total_raw_findings: int
    recon_artifacts: int = Field(
        default=0,
        description="Surface-map artifacts (subdomains/hosts/ports/crawled endpoints) "
        "recorded in the endpoint map but excluded from the finding count and table.",
    )
    deduped_findings: list[CorrelatedFinding] = Field(default_factory=list)
    attack_chains: list[AttackChain] = Field(default_factory=list)
    groups: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Logical groups (by host/endpoint) -> contributing fingerprints.",
    )
