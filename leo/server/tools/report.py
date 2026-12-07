"""Verify/correlate/report MCP tools: PoC-exec verify gate, exploit writer, finding correlation, branded report."""

from __future__ import annotations

import logging
import os


from ...models import Finding, FindingStatus, JobStatus, Severity
from ...reporting import build_report
from ...exploit_writer import ExploitWriter

from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403
from ..scan_runner import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.report")

__all__ = [
    'verify_findings',
    'write_exploit',
    'correlate_findings',
    'generate_report',
    'has_escalation_evidence',
    'high_ledger_needs_dojim',
    'check_report_gate',
    'capability_chain_summary',
    'capability_chain',
]


# Tags / raw-field markers that a finding has been pushed past "access reached" into
# "capability used" — the escalation-evidence gate. Any one of these = pass.
_ESCALATION_TAGS = {
    "poc-confirmed",       # verify_findings PoC-exec gate
    "escalation-proven",   # explicit escalation ladder ran (loot/replay/dump)
    "chain-confirmed",     # chained exploit landed downstream impact
    "hunt-derived",        # hunt_hypothesis: confirm + refute both fired, model-grounded
    "readback-confirmed",  # cross-identity read-back proved the write
}
_ESCALATION_RAW_KEYS = (
    "escalation_evidence",   # freeform dump / stdout / dumped_record
    "escalation_paths",      # non-empty list of next-capabilities that WERE walked
    "proven",                # webhook forge / write-class read-back
    "dumped_record",         # BOLA/IDOR loot pulled from foreign identity
    "dumped_rows",           # sqlmap-style row extract
    "loot",                  # datastore native-client dump artifact
    "poc_stdout",            # captured RCE / interpreter output
    "cross_identity_readback",  # explicit readback field
)


def has_escalation_evidence(f: Finding) -> bool:
    """Does finding f carry proof that we walked past 'access reached' into 'capability used'?

    Escalation-evidence is the CRIT gate: an open door is HIGH, walking through it and
    emerging with data / a forged transaction / a running interpreter is CRIT. We accept
    any of:

      * a canonical tag (poc-confirmed, escalation-proven, chain-confirmed, hunt-derived,
        readback-confirmed)
      * a raw field naming the dumped record / forged side-effect / stdout / next-cap walked
      * finding.escalation_paths non-empty (the hunt-loop chain hint the detector recorded)
    """
    tags = {t.lower() for t in (f.tags or [])}
    if tags & _ESCALATION_TAGS:
        return True
    if (f.escalation_paths or []):
        return True
    raw = f.raw or {}
    for k in _ESCALATION_RAW_KEYS:
        v = raw.get(k)
        if v is None or v is False:
            continue
        if isinstance(v, (list, dict, str)) and not v:
            continue
        return True
    return False


def high_ledger_needs_dojim(f: Finding) -> bool:
    """Would this HIGH finding be a "found=HIGH, dojim skipped" ledger entry?

    Mirrors the CRIT gate one level down (fast-p0 GATE 6 — the unforgiving HIGH gate).
    A HIGH+CONFIRMED without any escalation evidence AND without an ``unverified``-family
    tag is scanner mode: the detector reached an open door and never walked through it.
    The verify gate downgrades such findings to MEDIUM + tags ``no-dojim-attempted``.

    Deliberately narrow to avoid capping honest detectors:
      * only CONFIRMED (POTENTIAL HIGH is a detector saying "I did not walk through" — fine)
      * skips findings that already self-tag as ``unverified`` / ``degraded-no-observer``
        / ``execution-unverified`` (auto-detector honesty, not scanner mode)
      * skips ``n-day`` / vulnerable-component HIGHs (version-only CVE preconditions
        without exploit exec — same discipline as WP/ServiceNow probes here)
    """
    if f.severity is not Severity.HIGH:
        return False
    if f.finding_status is not FindingStatus.CONFIRMED:
        return False
    if has_escalation_evidence(f):
        return False
    tags = {t.lower() for t in (f.tags or [])}
    honest_uncertainty = {
        "unverified", "degraded-no-observer", "cross-identity-unconfirmed",
        "execution-unverified", "n-day", "vulnerable-component",
    }
    if tags & honest_uncertainty:
        return False
    return True


def check_report_gate(job) -> dict | None:
    """Return an error envelope if the report gate should block; else None.

    Two conditions must hold before a report can go out:

      1. **Refuter / verifier ran** — proxied by ``job_manager.get_verification_report``.
         The verify_findings gate downgrades unproven CRITs and tags survivors
         ``poc-confirmed``; without it, every CRIT in the file is unfiltered scanner
         output.  A missing verification report = "nothing has adversarially challenged
         these findings" — the exact class of report Vendor kills on first review.
      2. **Every CRIT has escalation-evidence** — see :func:`has_escalation_evidence`.
         An open Redis / admin panel / leaked token is a CRIT-in-progress, not a CRIT.
         Ship those as HIGH; if you want them as CRIT, do the one escalation probe that
         proves impact (loot the datastore, walk into the panel, replay the token).

    Bypass: ``LEO_REPORT_GATE_BYPASS=1`` (env) OR ``bypass_gate=True`` on the tool.
    """
    vr = None
    try:
        vr = job_manager.get_verification_report(job.job_id)
    except Exception:
        vr = None
    if vr is None:
        return _err(
            "report gate: no verification report attached — refuter/verifier has not "
            "adversarially challenged these findings yet. Run verify_findings(job_id) "
            "and/or spawn the `refuter` subagent BEFORE writing the report (the report "
            "template ships with a 'no-fake-CRIT' contract; without a verification pass "
            "you are just re-emitting scanner slop). Bypass with generate_report(..., "
            "bypass_gate=True) or LEO_REPORT_GATE_BYPASS=1 only if you know what you "
            "are doing.",
            reason="gate_no_verifier",
        )
    missing: list[dict] = []
    for f in job.all_findings():
        if f.severity is Severity.CRITICAL and not has_escalation_evidence(f):
            missing.append({
                "name": (f.name or "")[:120],
                "scanner": f.scanner,
                "endpoint": f.endpoint or "",
            })
    if missing:
        listing = "; ".join(
            f"{m['scanner']}::{m['name']} ({m['endpoint']})" for m in missing[:5]
        )
        more = f" (+{len(missing) - 5} more)" if len(missing) > 5 else ""
        return _err(
            f"report gate: {len(missing)} CRIT finding(s) lack escalation-evidence — "
            f"they name access reached, not capability used. Do the ONE escalation "
            f"probe per class from docs/playbooks/max-impact-escalation.md (loot the "
            f"datastore, replay the token, dump one row, read-back the write from a "
            f"second identity, walk the chain), then re-run. First offenders: "
            f"{listing}{more}. Bypass with generate_report(..., bypass_gate=True) or "
            f"LEO_REPORT_GATE_BYPASS=1 only if the escalation genuinely cannot be "
            f"reached and you have downgraded these findings to HIGH.",
            reason="gate_missing_escalation_evidence",
            missing_count=len(missing),
            missing=missing,
        )
    return None


@mcp.tool()
async def verify_findings(job_id: str, gate: bool = True, active: bool = True) -> dict:
    """Safely re-check a job's findings, classify each, and GATE severity by proof.

    Verifies every finding from Nuclei, ffuf and the access-control agent with a
    read-only, idempotent check (GET only, no exploitation, no writes) and splits them
    into ``confirmed`` / ``potential`` / ``false_positives`` with a confidence score.

    **PoC-exec gate** (``gate=true``, the default): the classification is then ENFORCED
    on the persisted findings' severity — the single biggest divider between real crits
    and LLM/detector slop (XBOW validators / MAPTA exec-agent). A finding a read-only PoC
    could NOT reproduce (``potential``) can no longer reach the report as CRITICAL — it is
    capped to HIGH (a CRIT needs a proof in hand); a verified false-positive drops to INFO;
    a ``confirmed`` finding keeps its severity and is tagged ``poc-confirmed``. The gate
    only ever DOWNGRADES, tags every change, and returns the full before/after under
    ``gate``. Pass ``gate=false`` to classify without mutating severity.

    **Active verification** (``active=true``, the DEFAULT): lifts the read-only
    restriction so the verifier re-issues a finding's OWN (state-changing) method to
    prove exploitation — e.g. reproduce a write BOLA or a BFLA privileged-function call
    as the accused low-priv principal — instead of settling for a GET (which an
    auth-gated write endpoint rightly rejects, wrongly reading as "not reproduced").
    Sends real POST/PUT/PATCH requests, in-scope-fenced. DELETE is NOT auto-fired (prove
    delete-BOLA on a self-made canary, not by destroying a real record). Pass
    ``active=false`` for a purely read-only re-check.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(
            f"Job is {job.status.value}; cannot verify yet.",
            reason="not_ready",
            status=job.status.value,
        )

    findings = job.all_findings()
    ac_report = job_manager.get_access_control_report(job_id)
    ac_findings = ac_report.findings if ac_report else []
    if not findings and not ac_findings:
        return _err(
            "No findings to verify. Run scanners and/or run_access_control_scan first.",
            reason="no_findings",
        )

    try:
        report = await verifier.verify(
            job_id, job.target, findings, ac_findings,
            timeout=settings.scan_timeout, active=active,
        )
    except Exception as exc:  # defensive: never crash the tool
        return _err(f"Verification failed: {exc}", reason="verifier_error")

    job_manager.set_verification_report(job_id, report)

    # --- PoC-EXEC GATE: cap a finding's reported severity by its verification status.
    # A finding a read-only PoC could not reproduce (potential) must not reach the report
    # as CRITICAL — the "no fake crit" divider. Confirmed keeps its severity; a verified
    # false-positive drops to INFO. Only ever downgrades; every change is tagged + audited.
    gate_changes: list[dict] = []
    if gate:
        _gate_by_key = {f.dedup_key(): f for f in findings}
        _verdicts = (
            [(vf, "confirmed") for vf in (getattr(report, "confirmed", None) or [])]
            + [(vf, "potential") for vf in (getattr(report, "potential", None) or [])]
            + [(vf, "false_positive") for vf in (getattr(report, "false_positives", None) or [])]
        )
        for vf, status in _verdicts:
            src = _gate_by_key.get(vf.finding_id)
            if src is None:
                continue
            orig = src.severity
            if status == "false_positive" and src.severity.rank > Severity.INFO.rank:
                src.severity = Severity.INFO
                src.tags = list(dict.fromkeys([*src.tags, "verified-false-positive"]))
            elif status == "potential" and src.severity is Severity.CRITICAL:
                src.severity = Severity.HIGH  # unproven cannot be CRIT — needs a PoC in hand
                src.tags = list(dict.fromkeys([*src.tags, "unproven-capped"]))
            elif status == "confirmed" and "poc-confirmed" not in src.tags:
                src.tags = [*src.tags, "poc-confirmed"]
            if src.severity is not orig:
                gate_changes.append({
                    "finding": (src.name or "")[:100],
                    "from": orig.value, "to": src.severity.value,
                    "reason": ("verified false-positive → INFO" if status == "false_positive"
                               else "unproven CRIT capped to HIGH (no read-only PoC reproduced it)"),
                })

        # -- HIGH-LEDGER DOJIM GATE (fast-p0 GATE 6) ------------------------------
        # A HIGH+CONFIRMED with no escalation-evidence and no honest-uncertainty tag
        # is scanner mode — "found=HIGH, dojim skipped". Cap to MEDIUM + tag so the
        # ledger shows the discipline break without dropping the observation.
        for src in findings:
            if high_ledger_needs_dojim(src):
                orig = src.severity
                src.severity = Severity.MEDIUM
                src.tags = list(dict.fromkeys([*src.tags, "no-dojim-attempted"]))
                gate_changes.append({
                    "finding": (src.name or "")[:100],
                    "from": orig.value, "to": src.severity.value,
                    "reason": ("HIGH+CONFIRMED with no escalation-evidence and no "
                               "honest-uncertainty tag — dojim was skipped (fast-p0 GATE 6)"),
                })

    # Persist gated severities together with the verdict for this exact revision.
    from ... import job_store
    job_store.save_job(settings.work_dir, job)
    job_manager.set_verification_report(job_id, report)

    # Auto-learning: ingest the CONFIRMED findings into the knowledgebase. The verifier
    # returns VerifiedFinding verdicts keyed by finding_id (= the source scanner
    # Finding's dedup_key); those verdicts don't carry the .tags/.category/.severity the
    # learner reads, so map each confirmed verdict back to its source Finding object.
    by_key = {f.dedup_key(): f for f in findings}
    confirmed = [
        by_key[vf.finding_id]
        for vf in (getattr(report, "confirmed", None) or [])
        if vf.finding_id in by_key
    ]
    if confirmed:
        # Best-effort side effect: a learner hiccup must never fail verification.
        try:
            learned = _scan_learner.ingest(confirmed, job.target)
            logger.info("learning: ingest after verify_findings — %s", learned)
        except Exception:  # defensive: auto-learning must never break the tool
            logger.exception("learning: ingest after verify_findings failed")

    return {
        "ok": True,
        "gate": {"enforced": gate, "downgraded": len(gate_changes), "changes": gate_changes},
        **report.model_dump(mode="json"),
    }
@mcp.tool()
async def write_exploit(
    job_id: str,
    finding_id: str | None = None,
    principal: str | None = None,
    min_severity: str = "high",
    chain: str | None = None,
    links: str | None = None,
) -> dict:
    """Write a runnable PoC EXPLOIT (curl + python) for confirmed finding(s).

    The deliverable of a break-in is a script the client can run to reproduce it, not a
    paragraph. Each PoC is grounded in the finding's ACTUAL captured request — endpoint,
    method, the payload that flipped the oracle, and (if you name a ``principal`` whose
    session is imported) the low-priv auth that worked — never a hallucinated guess.
    Per-class weaponization for the top crit classes (datastore loot → native client dump,
    JWT forge, mass-assign privesc, BOLA cross-identity replay, leaked-secret reuse, webhook
    forge, SSRF, SQLi→sqlmap hand-off); everything else gets a faithful authenticated replay.

    Args:
        job_id: the scan job.
        finding_id: a single finding's dedup-key (from get_new_findings/correlate); omit to
            weaponize EVERY finding at/above ``min_severity``.
        principal: role name of an imported session to embed as the attacker identity
            (e.g. the low-priv account for a BOLA). Read from cache only — never logs in.
        min_severity: floor when weaponizing all findings (default ``high``).

    Returns ``{ok, count, exploits: [{finding, severity, endpoint, method, curl, python,
    notes}]}``. Refine/annotate the emitted scripts, run them to PROVE impact, and drop the
    working PoC straight into the report's per-finding ``evidence``/``poc``.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"No job {job_id}.", reason="unknown_job")
    findings = job.all_findings()
    if not findings:
        return _err("No findings yet — scan first.", reason="no_findings")

    # --- chain mode: weaponize an ORDERED set of findings into ONE exploit ---
    # A value leaked by one finding is injected into the next (id-leak -> id-taking
    # endpoint -> ATO). `chain` = comma-separated finding ids in exploitation order;
    # optional `links` (JSON array, one per hop) pins the extract/inject/prove per hop.
    if chain:
        import json as _json

        by_id = {f.dedup_key(): f for f in findings}
        order = [c.strip() for c in chain.split(",") if c.strip()]
        chosen = [by_id[i] for i in order if i in by_id]
        unknown = [i for i in order if i not in by_id]
        if len(chosen) < 2:
            return _err(
                f"chain needs >= 2 known finding ids in exploitation order; unknown={unknown}",
                reason="unknown_finding",
            )
        parsed_links = None
        if links:
            try:
                parsed_links = _json.loads(links)
            except Exception as exc:
                return _err(f"links must be a JSON array of hop objects: {exc}", reason="bad_input")
        try:
            poc = ExploitWriter(role_manager).write_chain(chosen, links=parsed_links, principal=principal)
        except Exception as exc:
            return _err(f"chain build failed: {exc}", reason="chain_error")
        return {"ok": True, "count": 1, "chain": poc.model_dump()}

    if finding_id:
        selected = [f for f in findings if f.dedup_key() == finding_id]
        if not selected:
            return _err(f"No finding with id {finding_id}.", reason="unknown_finding")
    else:
        floor = Severity.from_str(min_severity).rank
        selected = [f for f in findings if f.severity.rank >= floor]
        if not selected:
            return _err(
                f"No findings at/above {min_severity}. Lower min_severity or scan deeper.",
                reason="no_findings",
            )

    writer = ExploitWriter(role_manager)
    exploits = []
    for f in selected:
        try:
            exploits.append(writer.write(f, principal).model_dump())
        except Exception as exc:  # a template bug must never sink the whole batch
            logger.warning("write_exploit failed for %s: %s", f.name, exc)
    return {"ok": True, "count": len(exploits), "exploits": exploits}
@mcp.tool()
def correlate_findings(job_id: str, compact: bool = True) -> dict:
    """Run the correlation engine over a finished job's findings.

    Combines scanner findings with access-control findings and (if
    ``verify_findings`` has run) drops false positives and marks each finding
    confirmed / potential. Returns deduplicated, prioritized findings plus
    correlated attack chains.

    ``compact`` (default ``True``) — return only the key fields per finding
    (fingerprint, severity, name, endpoint, cvss, status, priority_score,
    description[:200]). Pass ``compact=False`` for the full CorrelatedFinding
    objects including tags, priority decomposition, and remediation text.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(
            f"Job is {job.status.value}; cannot correlate yet.",
            reason="not_ready",
            status=job.status.value,
        )

    findings, status_by_fp = _gather_for_correlation(job_id, job)
    result = correlation_engine.correlate(job_id, findings, status_by_fp)
    if compact:
        chains = [
            {
                "name": c.name,
                "severity": c.severity.value,
                "score": c.score,
                "narrative": (c.narrative or "")[:300],
                "steps": c.steps,
            }
            for c in result.attack_chains
        ]
        return {
            "ok": True,
            "job_id": result.job_id,
            "total_raw_findings": result.total_raw_findings,
            "recon_artifacts": result.recon_artifacts,
            "deduped_findings": [_compact_correlated(f) for f in result.deduped_findings],
            "attack_chains": chains,
        }
    return {"ok": True, **result.model_dump(mode="json")}


def capability_chain_summary(findings: list[Finding]) -> dict:
    """Group findings by the capabilities they unlock — the OMEGA hunt-loop reflex.

    Every ``Finding.escalation_paths`` entry is a "this capability unlocks THAT probe
    class" hint the detector recorded. Aggregating them across the run gives the operator
    the chain graph: which entry-points fed which downstream capabilities. Pure — no
    network. The report generator embeds this as a "Capability chains" section so a
    reader can walk cause → downstream impact instead of scrolling a flat finding list.

    Returns::

        {
          "nodes": [                       # every CONFIRMED finding that unlocked something
            {"scanner", "name", "endpoint", "severity", "unlocks": [...paths]},
            ...
          ],
          "unlocks_index": {               # reverse: which capability was unlocked how many times
            "cross-tenant order read": 3,
            "mass-PII dump": 1,
            ...
          },
          "chains": [                      # linear chains keyed on shared endpoint host
            {"host": "app.x.com", "steps": ["idor_sweep read", "bola_write_escalation write"]},
            ...
          ],
        }
    """
    nodes: list[dict] = []
    unlocks_index: dict[str, int] = {}
    by_host: dict[str, list[dict]] = {}
    for f in findings:
        paths = list(f.escalation_paths or [])
        if not paths:
            continue
        if f.finding_status is not FindingStatus.CONFIRMED:
            continue
        node = {
            "scanner": f.scanner,
            "name": (f.name or "")[:160],
            "endpoint": f.endpoint or "",
            "severity": f.severity.value,
            "unlocks": paths[:6],  # cap noisy detectors that dump 20+ chain hints
        }
        nodes.append(node)
        for p in paths:
            key = (p or "").strip()[:120]
            if key:
                unlocks_index[key] = unlocks_index.get(key, 0) + 1
        try:
            from urllib.parse import urlparse as _up
            host = _up(f.endpoint or "").hostname or ""
        except Exception:
            host = ""
        if host:
            by_host.setdefault(host, []).append(
                {"scanner": f.scanner, "step": (f.name or "")[:80]}
            )
    chains = [
        {"host": h, "steps": [s["step"] for s in steps]}
        for h, steps in by_host.items() if len(steps) >= 2  # a "chain" needs ≥2 steps
    ]
    return {"nodes": nodes, "unlocks_index": unlocks_index, "chains": chains}


@mcp.tool()
def capability_chain(job_id: str) -> dict:
    """Return the capability-chain graph for a finished job (OMEGA capability-chaining view).

    Every CONFIRMED finding whose ``escalation_paths`` is non-empty is a "this capability
    unlocked THAT next probe class" record the detector planted. This tool aggregates them
    across the run so an operator (or the report reader) can walk cause → downstream impact
    instead of scrolling a flat ledger — fast-p0's "capability-chaining reflex" as data.

    Fire after ``verify_findings`` so the graph only carries proven capabilities (fingerprint-
    grouped, dedup'd). Empty ``nodes`` = every finding stopped at "access reached" without
    naming its next capability — a scanner-mode ledger by fast-p0's definition.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(
            f"Job is {job.status.value}; capability chain not ready.",
            reason="not_ready",
        )
    findings = [f for r in job.results for f in (r.findings or [])]
    summary = capability_chain_summary(findings)
    return {
        "ok": True,
        "job_id": job_id,
        "capability_nodes": len(summary["nodes"]),
        "chained_hosts": len(summary["chains"]),
        **summary,
        "next": (
            "Non-empty capability chain — walk the ``chains`` list to see which entry-point "
            "unlocked which downstream capability. This is what the report's Capability "
            "chains section renders."
            if summary["nodes"]
            else "Empty capability chain — every finding stopped at 'access reached'. Any "
                 "confirmed CRIT without escalation_paths is a scanner-mode ledger entry "
                 "(fast-p0 anti-pattern #6, terminal-per-seed); re-run write-escalation, "
                 "action-BOLA, or spawn the refuter to expand the chain."
        ),
    }


@mcp.tool()
def generate_report(job_id: str, format: str = "markdown", bypass_gate: bool = False) -> dict:
    """Generate a prioritized report for a finished job.

    IMPORTANT: Only call this tool when the user explicitly asks for a report.
    Do NOT call it automatically after a scan finishes. When a scan completes,
    present the summary (findings count by severity) and ask the user what they
    want to do next — they may want to import a session, verify findings, drill
    into a specific issue, or do something else before generating a report.

    **Report gate** (blocking, only ever fails the report — never mutates data): before
    the report is assembled, two conditions must hold or the tool returns an error
    naming exactly what is missing:

      1. A verification report is attached to the job (``verify_findings`` was run OR
         the ``refuter`` subagent posted its verdicts).  Without it, every CRIT here
         is unfiltered scanner output.
      2. Every ``CRITICAL`` finding carries escalation-evidence — a tag
         (``poc-confirmed`` / ``escalation-proven`` / ``chain-confirmed`` /
         ``hunt-derived`` / ``readback-confirmed``), a non-empty ``escalation_paths``,
         or a raw field naming the dumped record / forged side-effect / stdout / next
         capability walked (see ``docs/playbooks/max-impact-escalation.md``).

    Args:
        job_id: the job to report on.
        format: ``"markdown"`` (default) or ``"json"``.
        bypass_gate: emergency escape hatch — writes the report even if the gate
            would block. Prefer fixing the underlying issue (run ``verify_findings``,
            do the missing escalation probe, or downgrade the un-escalated CRITs to
            HIGH). Also togglable via env ``LEO_REPORT_GATE_BYPASS=1``.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err(
            f"Job is {job.status.value}; cannot report yet.",
            reason="not_ready",
            status=job.status.value,
        )

    _env_bypass = os.environ.get("LEO_REPORT_GATE_BYPASS", "").strip().lower() in ("1", "true", "yes")
    if not (bypass_gate or _env_bypass):
        gate_err = check_report_gate(job)
        if gate_err is not None:
            return gate_err

    findings, status_by_fp = _gather_for_correlation(job_id, job)
    result = correlation_engine.correlate(job_id, findings, status_by_fp)
    coverage = (_deep_summaries.get(job_id) or {}).get("coverage")
    try:
        report = build_report(job, result, fmt=format, coverage=coverage)
    except ValueError as exc:
        return _err(str(exc), reason="bad_format")
    return {
        "ok": True, "job_id": job_id, "format": format, "report": report,
        "gate": {"enforced": not (bypass_gate or _env_bypass),
                 "bypassed": bool(bypass_gate or _env_bypass)},
    }
