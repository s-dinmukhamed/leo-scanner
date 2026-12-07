"""Assemble a job's findings for correlation.

Shared by the ``correlate_findings`` / ``generate_report`` MCP tools and the CI/CD
pipeline runner, so the "combine sources + overlay verification" logic lives in
one place.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .correlation import finding_from_access_control

if TYPE_CHECKING:  # avoid import cycles at runtime
    from .job_manager import JobManager
    from .models import Finding, ScanJob


#: Categories that are surface-mapping artifacts, not vulnerabilities. subfinder /
#: httpx ("recon") and katana ("discovery") emit one Finding per subdomain/endpoint —
#: on a real target that is ~87% of the raw volume (e.g. a reference target: 234 "Subdomain
#: discovered" + 31 "Discovered endpoint" out of 269). They belong in the endpoint
#: map / recon output, NOT in the findings table or the "N raw findings" headline,
#: where they bury the signal and make the operator stop trusting the auto-output.
#: (The attack surface itself is rebuilt from job.results via combined_endpoint_map,
#: which is unaffected by this filter.)
_RECON_CATEGORIES = frozenset({"recon", "discovery"})


def gather_for_correlation(
    job_manager: "JobManager", job_id: str, job: "ScanJob"
) -> tuple[list["Finding"], dict[str, str]]:
    """Combine scanner + access-control findings and overlay verification.

    Adapts access-control findings to the common ``Finding`` shape, drops anything
    verification proved a false positive, drops pure recon/discovery artifacts (they
    are the surface map, not findings), and returns ``(findings,
    status_by_fingerprint)`` so the correlation engine can mark each finding
    confirmed / potential.
    """
    # Verification verdicts keyed by source finding id (dedup_key / access-control id).
    vstatus: dict[str, str] = {}
    vreport = job_manager.get_verification_report(job_id)
    if vreport is not None:
        for vf in (*vreport.confirmed, *vreport.potential, *vreport.false_positives):
            vstatus[vf.finding_id] = vf.status.value

    findings: list = []
    status_by_fp: dict[str, str] = {}

    for f in job.all_findings():
        if f.category in _RECON_CATEGORIES:
            continue  # surface-map artifact, not a finding (see _RECON_CATEGORIES)
        st = vstatus.get(f.dedup_key())
        if st == "false_positive":
            continue
        findings.append(f)
        if st:
            status_by_fp[f.dedup_key()] = st

    ac_report = job_manager.get_access_control_report(job_id)
    if ac_report is not None:
        for ac in ac_report.findings:
            st = vstatus.get(ac.id)
            if st == "false_positive":
                continue
            adapted = finding_from_access_control(ac)
            findings.append(adapted)
            if st:
                status_by_fp[adapted.dedup_key()] = st

    return findings, status_by_fp
