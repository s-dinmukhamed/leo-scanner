"""Structured product results derived exclusively from engine records."""
from __future__ import annotations
import hashlib
import json
from . import job_store
from .findings_gather import gather_for_correlation
from .models import JobStatus


def build_snapshot(manager, run_id, *, busy=False, deep_summaries=None, stopping=False):
    jobs = [j for j in manager.list_jobs() if (job_store.read_json(manager._work_dir / j.job_id / 'product-run.json', {}) or {}).get('run_id') == run_id]
    found, revisions, coverage, all_verified = {}, [], {}, bool(jobs)
    for job in jobs:
        ac = manager.get_access_control_report(job.job_id)
        revision = job_store.findings_revision(job, ac)
        revisions.append((job.job_id, revision))
        vr = manager.get_verification_report(job.job_id)
        all_verified = all_verified and vr is not None
        findings, statuses = gather_for_correlation(manager, job.job_id, job)
        for f in findings:
            fid = f.dedup_key()
            item = {'id': fid, 'job_id': job.job_id, 'title': f.name,
                    'severity': f.severity.value if f.severity.value in {'critical','high','medium','low','info'} else 'info',
                    'verification_status': statuses.get(fid, 'unverified'), 'endpoint': f.endpoint or f.target,
                    'description': f.description, 'evidence': f.evidence.model_dump(mode='json'),
                    'recommendation': f.remediation or '', 'references': f.references, 'cvss': f.cvss}
            if fid not in found or item['verification_status'] == 'confirmed':
                found[fid] = item
        summary = (deep_summaries or {}).get(job.job_id) or job_store.read_json(manager._work_dir / job.job_id / 'deep-summary.json', {})
        coverage[job.job_id] = {'target': job.target, 'status': job.status.value,
                                'scanners': [{'name': r.scanner, 'status': r.status.value, 'error': r.error} for r in job.results],
                                'deep': summary, 'probes': job_store.probe_log_summary(manager._work_dir, job.job_id)}
    version = hashlib.sha256(json.dumps(sorted(revisions), sort_keys=True).encode()).hexdigest()
    findings = sorted(found.values(), key=lambda f: ({'critical':0,'high':1,'medium':2,'low':3,'info':4}[f['severity']], f['id']))
    complete = bool(jobs) and not busy and not stopping and all(j.status not in (JobStatus.QUEUED, JobStatus.RUNNING) for j in jobs)
    counts = {s: sum(f['severity'] == s and f['verification_status'] == 'confirmed' for f in findings) for s in ('critical','high','medium','low','info')}
    counts['candidates'] = sum(f['verification_status'] != 'confirmed' for f in findings)
    return {'run_id': run_id, 'version': version, 'status': 'stopped' if stopping else 'completed' if complete else 'running',
            'complete': complete, 'job_ids': [j.job_id for j in jobs], 'findings': findings,
            'coverage': {'jobs': coverage, 'untested_note': 'Недоступные и пропущенные проверки являются UNTESTED; импорт сессии сам по себе не подтверждает её живость.'},
            'verification_current': bool(all_verified), 'counts': counts}
