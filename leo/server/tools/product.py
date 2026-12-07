"""Private product runtime control. Unavailable without a dedicated run context."""
from __future__ import annotations
import asyncio
import os
import secrets
from ... import job_store
from ...product_snapshot import build_snapshot
from ...verification.models import VerificationReport
from ...webui.security import Redactor
from ..state import mcp, job_manager, role_manager, settings, _BACKGROUND_TASKS, _deep_in_progress, _deep_summaries

_secrets = []


def authorize(run_id, token):
    expected = os.environ.get('LEO_PRODUCT_TOKEN', '')
    if not expected or not secrets.compare_digest(expected, token) or run_id != os.environ.get('LEO_PRODUCT_RUN_ID'):
        raise ValueError('Invalid product runtime context')


def busy():
    return bool(_deep_in_progress) or any(not t.done() for t in _BACKGROUND_TASKS) or any(not t.done() for t in job_manager._tasks.values())


def snapshot(run_id):
    result = build_snapshot(job_manager, run_id, busy=busy(), deep_summaries=_deep_summaries, stopping=os.environ.get('LEO_PRODUCT_STOPPING') == '1')
    result = Redactor(_secrets + [os.environ.get('LEO_PRODUCT_TOKEN', ''), os.environ.get('ANTHROPIC_API_KEY', ''), *settings.scope_token_set]).redact(result)
    job_store.atomic_json(settings.work_dir / 'product-snapshot.json', result)
    return result


@mcp.tool()
def product_get_snapshot(run_id: str, token: str) -> dict:
    authorize(run_id, token)
    return snapshot(run_id)


@mcp.tool()
def product_import_roles(run_id: str, token: str, roles: list[dict]) -> dict:
    authorize(run_id, token)
    if os.environ.get('LEO_PRODUCT_STOPPING') == '1':
        raise ValueError('Run is stopping')
    names = []
    for r in roles:
        value = str(r['value'])
        if '\n' in value or '\r' in value:
            raise ValueError('Invalid header value')
        _secrets.append(value)
        auth_type = r['auth_type']
        cookie, headers = None, {}
        if auth_type == 'cookie':
            cookie = value
        elif auth_type == 'bearer':
            headers['Authorization'] = value if value.lower().startswith('bearer ') else 'Bearer ' + value
        elif auth_type == 'api_key':
            import re
            header = str(r.get('header_name', 'X-API-Key'))
            if not re.fullmatch('[A-Za-z0-9-]{1,80}', header):
                raise ValueError('Invalid header name')
            headers[header] = value
        else:
            raise ValueError('Unsupported role type')
        role_manager.import_session(
            str(r['name']), cookie=cookie, headers=headers,
            privilege=int(r.get('privilege', 1)), canary=r.get('canary') or None,
            origin=r.get('origin'),
        )
        names.append(str(r['name']))
    return {'ok': True, 'roles': names, 'liveness': 'UNTESTED'}


@mcp.tool()
async def product_cancel_run(run_id: str, token: str) -> dict:
    authorize(run_id, token)
    os.environ['LEO_PRODUCT_STOPPING'] = '1'
    tasks = [t for t in _BACKGROUND_TASKS if not t.done() and t is not asyncio.current_task()]
    for t in tasks:
        t.cancel()
    await job_manager.shutdown()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    _deep_in_progress.clear()
    for job in job_manager.list_jobs():
        job_store.save_job(settings.work_dir, job)
    return snapshot(run_id)


@mcp.tool()
async def product_finalize_run(run_id: str, token: str) -> dict:
    authorize(run_id, token)
    if busy() or os.environ.get('LEO_PRODUCT_STOPPING') == '1':
        return {'ok': False, 'reason': 'not_ready'}
    current = snapshot(run_id)
    if not current['job_ids']:
        return {'ok': False, 'reason': 'no_jobs'}
    from .report import verify_findings, check_report_gate
    for jid in current['job_ids']:
        job = job_manager.get(jid)
        if job_manager.get_verification_report(jid) is None:
            ac = job_manager.get_access_control_report(jid)
            if job.all_findings() or (ac and ac.findings):
                result = await verify_findings(jid, gate=True, active=False)
                if not result.get('ok'):
                    return {'ok': False, 'reason': 'verification_failed'}
            else:
                job_manager.set_verification_report(jid, VerificationReport(job_id=jid, target=job.target))
        gate = check_report_gate(job)
        if gate:
            return {'ok': False, 'reason': 'report_gate', 'detail': gate.get('error', 'Report verification gate failed')}
        job_store.save_job(settings.work_dir, job)
    result = snapshot(run_id)
    if not result['complete'] or not result['verification_current']:
        return {'ok': False, 'reason': 'stale_verification'}
    return {'ok': True, **result}
