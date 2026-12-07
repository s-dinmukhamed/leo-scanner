"""Web dashboard custom routes (/ui + JSON APIs) and their token gate + severity/scanner formatting helpers."""

from __future__ import annotations

import logging
from pathlib import Path



from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403
from ..scan_runner import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.ui")

__all__ = [
    '_UI_HTML_PATH',
    '_check_ui_token',
    'ui_dashboard',
    '_sev_val',
    '_job_sev_counts',
    '_scanner_rows',
    'ui_api_jobs',
    'ui_api_job_detail',
]


_UI_HTML_PATH = Path(__file__).parent / "data" / "ui.html"
def _check_ui_token(request: "Request") -> bool:
    """Return True if the request carries a valid scope token (or none are configured)."""
    from starlette.requests import Request as _R  # noqa: F401 — type check only
    tokens = settings.scope_token_set
    if not tokens:
        return True
    tok = request.query_params.get("token") or request.headers.get("X-Token", "")
    return tok in tokens
@mcp.custom_route("/ui", methods=["GET"])
async def ui_dashboard(request) -> "Response":
    from starlette.responses import HTMLResponse, Response
    if not _check_ui_token(request):
        return Response("Unauthorized", status_code=401)
    try:
        html = _UI_HTML_PATH.read_text()
    except OSError:
        return Response("UI not found", status_code=404)
    return HTMLResponse(html)
def _sev_val(s: str) -> str:
    return s.lower() if isinstance(s, str) else str(s).lower()
def _job_sev_counts(job: "ScanJob") -> dict:
    cnts: dict[str, int] = {}
    for f in job.all_findings():
        sev = _sev_val(f.severity.value if hasattr(f.severity, "value") else f.severity)
        cnts[sev] = cnts.get(sev, 0) + 1
    return cnts
def _scanner_rows(job: "ScanJob") -> list:
    """Per-scanner summary rows for the detail view."""
    done_names = {r.scanner for r in job.results}
    all_names = list(job.scanners)
    rows = []
    for r in job.results:
        cnts: dict[str, int] = {}
        for f in r.findings:
            sev = _sev_val(f.severity.value if hasattr(f.severity, "value") else f.severity)
            cnts[sev] = cnts.get(sev, 0) + 1
        rows.append({
            "name": r.scanner,
            "state": r.status.value if hasattr(r.status, "value") else str(r.status),
            "findings": sum(cnts.values()),
            "critical": cnts.get("critical", 0),
            "high": cnts.get("high", 0),
            "duration_s": round(r.duration_s, 1),
            "error": r.error,
        })
    # still-running or pending scanners (not yet in results)
    for name in all_names:
        if name not in done_names:
            rows.append({
                "name": name,
                "state": "running" if job.status.value == "running" else "pending",
                "findings": 0,
                "critical": 0,
                "high": 0,
                "duration_s": None,
                "error": None,
            })
    return rows
@mcp.custom_route("/ui/api/jobs", methods=["GET"])
async def ui_api_jobs(request) -> "Response":
    from starlette.responses import JSONResponse, Response
    if not _check_ui_token(request):
        return Response("Unauthorized", status_code=401)
    out = []
    for job in job_manager.list_jobs():
        cnts = _job_sev_counts(job)
        out.append({
            "job_id": job.job_id,
            "target": job.target,
            "status": job.status.value if hasattr(job.status, "value") else str(job.status),
            "created_at": job.created_at.isoformat() if job.created_at else None,
            "started_at": job.started_at.isoformat() if job.started_at else None,
            "finished_at": job.finished_at.isoformat() if job.finished_at else None,
            "critical": cnts.get("critical", 0),
            "high": cnts.get("high", 0),
            "medium": cnts.get("medium", 0),
            "low": cnts.get("low", 0),
            "total": sum(cnts.values()),
            "completed_scanners": job.completed_scanners,
            "total_scanners": job.total_scanners,
            "progress": job.progress,
        })
        if out[-1]["status"] == "running":
            out[-1]["scanners"] = _scanner_rows(job)
    return JSONResponse(out)
@mcp.custom_route("/ui/api/jobs/{job_id}", methods=["GET"])
async def ui_api_job_detail(request) -> "Response":
    from starlette.responses import JSONResponse, Response
    if not _check_ui_token(request):
        return Response("Unauthorized", status_code=401)
    job_id = request.path_params.get("job_id", "")
    job = job_manager.get(job_id)
    if job is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    cnts = _job_sev_counts(job)
    findings_out = []
    for f in job.all_findings():
        fd = f.model_dump(mode="json")
        fd["severity"] = _sev_val(f.severity.value if hasattr(f.severity, "value") else f.severity)
        findings_out.append(fd)
    findings_out.sort(
        key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(f["severity"], 5)
    )
    job_out = {
        "job_id": job.job_id,
        "target": job.target,
        "status": job.status.value if hasattr(job.status, "value") else str(job.status),
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
        "critical": cnts.get("critical", 0),
        "high": cnts.get("high", 0),
        "medium": cnts.get("medium", 0),
        "low": cnts.get("low", 0),
        "total": sum(cnts.values()),
        "completed_scanners": job.completed_scanners,
        "total_scanners": job.total_scanners,
        "progress": job.progress,
        "scanners": _scanner_rows(job),
    }
    return JSONResponse({"job": job_out, "findings": findings_out})
