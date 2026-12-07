"""Cli Jobs command group for the Leo CLI."""

from .cli import (
    _build_ctx,
    _latest_job_id,
    _load_deep_summary,
    _load_job,
    _restore_job_into_manager,
    _save_deep_summary,
    _save_job,
    _save_session,
    _sessions_path,
    _err_out,
    _progress,
)
def cmd_import_session(args) -> dict:
    ctx = _build_ctx()
    role = args.role
    cookie = getattr(args, "cookie", "") or ""
    authorization = getattr(args, "authorization", "") or ""
    canary = getattr(args, "canary", "") or ""
    origin = getattr(args, "origin", "") or ""
    privilege = int(getattr(args, "privilege", 1) or 1)

    if not cookie.strip() and not authorization.strip():
        return _err_out("Provide --cookie and/or --authorization.", reason="empty_session")

    headers = {"Authorization": authorization.strip()} if authorization.strip() else {}
    try:
        ctx.role_manager.import_session(
            role,
            cookie=cookie.strip() or None,
            headers=headers,
            privilege=privilege,
            canary=canary.strip() or None,
            origin=origin.strip() or None,
        )
    except Exception as exc:
        return _err_out(f"Failed to import session: {exc}", reason="import_error")

    _save_session(ctx.work_dir, role, cookie.strip(), authorization.strip(),
                  canary.strip(), privilege, origin.strip())

    return {
        "ok": True,
        "role": role,
        "privilege": privilege,
        "canary_registered": bool(canary.strip()),
        "origin": origin.strip() or None,
        "sessions_file": str(_sessions_path(ctx.work_dir)),
        "note": (
            f"Session saved for '{role}'. "
            "Run `leo deep <job_id>` or `leo access-control <job_id>` "
            "to test behind login."
            + ("" if canary.strip() else
               " Tip: add --canary <email> for decisive IDOR confirmation.")
        ),
    }


async def cmd_deep(args) -> dict:
    from .deepscan import run_deep_scan
    from .models import JobStatus

    ctx = _build_ctx()
    job_id = args.job_id or _latest_job_id(ctx.work_dir)
    if not job_id:
        return _err_out("No job_id given and no previous scans found.", reason="no_job")

    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err_out(f"Job is {job.status.value}; surface not ready.", reason="not_ready")

    roles = getattr(args, "roles", None)
    if roles:
        roles = [r.strip() for r in roles.split(",") if r.strip()]
        unknown = [r for r in roles if not ctx.role_manager.has_role(r)]
        if unknown:
            return _err_out(
                f"Unknown role(s): {', '.join(unknown)}. "
                f"Configured: {', '.join(ctx.role_manager.list_roles()) or '(none)'}",
                reason="unknown_role",
            )

    active = not getattr(args, "no_active", False)
    _progress(f"Running deep scan on job {job_id} (active={active}) ...")

    summary = await run_deep_scan(
        job=job,
        job_manager=ctx.job_manager,
        role_manager=ctx.role_manager,
        access_control_agent=ctx.access_control_agent,
        bola_agent=ctx.bola_agent,
        settings=ctx.settings,
        roles=roles,
        active=active,
        auto_provision=getattr(args, "auto_provision", None),
        surface_scan=True,
    )
    _save_deep_summary(ctx.work_dir, job_id, summary)
    _save_job(ctx.work_dir, job)

    return {"ok": True, "job_id": job_id, **summary}


def cmd_status(args) -> dict:
    ctx = _build_ctx()
    job_id = getattr(args, "job_id", None) or _latest_job_id(ctx.work_dir)
    if not job_id:
        return _err_out("No job_id given and no previous scans found.", reason="no_job")

    job = _load_job(ctx.work_dir, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    deep_summary = _load_deep_summary(ctx.work_dir, job_id)
    return {
        "ok": True,
        "job_id": job.job_id,
        "status": job.status.value,
        "target": job.target,
        "progress": job.progress,
        "completed_scanners": job.completed_scanners,
        "total_scanners": job.total_scanners,
        "scanners": [
            {"scanner": r.scanner, "status": r.status.value, "findings": len(r.findings)}
            for r in job.results
        ],
        "deep_scan": deep_summary,
        "error": job.error,
    }


def cmd_results(args) -> dict:
    from .models import JobStatus

    ctx = _build_ctx()
    job_id = getattr(args, "job_id", None) or _latest_job_id(ctx.work_dir)
    if not job_id:
        return _err_out("No job_id given and no previous scans found.", reason="no_job")

    job = _load_job(ctx.work_dir, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err_out(f"Job is {job.status.value}; results not ready.", reason="not_ready")

    return {
        "ok": True,
        "job_id": job.job_id,
        "status": job.status.value,
        "results": [r.model_dump(mode="json") for r in job.results],
        "total_findings": len(job.all_findings()),
    }


def cmd_report(args) -> dict | None:
    from .findings_gather import gather_for_correlation
    from .models import JobStatus
    from .reporting import build_report

    ctx = _build_ctx()
    job_id = getattr(args, "job_id", None) or _latest_job_id(ctx.work_dir)
    if not job_id:
        return _err_out("No job_id given and no previous scans found.", reason="no_job")

    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    if job.status in (JobStatus.QUEUED, JobStatus.RUNNING):
        return _err_out(f"Job is {job.status.value}; cannot report yet.", reason="not_ready")

    fmt = getattr(args, "format", "markdown") or "markdown"
    findings, status_by_fp = gather_for_correlation(ctx.job_manager, job_id, job)
    result = ctx.correlation_engine.correlate(job_id, findings, status_by_fp)
    coverage = (_load_deep_summary(ctx.work_dir, job_id) or {}).get("coverage")

    try:
        report = build_report(job, result, fmt=fmt, coverage=coverage)
    except ValueError as exc:
        return _err_out(str(exc), reason="bad_format")

    if fmt in ("markdown", "html"):
        # The report itself is the stdout payload; returning None keeps main()
        # from also emitting a JSON status dict (which would corrupt the output).
        print(report)
        _progress(f"Report ready (job_id={job_id}, format={fmt}).")
        return None
    return {"ok": True, "job_id": job_id, "format": fmt, "report": report}
