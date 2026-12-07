"""Cli Analysis command group for the Leo CLI."""

from pathlib import Path
from urllib.parse import urlparse
from .cli import (
    _build_ctx,
    _require_job_id,
    _restore_job_into_manager,
    _save_endpoint_map,
    _err_out,
)
def cmd_correlate(args) -> dict:
    from .findings_gather import gather_for_correlation

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    findings, status_by_fp = gather_for_correlation(ctx.job_manager, job_id, job)
    result = ctx.correlation_engine.correlate(job_id, findings, status_by_fp)
    return {
        "ok": True,
        "job_id": job_id,
        "chains": len(result.attack_chains) if hasattr(result, "attack_chains") else 0,
        "result": result.model_dump(mode="json") if hasattr(result, "model_dump") else {},
    }


async def cmd_ingest_schema(args) -> dict:
    from .schema_ingest import SchemaIngestError, ingest_text

    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    job = _restore_job_into_manager(ctx, job_id)
    if job is None:
        return _err_out(f"Job '{job_id}' not found.", reason="not_found")

    text = getattr(args, "text", "") or ""
    url = getattr(args, "url", "") or ""
    file_path = getattr(args, "file", None)

    if file_path:
        try:
            text = Path(file_path).read_text()
        except OSError as exc:
            return _err_out(f"Could not read schema file: {exc}", reason="bad_file")
    elif url:
        if urlparse(url).hostname != urlparse(job.target).hostname:
            return _err_out("Schema URL host must match the job target.", reason="out_of_scope")
        import httpx
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.get(url)
                resp.raise_for_status()
                text = resp.text
        except httpx.HTTPError as exc:
            return _err_out(f"Could not fetch schema from URL: {exc}", reason="fetch_failed")

    if not text.strip():
        return _err_out("Provide --text, --url, or --file.", reason="no_input")

    try:
        result = ingest_text(text.strip(), base_url=job.target)
    except SchemaIngestError as exc:
        return _err_out(str(exc), reason="ingest_error")

    em = ctx.job_manager.get_endpoint_map(job_id)
    if em is not None and hasattr(em, "merge"):
        em.merge(result)
    else:
        ctx.job_manager._endpoint_maps[job_id] = result

    _save_endpoint_map(ctx.work_dir, job_id, ctx.job_manager.get_endpoint_map(job_id))
    return {
        "ok": True,
        "job_id": job_id,
        "endpoints_added": len(result.endpoints) if hasattr(result, "endpoints") else 0,
    }


def cmd_endpoint_map(args) -> dict:
    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    _restore_job_into_manager(ctx, job_id)
    em = ctx.job_manager.get_endpoint_map(job_id)
    if em is None:
        return _err_out("No endpoint map for this job.", reason="no_map")
    return {"ok": True, **em.model_dump(mode="json")}


def cmd_js_recon(args) -> dict:
    ctx = _build_ctx()
    job_id = _require_job_id(args, ctx)
    if isinstance(job_id, dict):
        return job_id
    _restore_job_into_manager(ctx, job_id)
    rec = ctx.job_manager.get_js_recon(job_id)
    if rec is None:
        return _err_out("No JS recon result for this job.", reason="no_recon")
    return {"ok": True, **rec.model_dump(mode="json")}


async def cmd_codescan(args) -> dict:
    from .codescan import CodeScanRunner

    ctx = _build_ctx()
    target = Path(args.path).expanduser()
    if not target.exists() or not target.is_dir():
        return _err_out(f"Path '{args.path}' is not an existing directory.", reason="bad_path")

    config = ctx.settings.codescan_config()
    config.verified_secrets_only = getattr(args, "verified_only", False)
    report = await CodeScanRunner(config).run(str(target.resolve()))
    findings = report.findings if hasattr(report, "findings") else []
    return {
        "ok": True,
        "path": str(target),
        "findings": len(findings),
        "result": report.model_dump(mode="json") if hasattr(report, "model_dump") else {},
    }

