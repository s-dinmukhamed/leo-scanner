"""On-disk persistence for scan jobs.

The MCP server holds jobs in memory, so a restart (it is known to be flaky and to
restart mid-scan) would lose every job and any long scan's results. Persisting
each job — plus its discovered surface — under ``work_dir/<job_id>/`` lets the
server reload a job by id after a restart, and lets the server and CLI share
state: a job started via MCP is queryable from the CLI and vice-versa.

All functions are best-effort and never raise on I/O/parse errors — persistence
must never take down a scan.
"""

from __future__ import annotations
import logging

from pathlib import Path
import hashlib
import json
import os
import uuid
import fcntl
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .discovery.models import EndpointMap
    from .jsrecon.models import JsReconResult
    from .models import ProbeRecord, ScanJob

JOB_FILE = "job.json"
ENDPOINT_MAP_FILE = "endpoint_map.json"
JS_RECON_FILE = "js_recon.json"
PROBE_LOG_FILE = "probe_log.jsonl"
TARGET_MODEL_FILE = "target_model.json"


def job_dir(work_dir: Path, job_id: str) -> Path:
    return work_dir / job_id


def write_model_json(path: Path, model) -> None:
    """Write a model in the legacy indented JSON format used by the CLI."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(model.model_dump_json(indent=2))


def load_model_json(path: Path, model_type):
    """Load one model JSON file, returning ``None`` only when it is absent.

    Parse and validation errors deliberately propagate. Best-effort callers should
    catch them at their boundary; the CLI historically exposes those failures.
    """
    if not path.exists():
        return None
    return model_type.model_validate_json(path.read_text())


def save_job(work_dir: Path, job: "ScanJob") -> None:
    try:
        checkpoint_job(work_dir, job)
    except Exception:  # persistence must never fail a scan
        pass


def checkpoint_job(work_dir: Path, job: "ScanJob") -> None:
    """Durably checkpoint a resumable state transition; propagate write errors."""
    directory = job_dir(work_dir, job.job_id)
    directory.mkdir(parents=True, exist_ok=True)
    # Separate managers (CLI and MCP) can hold different in-memory snapshots.
    # Serialize the read/merge/write so a stale stage update cannot erase a
    # completed continuation or its evidence refs.
    with (directory / ".job.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            incoming = job.model_dump(mode="json")
            previous = read_json(directory / JOB_FILE, {}) or {}
            if previous:
                old_tasks = {row["task_id"]: row for row in previous.get("continuation_tasks", [])}
                new_tasks = {row["task_id"]: row for row in incoming.get("continuation_tasks", [])}
                for task_id, old in old_tasks.items():
                    new = new_tasks.get(task_id)
                    if new is None or (old.get("state") == "completed" and new.get("state") != "completed") \
                            or (old.get("updated_at", "") > new.get("updated_at", "")
                                and new.get("state") != "completed"):
                        new_tasks[task_id] = old
                incoming["continuation_tasks"] = list(new_tasks.values())
                incoming["continuation_result_refs"] = sorted(set(
                    previous.get("continuation_result_refs", [])
                ) | set(incoming.get("continuation_result_refs", [])))
                incoming["stages"] = {**previous.get("stages", {}),
                                      **incoming.get("stages", {})}
                if previous.get("status") in {"done", "failed"} \
                        and incoming.get("status") not in {"done", "failed"}:
                    incoming["status"] = previous["status"]
                    incoming["finished_at"] = previous.get("finished_at")
            atomic_json(directory / JOB_FILE, incoming)
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def save_recon_artifact(work_dir: Path, job_id: str, artifact_ref: str, body: bytes) -> None:
    """Persist a response body inside its canonical job artifact directory."""
    name = hashlib.sha256(artifact_ref.encode("utf-8", "replace")).hexdigest() + ".bin"
    directory = job_dir(work_dir, job_id) / "recon_artifacts"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        temporary.write_bytes(body)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def load_recon_artifact(work_dir: Path, job_id: str, artifact_ref: str) -> bytes | None:
    """Read one response body previously saved under the same canonical job."""
    name = hashlib.sha256(artifact_ref.encode("utf-8", "replace")).hexdigest() + ".bin"
    try:
        return (job_dir(work_dir, job_id) / "recon_artifacts" / name).read_bytes()
    except OSError:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return None


def atomic_json(path: Path, value) -> None:
    """Publish a complete checkpoint; callers decide whether an I/O error is fatal."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, default=str)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def findings_revision(job, access_control=None) -> str:
    value = {"findings": [f.model_dump(mode="json") for f in job.all_findings()],
             "access_control": access_control.model_dump(mode="json") if access_control else None}
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def load_job(work_dir: Path, job_id: str) -> "ScanJob | None":
    from .models import ScanJob

    p = job_dir(work_dir, job_id) / JOB_FILE
    try:
        return load_model_json(p, ScanJob)
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return None


def save_endpoint_map(work_dir: Path, job_id: str, em: "EndpointMap | None") -> None:
    if em is None:
        return
    try:
        write_model_json(job_dir(work_dir, job_id) / ENDPOINT_MAP_FILE, em)
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)


def load_endpoint_map(work_dir: Path, job_id: str) -> "EndpointMap | None":
    from .discovery.models import EndpointMap

    p = job_dir(work_dir, job_id) / ENDPOINT_MAP_FILE
    try:
        return load_model_json(p, EndpointMap)
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return None


def save_js_recon(work_dir: Path, job_id: str, rec: "JsReconResult | None") -> None:
    if rec is None:
        return
    try:
        write_model_json(job_dir(work_dir, job_id) / JS_RECON_FILE, rec)
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)


def load_js_recon(work_dir: Path, job_id: str) -> "JsReconResult | None":
    from .jsrecon.models import JsReconResult

    p = job_dir(work_dir, job_id) / JS_RECON_FILE
    try:
        return load_model_json(p, JsReconResult)
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return None


def append_probe_record(work_dir: Path, job_id: str, record: "ProbeRecord") -> None:
    """Append one ProbeRecord to the per-job coverage log (never raises)."""
    try:
        d = job_dir(work_dir, job_id)
        d.mkdir(parents=True, exist_ok=True)
        with (d / PROBE_LOG_FILE).open("a", encoding="utf-8") as fh:
            fh.write(record.model_dump_json() + "\n")
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)


def load_probe_log(work_dir: Path, job_id: str) -> list["ProbeRecord"]:
    """Return all ProbeRecords for a job, oldest first."""
    from .models import ProbeRecord

    p = job_dir(work_dir, job_id) / PROBE_LOG_FILE
    if not p.exists():
        return []
    records: list[ProbeRecord] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(ProbeRecord.model_validate_json(line))
        except Exception:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            continue
    return records


def probe_log_summary(work_dir: Path, job_id: str) -> dict:
    """Aggregate probe_log into {vuln_class: {endpoints, crit, high, clean, blocked, partial}}."""
    from collections import defaultdict

    summary: dict[str, dict] = defaultdict(lambda: {
        "endpoints": 0, "crit": 0, "high": 0, "clean": 0, "blocked": 0, "partial": 0,
    })
    for rec in load_probe_log(work_dir, job_id):
        s = summary[rec.vuln_class]
        s["endpoints"] += 1
        s[rec.result.value] += 1
    return dict(summary)


# Expected high-value coverage stages whose failure-to-run is a real gap the operator
# should re-probe (a subset of orchestrator's authz_classes_run list — the authed/authz
# classes where crits actually live). Kept here, next to probe_log_summary, so the
# trichotomy classifier and its unit test share one source of truth.
_COVERAGE_STAGES: tuple[str, ...] = (
    "access_control", "bola", "bfla", "idor_sweep", "canary_create_bola", "massassign",
    "jwt_audit", "oauth_audit", "graphql_bola", "authz_bypass", "unauth_write",
    "webhook_audit", "ssrf_metadata", "stored_xss_crossrole", "credential_scan",
    "secret_chain", "cross_host_idor", "query_id_sweep",
)
# Verdicts that make EVERY class's negative untrustworthy (probes ran but couldn't reach).
_BLIND_VERDICTS = frozenset({"WAF_BANNED", "PROBE_BLIND", "OAST_BLIND", "DETECTOR_CRASH"})


def classify_coverage(
    probe_summary: dict,
    stages: dict,
    verdict: str,
    authz_classes_run: list[str] | None,
) -> dict:
    """Silent-trichotomy classifier — split "silent" into ran-clean / ran-blind / never-ran.

    A WAF-blocked class that ran looks identical to a class that ran and is genuinely clean;
    treating the former as a clean negative is a top silent crit-loss. This turns the raw
    probe log + stage table into an operator-facing coverage map. PURE (no I/O) so it is unit
    tested directly. Inputs come straight from the deep summary: ``probe_summary`` =
    :func:`probe_log_summary`; ``stages`` / ``verdict`` / ``authz_classes_run`` = the deep
    ``coverage`` siblings.

    Per-probe-class label (from the real reach data in the probe log):
      * FIRED_HIT   — found a crit/high (definitely reached; not a coverage concern)
      * FIRED_CLEAN — reached, nothing found: a TRUSTWORTHY negative
      * FIRED_BLIND — some/all probes blocked or partial, OR a global-blind verdict: RE-PROBE,
                      this zero is not clean
    Stage-granularity (namespace note: probe-log ``vuln_class`` names like ``bola_read`` differ
    from stage names like ``bola`` — the two views are reported separately, honestly, rather
    than force-merged):
      * did_not_run — expected coverage stage that did not run ok (skipped/absent): re-probe
      * crashed     — expected coverage stage that ran but errored (blind, not clean)
    """
    probe_summary = probe_summary or {}
    stages = stages or {}
    authz_run = set(authz_classes_run or [])
    global_blind = verdict in _BLIND_VERDICTS

    by_class: dict[str, str] = {}
    blind_classes: list[str] = []
    for cls, s in probe_summary.items():
        if s.get("crit", 0) or s.get("high", 0):
            label = "FIRED_HIT"
        elif global_blind or s.get("blocked", 0) or s.get("partial", 0):
            label = "FIRED_BLIND"
        elif s.get("clean", 0):
            label = "FIRED_CLEAN"
        else:  # endpoints recorded but no clean/hit result → could not conclude
            label = "FIRED_BLIND"
        by_class[cls] = label
        if label == "FIRED_BLIND":
            blind_classes.append(cls)

    crashed = sorted(
        st for st in _COVERAGE_STAGES
        if isinstance(stages.get(st), dict) and stages[st].get("ok") is False
    )
    did_not_run = sorted(
        st for st in _COVERAGE_STAGES
        if st not in authz_run and st not in crashed
    )

    trustworthy = sum(1 for lbl in by_class.values() if lbl in ("FIRED_HIT", "FIRED_CLEAN"))
    return {
        "verdict": verdict,
        "by_class": by_class,
        "blind_classes": sorted(blind_classes),
        "crashed_stages": crashed,
        "did_not_run": did_not_run,
        "summary": {
            "classes_probed": len(by_class),
            "trustworthy_negatives": trustworthy,
            "blind": len(blind_classes),
            "did_not_run": len(did_not_run),
            "crashed": len(crashed),
        },
        "note": (
            "Trust only FIRED_CLEAN/FIRED_HIT. FIRED_BLIND + crashed_stages + did_not_run are "
            "UNTESTED, not clean — re-probe each before concluding the class is safe."
            if (blind_classes or crashed or did_not_run)
            else "All expected coverage stages ran and reached; negatives are trustworthy."
        ),
    }


def save_target_model(work_dir: Path, job_id: str, model: dict) -> None:
    """Persist the operator's target model so it survives a server restart (never raises)."""
    import json
    try:
        d = job_dir(work_dir, job_id)
        d.mkdir(parents=True, exist_ok=True)
        (d / TARGET_MODEL_FILE).write_text(
            json.dumps(model, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)


def load_target_model(work_dir: Path, job_id: str) -> "dict | None":
    """Load the operator's target model from disk; returns None if not found (never raises)."""
    import json
    p = job_dir(work_dir, job_id) / TARGET_MODEL_FILE
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return None


def list_jobs(work_dir: Path) -> list["ScanJob"]:
    """All persisted jobs, newest first."""
    from .models import ScanJob

    jobs: list[ScanJob] = []
    if not work_dir.exists():
        return jobs
    for p in work_dir.glob(f"*/{JOB_FILE}"):
        try:
            job = load_model_json(p, ScanJob)
            if job is not None:
                jobs.append(job)
        except Exception:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            continue
    return sorted(jobs, key=lambda j: j.created_at, reverse=True)


def latest_job_id(work_dir: Path) -> "str | None":
    jobs = list_jobs(work_dir)
    return jobs[0].job_id if jobs else None
