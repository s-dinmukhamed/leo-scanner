"""Checkpointed continuation work stored inside the existing ScanJob file."""

from __future__ import annotations

import asyncio
import inspect
import fcntl
import time
from datetime import datetime, timezone
from typing import Callable, Iterable

from . import job_store
from .models import ContinuationState, ContinuationTask, ScanJob


def _now() -> datetime:
    return datetime.now(timezone.utc)


class RetryableContinuationError(Exception):
    """A failure the handler knows is safe to retry (for example a read timeout)."""


class BlockedContinuationError(Exception):
    """Work cannot run until an explicit condition (such as scope) is resolved."""


class ContinuationQueue:
    """Deterministic, durable queue over a job's existing ``job.json`` checkpoint.

    Generic external-handler exceptions are uncertain (a request may have reached
    its destination). Local artifact analysis can retry once per drain, within the
    task's durable attempt limit, without being mistaken for an uncertain write.
    """

    def __init__(self, job: ScanJob, work_dir):
        self.job = job
        self.work_dir = work_dir

    def _checkpoint(self) -> None:
        job_store.checkpoint_job(self.work_dir, self.job)

    def _find(self, task_id: str) -> ContinuationTask:
        for task in self.job.continuation_tasks:
            if task.task_id == task_id:
                return task
        raise KeyError(f"unknown continuation task: {task_id}")

    def enqueue(
        self, *, action: str, object_ref: str, input_version: str,
        principal_ref: str | None = None, auth_context: dict[str, str] | None = None,
        max_attempts: int = 3, collector: str = "recon", host_key: str = "",
        request_mode: str = "fetch", artifact_ref: str | None = None,
        parent_ref: str | None = None, artifact_kind: str | None = None,
        source_map_bundle_ref: str | None = None, source_map_depth: int = 0,
        source_map_section_path: str = "", source_map_ancestry: list[str] | None = None,
    ) -> tuple[ContinuationTask, bool]:
        task = ContinuationTask(
            action=action, object_ref=object_ref, input_version=input_version,
            principal_ref=principal_ref, auth_context=auth_context or {},
            max_attempts=max_attempts, collector=collector, host_key=host_key,
            request_mode=request_mode, artifact_ref=artifact_ref,
            parent_ref=parent_ref, artifact_kind=artifact_kind,
            source_map_bundle_ref=source_map_bundle_ref,
            source_map_depth=source_map_depth,
            source_map_section_path=source_map_section_path,
            source_map_ancestry=source_map_ancestry or [],
        )
        existing = next((row for row in self.job.continuation_tasks
                         if row.task_id == task.task_id), None)
        if existing is not None:
            return existing, False
        self.job.continuation_tasks.append(task)
        self._checkpoint()
        return task, True

    def recover_interrupted(self) -> int:
        """Recover local analysis; keep interrupted external work uncertain."""
        recovered = 0
        for task in self.job.continuation_tasks:
            if task.state is ContinuationState.RUNNING:
                if task.request_mode == "analysis_only":
                    self.fail(task.task_id, "interrupted_local_analysis",
                              retryable=True, uncertain_outcome=False)
                else:
                    task.state = ContinuationState.DEFERRED
                    task.stop_reason = "interrupted_with_uncertain_outcome"
                    task.uncertain_outcome = True
                    task.updated_at = _now()
                recovered += 1
        if recovered:
            self._checkpoint()
        return recovered

    def claim(self, task_id: str) -> ContinuationTask:
        task = self._find(task_id)
        if task.state is not ContinuationState.PENDING:
            raise ValueError(f"task is not pending: {task.state.value}")
        if task.attempts >= task.max_attempts:
            task.state = ContinuationState.FAILED
            task.stop_reason = "retry_exhausted"
            task.updated_at = _now()
            self._checkpoint()
            raise RuntimeError("continuation retry limit exhausted")
        task.state = ContinuationState.RUNNING
        task.attempts += 1
        task.stop_reason = None
        task.uncertain_outcome = False
        task.updated_at = _now()
        self._checkpoint()
        return task

    def complete(self, task_id: str, result_refs: Iterable[str] = ()) -> bool:
        task = self._find(task_id)
        if task.state is ContinuationState.COMPLETED:
            return False
        if task.state is not ContinuationState.RUNNING:
            raise ValueError(f"cannot complete task in {task.state.value} state")
        refs = sorted({str(ref) for ref in result_refs if str(ref)})
        task.result_refs = sorted(set(task.result_refs) | set(refs))
        self.job.continuation_result_refs = sorted(
            set(self.job.continuation_result_refs) | set(refs)
        )
        task.state = ContinuationState.COMPLETED
        task.stop_reason = None
        task.uncertain_outcome = False
        task.updated_at = _now()
        self._checkpoint()
        return True

    def fail(
        self, task_id: str, reason: str, *, retryable: bool = False,
        uncertain_outcome: bool = True,
    ) -> ContinuationState:
        task = self._find(task_id)
        if task.state is not ContinuationState.RUNNING:
            raise ValueError(f"cannot fail task in {task.state.value} state")
        task.stop_reason = (reason or "unspecified_failure")[:500]
        task.uncertain_outcome = uncertain_outcome
        if uncertain_outcome:
            task.state = ContinuationState.DEFERRED
        elif retryable and task.attempts < task.max_attempts:
            task.state = ContinuationState.PENDING
        else:
            task.state = ContinuationState.FAILED
            if retryable:
                task.stop_reason = "retry_exhausted: " + task.stop_reason
        task.updated_at = _now()
        self._checkpoint()
        return task.state

    def defer(self, task_id: str, reason: str, *, uncertain_outcome: bool = False) -> None:
        task = self._find(task_id)
        if task.state not in {ContinuationState.PENDING, ContinuationState.RUNNING}:
            return
        task.state = ContinuationState.DEFERRED
        task.stop_reason = (reason or "deferred")[:500]
        task.uncertain_outcome = uncertain_outcome
        task.updated_at = _now()
        self._checkpoint()

    def block(self, task_id: str, reason: str) -> None:
        task = self._find(task_id)
        if task.state is ContinuationState.COMPLETED:
            return
        task.state = ContinuationState.BLOCKED
        task.stop_reason = (reason or "blocked")[:500]
        task.uncertain_outcome = False
        task.updated_at = _now()
        self._checkpoint()

    def defer_pending(self, reason: str) -> int:
        count = 0
        for task in self.job.continuation_tasks:
            if task.state is ContinuationState.PENDING:
                task.state = ContinuationState.DEFERRED
                task.stop_reason = (reason or "deferred")[:500]
                task.updated_at = _now()
                count += 1
        if count:
            self._checkpoint()
        return count

    def retry(self, task_id: str, *, reason: str, safe_to_retry: bool = False) -> bool:
        """Explicitly reopen deferred/failed work, requiring uncertainty resolution."""
        task = self._find(task_id)
        if task.state not in {ContinuationState.DEFERRED, ContinuationState.FAILED,
                              ContinuationState.BLOCKED}:
            return False
        if task.attempts >= task.max_attempts:
            task.state = ContinuationState.FAILED
            task.stop_reason = "retry_exhausted"
            task.updated_at = _now()
            self._checkpoint()
            return False
        if not reason.strip() or (task.uncertain_outcome and not safe_to_retry):
            return False
        if task.state is ContinuationState.BLOCKED and not safe_to_retry:
            # Reopening a scope/artifact blocker requires an explicit check that
            # its condition changed; retry never broadens the allowlist itself.
            return False
        task.state = ContinuationState.PENDING
        task.stop_reason = f"explicit_retry: {reason.strip()}"[:500]
        task.uncertain_outcome = False
        task.updated_at = _now()
        self._checkpoint()
        return True

    async def drain(self, handler: Callable[[ContinuationTask], object], *, budget: int) -> dict:
        """Run bounded work fairly across collectors and hosts, checkpointing each step."""
        result = await self.drain_fair(handler, budget=budget)
        # Preserve the original drain() reason string for existing CLI/MCP callers.
        changed = False
        for task in self.job.continuation_tasks:
            if task.stop_reason == "request_budget_exhausted":
                task.stop_reason = "budget_exhausted"
                changed = True
        if changed:
            self._checkpoint()
        return result

    async def drain_fair(
        self, handler: Callable[[ContinuationTask], object], *, budget: int,
        budget_per_host: int | None = None,
        budget_by_host: dict[str, int] | None = None,
        budget_by_collector: dict[str, int] | None = None,
        time_budget_s: float | None = None,
        is_allowed: Callable[[ContinuationTask], bool] | None = None,
        collectors: set[str] | None = None,
        task_filter: Callable[[ContinuationTask], bool] | None = None,
    ) -> dict:
        """Run one owner at a time, even when CLI and MCP share a work directory."""
        directory = job_store.job_dir(self.work_dir, self.job.job_id)
        directory.mkdir(parents=True, exist_ok=True)
        with (directory / ".continuation-run.lock").open("a+b") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return {
                    "processed": 0, "completed": 0, "deferred_by_budget": 0,
                    "states": {state.value: sum(t.state is state for t in self.job.continuation_tasks)
                               for state in ContinuationState},
                    "host_usage": {}, "collector_usage": {},
                    "status": "PARTIAL", "stop_reason": "active_runner",
                }
            try:
                # Another manager may have completed work since this instance
                # loaded the job.  Adopt only the durable continuation fields.
                stored = job_store.load_job(self.work_dir, self.job.job_id)
                if stored is not None:
                    local_by_id = {task.task_id: task for task in self.job.continuation_tasks}
                    ordered = []
                    for disk_task in stored.continuation_tasks:
                        local = local_by_id.pop(disk_task.task_id, None)
                        if local is None:
                            ordered.append(disk_task)
                        else:
                            if disk_task.updated_at > local.updated_at:
                                for field in type(local).model_fields:
                                    setattr(local, field, getattr(disk_task, field))
                            ordered.append(local)
                    self.job.continuation_tasks = ordered + list(local_by_id.values())
                    self.job.continuation_result_refs = sorted(set(
                        self.job.continuation_result_refs
                    ) | set(stored.continuation_result_refs))
                    self.job.continuation_fair_cursor = stored.continuation_fair_cursor
                self.recover_interrupted()
                return await self._drain_fair_owned(
                    handler, budget=budget, budget_per_host=budget_per_host,
                    budget_by_host=budget_by_host, budget_by_collector=budget_by_collector,
                    time_budget_s=time_budget_s, is_allowed=is_allowed,
                    collectors=collectors, task_filter=task_filter,
                )
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    async def _drain_fair_owned(
        self, handler: Callable[[ContinuationTask], object], *, budget: int,
        budget_per_host: int | None = None,
        budget_by_host: dict[str, int] | None = None,
        budget_by_collector: dict[str, int] | None = None,
        time_budget_s: float | None = None,
        is_allowed: Callable[[ContinuationTask], bool] | None = None,
        collectors: set[str] | None = None,
        task_filter: Callable[[ContinuationTask], bool] | None = None,
    ) -> dict:
        """Drain work fairly; budget leftovers remain checkpointed with stop reasons."""
        if budget < 0:
            raise ValueError("budget must be non-negative")
        # A fresh drain is a new budget window; only budget-deferred items resume
        # automatically. Uncertain network work still requires explicit review.
        for task in self.job.continuation_tasks:
            if (task.state is ContinuationState.DEFERRED and task.stop_reason in {
                "budget_exhausted", "request_budget_exhausted",
                "collector_budget_exhausted", "host_budget_exhausted",
                "time_budget_exhausted", "iteration_budget_exhausted",
            }):
                task.state = ContinuationState.PENDING
                task.stop_reason = None
                task.updated_at = _now()
        self._checkpoint()

        started = time.monotonic()
        processed = completed = 0
        host_counts: dict[str, int] = {}
        collector_counts: dict[str, int] = {}
        attempted_this_drain: set[str] = set()
        while True:
            pending = [t for t in self.job.continuation_tasks
                       if t.state is ContinuationState.PENDING
                       and t.task_id not in attempted_this_drain
                       and (collectors is None or t.collector in collectors)
                       and (task_filter is None or task_filter(t))]
            if not pending:
                break
            elapsed = time.monotonic() - started
            if ((time_budget_s is not None and elapsed >= time_budget_s)
                    or processed >= budget):
                reason = "time_budget_exhausted" if time_budget_s is not None and elapsed >= time_budget_s \
                    else "request_budget_exhausted"
                for task in pending:
                    task.state = ContinuationState.DEFERRED
                    task.stop_reason = reason
                    task.updated_at = _now()
                self._checkpoint()
                break

            eligible = []
            for task in pending:
                collector_cap = (budget_by_collector or {}).get(task.collector)
                if collector_cap is not None and collector_counts.get(task.collector, 0) >= collector_cap:
                    task.state = ContinuationState.DEFERRED
                    task.stop_reason = "collector_budget_exhausted"
                    task.updated_at = _now()
                else:
                    host_cap = (budget_by_host or {}).get(task.host_key, budget_per_host)
                    if host_cap is not None and task.host_key and host_counts.get(task.host_key, 0) >= host_cap:
                        task.state = ContinuationState.DEFERRED
                        task.stop_reason = "host_budget_exhausted"
                        task.updated_at = _now()
                    else:
                        eligible.append(task)
            if len(eligible) != len(pending):
                self._checkpoint()
            if not eligible:
                break

            groups = sorted({(task.collector, task.host_key or "") for task in eligible})
            cursor = self.job.continuation_fair_cursor % len(groups)
            group_order = groups[cursor:] + groups[:cursor]
            selected_group = group_order[0]
            task = next(t for t in eligible
                        if (t.collector, t.host_key or "") == selected_group)
            group_index = groups.index(selected_group)
            self.job.continuation_fair_cursor = (group_index + 1) % len(groups)
            if is_allowed is not None and task.request_mode == "fetch" and not is_allowed(task):
                self.block(task.task_id, "scope_not_allowed")
                continue
            claimed = self.claim(task.task_id)
            attempted_this_drain.add(claimed.task_id)
            processed += 1
            host_counts[claimed.host_key] = host_counts.get(claimed.host_key, 0) + 1
            collector_counts[claimed.collector] = collector_counts.get(claimed.collector, 0) + 1
            try:
                result = handler(claimed)
                if inspect.isawaitable(result):
                    result = await result
                refs = result if isinstance(result, (list, tuple, set)) else ()
                if self.complete(claimed.task_id, refs):
                    completed += 1
            except RetryableContinuationError as exc:
                self.fail(claimed.task_id, str(exc), retryable=True, uncertain_outcome=False)
            except BlockedContinuationError as exc:
                self.block(claimed.task_id, str(exc))
            except asyncio.CancelledError:
                if claimed.request_mode == "analysis_only":
                    self.fail(claimed.task_id, "cancelled_local_analysis",
                              retryable=True, uncertain_outcome=False)
                else:
                    # An external request may already have been sent.
                    self.defer(claimed.task_id, "cancelled_with_uncertain_outcome",
                               uncertain_outcome=True)
                raise
            except Exception as exc:
                local_analysis = claimed.request_mode == "analysis_only"
                self.fail(
                    claimed.task_id, f"{type(exc).__name__}: {exc}",
                    retryable=local_analysis, uncertain_outcome=not local_analysis,
                )

        deferred = sum(t.state is ContinuationState.DEFERRED
                       and t.stop_reason in {
                           "budget_exhausted", "request_budget_exhausted",
                           "collector_budget_exhausted", "host_budget_exhausted",
                           "time_budget_exhausted", "iteration_budget_exhausted",
                       } for t in self.job.continuation_tasks)
        counts = {state.value: 0 for state in ContinuationState}
        for task in self.job.continuation_tasks:
            counts[task.state.value] += 1
        return {
            "processed": processed, "completed": completed,
            "deferred_by_budget": deferred, "states": counts,
            "host_usage": host_counts, "collector_usage": collector_counts,
            "status": "PARTIAL" if deferred or counts["pending"] or counts["deferred"]
            or counts["running"] or counts["blocked"] or counts["failed"] else "COMPLETE",
            "stop_reason": next((t.stop_reason for t in self.job.continuation_tasks
                                  if t.stop_reason and t.state in {ContinuationState.DEFERRED,
                                                 ContinuationState.PENDING,
                                                 ContinuationState.RUNNING,
                                                 ContinuationState.BLOCKED,
                                                 ContinuationState.FAILED}), None),
        }
