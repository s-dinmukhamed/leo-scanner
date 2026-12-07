"""Guard operator actions without caching responses or asserting coverage.

Callers must validate scope, request shape and roles before entering this guard.
Detector-internal controls deliberately do not use it.
"""

from __future__ import annotations

import hashlib
import json
import logging

from .execution import ExecutionLedger
from .memory import scope_key_from_tokens

logger = logging.getLogger(__name__)


def auth_context(role_manager, roles) -> dict:
    """Hash actual identity material; timestamps and model prose are not identity."""
    identities = {}
    for role in sorted(set(roles)):
        if not role or role == "anonymous":
            continue
        config = role_manager.role_config(role).model_dump(mode="json")
        session = role_manager.peek_session(role)
        material = {
            "config": config,
            "session": session.model_dump(
                mode="json", exclude={"issued_at", "expires_at"}
            ) if session else None,
        }
        identities[role] = hashlib.sha256(
            json.dumps(material, sort_keys=True, default=str).encode()
        ).hexdigest()
    # Registering another identity's observation markers can change the oracle.
    markers = hashlib.sha256(
        json.dumps(role_manager.canaries(), sort_keys=True).encode()
    ).hexdigest()
    return {"identities": identities, "observation_markers": markers}


class OperatorExecution:
    """A persistent reservation around one operator tool's network operation.

    Missing/broken memory returns a visible error before sending; it must not
    silently turn a protected operation back into an unbounded repeat loop.
    Exiting without complete(), including cancellation, records uncertain work.
    """

    def __init__(self, job_manager, settings, role_manager, *, job_id, tool,
                 endpoint, method, roles, request, retest_reason="", context=None):
        self.ledger = None
        self.execution_id = None
        self.finished = False
        self.response = None
        try:
            job = job_manager.get(job_id)
            if job is None:
                self.response = {"ok": False, "reason": "not_found",
                                 "error": f"Unknown job_id '{job_id}'."}
                return
            memory = job_manager.engagement_memory
            if memory is None:
                raise RuntimeError("engagement memory unavailable")
            if memory.engagement_for_job(job_id) is None:
                memory.link_job(job.target, job_id,
                                scope_key=scope_key_from_tokens(settings.scope_token_set))
            self.ledger = ExecutionLedger(memory)
            decision = self.ledger.claim(
                job_id=job_id, tool=tool, endpoint=endpoint, method=method,
                roles=roles, request=request,
                context={**(context or {}), **auth_context(role_manager, roles)},
                retest_reason=retest_reason,
            )
            if not decision["allowed"]:
                self.response = {
                    "ok": True, "skipped": decision["reason"],
                    "execution_memory": decision,
                    "coverage": "UNCHANGED — incomplete checks remain UNTESTED",
                    "next": (
                        "This operation already ran or is in progress. Read its prior evidence "
                        "and choose untested work. For a necessary control, read-back or changed "
                        "server state, supply retest_reason describing the concrete reason. "
                        "Elapsed time or rewording the hypothesis is not a reason."
                    ),
                }
            else:
                self.execution_id = decision["execution_id"]
        except Exception:
            logger.exception("Operator execution memory unavailable")
            self.response = {
                "ok": False, "reason": "execution_memory_unavailable",
                "error": "Cannot reserve this operation in persistent memory; no request sent.",
            }

    def __enter__(self):
        return self

    def complete(self, summary, *, failed=False):
        if self.execution_id and not self.finished:
            try:
                self.ledger.complete(self.execution_id, summary, failed=failed)
                self.finished = True
            except Exception:
                # Leave the reservation uncertain, so a later call cannot resend blindly.
                logger.exception("Could not finish operator execution %s", self.execution_id)

    def __exit__(self, exc_type, exc, tb):
        if self.execution_id and not self.finished:
            self.complete({"error_type": exc_type.__name__ if exc_type else "IncompleteOperation"},
                          failed=True)
        return False
