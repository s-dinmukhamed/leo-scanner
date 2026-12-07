"""Stage return-type contract for the deep-scan pass.

Every ``_stage_*`` detector is a self-contained unit that PRODUCES results and lets the
orchestrator PERSIST them — a stage never writes to the job or the ``stages`` dict
itself. The orchestrator owns ``_run_stage`` / ``_persist`` / ``_merge_endpoints`` and
wraps each stage; the stage just returns findings + a meta dict.

Two shapes:

* ``StageResult`` — the common contract. ``(findings, meta)``. ``meta`` always carries
  ``"ok": bool`` and usually ``"findings": int`` plus stage-specific counters
  (``probed``, ``urls_tested``, ``verdict``, ``skipped`` …).
* ``StageResultWithEndpoints`` — the three surface-expanding stages
  (``_stage_js_config_hosts``, ``_stage_sourcemap_exposure``, ``_openapi_ingest``) that
  discover new routes. They return ``(findings, meta, endpoints)``; the orchestrator folds
  the third element back into the ``EndpointMap`` via ``_merge_endpoints`` before later
  stages run.

These are documentation/typing aids — the convention is enforced by review, not a
checker. Stage modules import them for their annotations; nothing here imports back into
the package, so there is no cycle.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:  # annotations only — avoids importing models/discovery at runtime
    from ..discovery.models import Endpoint
    from ..models import Finding

#: The uniform stage contract: proven findings + a machine-readable meta dict.
StageResult = tuple[list["Finding"], dict]

#: Surface-expanding stages additionally return newly-discovered endpoints for
#: the orchestrator to merge into the EndpointMap before downstream stages run.
StageResultWithEndpoints = tuple[list["Finding"], dict, list["Endpoint"]]

__all__ = ["StageResult", "StageResultWithEndpoints"]
