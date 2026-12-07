"""CI/CD pipeline mode.

A non-interactive way to run the orchestrator in a build pipeline:

* run the chosen scans against an allowlisted target,
* diff the result against a saved **baseline** (what's NEW on this deploy),
* apply a configurable **release gate** (fail on new high/critical findings),
* emit machine-readable output (JSON / SARIF) and a meaningful **exit code**.

Exposed as the ``run_pipeline_scan`` / ``diff_against_baseline`` MCP tools and the
``vulnscan-pipeline`` CLI.
"""

from .baseline import BaselineStore
from .diff import compute_diff
from .gate import apply_gate
from .models import (
    Baseline,
    DiffResult,
    GateResult,
    PipelineConfig,
    PipelineResult,
)
from .runner import PipelineRunner
from .sarif import to_sarif

__all__ = [
    "BaselineStore",
    "PipelineRunner",
    "compute_diff",
    "apply_gate",
    "to_sarif",
    "Baseline",
    "DiffResult",
    "GateResult",
    "PipelineConfig",
    "PipelineResult",
]
