"""Deep-scan detector stages, grouped by vulnerability family.

Each ``_stage_*`` is a self-contained unit returning ``(findings, meta)`` (see
``deepscan.contract``); the orchestrator wraps it with ``_run_stage`` and owns all
persistence. Stage modules import downward only — ``..constants`` / ``..findings`` /
``..helpers`` / ``..contract`` and the ``leo`` packages — never the orchestrator or
the package facade, so there is no cycle. The orchestrator pulls each family via an
explicit ``from .stages.<family> import *``.
"""
