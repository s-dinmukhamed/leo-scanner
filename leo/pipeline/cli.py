"""Non-interactive CLI for CI/CD: ``leo-pipeline``.

Runs the pipeline against an allowlisted target and exits with a meaningful code:
  0 — gate passed
  1 — gate failed (new findings at/above the threshold)
  2 — error (scope rejected, bad arguments, etc.)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from .gate import EXIT_ERROR
from .models import PipelineResult
from .sarif import to_sarif


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="leo-pipeline",
        description="Run Leo in CI/CD: scan, diff a baseline, gate the release.",
    )
    p.add_argument("--project", default=None, help="Run a named project from projects.yaml.")
    p.add_argument("--projects-file", default="projects.yaml", help="Path to the projects registry.")
    p.add_argument("--target", default=None, help="URL/host to scan (or use --project).")
    p.add_argument(
        "--scope-token", default=os.environ.get("VULNSCAN_SCOPE_TOKEN", ""),
        help="Authorization token (or set VULNSCAN_SCOPE_TOKEN).",
    )
    p.add_argument("--scanners", default="", help="Comma-separated scanners (default: installed + discovery).")
    p.add_argument("--baseline-key", default=None, help="Baseline key (default: the target).")
    p.add_argument("--update-baseline", action="store_true", help="Save this run as the new baseline.")
    p.add_argument("--gate-severity", default=None, help="Min NEW-finding severity that fails the gate (default: high).")
    p.add_argument(
        "--active", action="store_true",
        help="Active profile: run nuclei -dast (SQLi/LFI/XXE/XSS/SSRF fuzzing). "
             "Sends payloads — staging / authorized targets only.",
    )
    p.add_argument(
        "--commit", default=os.environ.get("GITHUB_SHA") or os.environ.get("CI_COMMIT_SHA"),
        help="Commit ref recorded with the baseline (default: CI env).",
    )
    p.add_argument("--output", choices=["json", "sarif"], default="json", help="Machine-readable output format.")
    p.add_argument("--output-file", default=None, help="Write output here instead of stdout.")
    return p


def _render(result: PipelineResult, fmt: str) -> str:
    if fmt == "sarif":
        return json.dumps(to_sarif(result.target, result.findings), indent=2)
    return result.model_dump_json(indent=2)


def _apply_project(args: argparse.Namespace) -> int:
    """Resolve ``--project`` into target/scanners/gate + env (before server import)."""
    from ..projects import ProjectRegistry, project_environment

    try:
        project = ProjectRegistry.from_yaml(Path(args.projects_file)).get(args.project)
    except KeyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    # Scope the (not-yet-imported) server to this project.
    os.environ.update(project_environment(project))
    args.target = args.target or project.target
    args.scanners = args.scanners or ",".join(project.effective_scanners())
    args.gate_severity = args.gate_severity or project.gate_severity
    args.baseline_key = args.baseline_key or project.effective_baseline_key()
    args.scope_token = args.scope_token or project.scope_token or os.environ.get("VULNSCAN_SCOPE_TOKEN", "")
    return 0


async def _run(args: argparse.Namespace) -> int:
    if args.project:
        code = _apply_project(args)
        if code != 0:
            return code
    if not args.target:
        print("error: provide --target or --project", file=sys.stderr)
        return EXIT_ERROR

    # Import here so `--help` works without constructing the whole server.
    from .. import server

    if not args.scope_token:
        print("error: no scope token (pass --scope-token, set VULNSCAN_SCOPE_TOKEN, or use --project)", file=sys.stderr)
        return EXIT_ERROR

    scanners = [s.strip() for s in args.scanners.split(",") if s.strip()] or None
    result = await server.pipeline_runner.run(
        target=args.target,
        scope_token=args.scope_token,
        scanners=scanners,
        baseline_key=args.baseline_key,
        update_baseline=args.update_baseline,
        gate_severity=args.gate_severity,
        commit=args.commit,
        active=args.active,
    )

    output = _render(result, args.output)
    if args.output_file:
        Path(args.output_file).write_text(output)
    else:
        print(output)

    # Human-readable status line on stderr (stdout stays machine-readable).
    gate_reason = result.gate.reason if result.gate else (result.error or "")
    print(f"[vulnscan-pipeline] {result.status} (exit {result.exit_code}): {gate_reason}", file=sys.stderr)
    return result.exit_code


def main() -> None:
    args = build_parser().parse_args()
    try:
        sys.exit(asyncio.run(_run(args)))
    except KeyboardInterrupt:  # pragma: no cover
        sys.exit(EXIT_ERROR)


if __name__ == "__main__":  # pragma: no cover
    main()
