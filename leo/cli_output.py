"""Stable stdout and stderr helpers used by Leo CLI commands."""

import json
import sys


def out(data: dict) -> None:
    """Print JSON to stdout."""
    print(json.dumps(data, indent=2, default=str))


def progress(msg: str) -> None:
    print(f"  {msg}", file=sys.stderr, flush=True)


def err_out(msg: str, **extra) -> dict:
    return {"ok": False, "error": msg, **extra}
