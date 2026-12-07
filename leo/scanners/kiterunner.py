"""kiterunner adapter -- API route discovery with method + content-type awareness.

Unlike generic directory brute-forcers, kiterunner replays actual API call
patterns (correct HTTP method, headers and content-type per route) which yields
far better coverage on REST / GraphQL / gRPC-web surfaces.

Homepage: https://github.com/assetnote/kiterunner
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


_DEFAULT_WORDLIST = "/usr/share/kiterunner/routes-large.kite"


class KiterunnerScanner(BaseScanner):
    """API route discovery via Assetnote kiterunner (``kr``)."""

    name = "kiterunner"
    category = "discovery"
    binary = "kr"
    install_hint = (
        "Install with: go install "
        "github.com/assetnote/kiterunner/cmd/kr@latest"
    )
    default_timeout = 600
    # Needs a specific API wordlist -- blanket set cannot derive one.
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """API route brute-force with method-aware replays.

        Options:
          * ``wordlist``: path to a ``.kite`` or text wordlist
                          (default ``/usr/share/kiterunner/routes-large.kite``)
          * ``concurrency``: concurrent workers (default 20)
          * ``fail_status_codes``: comma-separated codes to ignore (default ``"404,400"``)
        """
        wordlist = options.get("wordlist") or _DEFAULT_WORDLIST
        concurrency = options.get("concurrency", 20)
        fail_codes = options.get("fail_status_codes", "404,400")
        cmd = [
            self.binary, "scan",
            target,
            "-w", str(wordlist),
            "-o", "json",
            "--fail-status-codes", str(fail_codes),
            "-x", str(concurrency),
            "--output", str(output_path),
        ]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse kiterunner JSON output.

        Each line / array element describes a discovered route with method, path,
        status and response length.  Severity: 2xx = HIGH, 3xx = MEDIUM,
        401/403 = INFO (auth-gated existence, bypass_403 candidate).
        """
        findings: list[Finding] = []
        seen: set[str] = set()
        records = self._load_records(raw)
        for rec in records:
            if not isinstance(rec, dict):
                continue
            method = (rec.get("method") or "GET").upper()
            path = rec.get("path") or rec.get("url") or ""
            status = int(rec.get("status") or rec.get("status_code") or 0)
            length = int(rec.get("length") or rec.get("content_length") or 0)
            if not path:
                continue
            key = f"{method}:{path}"
            if key in seen:
                continue
            seen.add(key)
            sev = self._severity_for(status)
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, endpoint=path,
                name=f"API route: {method} {path} [{status}]",
                description=(
                    f"kiterunner discovered {method} {path} returning status "
                    f"{status} ({length} bytes)."
                ),
                severity=sev,
                tags=["discovery", "api-route", method.lower()],
                remediation=(
                    "Confirm each discovered route is intentionally exposed; "
                    "auth-gated routes (401/403) are candidates for bypass_403."
                ),
                raw={
                    "template-id": "kiterunner-route",
                    "method": method,
                    "path": path,
                    "status": status,
                    "content_length": length,
                },
                oracle_type=OracleType.CONTRACT,
            ))
        return findings

    @staticmethod
    def _load_records(raw: str) -> list[dict]:
        """Load records from JSON array or JSONL (one object per line)."""
        stripped = raw.strip()
        if not stripped:
            return []
        # Try full JSON array first.
        if stripped.startswith("["):
            try:
                data = json.loads(stripped)
                if isinstance(data, list):
                    return data
            except json.JSONDecodeError:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        # Fall back to JSONL.
        records: list[dict] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
                continue
        return records

    @staticmethod
    def _severity_for(status: int) -> Severity:
        if 200 <= status < 300:
            return Severity.HIGH
        if 300 <= status < 400:
            return Severity.MEDIUM
        if status in (401, 403):
            return Severity.INFO
        return Severity.LOW
