"""gowitness adapter -- mass web screenshotting.

Captures screenshots of a list of URLs for visual triage -- quickly reveals
admin panels, default installs, login pages and error pages across a large
subdomain / port sweep without manual browsing.

Homepage: https://github.com/sensepost/gowitness
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class GowitnessScanner(BaseScanner):
    """Mass web screenshot tool via gowitness."""

    name = "gowitness"
    category = "recon"
    binary = "gowitness"
    install_hint = (
        "Install with: go install github.com/sensepost/gowitness/v3@latest"
    )
    default_timeout = 900
    # Needs an input file of URLs -- blanket set cannot derive.
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Screenshot a list of URLs from a file.

        Options:
          * ``input_file`` (required): path to a file of URLs (one per line)
          * ``threads``: concurrent screenshot workers (default 10)
          * ``timeout_per``: per-URL timeout in seconds (default 10)
        """
        input_file = options.get("input_file")
        if not input_file:
            raise ValueError(
                "gowitness requires 'input_file' option "
                "(a file of URLs to screenshot)"
            )
        threads = options.get("threads", 10)
        timeout_per = options.get("timeout_per", 10)

        # gowitness v3: `gowitness scan file -f <file>`
        # JSONL output via --write-jsonl for easy parsing.
        cmd = [
            self.binary, "scan", "file",
            "-f", str(input_file),
            "--write-jsonl",
            "--jsonl-file", str(output_path),
            "--threads", str(threads),
            "--timeout", str(timeout_per),
        ]
        # Also store screenshots alongside the JSONL for operator review.
        screenshot_dir = output_path.parent / "screenshots"
        cmd += ["--screenshot-path", str(screenshot_dir)]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse gowitness JSONL output.

        Each record contains url, final_url, status_code, title, filename.
        Emits one INFO finding per screenshotted URL.
        """
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
                continue
            if not isinstance(rec, dict):
                continue
            url = rec.get("url") or rec.get("final_url") or ""
            if not url or url in seen:
                continue
            seen.add(url)
            status = int(rec.get("status_code") or rec.get("response_code") or 0)
            title = rec.get("title") or ""
            filename = rec.get("filename") or rec.get("screenshot") or ""
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, endpoint=url,
                name=f"Screenshot: {url} [{status}]" + (f" - {title}" if title else ""),
                description=(
                    f"gowitness captured a screenshot of {url} "
                    f"(status {status}"
                    + (f", title: '{title}'" if title else "")
                    + ")."
                ),
                severity=Severity.INFO,
                tags=["recon", "screenshot", "visual-triage"],
                remediation=(
                    "Review captured screenshots for exposed admin panels, "
                    "default installs, error pages and login forms."
                ),
                raw={
                    "template-id": "gowitness-screenshot",
                    "url": url,
                    "final_url": rec.get("final_url"),
                    "status_code": status,
                    "title": title,
                    "screenshot_file": filename,
                },
                oracle_type=OracleType.CONTRACT,
            ))
        return findings
