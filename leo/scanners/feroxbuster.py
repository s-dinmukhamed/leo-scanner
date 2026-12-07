"""feroxbuster adapter — recursive content discovery.

feroxbuster catches nested paths that non-recursive fuzzers (ffuf default) miss
— e.g. ``/api/v1/admin/users/export``. Rust, fast, auto-tunes rate limit against
target latency, JSONL output.

Homepage: https://github.com/epi052/feroxbuster
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class FeroxbusterScanner(BaseScanner):
    """Recursive content-discovery fuzzer."""

    name = "feroxbuster"
    category = "discovery"
    binary = "feroxbuster"
    install_hint = (
        "Install with: cargo install feroxbuster "
        "(or `brew install feroxbuster` / `apt install feroxbuster`)."
    )
    default_timeout = 900
    # Fleet-safe: JSON output, auto-tune, per-thread rate cap. Non-invasive on
    # sane targets; the deep pass gates loud discovery behind bypass_403 timing.
    blanket_runnable = True

    _DEFAULT_WORDLIST = "/usr/share/seclists/Discovery/Web-Content/common.txt"

    def blanket_options(self) -> dict:
        """Static blanket defaults — depth 4 with rate limit 100 auto-tune ceiling.

        The orchestrator merges these into ``scanner_options`` so the adapter does
        not error on a missing wordlist path when picked up by the automatic set.
        """
        return {"depth": 4, "rate_limit": 100, "wordlist": self._DEFAULT_WORDLIST}

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Directory brute-force.

        Options:
          * ``wordlist``: absolute path to wordlist (default SecLists common.txt)
          * ``extensions``: comma-separated extension list, e.g. ``"php,bak,json"``
          * ``depth``: recursion depth (default 4)
          * ``rate_limit``: requests/second cap (default 100)
          * ``threads``: concurrent workers (default 50)
        """
        wordlist = options.get("wordlist") or self._DEFAULT_WORDLIST
        cmd = [
            self.binary,
            "-u", target,
            "-w", wordlist,
            "-o", str(output_path),
            "--json",
            "--auto-tune",
            "-t", str(options.get("threads", 50)),
            "-d", str(options.get("depth", 4)),
            "--rate-limit", str(options.get("rate_limit", 100)),
        ]
        if options.get("extensions"):
            cmd += ["-x", str(options["extensions"])]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse feroxbuster JSONL. Emits one Finding per discovered URL.

        Only records with ``type=="response"`` are meaningful hits. Status
        classification: 2xx → HIGH (real page), 3xx → MEDIUM (redirect / soft
        gate), 401/403 → INFO (auth-gated existence — useful for bypass_403).
        """
        findings: list[Finding] = []
        seen: set[str] = set()
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
                continue
            if not isinstance(obj, dict) or obj.get("type") != "response":
                continue
            url = obj.get("url") or ""
            if not url or url in seen:
                continue
            seen.add(url)
            status = int(obj.get("status") or 0)
            length = int(obj.get("content_length") or 0)
            sev = self._severity_for(status)
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, endpoint=url,
                name=f"Discovered path: {url} [{status}]",
                description=(
                    f"feroxbuster reached '{url}' with status {status} "
                    f"({length} bytes) — a live path on the target."
                ),
                severity=sev,
                tags=["discovery", "recursive"],
                remediation=(
                    "Confirm each hit belongs to the intended surface; auth-gated "
                    "paths (401/403) are candidates for a bypass_403 sweep."
                ),
                raw={
                    "template-id": "feroxbuster-path",
                    "url": url, "status": status, "content_length": length,
                    "line_count": obj.get("line_count"),
                    "word_count": obj.get("word_count"),
                },
                oracle_type=OracleType.CONTRACT,
            ))
        return findings

    @staticmethod
    def _severity_for(status: int) -> Severity:
        if 200 <= status < 300:
            return Severity.HIGH
        if 300 <= status < 400:
            return Severity.MEDIUM
        if status in (401, 403):
            return Severity.INFO
        return Severity.LOW
