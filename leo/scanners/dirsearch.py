"""dirsearch adapter — extension-bruteforce content discovery.

dirsearch's default wordlist and extension bruteforce combine to catch tail-end
paths that ffuf/feroxbuster wordlists miss — ``.bak``, ``.old``, ``.sql``,
``.tar.gz``. Kept out of the blanket set to avoid overlap with ffuf/ferox: run
via ``content_discover(tool='dirsearch')`` on targeted follow-up.

Homepage: https://github.com/maurosoria/dirsearch
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class DirsearchScanner(BaseScanner):
    """Extension-focused directory bruteforcer."""

    name = "dirsearch"
    category = "discovery"
    binary = "dirsearch"
    install_hint = "Install with: pip install dirsearch"
    default_timeout = 600
    # NOT blanket-runnable — the extension bruteforce dupes ffuf/feroxbuster
    # coverage; run only when targeted (looking for .bak/.old/.sql leaks).
    blanket_runnable = False

    _DEFAULT_EXTS = "php,asp,aspx,jsp,bak,old,sql,tar.gz,zip,env,config,git"

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Directory + extension bruteforce.

        Options:
          * ``wordlist``: absolute path (default: dirsearch's own db/dicc.txt)
          * ``extensions``: comma-separated (default: config/backup/archive set)
          * ``threads``: default 50
          * ``status_filter``: comma-separated include filter, e.g. ``"200,301,401"``
        """
        cmd = [
            self.binary,
            "-u", target,
            "--format=json",
            "-o", str(output_path),
            "-q",
            "-e", str(options.get("extensions") or self._DEFAULT_EXTS),
            "-t", str(options.get("threads", 50)),
        ]
        if options.get("wordlist"):
            cmd += ["-w", str(options["wordlist"])]
        if options.get("status_filter"):
            cmd += ["-i", str(options["status_filter"])]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse dirsearch JSON output.

        dirsearch emits either:
          * ``{"results": [{"url","status","content-length",…}, …]}`` (json format)
          * a single top-level array (older versions)
        """
        try:
            data = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return []

        if isinstance(data, dict):
            results = data.get("results") or []
        elif isinstance(data, list):
            results = data
        else:
            return []

        findings: list[Finding] = []
        seen: set[str] = set()
        for item in results:
            if not isinstance(item, dict):
                continue
            url = item.get("url") or ""
            if not url or url in seen:
                continue
            seen.add(url)
            status = int(item.get("status") or 0)
            length = int(item.get("content-length") or item.get("content_length") or 0)
            sev = self._severity_for(url, status)
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, endpoint=url,
                name=f"Discovered path: {url} [{status}]",
                description=(
                    f"dirsearch reached '{url}' with status {status} "
                    f"({length} bytes). Extension-bruteforced hits often reveal "
                    "backup / config / archive leaks not indexed by generic "
                    "wordlists."
                ),
                severity=sev,
                tags=["discovery", "extension-bruteforce"] + (
                    ["backup-file"] if _is_backup_ext(url) else []
                ),
                remediation=(
                    "Delete leftover backup / archive / config files from web "
                    "roots; block backup extensions at the edge."
                ),
                raw={
                    "template-id": "dirsearch-path",
                    "url": url, "status": status, "content_length": length,
                    "redirect": item.get("redirect"),
                },
                oracle_type=OracleType.CONTRACT,
            ))
        return findings

    @staticmethod
    def _severity_for(url: str, status: int) -> Severity:
        # Any live backup / config / archive extension is a HIGH by shape
        # (leaked source / creds is the usual payload).
        if 200 <= status < 300 and _is_backup_ext(url):
            return Severity.HIGH
        if 200 <= status < 300:
            return Severity.MEDIUM
        if 300 <= status < 400:
            return Severity.LOW
        if status in (401, 403):
            return Severity.INFO
        return Severity.LOW


_BACKUP_EXTS: tuple[str, ...] = (
    ".bak", ".old", ".orig", ".save", ".backup",
    ".sql", ".sql.gz", ".dump",
    ".tar", ".tar.gz", ".zip", ".7z", ".rar",
    ".env", ".config", ".conf", ".cfg", ".ini",
    ".git", ".svn",
)


def _is_backup_ext(url: str) -> bool:
    low = url.lower().split("?", 1)[0]
    return low.endswith(_BACKUP_EXTS)
