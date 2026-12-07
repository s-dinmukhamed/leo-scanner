"""ffuf adapter — endpoint/parameter fuzzing with JSON output.

ffuf: https://github.com/ffuf/ffuf

ffuf surfaces resources that template-based scanners miss because they are not in
any public signature DB (custom admin panels, backups, leftover dev endpoints).
Each discovered resource becomes an informational/low finding; a few high-signal
paths (``.git``, ``.env``, backups, admin) are escalated.
"""

from __future__ import annotations

import json
from pathlib import Path

from .. import DATA_DIR
from ..models import Finding, OracleType, Severity
from .base import BaseScanner, extract_auth

# Paths whose mere existence is interesting enough to escalate above "info".
_SENSITIVE_HINTS: dict[str, tuple[Severity, str]] = {
    ".git": (Severity.HIGH, "Exposed version-control directory may leak source code."),
    ".env": (Severity.HIGH, "Environment file may expose secrets/credentials."),
    "backup": (Severity.MEDIUM, "Backup artifact may expose data or source."),
    ".bak": (Severity.MEDIUM, "Backup artifact may expose data or source."),
    ".sql": (Severity.MEDIUM, "Database dump may expose data."),
    "admin": (Severity.MEDIUM, "Administrative interface exposed."),
    "config": (Severity.MEDIUM, "Configuration resource exposed."),
    "phpinfo": (Severity.MEDIUM, "phpinfo leaks server configuration."),
    ".DS_Store": (Severity.MEDIUM, "macOS .DS_Store exposed — leaks directory structure."),
    ".htaccess": (Severity.MEDIUM, "Apache .htaccess exposed — may contain sensitive config."),
    ".htpasswd": (Severity.HIGH, ".htpasswd exposed — contains hashed HTTP auth credentials."),
}

# File-extension suffixes that are static assets; HTTP 500 on these is not security-relevant.
_ASSET_EXTS = frozenset({
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp",
})


class FfufScanner(BaseScanner):
    """Run ffuf content discovery against a target and normalize the results."""

    name = "ffuf"
    category = "fuzzing"
    binary = "ffuf"
    install_hint = (
        "Install with: go install github.com/ffuf/ffuf/v2@latest "
        "(or `brew install ffuf`)."
    )
    default_timeout = 600

    #: Small built-in wordlist so the adapter runs out of the box.
    default_wordlist = DATA_DIR / "wordlists" / "common.txt"

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Build an ffuf content-discovery run writing JSON to ``output_path``.

        Optional ``options``:
          * ``wordlist``: path to a custom wordlist (defaults to the bundled list)
          * ``match_codes``: comma-separated HTTP codes to keep
          * ``rate``: requests/second cap (default 200)
          * ``auto_calibrate``: ``-ac`` to auto-filter catch-all/uniform responses
            (default ``True`` — essential against SPAs that 200 every path)
          * ``filter_size`` / ``filter_codes`` / ``filter_words``: explicit
            ``-fs`` / ``-fc`` / ``-fw`` filters (e.g. ``filter_size`` of the SPA
            shell length to drop catch-all noise)
          * ``recursion`` (+ ``recursion_depth``): recurse into discovered dirs
          * ``extensions``: fuzz file suffixes too. ``True`` uses a sensible default
            set (``.php,.bak,.old,.json,.zip,.txt,.config,.sql``); a comma-separated
            string overrides it. Off by default (pure directory discovery).
          * ``auth_headers`` / ``auth_cookies``: inject a role's session so
            discovery runs authenticated (see the auth module).
        """
        fuzz_url = target if "FUZZ" in target else target.rstrip("/") + "/FUZZ"
        wordlist = str(options.get("wordlist") or self.default_wordlist)
        match_codes = options.get("match_codes", "200,204,301,302,307,401,403,405,500")
        cmd = [
            self.binary,
            "-u", fuzz_url,
            "-w", wordlist,
            "-mc", str(match_codes),
            "-o", str(output_path),
            "-of", "json",
            "-rate", str(options.get("rate", 200)),
            "-s",            # silent: no live progress on stderr
            "-noninteractive",
        ]

        # Auto-calibration: ffuf learns the "wildcard"/catch-all response and
        # filters it, so a SPA that returns its shell for every path doesn't
        # produce a flood of false positives. On by default.
        if options.get("auto_calibrate", True):
            cmd.append("-ac")
        if options.get("filter_size"):
            cmd += ["-fs", str(options["filter_size"])]
        if options.get("filter_codes"):
            cmd += ["-fc", str(options["filter_codes"])]
        if options.get("filter_words"):
            cmd += ["-fw", str(options["filter_words"])]
        if options.get("recursion"):
            cmd += ["-recursion", "-recursion-depth", str(options.get("recursion_depth", 1))]

        # Extension fuzzing: without -e, ffuf only finds `word`, never `word.bak` /
        # `word.old` / `word.json` — the leftover-file class that leaks source and
        # data. Opt-in so pure directory runs stay lean.
        extensions = options.get("extensions")
        if extensions:
            ext = (extensions if isinstance(extensions, str)
                   else ".php,.bak,.old,.json,.zip,.txt,.config,.sql")
            cmd += ["-e", ext]

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            cmd += ["-H", f"{name}: {value}"]
        if cookies:
            cmd += ["-b", "; ".join(f"{k}={v}" for k, v in cookies.items())]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse ffuf's JSON report into normalized findings."""
        raw = raw.strip()
        if not raw:
            return []
        # Let a malformed report propagate to base.py's generic parse-error
        # handler instead of swallowing it — an empty `[]` here is indistinguishable
        # from "ffuf ran clean and found nothing", masking real failures (e.g. ffuf
        # exited 0 but wrote a truncated/corrupt report).
        data = json.loads(raw)

        findings: list[Finding] = []
        for result in data.get("results", []) or []:
            findings.append(self._to_finding(result, target))
        return findings

    def _to_finding(self, result: dict, target: str) -> Finding:
        url = result.get("url", target)
        word = (result.get("input", {}) or {}).get("FUZZ", "")
        status = result.get("status")

        severity, note = self._classify(word, url, status)

        length = result.get("length")
        description = (
            f"ffuf discovered '{word}' -> HTTP {status} "
            f"(length={length}). {note}"
        ).strip()

        return Finding(
            scanner=self.name,
            category=self.category,
            target=target,
            host=result.get("host") or target,
            endpoint=url,
            name=f"Discovered endpoint: /{word}" if word else "Discovered endpoint",
            description=description,
            severity=severity,
            tags=["exposure", "content-discovery", f"status-{status}"],
            remediation=(
                "Confirm the resource should be publicly reachable; restrict, "
                "remove, or authenticate it if not."
            ),
            raw=result,
            oracle_type=OracleType.BINARY,
        )

    @staticmethod
    def _classify(word: str, url: str, status) -> tuple[Severity, str]:
        """Pick a severity based on the path and HTTP status."""
        haystack = f"{word} {url}".lower()
        for hint, (sev, note) in _SENSITIVE_HINTS.items():
            if hint.lower() in haystack:
                return sev, note
        # HTTP 500 on a non-asset endpoint is noteworthy: unhandled exception,
        # potential injection surface, or leaking stack traces.
        if status == 500:
            path = word.lower()
            if not any(path.endswith(ext) for ext in _ASSET_EXTS):
                return Severity.MEDIUM, "Server error on endpoint — possible unhandled exception or injection surface."
        # Reachable (200) is more interesting than protected (401/403).
        if status in (401, 403):
            return Severity.INFO, "Resource exists but is access-controlled."
        return Severity.INFO, "Reachable resource discovered."
