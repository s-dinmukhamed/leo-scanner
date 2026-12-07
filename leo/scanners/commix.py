"""commix adapter — OS command injection detection and exploitation.

commix: https://github.com/commixproject/commix

Active testing — injects OS command payloads into parameters via multiple
techniques (classic, eval-based, time-based, file-based) to detect and exploit
command injection. ``blanket_runnable=False``: requires a URL with injectable
parameters. Confirmed command injection is CRITICAL (RCE).
"""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner, extract_auth

# Patterns in commix stdout.
_VULN_RE = re.compile(
    r"(?:is\s+vulnerable|injectable|command\s+injection)",
    re.IGNORECASE,
)
_PARAM_RE = re.compile(
    r"(?:parameter|variable)[:\s]+['\"]?(?P<param>\S+?)['\"]?[\s,.]",
    re.IGNORECASE,
)
_TECHNIQUE_RE = re.compile(
    r"(?:technique|via)[:\s]+(?P<technique>[^\n.]+)",
    re.IGNORECASE,
)
_OS_RE = re.compile(
    r"(?:operating\s+system|remote\s+OS|target\s+OS)[:\s]+(?P<os>[^\n.]+)",
    re.IGNORECASE,
)
_OUTPUT_RE = re.compile(
    r"(?:command\s+output|response)[:\s]+(?P<output>[^\n]+)",
    re.IGNORECASE,
)


class CommixScanner(BaseScanner):
    """Detect and exploit OS command injection via commix in batch mode."""

    name = "commix"
    category = "injection"
    binary = "commix"
    install_hint = (
        "Install with: pip install commix  or  "
        "git clone https://github.com/commixproject/commix && "
        "alias commix='python commix/commix.py'. "
        "Requires Python 3.x. Active testing — authorized targets only."
    )
    default_timeout = 600
    active_only = True
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Build a non-interactive commix run.

        Optional options:
          * ``data``: POST body string for POST-parameter injection
          * ``cookie``: cookie string to send
          * ``header``: custom header (``Name: Value``)
          * ``param``: test only this specific parameter
          * ``technique``: classic/eval/time/file (default all)
          * ``os``: target OS hint — unix/windows
          * ``level``: test depth 1-3 (default 3)
          * ``auth_headers`` / ``auth_cookies``: inject a session
        """
        level = int(options.get("level", 3))
        output_dir = str(output_path) + "_commix"
        cmd = [
            self.binary,
            "-u", target,
            "--batch",
            "--output-dir", output_dir,
            "--level", str(level),
        ]
        if options.get("data"):
            cmd += ["--data", str(options["data"])]
        if options.get("param"):
            cmd += ["-p", str(options["param"])]
        if options.get("technique"):
            cmd += ["--technique", str(options["technique"])]
        if options.get("os"):
            cmd += ["--os", str(options["os"])]
        if options.get("cookie"):
            cmd += ["--cookie", str(options["cookie"])]
        if options.get("header"):
            cmd += ["--header", str(options["header"])]

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            cmd += ["-H", f"{name}: {value}"]
        if cookies:
            cmd += ["--cookie", "; ".join(f"{k}={v}" for k, v in cookies.items())]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse commix stdout for confirmed command injection findings."""
        if not raw.strip():
            return []
        findings: list[Finding] = []
        seen: set[str] = set()

        # Extract global OS info if present
        os_match = _OS_RE.search(raw)
        remote_os = os_match.group("os").strip() if os_match else ""

        # Scan for vulnerability confirmations
        for m in _VULN_RE.finditer(raw):
            # Get surrounding context (200 chars before/after the match)
            start = max(0, m.start() - 200)
            end = min(len(raw), m.end() + 200)
            context = raw[start:end]

            param_match = _PARAM_RE.search(context)
            param = param_match.group("param") if param_match else ""
            technique_match = _TECHNIQUE_RE.search(context)
            technique = technique_match.group("technique").strip() if technique_match else ""

            key = f"{param}|{technique}"
            if key in seen:
                continue
            seen.add(key)

            where = f" in parameter '{param}'" if param else ""
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host="", endpoint=target,
                name=f"Command Injection{where}",
                description=(
                    f"commix confirmed OS command injection{where} on {target}."
                    + (f" Technique: {technique}." if technique else "")
                    + (f" Remote OS: {remote_os}." if remote_os else "")
                    + " An attacker can execute arbitrary system commands on the server."
                ),
                severity=Severity.CRITICAL,
                cve_ids=[],
                tags=["cmdi", "injection", "rce", "a03", "confirmed"],
                references=[
                    "https://owasp.org/www-community/attacks/Command_Injection",
                    "https://cwe.mitre.org/data/definitions/78.html",
                ],
                remediation=(
                    "Never pass user input to OS command execution functions. "
                    "Use language-native APIs instead of shell commands. "
                    "If unavoidable, use strict allowlists and parameterised "
                    "command interfaces (no string interpolation)."
                ),
                raw={
                    "template-id": f"commix-cmdi-{param or 'x'}",
                    "param": param, "technique": technique, "os": remote_os,
                },
                oracle_type=OracleType.BINARY,
            ))
        return findings
