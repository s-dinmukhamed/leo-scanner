"""jwt_tool adapter — JWT security testing and attack automation.

jwt_tool: https://github.com/ticarpi/jwt_tool

Active testing — probes JWT implementations for known weaknesses: algorithm
confusion (none/HS256-with-public-key), null/blank signatures, key injection
(kid/jku/x5u), claim tampering, and key brute-force. Requires a JWT token,
so ``blanket_runnable=False``.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner

# Patterns in jwt_tool stdout.
_SUCCESS_RE = re.compile(
    r"\[\+\]\s*(?P<finding>.+)",
)
_ATTACK_PATTERNS: list[tuple[re.Pattern, str, Severity]] = [
    (re.compile(r"alg(?:orithm)?\s*(?:confusion|none|switch)", re.I),
     "JWT Algorithm Confusion", Severity.CRITICAL),
    (re.compile(r"(?:null|blank|empty)\s*(?:signature|sig)", re.I),
     "JWT Null Signature Bypass", Severity.CRITICAL),
    (re.compile(r"kid\s*(?:injection|path\s*traversal|manipulat)", re.I),
     "JWT kid Injection", Severity.CRITICAL),
    (re.compile(r"jku\s*(?:spoof|injection|manipulat)", re.I),
     "JWT jku Spoofing", Severity.CRITICAL),
    (re.compile(r"x5u\s*(?:spoof|injection|manipulat)", re.I),
     "JWT x5u Injection", Severity.HIGH),
    (re.compile(r"(?:weak|cracked|brute|known)\s*(?:key|secret|password|signing)", re.I),
     "JWT Weak Signing Key", Severity.CRITICAL),
    (re.compile(r"(?:key|secret)\s*(?:found|cracked|recovered)", re.I),
     "JWT Signing Key Recovered", Severity.CRITICAL),
    (re.compile(r"(?:claim|payload)\s*(?:tamper|modif|inject)", re.I),
     "JWT Claim Tampering", Severity.HIGH),
    (re.compile(r"(?:expired|exp)\s*(?:bypass|accept|ignore)", re.I),
     "JWT Expiry Bypass", Severity.HIGH),
    (re.compile(r"(?:cross.?service|confused.?deputy|audience)", re.I),
     "JWT Cross-Service Relay", Severity.HIGH),
]


class JwtToolScanner(BaseScanner):
    """Test JWT security via jwt_tool's automated attack playbook."""

    name = "jwt_tool"
    category = "auth"
    binary = "jwt_tool"
    install_hint = (
        "Install with: pip install jwt_tool  or  "
        "git clone https://github.com/ticarpi/jwt_tool && "
        "alias jwt_tool='python3 jwt_tool/jwt_tool.py'. "
        "Active testing — authorized targets only."
    )
    default_timeout = 300
    active_only = True
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Build a jwt_tool automated test run.

        ``target`` is the JWT token string to analyse.

        Optional options:
          * ``target_url``: endpoint to verify tampered tokens against
          * ``mode``: at (all tests, default), pb (playbook), er (exploit)
          * ``token``: explicit JWT if ``target`` is a URL instead
        """
        token = str(options.get("token") or target)
        mode = str(options.get("mode", "at"))
        cmd = [
            self.binary,
            token,
            "-M", mode,
            "-np",  # no proxy
        ]
        target_url = options.get("target_url")
        if target_url:
            cmd += ["-t", str(target_url)]
            cmd += ["-rc", "200"]  # response code to consider success
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse jwt_tool stdout for successful attack results."""
        if not raw.strip():
            return []
        findings: list[Finding] = []
        seen: set[str] = set()

        for m in _SUCCESS_RE.finditer(raw):
            line = m.group("finding").strip()
            if not line:
                continue

            # Match against known attack patterns
            matched_name = "JWT Vulnerability"
            matched_severity = Severity.HIGH
            for pattern, name, severity in _ATTACK_PATTERNS:
                if pattern.search(line):
                    matched_name = name
                    matched_severity = severity
                    break

            key = matched_name
            if key in seen:
                continue
            seen.add(key)

            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host="", endpoint=target,
                name=matched_name,
                description=(
                    f"jwt_tool confirmed: {line[:300]}. "
                    "This may allow an attacker to forge tokens, bypass "
                    "authentication, or escalate privileges."
                ),
                severity=matched_severity,
                cve_ids=[],
                tags=["jwt", "auth", "a07", "confirmed"],
                references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/10-Testing_JSON_Web_Tokens",
                    "https://portswigger.net/web-security/jwt",
                ],
                remediation=(
                    "Enforce a strict allowlist of signing algorithms server-side "
                    "(reject 'none'). Use strong signing keys (>=256-bit entropy). "
                    "Validate kid/jku/x5u against a trusted allowlist. "
                    "Always verify signature, exp, aud, and iss claims."
                ),
                raw={
                    "template-id": f"jwt-tool-{matched_name.lower().replace(' ', '-')}",
                    "finding_line": line[:500],
                },
                oracle_type=OracleType.BINARY,
            ))
        return findings
