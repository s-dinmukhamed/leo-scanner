"""Wapiti adapter — full black-box web application scanner.

An independent scan engine from nuclei/zap covering the injection family (SQLi,
XSS, XXE, SSRF, command execution, path traversal, file disclosure). Engine
diversity catches what a single scanner's heuristics miss. Sends payloads →
``active_only``; the ULTRA fleet runs it against the resolved origin. Parses
Wapiti's ``-f json`` report.

Wapiti: https://wapiti-scanner.github.io
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner

#: Wapiti vulnerability categories that are high-impact injections.
_HIGH_CATEGORIES = {
    "sql injection", "blind sql injection", "command execution",
    "path traversal", "xxe", "server side request forgery", "ssrf",
    "crlf injection", "xpath injection", "ldap injection",
}
_MEDIUM_CATEGORIES = {
    "cross site scripting", "reflected cross site scripting",
    "stored cross site scripting", "open redirect",
    "content security policy configuration", "http secure headers",
}


def _severity_for(category: str) -> Severity:
    c = (category or "").strip().lower()
    if c in _HIGH_CATEGORIES:
        return Severity.HIGH
    if c in _MEDIUM_CATEGORIES:
        return Severity.MEDIUM
    return Severity.LOW


class WapitiScanner(BaseScanner):
    """Run Wapiti against a URL and report injection-class findings."""

    name = "wapiti"
    category = "dast"
    binary = "wapiti"
    install_hint = "Install with: pip install wapiti3 (invoke as `wapiti`)."
    default_timeout = 1200
    active_only = True  # sends injection payloads → authorized/active targets only
    blanket_runnable = False  # the ultra fleet aims it at the origin

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Scan ``target`` with Wapiti, JSON report to ``output_path``."""
        return [
            self.binary,
            "-u", target,
            "-f", "json",
            "-o", str(output_path),
            "--flush-session",
            "--verbose", "0",
        ]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse Wapiti JSON: one finding per entry under ``vulnerabilities``."""
        raw = (raw or "").strip()
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return []
        if not isinstance(data, dict):
            return []
        vulns = data.get("vulnerabilities")
        if not isinstance(vulns, dict):
            return []
        findings: list[Finding] = []
        for category, entries in vulns.items():
            if not isinstance(entries, list):
                continue
            sev = _severity_for(category)
            for e in entries:
                if not isinstance(e, dict):
                    continue
                info = str(e.get("info") or "").strip()
                path = str(e.get("path") or e.get("url") or "").strip()
                method = str(e.get("method") or "GET").strip()
                findings.append(Finding(
                    scanner=self.name, category=self.category,
                    target=target, endpoint=path or target,
                    name=f"Wapiti: {category}" + (f" @ {path}" if path else ""),
                    description=info or f"Wapiti reported {category}.",
                    severity=sev,
                    tags=["dast", "wapiti", _slug(category)],
                    remediation=str(e.get("solution") or "Remediate per the Wapiti category guidance."),
                    raw={"template-id": f"wapiti-{_slug(category)}", "category": category,
                         "method": method, "path": path,
                         "http_request": str(e.get("http_request") or "")[:2000]},
                    oracle_type=OracleType.CONTENT,
                ))
        return findings


def _slug(value: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in (value or "").lower()).strip("-")[:50]
