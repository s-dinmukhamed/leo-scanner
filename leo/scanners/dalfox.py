"""Dalfox adapter — active XSS scanner (reflected + DOM, headless-verified).

Dalfox: https://github.com/hahwul/dalfox

Where Nuclei's ``-dast`` does broad reflected-injection fuzzing, Dalfox is a
dedicated XSS engine: it mines parameters, sprays context-aware payloads, and
**headless-verifies** that a payload actually executes in a browser (PoC ``type``
``V`` = verified). It is **active** (sends XSS payloads), so it is ``active_only``
— excluded from the passive profile and run only against authorized/staging targets.
"""

from __future__ import annotations
import logging

import hashlib
import json
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, OracleType, Severity
from .base import BaseScanner, extract_auth

#: Dalfox PoC ``type`` → a human label + whether it's a browser-verified execution.
_POC_TYPE = {
    "V": ("Verified XSS", True),     # headless browser actually executed the payload
    "R": ("Reflected XSS", False),   # payload reflected unfiltered into the response
    "G": ("XSS-prone pattern", False),  # grep match (e.g. a known sink / weak filter)
}


class DalfoxScanner(BaseScanner):
    """Run Dalfox against a URL and normalize its JSON PoCs into XSS findings."""

    name = "dalfox"
    category = "dast"
    binary = "dalfox"
    install_hint = (
        "Install with: go install github.com/hahwul/dalfox/v2@latest "
        "(or `brew install dalfox`)."
    )
    default_timeout = 900
    active_only = True  # sends XSS payloads → authorized/staging only, never the passive profile

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Build a non-interactive Dalfox run that writes JSON PoCs to ``output_path``.

        Optional ``options``:
          * ``targets_file``: a file of URLs (``dalfox file``) instead of one ``url``.
          * ``worker``: concurrency (default 40); ``delay``: ms between requests.
          * ``auth_headers`` / ``auth_cookies``: run authenticated (post-login XSS).
        """
        if options.get("targets_file"):
            # dalfox file <FILE> (positional, v3 API)
            cmd = [
                self.binary, "file",
                str(options["targets_file"]),
                "--format", "json",
                "--output", str(output_path),
                "--silence",
                "--no-color",
                "--workers", str(options.get("worker", 40)),
            ]
        else:
            # dalfox url <target> (positional arg; -u flag does not exist in v3+)
            cmd = [
                self.binary, "url",
                target,
                "--format", "json",
                "--output", str(output_path),
                "--silence",
                "--no-color",
                "--workers", str(options.get("worker", 40)),
            ]
        if options.get("delay"):
            cmd += ["--delay", str(options["delay"])]

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            # dalfox v3 uses the plural --headers / --cookies; the singular forms
            # are rejected by the arg parser (exit 2) → whole scan FAILED.
            cmd += ["--headers", f"{name}: {value}"]
        if cookies:
            cmd += ["--cookies", "; ".join(f"{k}={v}" for k, v in cookies.items())]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse Dalfox JSON output (an array of PoCs; tolerant of JSONL)."""
        raw = raw.strip()
        if not raw:
            return []
        records = self._load(raw)
        return [self._to_finding(poc, target) for poc in records if isinstance(poc, dict)]

    # -- internals ---------------------------------------------------------

    @staticmethod
    def _load(raw: str) -> list:
        """Load a JSON array, falling back to JSONL (one PoC per line)."""
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                return data
            if isinstance(data, dict):
                # dalfox v3 wraps the PoCs: {"findings": [...], "meta": {...}}.
                # Return the inner list so each real PoC reaches _to_finding;
                # only fall back to the bare dict for the older flat shape.
                inner = data.get("findings")
                return inner if isinstance(inner, list) else [data]
        except json.JSONDecodeError:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        out: list = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
                continue
        return out

    def _to_finding(self, poc: dict, target: str) -> Finding:
        ptype = str(poc.get("type") or "").upper()
        label, verified = _POC_TYPE.get(ptype, ("Possible XSS", False))
        url = poc.get("data") or poc.get("evidence") or target
        param = poc.get("param") or ""
        cwe = poc.get("cwe") or "CWE-79"
        payload = poc.get("payload") or ""

        severity = Severity.from_str(poc.get("severity"))
        if severity is Severity.UNKNOWN:
            severity = Severity.HIGH if verified else Severity.MEDIUM

        where = f" in parameter '{param}'" if param else ""
        message = str(poc.get("message_str") or poc.get("evidence") or "").strip()[:300]
        fp = hashlib.sha1(f"{param}|{ptype}|{payload}".encode()).hexdigest()[:10]
        return Finding(
            scanner=self.name, category=self.category, target=target,
            host=urlparse(url).hostname or "", endpoint=url,
            name=f"{label}{where}",
            description=(
                f"Dalfox {'headless-verified that an' if verified else 'detected a reflected'} "
                f"XSS payload {'executes' if verified else 'is reflected unfiltered'}{where}."
                + (f" {message}" if message else "")
            ),
            severity=severity,
            cve_ids=[],
            tags=["xss", "dast", "a03", "verified" if verified else "reflected"],
            references=["https://owasp.org/www-community/attacks/xss/"],
            remediation=(
                "Context-encode all user input on output and apply a strict "
                "Content-Security-Policy; validate/normalize the affected parameter."
            ),
            raw={
                "template-id": f"dalfox-xss-{param or 'x'}-{fp}",
                "poc_type": ptype, "param": param, "cwe": cwe,
                "method": poc.get("method"), "payload": payload,
            },
            oracle_type=OracleType.CONTENT,
        )
