"""retire.js adapter — known-vulnerable client-side JavaScript libraries.

trivy/osv cover server-side dependencies; retire.js covers the *client* side —
outdated jQuery/Angular/lodash/etc. shipped in the front-end bundle, a real risk
on the SPA-heavy targets in the engagement log. retire.js scans a directory of JS
files, so its target is a path (e.g. the jsrecon download dir), NOT a URL — it is
therefore registered but not in the URL-aimed auto fleet. Parses
``--outputformat json``.

retire.js: https://github.com/RetireJS/retire.js
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class RetireJsScanner(BaseScanner):
    """Run retire.js over a directory of JS files and report vulnerable libraries."""

    name = "retirejs"
    category = "sca"
    binary = "retire"
    install_hint = "Install with: npm install -g retire (needs Node.js)."
    default_timeout = 300
    blanket_runnable = False  # scans a JS directory, not a URL — invoked deliberately

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Scan the JS files under ``target`` (a directory), JSON to ``output_path``."""
        return [
            self.binary,
            "--path", target,
            "--outputformat", "json",
            "--outputpath", str(output_path),
            "--exitwith", "0",
        ]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse retire.js JSON: one finding per vulnerable component version."""
        raw = (raw or "").strip()
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return []
        # retire emits either {"data":[...]} or a bare list of file results.
        entries = data.get("data") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            return []
        findings: list[Finding] = []
        for file_obj in entries:
            if not isinstance(file_obj, dict):
                continue
            file_path = str(file_obj.get("file") or "")
            for res in file_obj.get("results") or []:
                if not isinstance(res, dict):
                    continue
                component = str(res.get("component") or "library")
                version = str(res.get("version") or "?")
                for vuln in res.get("vulnerabilities") or []:
                    if not isinstance(vuln, dict):
                        continue
                    findings.append(self._vuln_finding(target, file_path, component, version, vuln))
        return findings

    def _vuln_finding(self, target, file_path, component, version, vuln) -> Finding:
        ident = vuln.get("identifiers") or {}
        cves = [str(c) for c in (ident.get("CVE") or [])]
        summary = str(ident.get("summary") or "").strip()
        sev = Severity.from_str(str(vuln.get("severity") or "")) or Severity.MEDIUM
        if sev is Severity.UNKNOWN:
            sev = Severity.MEDIUM
        refs = [str(u) for u in (vuln.get("info") or [])]
        return Finding(
            scanner=self.name, category=self.category,
            target=target, endpoint=file_path or target,
            name=f"Vulnerable JS library: {component} {version}"
                 + (f" — {summary[:80]}" if summary else ""),
            description=(
                f"retire.js found a known-vulnerable client-side library "
                f"{component}@{version} in {file_path or 'the JS bundle'}."
                + (f" {summary}" if summary else "")
            ),
            severity=sev,
            cve_ids=cves,
            references=refs,
            tags=["sca", "retirejs", "client-side", _slug(component)],
            remediation=f"Upgrade {component} to a fixed version.",
            raw={"template-id": f"retirejs-{_slug(component)}-{_slug(version)}",
                 "component": component, "version": version, "file": file_path},
            oracle_type=OracleType.CONTRACT,
        )


def _slug(value: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in (value or "").lower()).strip("-")[:40]
