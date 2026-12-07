"""Trivy adapter — software-composition & IaC/config scanning.

Trivy scans a filesystem path (dependency lockfiles, IaC, config) for known-CVE
vulnerable packages and misconfigurations. It complements retirejs (client-side JS
only): pointed at a downloaded JS-bundle dir or a cloned repo it finds vulnerable
server/build dependencies and IaC mistakes retirejs never sees.

Needs a **filesystem path** as its target, not a URL — so ``blanket_runnable`` is
``False`` (like retirejs): it runs from its own stage/tool that hands it a path,
never in the URL-level blanket set (which would feed it a URL and FAIL).

Trivy: https://github.com/aquasecurity/trivy
"""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner

# Trivy severity strings → leo severity.
_SEV = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}


class TrivyScanner(BaseScanner):
    """Run Trivy against a filesystem path and normalize SCA / misconfig findings."""

    name = "trivy"
    category = "sca"
    binary = "trivy"
    install_hint = "Install with `brew install trivy` (https://aquasecurity.github.io/trivy/)."
    default_timeout = 900
    blanket_runnable = False  # filesystem/repo path target, not a URL

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Scan ``target`` (a path), JSON to ``output_path``.

        Optional ``options``:
          * ``mode``: ``fs`` (default) / ``config`` / ``repo`` / ``image``
          * ``severity``: comma-separated levels to report
            (default ``CRITICAL,HIGH,MEDIUM``)
          * ``scanners``: trivy scanner set (default ``vuln,misconfig,secret``)
        """
        mode = str(options.get("mode", "fs"))
        return [
            self.binary,
            mode,
            "--format", "json",
            "--output", str(output_path),
            "--quiet",
            "--no-progress",
            "--severity", str(options.get("severity", "CRITICAL,HIGH,MEDIUM")),
            "--scanners", str(options.get("scanners", "vuln,misconfig,secret")),
            target,
        ]

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse Trivy JSON into vulnerability / misconfig / secret findings."""
        raw = (raw or "").strip()
        if not raw:
            return []
        data = json.loads(raw)  # let a corrupt report surface via base.py
        findings: list[Finding] = []
        for result in data.get("Results", []) or []:
            where = str(result.get("Target") or target)
            for v in result.get("Vulnerabilities", []) or []:
                findings.append(self._vuln_finding(v, where, target))
            for m in result.get("Misconfigurations", []) or []:
                findings.append(self._misconfig_finding(m, where, target))
            for s in result.get("Secrets", []) or []:
                findings.append(self._secret_finding(s, where, target))
        return findings

    def _vuln_finding(self, v: dict, where: str, target: str) -> Finding:
        vid = str(v.get("VulnerabilityID") or "")
        pkg = str(v.get("PkgName") or "")
        installed = str(v.get("InstalledVersion") or "")
        fixed = str(v.get("FixedVersion") or "")
        sev = _SEV.get(str(v.get("Severity") or "").upper(), Severity.INFO)
        return Finding(
            scanner=self.name, category=self.category,
            target=target, host="", endpoint=where,
            name=f"Vulnerable dependency: {pkg} {installed} ({vid})",
            description=(
                f"{vid} in {pkg} {installed} at {where}. "
                + (str(v.get("Title") or v.get("Description") or "")[:300])
                + (f" Fixed in {fixed}." if fixed else " No fixed version published.")
            ),
            severity=sev,
            cve_ids=[vid] if vid.startswith("CVE-") else [],
            tags=["sca", "trivy", "dependency", "a06"],
            references=list(v.get("References") or [])[:5],
            remediation=(f"Upgrade {pkg} to {fixed} or later." if fixed
                         else f"No fix yet for {pkg}; assess exposure / apply mitigations."),
            raw={"template-id": f"trivy-{vid}", **{k: v.get(k) for k in ("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "PrimaryURL")}},
            oracle_type=OracleType.CONTRACT,
        )

    def _misconfig_finding(self, m: dict, where: str, target: str) -> Finding:
        mid = str(m.get("ID") or m.get("AVDID") or "")
        sev = _SEV.get(str(m.get("Severity") or "").upper(), Severity.INFO)
        return Finding(
            scanner=self.name, category=self.category,
            target=target, host="", endpoint=where,
            name=f"Misconfiguration: {m.get('Title') or mid}",
            description=(f"{mid} at {where}: " + str(m.get("Description") or "")[:300]),
            severity=sev,
            tags=["iac", "trivy", "misconfiguration"],
            references=list(m.get("References") or [])[:5],
            remediation=str(m.get("Resolution") or "Apply the recommended secure configuration."),
            raw={"template-id": f"trivy-misconfig-{mid}", "id": mid},
            oracle_type=OracleType.CONTENT,
        )

    def _secret_finding(self, s: dict, where: str, target: str) -> Finding:
        rule = str(s.get("RuleID") or s.get("Category") or "secret")
        sev = _SEV.get(str(s.get("Severity") or "").upper(), Severity.HIGH)
        return Finding(
            scanner=self.name, category=self.category,
            target=target, host="", endpoint=where,
            name=f"Hardcoded secret: {s.get('Title') or rule}",
            description=(f"Trivy found a {rule} secret at {where} "
                        f"(line {s.get('StartLine', '?')})."),
            severity=sev,
            tags=["secret", "trivy", "a07", "hardcoded-credential"],
            remediation="Rotate the exposed secret and remove it from the codebase; use a secrets manager.",
            raw={"template-id": f"trivy-secret-{rule}", "rule": rule},
            oracle_type=OracleType.CONTENT,
        )
