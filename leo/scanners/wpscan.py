"""WPScan adapter — WordPress vulnerability scanner.

WordPress is the single most common CMS in the engagement log; WPScan's WPVulnDB
gives dedicated plugin/theme/core CVE detection plus user enumeration that generic
templates miss. Parses WPScan's ``--format json``. Enumeration is not exploitation
(read-only), but it is WordPress-specific and slow, so it is not in the blanket
auto-set — the ULTRA fleet runs it.

WPScan: https://github.com/wpscanteam/wpscan
"""

from __future__ import annotations
import logging

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner


class WpscanScanner(BaseScanner):
    """Run WPScan against a WordPress URL and report CVEs / user enumeration."""

    name = "wpscan"
    category = "cms"
    binary = "wpscan"
    install_hint = (
        "Install with: gem install wpscan (needs Ruby). A free WPVulnDB API token "
        "(wpscan.com/api) enables the vulnerability database via VULNSCAN_WPSCAN_TOKEN."
    )
    default_timeout = 900
    blanket_runnable = False  # WordPress-specific + slow; the ultra fleet runs it

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Scan ``target`` for vulnerable plugins/themes/core + user enumeration.

        Options:
          * ``api_token``: WPVulnDB token (enables CVE data).
          * ``enumerate``: WPScan ``--enumerate`` spec (default ``vp,vt,u`` —
            vulnerable plugins/themes + users).
        """
        cmd = [
            self.binary,
            "--url", target,
            "--format", "json",
            "--output", str(output_path),
            "--no-banner",
            "--random-user-agent",
            "--disable-tls-checks",
            "--enumerate", str(options.get("enumerate", "vp,vt,u")),
        ]
        token = options.get("api_token")
        if token:
            cmd += ["--api-token", str(token)]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse WPScan JSON: HIGH per vuln, INFO for enumerated users."""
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
        findings: list[Finding] = []

        # Core version vulns.
        version = data.get("version") or {}
        findings.extend(self._vuln_findings(target, "WordPress core", version.get("vulnerabilities")))

        # Main theme + enumerated plugins/themes: {slug: {vulnerabilities: [...]}}.
        main_theme = data.get("main_theme") or {}
        findings.extend(self._vuln_findings(
            target, f"theme {main_theme.get('slug', 'main')}", main_theme.get("vulnerabilities")))
        for section, kind in (("plugins", "plugin"), ("themes", "theme")):
            for slug, info in (data.get(section) or {}).items():
                if isinstance(info, dict):
                    findings.extend(self._vuln_findings(
                        target, f"{kind} {slug}", info.get("vulnerabilities")))

        # User enumeration.
        users = data.get("users") or {}
        if users:
            names = ", ".join(sorted(users.keys())[:20])
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, endpoint=target,
                name=f"WordPress users enumerated ({len(users)})",
                description=f"WPScan enumerated WordPress usernames: {names}.",
                severity=Severity.LOW,
                tags=["cms", "wordpress", "wpscan", "user-enumeration"],
                remediation="Block user enumeration (/?author=N, REST /wp/v2/users) at the edge.",
                raw={"template-id": "wpscan-user-enum", "users": sorted(users.keys())},
                oracle_type=OracleType.CONTENT,
            ))
        return findings

    def _vuln_findings(self, target: str, component: str, vulns) -> list[Finding]:
        out: list[Finding] = []
        for v in vulns or []:
            if not isinstance(v, dict):
                continue
            title = str(v.get("title", "Vulnerability"))
            refs = v.get("references") or {}
            cves = [f"CVE-{c}" if not str(c).upper().startswith("CVE-") else str(c)
                    for c in (refs.get("cve") or [])]
            urls = refs.get("url") or []
            fixed = v.get("fixed_in")
            out.append(Finding(
                scanner=self.name, category=self.category,
                target=target, endpoint=target,
                name=f"{component}: {title}",
                description=(
                    f"WPScan (WPVulnDB) reports a known vulnerability in {component}: "
                    f"{title}." + (f" Fixed in {fixed}." if fixed else "")
                ),
                severity=Severity.HIGH,
                cve_ids=cves,
                references=[str(u) for u in urls],
                tags=["cms", "wordpress", "wpscan", "known-vulnerability"],
                remediation=(f"Update {component}" + (f" to {fixed} or later." if fixed
                             else " to a patched version.")),
                raw={"template-id": f"wpscan-{_slug(component)}-{_slug(title)}",
                     "component": component, "title": title, "fixed_in": fixed},
                oracle_type=OracleType.CONTRACT,
            ))
        return out


def _slug(value: str) -> str:
    return "".join(c if c.isalnum() else "-" for c in (value or "").lower()).strip("-")[:60]
