"""gobuster vhost adapter — virtual-host / no-WAF-mirror discovery.

gobuster vhost: https://github.com/OJ/gobuster

Brute-forces the ``Host:`` header against the target's IP to find virtual hosts
that DNS never reveals: a ``dev.``/``staging.``/``admin.`` mirror co-hosted on the
same origin, an internal vhost, an old app served beside the prod one. This is the
exact recurring leo crit — a dev/test mirror on the same IP *without the WAF*
(a reference target, a reference target, a reference target) — that subfinder (passive DNS) and katana
(crawl) structurally cannot find, because the vhost has no public DNS record.

Needs a concrete host/URL target and a curated vhost wordlist, and sends many
requests, so ``blanket_runnable=False``: it runs from its own stage / the ULTRA
fleet aimed at the reachability-resolved origin, not in the domain-level auto set.
"""

from __future__ import annotations

import re
from pathlib import Path

from .. import DATA_DIR
from ..models import Finding, OracleType, Severity
from .base import BaseScanner, extract_auth

# gobuster vhost prints e.g.:  "Found: dev.example.com Status: 200 [Size: 4242]"
# (older builds) or "Found: dev.example.com (Status: 200) [Size: 4242]".
_FOUND_RE = re.compile(
    r"Found:\s*(?P<host>[^\s]+)\s*\(?Status:\s*(?P<status>\d+)\)?"
    r"(?:\s*\[Size:\s*(?P<size>\d+)\])?",
    re.IGNORECASE,
)


class GobusterVhostScanner(BaseScanner):
    """Discover co-hosted virtual hosts (incl. no-WAF mirrors) via gobuster vhost."""

    name = "gobuster_vhost"
    category = "discovery"
    binary = "gobuster"
    install_hint = (
        "Install with: go install github.com/OJ/gobuster/v3@latest "
        "(or `brew install gobuster`)."
    )
    default_timeout = 600
    blanket_runnable = False  # needs origin target + curated wordlist; ULTRA/stage aims it

    #: Bundled vhost wordlist (dev/test/admin/internal names) so it runs out of the box.
    default_wordlist = DATA_DIR / "wordlists" / "vhosts.txt"

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Brute the Host header for ``target``, results to ``output_path``.

        Optional ``options``:
          * ``wordlist``: custom vhost wordlist (default: bundled ``vhosts.txt``)
          * ``threads``: concurrency (default 20)
          * ``status_codes_blacklist``: gobuster ``-b`` (default ``""`` — keep all,
            rely on ``--exclude-length``/response diff instead of a code blacklist)
          * ``exclude_length``: comma-separated response sizes to drop (the base
            vhost's body length — filters the catch-all that answers every Host)
          * ``auth_headers`` / ``auth_cookies``: probe as an authenticated role
        """
        wordlist = str(options.get("wordlist") or self.default_wordlist)
        cmd = [
            self.binary, "vhost",
            "-u", target,
            "-w", wordlist,
            "--append-domain",       # word + target domain → word.target.tld
            "-o", str(output_path),
            "--no-color",
            "-q",                    # quiet: only results, no banner
            "-t", str(options.get("threads", 20)),
            "-k",                    # tolerate self-signed TLS on dev mirrors
        ]
        # A code blacklist is off by default; the reliable vhost filter is response
        # length (the catch-all returns a constant-size body for unknown Hosts).
        if options.get("status_codes_blacklist"):
            cmd += ["-b", str(options["status_codes_blacklist"])]
        if options.get("exclude_length"):
            cmd += ["--exclude-length", str(options["exclude_length"])]

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            cmd += ["-H", f"{name}: {value}"]
        if cookies:
            cmd += ["-H", "Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items())]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse gobuster vhost output — one finding per discovered virtual host."""
        findings: list[Finding] = []
        seen: set[str] = set()
        for m in _FOUND_RE.finditer(raw or ""):
            host = m.group("host").strip().rstrip(".")
            if not host or host in seen:
                continue
            seen.add(host)
            status = m.group("status")
            size = m.group("size")
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host=host, endpoint=f"https://{host}",
                name=f"Virtual host discovered: {host}",
                description=(
                    f"gobuster found virtual host '{host}' co-hosted on {target} "
                    f"(HTTP {status}"
                    + (f", size {size}" if size else "")
                    + "). A dev/staging/admin vhost on the same origin frequently "
                    "sits BEHIND the same IP but IN FRONT of no WAF — a direct "
                    "bypass of the perimeter protecting the prod hostname."
                ),
                # Access confirmed, impact not yet proven → HIGH, not CRIT. Escalate
                # by scanning the mirror directly (it often exposes admin/xmlrpc/debug).
                severity=Severity.HIGH,
                tags=["recon", "gobuster", "vhost", "waf-bypass", "mirror"],
                remediation=(
                    "Ensure every virtual host on this origin is fronted by the same "
                    "WAF/authentication as production; remove or firewall dev/staging "
                    "mirrors from public reach."
                ),
                raw={
                    "template-id": "gobuster-vhost",
                    "vhost": host, "status": status, "size": size,
                },
                oracle_type=OracleType.BINARY,
            ))
        return findings
