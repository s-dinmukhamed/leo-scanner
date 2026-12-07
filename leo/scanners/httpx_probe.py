"""httpx adapter — HTTP probing and technology fingerprinting.

httpx: https://github.com/projectdiscovery/httpx

Complements katana (crawler) and subfinder: httpx takes a list of hosts/URLs
and in a single fast pass confirms which are live, what tech stack they run,
and what headers they expose. The output feeds the access-control and injection
stages with a confirmed, live surface.
"""

from __future__ import annotations
import logging

import json
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, OracleType, Severity
from .base import BaseScanner, extract_auth


class HttpxProbeScanner(BaseScanner):
    """Probe hosts/URLs with httpx — status, title, tech stack, TLS, CDN info."""

    name = "httpx"
    category = "recon"
    binary = "httpx"
    install_hint = (
        "Install projectdiscovery httpx: brew install httpx  "
        "(not the Python httpx from pip/conda — check `httpx -version`)."
    )
    # A liveness/tech probe over a small host list; per-request ``-timeout`` bounds
    # each fetch. A short wall keeps a Cloudflare-tarpitted host from stalling the
    # whole job — one URL should never take minutes.
    default_timeout = 90

    def is_installed(self) -> bool:
        """Return True only if this is the projectdiscovery httpx, not the Python client."""
        import shutil, subprocess
        path = shutil.which(self.binary)
        if not path:
            return False
        try:
            out = subprocess.run(
                [path, "-version"], stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=5
            )
            # projectdiscovery httpx prints something like "httpx v1.x.x"
            combined = (out.stdout + out.stderr).lower()
            return "projectdiscovery" in combined or "httpx v" in combined
        except Exception:
            return False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Probe a URL (or a file of URLs) and write JSONL to ``output_path``.

        Optional options:
          * ``targets_file``: path to a file of URLs/hosts (from subfinder output, etc.)
          * ``rate_limit``: requests/second (default 150)
          * ``follow_redirects``: follow HTTP redirects (default True)
          * ``tech_detect``: Wappalyzer-based tech fingerprinting (default True)
          * ``timeout_per``: per-request timeout in seconds (default 10)
          * ``auth_headers`` / ``auth_cookies``: inject session for authenticated probing
        """
        cmd = [
            self.binary,
            "-json",
            "-o", str(output_path),
            "-silent",
            "-no-color",
            "-rl", str(options.get("rate_limit", 150)),
            "-title",           # extract page title
            "-status-code",
            "-content-type",
            "-web-server",      # Server: header value
            "-ip",              # resolved IPs
            "-cdn",             # CDN detection
            "-timeout", str(options.get("timeout_per", 10)),
        ]
        if options.get("tech_detect", True):
            cmd.append("-td")   # Wappalyzer tech detection
        if options.get("follow_redirects", True):
            cmd.append("-follow-redirects")
        if options.get("targets_file"):
            cmd += ["-l", str(options["targets_file"])]
        else:
            cmd += ["-u", target]

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            cmd += ["-H", f"{name}: {value}"]
        if cookies:
            cmd += ["-H", "Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items())]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse httpx JSONL into per-host surface + tech-stack findings."""
        findings: list[Finding] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
                continue
            if not isinstance(record, dict):
                continue  # valid JSON but not an object — never crash the whole run
            findings.append(self._to_finding(record, target))
        return findings

    def _to_finding(self, record: dict, target: str) -> Finding:
        url = record.get("url") or record.get("input") or target
        host = urlparse(url).hostname or ""
        status = record.get("status-code") or record.get("status_code") or 0
        title = record.get("title") or ""
        tech = record.get("tech") or record.get("technologies") or []
        webserver = record.get("webserver") or record.get("web-server") or ""
        cdn = bool(record.get("cdn") or record.get("cdn-name"))

        notes: list[str] = []
        if webserver:
            notes.append(f"server={webserver}")
        if tech:
            notes.append("tech=[" + ", ".join(str(t) for t in tech[:8]) + "]")
        if cdn:
            notes.append("CDN")

        return Finding(
            scanner=self.name, category=self.category,
            target=target, host=host, endpoint=url,
            name=f"Live host: {host} (HTTP {status})" + (f" — {title}" if title else ""),
            description=(
                f"httpx confirmed {url} is live (HTTP {status})."
                + (f" Title: '{title}'." if title else "")
                + (f" {'; '.join(notes)}." if notes else "")
            ),
            severity=Severity.INFO,
            tags=["recon", "httpx", "live-host", f"status-{status}"]
            + (["cdn"] if cdn else []),
            remediation=(
                "Include in authenticated scan scope; "
                "check for exposed API versions and server-header disclosure."
            ),
            raw={"template-id": f"httpx-{host}-{status}", **record},
            oracle_type=OracleType.CONTRACT,
        )
