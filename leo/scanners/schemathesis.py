"""Schemathesis adapter — stateful, schema-driven API fuzzing.

Schemathesis: https://github.com/schemathesis/schemathesis

Generates test cases from an OpenAPI or GraphQL schema and replays stateful
producer→consumer sequences (CREATE → READ → DELETE → READ) to catch BOPLA
(Broken Object Property Level Authorization), use-after-delete, unexpected 5xx
errors, and schema-contract violations. Marked ``active_only`` because it sends
real HTTP requests to every schema endpoint.
"""

from __future__ import annotations
import logging

import json
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, OracleType, Severity
from .base import BaseScanner, extract_auth


class SchemathesisScanner(BaseScanner):
    """Run Schemathesis schema-driven fuzzing and normalize check failures."""

    name = "schemathesis"
    category = "api-fuzz"
    binary = "schemathesis"
    install_hint = (
        "Install with: pip install schemathesis  "
        "(invoke as `schemathesis run` or `st run`)."
    )
    default_timeout = 900
    active_only = True  # sends requests to every schema endpoint — authorized targets only
    # Needs an OpenAPI/GraphQL *schema URL* as its target — the automatic set only has
    # the apex URL, so a blanket run always fails to load a schema. Excluded from the
    # auto set; runs only via its dedicated path once a schema URL is known/ingested.
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Run ``schemathesis run`` against an OpenAPI or GraphQL schema URL.

        The ``target`` must be the schema URL
        (e.g. ``https://api.example.com/openapi.json``).

        Optional options:
          * ``base_url``: override the server URL embedded in the schema
          * ``checks``: comma-separated checks (default ``all``)
          * ``max_examples``: Hypothesis budget per endpoint (default 25)
          * ``workers``: parallel test workers (default 2)
          * ``stateful``: run stateful producer→consumer sequences (default True)
          * ``auth_headers`` / ``auth_cookies``: inject session
        """
        cmd = [
            self.binary, "run", target,
            "--report", str(output_path),
            "--no-color",
            "--checks", str(options.get("checks", "all")),
            "--max-examples", str(options.get("max_examples", 25)),
            "--workers", str(options.get("workers", 2)),
        ]
        if options.get("base_url"):
            cmd += ["--base-url", str(options["base_url"])]
        if options.get("stateful", True):
            cmd += ["--stateful", "all"]

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            cmd += ["-H", f"{name}: {value}"]
        if cookies:
            cmd += ["-H", "Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items())]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse Schemathesis JSON report into schema-violation findings."""
        raw = raw.strip()
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return []
        if not isinstance(data, dict):
            return []  # valid JSON but not the expected report object
        host = urlparse(target).hostname or ""
        findings: list[Finding] = []
        for result in data.get("results", []) or []:
            if not isinstance(result, dict):
                continue
            endpoint = result.get("endpoint") or {}
            if isinstance(endpoint, dict):
                method = endpoint.get("method", "").upper()
                path = endpoint.get("path", "")
            else:
                method, path = "", str(endpoint)
            for check in result.get("checks", []) or []:
                if not isinstance(check, dict):
                    continue
                # Only report failures, not passes.
                val = str(check.get("value") or "").upper()
                if val not in ("FAILURE", "ERROR"):
                    continue
                findings.append(self._to_finding(result, check, method, path, target, host))
        return findings

    def _to_finding(
        self, result: dict, check: dict,
        method: str, path: str, target: str, host: str,
    ) -> Finding:
        check_name = check.get("name") or "unknown_check"
        message = str(check.get("message") or "")[:300]
        response = check.get("response") or result.get("status") or {}
        http_status = (
            response.get("status_code") or response.get("http_status_code")
            if isinstance(response, dict) else None
        )

        is_5xx = isinstance(http_status, int) and http_status >= 500
        oracle = OracleType.BINARY if is_5xx else OracleType.CONTENT
        severity = Severity.HIGH if is_5xx else Severity.MEDIUM
        ep_label = f"{method} {path}" if method and path else target

        return Finding(
            scanner=self.name, category=self.category,
            target=target, host=host, endpoint=ep_label,
            name=f"Schemathesis: {check_name} — {ep_label}",
            description=(
                f"Schemathesis check '{check_name}' failed on {ep_label}."
                + (f" HTTP {http_status}." if http_status else "")
                + (f" {message}" if message else "")
            ),
            severity=severity,
            tags=["api-fuzz", "schemathesis", "schema", check_name]
            + (["server-error"] if is_5xx else []),
            references=["https://schemathesis.readthedocs.io/en/stable/checks.html"],
            remediation=(
                "5xx responses indicate the server crashes on valid schema input — "
                "fix the underlying error. Schema violations indicate undocumented "
                "or inconsistent API behaviour that should be corrected in the spec."
            ),
            raw={
                "template-id": f"schemathesis-{check_name}-{method}-{path}",
                "check": check_name, "method": method, "path": path,
                "message": message, "http_status": http_status,
            },
            oracle_type=oracle,
        )
