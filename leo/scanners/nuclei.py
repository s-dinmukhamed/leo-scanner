"""Nuclei adapter — template-based DAST with JSON(L) output.

Nuclei: https://github.com/projectdiscovery/nuclei
"""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Finding, OracleType, Severity
from ..oast import nuclei_interaction, stamp_oast
from .base import BaseScanner, extract_auth


class NucleiScanner(BaseScanner):
    """Run Nuclei against a URL and normalize its JSONL findings."""

    name = "nuclei"
    category = "dast"
    binary = "nuclei"
    install_hint = (
        "Install with: go install -v "
        "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest "
        "(or `brew install nuclei`). Then run `nuclei -update-templates`."
    )
    default_timeout = 900

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Build a non-interactive Nuclei run that writes JSONL to ``output_path``.

        Optional ``options``:
          * ``severity``: comma-separated min severities, e.g. ``"medium,high,critical"``
          * ``templates``: path/id passed to ``-t`` to restrict templates
          * ``tags``: comma-separated template tags (``-tags``) to run only a slice
            of the corpus — e.g. ``"exposure,misconfig,default-login,cve,takeover"``.
            Cuts runtime massively vs. all ~6000 templates; used by the WAF-aware
            fast path where a full template flood would only tarpit.
          * ``rate_limit``: requests/second cap (default 150)
          * ``targets_file``: path to a file of URLs (``-l``) — fuzz the whole
            discovered surface instead of a single ``-u`` target
          * ``dast``: enable **active** parameter fuzzing (``-dast``: SQLi/XSS/SSRF/
            cmd-inj/SSTI on parameter *values*). Opt-in: this is active testing.
          * ``interactsh_url``: self-hosted OAST server (``-iserver``) so blind
            classes (blind SSRF/RCE/SQLi) are confirmed out-of-band
          * ``auth_headers`` / ``auth_cookies``: inject a role's session so the
            scan (incl. ``-dast``) runs authenticated against post-login surface.
        """
        cmd = [self.binary]
        if options.get("targets_file"):
            cmd += ["-l", str(options["targets_file"])]
        else:
            cmd += ["-u", target]
        cmd += [
            "-jsonl",                       # one JSON object per line
            "-o", str(output_path),
            "-silent",                      # suppress banner / progress noise
            "-no-color",
            "-disable-update-check",
            "-rate-limit", str(options.get("rate_limit", 150)),
        ]
        # NOTE: nuclei has NO `-tmp-dir` flag (it never has — checked v3.10.0's -h).
        # This used to pass one anyway; under strict systemd sandboxing (ProtectHome=
        # read-only) nuclei rejected the unknown flag and exited 2 with ZERO output on
        # EVERY invocation, silently. The scanner ran the WHOLE TIME with the pipeline
        # reporting "0 findings" indistinguishable from "clean" — this was likely the
        # single largest source of missed crits (nuclei is the primary CVE/exposure/
        # misconfig/default-login/takeover detector). $TMPDIR is already set for the
        # subprocess (BaseScanner._build_env, base.py) and nuclei — a well-behaved Go
        # binary — honors it via the standard os.TempDir() mechanism; no extra flag
        # is needed for scratch-space under the read-only-home sandbox.
        if options.get("severity"):
            cmd += ["-severity", str(options["severity"])]
        if options.get("templates"):
            cmd += ["-t", str(options["templates"])]
        if options.get("tags"):
            cmd += ["-tags", str(options["tags"])]
        if options.get("automatic"):
            # -as: Wappalyzer tech-detection → run only stack-matching templates
            # (e.g. WordPress site → WP templates, not the whole ~6000 corpus).
            # Big runtime cut; severity still filters. Mutually exclusive with -tags,
            # so callers pass one or the other, never both.
            cmd.append("-as")
        if options.get("dast"):
            cmd.append("-dast")             # active value fuzzing (opt-in)
        if options.get("interactsh_url"):
            cmd += ["-iserver", str(options["interactsh_url"])]
            if options.get("interactsh_token"):
                # Auth for the self-hosted collector (-itoken). Never logged.
                cmd += ["-itoken", str(options["interactsh_token"])]

        # Override nuclei's default UA ("Nuclei - Open-Source Vulnerability Scanner")
        # which is logged by every WAF and directly identifies the tool.
        _ua = options.get(
            "user_agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        )
        cmd += ["-H", f"User-Agent: {_ua}"]

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            cmd += ["-H", f"{name}: {value}"]
        if cookies:
            cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items())
            cmd += ["-H", f"Cookie: {cookie_header}"]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse Nuclei JSONL (one JSON object per line) into findings."""
        findings: list[Finding] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                # Tolerate the odd non-JSON status line Nuclei may emit.
                continue
            if not isinstance(record, dict):
                continue  # valid JSON but not an object — never crash the whole run
            findings.append(self._to_finding(record, target))
        return findings

    def _to_finding(self, record: dict, target: str) -> Finding:
        info = record.get("info", {}) or {}
        classification = info.get("classification", {}) or {}

        cvss = classification.get("cvss-score")
        try:
            cvss = float(cvss) if cvss is not None else None
        except (TypeError, ValueError):
            cvss = None

        cve_ids = classification.get("cve-id") or []
        if isinstance(cve_ids, str):
            cve_ids = [cve_ids]

        references = info.get("reference") or []
        if isinstance(references, str):
            references = [references]

        tags = list(info.get("tags") or [])
        # An OOB interaction nuclei correlated against -iserver is the strongest
        # proof (OAST). A blind template that merely matched (even if `oob`-tagged)
        # without a callback is NOT OAST-proved — it stays CONTENT so the gate
        # won't auto-confirm it. Everything else is content/header/status-based.
        interaction = nuclei_interaction(record)
        oracle = OracleType.OAST if interaction is not None else OracleType.CONTENT
        finding = Finding(
            scanner=self.name,
            category=self.category,
            target=target,
            host=record.get("host") or record.get("matched-at") or target,
            endpoint=record.get("matched-at") or record.get("host"),
            name=info.get("name") or record.get("template-id") or "Nuclei match",
            description=info.get("description") or "",
            severity=Severity.from_str(info.get("severity")),
            cvss=cvss,
            cve_ids=[str(c) for c in cve_ids],
            tags=tags,
            references=[str(r) for r in references],
            remediation=info.get("remediation"),
            raw=record,
            oracle_type=oracle,
        )
        if interaction is not None:
            stamp_oast(finding, interaction)
        return finding
