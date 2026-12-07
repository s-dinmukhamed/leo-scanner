"""sqlmap adapter — SQL injection detection and confirmation (P4 staging only).

sqlmap: https://github.com/sqlmapproject/sqlmap

Active testing — fires injection payloads. ``active_only = True`` excludes this
adapter from the passive profile; it runs only when the caller explicitly passes
``active=True`` and the target is a confirmed staging environment.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner, extract_auth

# Patterns in sqlmap's text output (works for both --batch stdout and log files).
# sqlmap renders the place as "(GET)"/"(POST)" for query/body params but as
# "((custom) HEADER)"/"((custom) COOKIE)"/"#1* ((custom) POST)" for header/cookie/
# numbered injection points — so tolerate a leading "(custom)" and nested parens
# and capture the trailing method token (else confirmed header/cookie SQLi is dropped).
_PARAM_RE = re.compile(
    r"Parameter:\s*(?P<param>.+?)\s*\(+\s*(?:\(?custom\)?\s*)?(?P<method>[A-Za-z]+)\s*\)+",
    re.IGNORECASE,
)
_TYPE_RE = re.compile(r"Type:\s*(?P<type>[^\n]+)", re.IGNORECASE)
_TITLE_RE = re.compile(r"Title:\s*(?P<title>[^\n]+)", re.IGNORECASE)
_PAYLOAD_RE = re.compile(r"Payload:\s*(?P<payload>[^\n]+)", re.IGNORECASE)
_DBMS_RE = re.compile(
    r"(?:back-end DBMS is|identified the back-end DBMS as)\s+(?P<dbms>[^\n]+)",
    re.IGNORECASE,
)


class SqlmapScanner(BaseScanner):
    """Run sqlmap in non-interactive batch mode and normalize confirmed SQLi findings."""

    name = "sqlmap"
    category = "dast"
    binary = "sqlmap"
    install_hint = (
        "Install with: pip install sqlmap  or  "
        "git clone https://github.com/sqlmapproject/sqlmap && "
        "alias sqlmap='python sqlmap/sqlmap.py'. "
        "Requires Python 3.x. Active testing — staging targets only."
    )
    default_timeout = 1200
    active_only = True  # sends injection payloads → staging/authorized targets only

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Build a sqlmap batch run.

        Optional options:
          * ``deep``: raise coverage — level 3 / risk 2 / crawl 2 (tests header,
            cookie, User-Agent and higher-order injection points the level-1 default
            never reaches). Explicit ``level``/``risk``/``crawl`` still override.
          * ``level``: test depth 1–5 (default 1, or 3 with ``deep``)
          * ``risk``: risk level 1–3 (default 1, or 2 with ``deep``)
          * ``forms``: also test HTML form parameters (default True)
          * ``crawl``: crawl depth before injection tests (default 0, or 2 with ``deep``)
          * ``dbms``: hint the DBMS to speed detection (e.g. ``"mysql"``)
          * ``data``: POST body string (for POST-parameter injection)
          * ``param``: test only this parameter (surgical — reduces footprint)
          * ``targets_file``: bulk mode — a file of URLs (one per line) to test
            instead of the single ``-u`` target (used by the deep-scan chain)
          * ``auth_headers`` / ``auth_cookies``: inject a session for authenticated tests
        """
        output_dir = str(output_path) + "_sqlmap"
        deep = bool(options.get("deep") or options.get("aggressive"))
        level = options.get("level", 3 if deep else 1)
        risk = options.get("risk", 2 if deep else 1)
        crawl = options.get("crawl", 2 if deep else 0)
        cmd = [self.binary]
        # Bulk mode (``-m``) and single-URL mode (``-u``) are mutually exclusive;
        # the deep-scan chain feeds a discovered-URL list via ``targets_file``.
        targets_file = options.get("targets_file")
        if targets_file:
            cmd += ["-m", str(targets_file)]
        else:
            cmd += ["-u", target]
        cmd += [
            "--batch",          # never prompt
            "--level", str(level),
            "--risk", str(risk),
            "--output-dir", output_dir,
            "--disable-coloring",
        ]
        if options.get("forms", True):
            cmd.append("--forms")
        if crawl:
            cmd += ["--crawl", str(crawl)]
        if options.get("dbms"):
            cmd += ["--dbms", str(options["dbms"])]
        if options.get("data"):
            cmd += ["--data", str(options["data"])]
        if options.get("param"):
            cmd += ["-p", str(options["param"])]

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            cmd += ["-H", f"{name}: {value}"]
        if cookies:
            cmd += ["--cookie", "; ".join(f"{k}={v}" for k, v in cookies.items())]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse sqlmap stdout/log for confirmed SQL injection parameter blocks."""
        if not raw.strip():
            return []
        dbms_match = _DBMS_RE.search(raw)
        dbms = dbms_match.group("dbms").strip() if dbms_match else ""
        findings: list[Finding] = []
        # Each "Parameter: X (METHOD)" block describes one injectable parameter;
        # it may contain multiple injection type/title/payload triplets.
        param_matches = list(_PARAM_RE.finditer(raw))
        for idx, pm in enumerate(param_matches):
            param = pm.group("param").strip()
            method = pm.group("method").upper()
            block_start = pm.end()
            block_end = param_matches[idx + 1].start() if idx + 1 < len(param_matches) else len(raw)
            block = raw[block_start:block_end]
            types = _TYPE_RE.findall(block)
            titles = _TITLE_RE.findall(block)
            payloads = _PAYLOAD_RE.findall(block)
            for i, inj_type in enumerate(types):
                title = titles[i].strip() if i < len(titles) else inj_type.strip()
                payload = payloads[i].strip() if i < len(payloads) else ""
                findings.append(self._make_finding(
                    target, param, method, inj_type.strip(), title, payload, dbms,
                ))
        return findings

    def _make_finding(
        self, target: str, param: str, method: str,
        inj_type: str, title: str, payload: str, dbms: str,
    ) -> Finding:
        low = inj_type.lower()
        if "union" in low or "error" in low or "stacked" in low:
            severity = Severity.CRITICAL
        else:
            severity = Severity.HIGH
        return Finding(
            scanner=self.name, category=self.category,
            target=target, host="", endpoint=target,
            name=f"SQL Injection: {method} parameter '{param}' ({title})",
            description=(
                f"sqlmap confirmed SQL injection in {method} parameter '{param}' on {target}. "
                f"Injection type: {inj_type}."
                + (f" Backend DBMS: {dbms}." if dbms else "")
                + (f" Example payload: {payload[:250]}." if payload else "")
            ),
            severity=severity,
            cve_ids=[],
            tags=["sqli", "injection", "dast", "a03", "confirmed"],
            references=["https://owasp.org/www-community/attacks/SQL_Injection"],
            remediation=(
                "Use parameterized queries / prepared statements. "
                "Never interpolate user input into SQL strings. "
                "Apply principle of least privilege on the database user."
            ),
            raw={
                "template-id": f"sqlmap-sqli-{method.lower()}-{param}",
                "param": param, "method": method, "injection_type": inj_type,
                "payload": payload, "dbms": dbms,
            },
            oracle_type=OracleType.BINARY,
        )
