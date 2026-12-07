"""sstimap adapter — Server-Side Template Injection detection and exploitation.

SSTImap: https://github.com/vladko312/SSTImap

Active testing — injects template payloads into parameters to detect and exploit
SSTI across 20+ template engines (Jinja2, Twig, Mako, Freemarker, Velocity,
Pebble, Smarty, etc.). Requires a URL with injectable parameters, so
``blanket_runnable=False``: runs from its dedicated MCP tool or deep-scan stage,
never in the domain-level blanket set.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Finding, OracleType, Severity
from .base import BaseScanner, extract_auth

# Patterns in sstimap console output.
_IDENTIFIED_RE = re.compile(
    r"(?:Identified|Confirmed|Detected)\s+(?:engine|injection)[:\s]*(?P<engine>[^\n]+)",
    re.IGNORECASE,
)
_RCE_RE = re.compile(
    r"(?:Remote code execution|RCE|OS command execution|Code evaluation)\s*(?:confirmed|available|succeeded)",
    re.IGNORECASE,
)
_ENGINE_RE = re.compile(
    r"\[\+\]\s*(?P<engine>Jinja2|Twig|Mako|Freemarker|Velocity|Pebble|Smarty|"
    r"Jade|Slim|ERB|EJS|Tornado|Nunjucks|Marko|Dust|Handlebars|Mustache|"
    r"Thymeleaf|Groovy|Razor|Genshi|Cheetah)",
    re.IGNORECASE,
)
_PARAM_RE = re.compile(r"parameter[:\s]+['\"]?(?P<param>\S+?)['\"]?[\s,]", re.IGNORECASE)


class SstimapScanner(BaseScanner):
    """Detect and exploit SSTI via sstimap against a URL with injectable params."""

    name = "sstimap"
    category = "injection"
    binary = "sstimap"
    install_hint = (
        "Install with: pip install sstimap  or  "
        "git clone https://github.com/vladko312/SSTImap && "
        "alias sstimap='python SSTImap/sstimap.py'. "
        "Requires Python 3.x. Active testing — authorized targets only."
    )
    default_timeout = 300
    active_only = True
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Build a non-interactive sstimap run.

        Optional options:
          * ``data``: POST body string for POST-parameter injection
          * ``param``: test only this specific parameter
          * ``level``: test depth 1-5 (default 3)
          * ``technique``: all/render/blind/code (default all)
          * ``forms``: also crawl and test HTML form parameters (default True)
          * ``auth_headers`` / ``auth_cookies``: inject a session
        """
        level = int(options.get("level", 3))
        cmd = [
            self.binary,
            "-u", target,
            "--level", str(level),
            "--batch",
        ]
        technique = options.get("technique")
        if technique:
            cmd += ["--technique", str(technique)]
        if options.get("forms", True):
            cmd.append("--forms")
        if options.get("data"):
            cmd += ["-d", str(options["data"])]
        if options.get("param"):
            cmd += ["-p", str(options["param"])]

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            cmd += ["-H", f"{name}: {value}"]
        if cookies:
            cmd += ["--cookie", "; ".join(f"{k}={v}" for k, v in cookies.items())]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse sstimap stdout for confirmed SSTI engine identifications."""
        if not raw.strip():
            return []
        findings: list[Finding] = []
        seen: set[str] = set()
        has_rce = bool(_RCE_RE.search(raw))

        # Extract parameter name if mentioned
        param_match = _PARAM_RE.search(raw)
        param = param_match.group("param") if param_match else ""

        # Collect identified engines from [+] lines and explicit identification
        engines: set[str] = set()
        for m in _IDENTIFIED_RE.finditer(raw):
            engines.add(m.group("engine").strip())
        for m in _ENGINE_RE.finditer(raw):
            engines.add(m.group("engine").strip())

        for engine in engines:
            key = f"{engine.lower()}|{param}"
            if key in seen:
                continue
            seen.add(key)
            severity = Severity.CRITICAL if has_rce else Severity.HIGH
            where = f" in parameter '{param}'" if param else ""
            findings.append(Finding(
                scanner=self.name, category=self.category,
                target=target, host="", endpoint=target,
                name=f"SSTI: {engine} engine{where}",
                description=(
                    f"sstimap {'confirmed RCE via' if has_rce else 'identified'} "
                    f"{engine} template injection{where} on {target}."
                    + (" Remote code execution is achievable." if has_rce else "")
                ),
                severity=severity,
                cve_ids=[],
                tags=["ssti", "injection", "a03", "rce" if has_rce else "confirmed"],
                references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection"],
                remediation=(
                    "Never pass user input directly into template rendering. "
                    "Use sandboxed template environments. "
                    "Apply strict input validation on all parameters reaching template engines."
                ),
                raw={
                    "template-id": f"sstimap-ssti-{engine.lower().replace(' ', '-')}",
                    "engine": engine, "param": param, "rce": has_rce,
                },
                oracle_type=OracleType.BINARY,
            ))

        # If no engine detected but "[+]" lines suggest vulnerability
        if not findings:
            for line in raw.splitlines():
                if "[+]" in line and any(kw in line.lower() for kw in ("vulnerable", "injectable", "injection")):
                    findings.append(Finding(
                        scanner=self.name, category=self.category,
                        target=target, host="", endpoint=target,
                        name="Possible SSTI detected",
                        description=f"sstimap detected a potential SSTI on {target}: {line.strip()[:300]}",
                        severity=Severity.HIGH,
                        tags=["ssti", "injection", "a03"],
                        references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection"],
                        remediation="Review the affected endpoint for template injection.",
                        raw={"template-id": "sstimap-ssti-generic", "line": line.strip()},
                        oracle_type=OracleType.CONTENT,
                    ))
                    break
        return findings
