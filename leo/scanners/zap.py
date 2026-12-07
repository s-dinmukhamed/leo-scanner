"""OWASP ZAP adapter — baseline, full (active DAST), and API scan modes.

ZAP: https://www.zaproxy.org/

Three scanner classes, all sharing the same JSON output parser:

* **ZapScanner** (``zap``) — passive baseline via ``zap-baseline.py``.
  Blanket-runnable, safe for prod.
* **ZapFullScanner** (``zap-full``) — active DAST via ``zap-full-scan.py``.
  Fires attack payloads (SQLi, XSS, etc.). ``active_only=True``.
* **ZapApiScanner** (``zap-api``) — API-specific via ``zap-api-scan.py``.
  Requires an OpenAPI/GraphQL/SOAP spec URL as target.

All three auto-detect Docker (``ghcr.io/zaproxy/zaproxy:weekly``) when the
native Python scripts aren't on PATH.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, OracleType, Severity, ScannerStatus
from .base import BaseScanner

_ZAP_WRK = Path("/zap/wrk")
_ZAP_DOCKER_IMAGE = "ghcr.io/zaproxy/zaproxy:weekly"

logger = logging.getLogger(__name__)

_DOCKER_FAIL_KW = ("docker", "pull", "container", "daemon", "ghcr", "registry", "unauthorized")
_PYENV_FAIL_KW = ("pkg_resources", "setuptools", "ModuleNotFoundError", "ImportError")

_TAG_RE = re.compile(r"<[^>]+>")
_RISKCODE = {"0": Severity.INFO, "1": Severity.LOW, "2": Severity.MEDIUM, "3": Severity.HIGH}


def _text(html: str) -> str:
    """Flatten ZAP's HTML-ish description/solution fields into plain text."""
    return re.sub(r"\s+", " ", _TAG_RE.sub(" ", html or "")).strip()


def _docker_available() -> bool:
    """Check if Docker is running and the ZAP image is pulled."""
    try:
        r = subprocess.run(
            ["docker", "image", "inspect", _ZAP_DOCKER_IMAGE],
            stdin=subprocess.DEVNULL,
            capture_output=True, timeout=10, check=False,
        )
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def alert_to_finding(
    alert: dict, host: str, target: str, scanner_name: str = "zap",
) -> Finding:
    """Convert a single ZAP alert dict into a :class:`Finding`.

    Shared by CLI scanner adapters and the daemon API client so parsing stays
    in one place regardless of how the alert was obtained.
    """
    instances = alert.get("instances") or []
    first = instances[0] if instances else None
    endpoint = (first.get("uri") if isinstance(first, dict) else None) or alert.get("@name") or target
    riskdesc = str(alert.get("riskdesc") or "")
    severity = Severity.from_str(riskdesc.split(" ")[0]) if riskdesc else Severity.UNKNOWN
    if severity is Severity.UNKNOWN:
        severity = _RISKCODE.get(str(alert.get("riskcode", "")), Severity.UNKNOWN)

    cwe = str(alert.get("cweid", "")).strip()
    ref = _text(alert.get("reference", ""))
    alert_ref = alert.get("alertRef") or alert.get("pluginid") or alert.get("alert", "")
    return Finding(
        scanner=scanner_name, category="dast", target=target,
        host=host, endpoint=endpoint,
        name=alert.get("name") or alert.get("alert") or "ZAP alert",
        description=_text(alert.get("desc", ""))[:300],
        severity=severity,
        tags=["zap", "dast"] + ([f"cwe-{cwe}"] if cwe and cwe != "-1" else []),
        references=[ref] if ref else [],
        remediation=_text(alert.get("solution", ""))[:300] or None,
        raw={
            "template-id": f"zap-{alert_ref}-{endpoint}",
            "alertRef": alert_ref, "cweid": cwe, "wascid": alert.get("wascid"),
            "confidence": alert.get("confidence"), "instances": len(instances),
        },
        oracle_type=OracleType.CONTENT,
    )


class ZapScanner(BaseScanner):
    """Run ZAP's headless baseline scan (passive) and normalize its JSON alerts."""

    name = "zap"
    category = "dast"
    binary = "zap-baseline.py"
    install_hint = (
        "Install OWASP ZAP: 'docker pull ghcr.io/zaproxy/zaproxy:weekly' "
        "(or install natively — https://www.zaproxy.org/download/)."
    )
    default_timeout = 1200

    @staticmethod
    def _in_container() -> bool:
        return os.environ.get("IS_CONTAINERIZED", "").lower() in ("1", "true", "yes")

    def _use_docker(self) -> bool:
        """True when native binary missing but Docker image available."""
        return not shutil.which(self.binary) and _docker_available()

    def is_installed(self) -> bool:
        return shutil.which(self.binary) is not None or _docker_available()

    async def run(self, target: str, work_dir: Path, timeout: int | None = None, **options):
        result = await super().run(target, work_dir, timeout, **options)

        if self._in_container() and not result.findings:
            cmd = result.command or []
            j_idx = next((i for i, v in enumerate(cmd) if v == "-J"), None)
            if j_idx is not None and j_idx + 1 < len(cmd):
                actual = _ZAP_WRK / Path(cmd[j_idx + 1]).name
                if actual.exists():
                    try:
                        findings = self.parse_output(actual.read_text(errors="replace"), target)
                    except Exception:
                        findings = []
                    if findings is not None:
                        return self._result(ScannerStatus.DONE, findings=findings, command=cmd)

        if result.status == ScannerStatus.FAILED:
            err = (result.error or "").lower()
            if any(kw in err for kw in _DOCKER_FAIL_KW):
                logger.warning("zap unavailable: docker pull failed — %s", result.error)
                return self._result(
                    ScannerStatus.SKIPPED,
                    error="zap unavailable: docker pull failed",
                )
            if any(kw.lower() in err for kw in _PYENV_FAIL_KW):
                logger.warning(
                    "zap unavailable: broken Python env (missing setuptools) — %s",
                    result.error,
                )
                return self._result(
                    ScannerStatus.SKIPPED,
                    error=(
                        "zap unavailable: missing setuptools/pkg_resources in ZAP's "
                        "Python env. Fix: pip install setuptools in the Python used by "
                        "zap-baseline.py"
                    ),
                )
        return result

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        if self._use_docker():
            return self._docker_command(target, output_path, **options)
        out_arg = output_path.name if self._in_container() else str(output_path)
        cmd = [self.binary, "-t", target, "-J", out_arg]
        cmd += self._extra_flags(**options)
        return cmd

    def _docker_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Wrap scan in docker run with volume mount for output."""
        work_dir = str(output_path.parent)
        out_name = output_path.name
        cmd = [
            "docker", "run", "--rm",
            "-v", f"{work_dir}:/zap/wrk:rw",
        ]
        if options.get("auth_headers"):
            for name, val in options["auth_headers"].items():
                cmd += ["-e", f"ZAP_AUTH_HEADER={name}"]
                cmd += ["-e", f"ZAP_AUTH_HEADER_VALUE={val}"]
                break
        cmd += [_ZAP_DOCKER_IMAGE, self.binary, "-t", target, "-J", out_name]
        cmd += self._extra_flags(**options)
        return cmd

    def _extra_flags(self, **options) -> list[str]:
        """Mode-specific CLI flags (overridden by subclasses)."""
        flags: list[str] = []
        if options.get("minutes"):
            flags += ["-m", str(options["minutes"])]
        if options.get("ajax"):
            flags.append("-j")
        return flags

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse a ZAP JSON report (``site[].alerts[]``) into findings."""
        raw = raw.strip()
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            logger.debug("suppressed exception", exc_info=True)
            return []
        if not isinstance(data, dict):
            return []
        findings: list[Finding] = []
        for site in data.get("site", []) or []:
            if not isinstance(site, dict):
                continue
            host = site.get("@host") or urlparse(site.get("@name", target)).hostname or ""
            for alert in site.get("alerts", []) or []:
                if not isinstance(alert, dict):
                    continue
                findings.append(alert_to_finding(alert, host, target, self.name))
        return findings


class ZapFullScanner(ZapScanner):
    """ZAP full active scan — fires attack payloads (SQLi, XSS, CSRF, etc.)."""

    name = "zap-full"
    binary = "zap-full-scan.py"
    install_hint = (
        "Install OWASP ZAP: 'docker pull ghcr.io/zaproxy/zaproxy:weekly' "
        "(or install natively — https://www.zaproxy.org/download/)."
    )
    default_timeout = 3600
    active_only = True
    blanket_runnable = False

    def _extra_flags(self, **options) -> list[str]:
        flags: list[str] = []
        if options.get("minutes"):
            flags += ["-m", str(options["minutes"])]
        if options.get("ajax"):
            flags.append("-j")
        if options.get("policy"):
            flags += ["-P", str(options["policy"])]
        return flags


class ZapApiScanner(ZapScanner):
    """ZAP API scan — schema-driven (OpenAPI/GraphQL/SOAP)."""

    name = "zap-api"
    binary = "zap-api-scan.py"
    install_hint = (
        "Install OWASP ZAP: 'docker pull ghcr.io/zaproxy/zaproxy:weekly' "
        "(or install natively — https://www.zaproxy.org/download/)."
    )
    default_timeout = 1800
    active_only = True
    blanket_runnable = False

    def _extra_flags(self, **options) -> list[str]:
        flags: list[str] = []
        fmt = options.get("format", "openapi")
        flags += ["-f", fmt]
        if options.get("safe"):
            flags.append("-S")
        return flags
