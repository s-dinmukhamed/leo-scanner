"""nmap service/version + NSE adapter.

naabu answers "which ports are open"; nmap answers "what is actually listening
and is it vulnerable" — service/version fingerprinting (``-sV``) plus NSE scripts
(TLS ciphers, HTTP enum, banners, and opt-in ``vuln`` scripts). In the ULTRA
fleet this is aimed at the reachability-resolved origin IP, not the WAF'd
hostname, so it maps the real backend.

Not in the blanket auto-set (slow, and the ultra fleet targets it deliberately at
the origin); parses nmap's ``-oX`` XML.

nmap: https://nmap.org
"""

from __future__ import annotations
import logging

import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

from ..models import Finding, OracleType, Severity
from .base import BaseScanner

#: Safe, informative default NSE scripts (no intrusive exploitation).
_DEFAULT_SCRIPTS = "banner,ssl-cert,ssl-enum-ciphers,http-title,http-headers,http-server-header"

#: Markers in NSE output that indicate a confirmed weakness worth elevating.
_VULN_MARKERS = ("VULNERABLE", "State: VULNERABLE", "sslv2", "sslv3", "TLSv1.0", "TLSv1.1")


class NmapScanner(BaseScanner):
    """Run nmap ``-sV`` + NSE against a host and report services / weaknesses."""

    name = "nmap"
    category = "network"
    binary = "nmap"
    install_hint = "Install with: brew install nmap (or apt-get install nmap)."
    default_timeout = 1200
    blanket_runnable = False  # slow; the ultra fleet aims it at the origin IP explicitly

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Scan ``target``'s services with version detection + safe NSE scripts.

        Options:
          * ``ports``: explicit comma-separated port list (else ``--top-ports``).
          * ``top_ports``: how many top ports to scan when no ``ports`` (default 200).
          * ``scripts``: NSE script spec (default the safe informative set); pass
            ``"vuln"`` (or set ``active``) to add the intrusive vuln category.
          * ``active``: when true, appends the ``vuln`` NSE category.
        """
        host = urlparse(target).hostname or target
        scripts = str(options.get("scripts") or _DEFAULT_SCRIPTS)
        if options.get("active") and "vuln" not in scripts:
            scripts = f"{scripts},vuln"
        cmd = [self.binary, "-sV", "-Pn", "-T4", "-oX", str(output_path)]
        ports = options.get("ports")
        if ports:
            cmd += ["-p", str(ports)]
        else:
            cmd += ["--top-ports", str(int(options.get("top_ports", 200)))]
        cmd += ["--script", scripts, host]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse nmap XML: one INFO per open service, HIGH per NSE weakness."""
        raw = (raw or "").strip()
        if not raw:
            return []
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return []
        findings: list[Finding] = []
        for host_el in root.findall("host"):
            host = _host_label(host_el, target)
            for port_el in host_el.findall("./ports/port"):
                state = port_el.find("state")
                if state is None or state.get("state") != "open":
                    continue
                findings.extend(self._port_findings(host, port_el, target))
            # Host-level scripts (e.g. some vuln scripts attach to the host).
            for script_el in host_el.findall("./hostscript/script"):
                f = self._script_finding(host, None, script_el, target)
                if f is not None:
                    findings.append(f)
        return findings

    def _port_findings(self, host: str, port_el, target: str) -> list[Finding]:
        portid = port_el.get("portid", "?")
        svc = port_el.find("service")
        name = (svc.get("name") if svc is not None else "") or "unknown"
        product = (svc.get("product") if svc is not None else "") or ""
        version = (svc.get("version") if svc is not None else "") or ""
        banner = " ".join(p for p in (product, version) if p).strip()
        label = f"{name}" + (f" ({banner})" if banner else "")
        out: list[Finding] = [
            Finding(
                scanner=self.name, category=self.category,
                target=f"{host}:{portid}", host=host, endpoint=f"{host}:{portid}",
                name=f"Service on {host}:{portid} — {label}",
                description=(
                    f"nmap fingerprinted {name} on TCP {portid} of {host}"
                    + (f" ({banner})." if banner else ".")
                ),
                severity=Severity.INFO,
                tags=["network", "nmap", "service", f"port-{portid}"],
                remediation="Confirm the service must be internet-reachable; firewall if not.",
                raw={"template-id": f"nmap-{host}-{portid}", "port": portid,
                     "service": name, "product": product, "version": version},
                oracle_type=OracleType.CONTRACT,
            )
        ]
        for script_el in port_el.findall("script"):
            f = self._script_finding(host, portid, script_el, target)
            if f is not None:
                out.append(f)
        return out

    def _script_finding(self, host, portid, script_el, target) -> Finding | None:
        sid = script_el.get("id", "")
        output = script_el.get("output", "") or ""
        if not any(m.lower() in output.lower() for m in _VULN_MARKERS):
            return None
        where = f"{host}:{portid}" if portid else host
        return Finding(
            scanner=self.name, category=self.category,
            target=where, host=host, endpoint=where,
            name=f"NSE weakness on {where} — {sid}",
            description=f"nmap NSE script '{sid}' flagged a weakness:\n{output.strip()[:600]}",
            severity=Severity.HIGH,
            tags=["network", "nmap", "nse", sid],
            remediation="Review the NSE finding; patch/disable the weak protocol or service.",
            raw={"template-id": f"nmap-{sid}-{where}", "script": sid, "output": output[:2000]},
            oracle_type=OracleType.CONTENT,
        )


def _host_label(host_el, target: str) -> str:
    """Best hostname/IP label for a scanned host element."""
    hn = host_el.find("./hostnames/hostname")
    if hn is not None and hn.get("name"):
        return hn.get("name")
    for addr in host_el.findall("address"):
        if addr.get("addr"):
            return addr.get("addr")
    return urlparse(target).hostname or target
