"""Registry of available scanner adapters.

Add a new scanner by importing it and appending an instance to ``_SCANNERS``.
Nothing else in the codebase needs to change.
"""

from __future__ import annotations

from .alterx import AlterxScanner
from .amass import AmassScanner
from .arjun import ArjunScanner
from .base import BaseScanner
from .clairvoyance import ClairvoyanceScanner
from .commix import CommixScanner
from .crlfuzz import CrlfuzzScanner
from .dalfox import DalfoxScanner
from .dirsearch import DirsearchScanner
from .dnsx import DnsxScanner
from .feroxbuster import FeroxbusterScanner
from .ffuf import FfufScanner
from .gau import GauScanner
from .gf import GfScanner
from .gobuster_vhost import GobusterVhostScanner
from .gopherus import GopherusScanner
from .hakoriginfinder import HakoriginfinderScanner
from .gospider import GospiderScanner
from .gowitness import GowitnessScanner
from .httpx_probe import HttpxProbeScanner
from .jwt_tool import JwtToolScanner
from .katana import KatanaScanner
from .kiterunner import KiterunnerScanner
from .naabu import NaabuScanner
from .nikto import NiktoScanner
from .nmap import NmapScanner
from .nomore403 import Nomore403Scanner
from .nuclei import NucleiScanner
from .paramspider import ParamSpiderScanner
from .puredns import PurednsScanner
from .retirejs import RetireJsScanner
from .s3scanner import S3ScannerScanner
from .schemathesis import SchemathesisScanner
from .sqlmap import SqlmapScanner
from .sstimap import SstimapScanner
from .subfinder import SubfinderScanner
from .testssl import TestsslScanner
from .trivy import TrivyScanner
from .unfurl import UnfurlScanner
from .wafw00f import Wafw00fScanner
from .wapiti import WapitiScanner
from .wpscan import WpscanScanner
from .zap import ZapApiScanner, ZapFullScanner, ZapScanner

# Instantiated once; adapters are stateless.
_SCANNERS: dict[str, BaseScanner] = {
    s.name: s
    for s in (
        NucleiScanner(),
        FfufScanner(),
        KatanaScanner(),
        DalfoxScanner(),
        ZapScanner(),
        ZapFullScanner(),
        ZapApiScanner(),
        TrivyScanner(),
        NaabuScanner(),
        # New adapters from TOOLS.md
        SubfinderScanner(),
        HttpxProbeScanner(),
        SqlmapScanner(),
        SchemathesisScanner(),
        # hexstrike surface-harvest fleet: passive archive URL/param mining
        # (gau, paramspider) auto-join the blanket set and emit endpoints_detail;
        # arjun is active + URL-scoped (blanket_runnable=False → dedicated stage only).
        GauScanner(),
        ParamSpiderScanner(),
        ArjunScanner(),
        # Formalized adapters (were inline shell in server/tools/standalone.py):
        # amass is off-blanket (slow API calls, subfinder is default); feroxbuster
        # joins the blanket set (recursive discovery); dirsearch off-blanket (dupes
        # ffuf/ferox unless targeted at extension leaks).
        AmassScanner(),
        FeroxbusterScanner(),
        DirsearchScanner(),
        # wafw00f binary — wider vendor corpus than in-process wafdetect.py;
        # fed by ``wafw00f_detect`` MCP tool → yields bypass_strategy label.
        Wafw00fScanner(),
        # ULTRA heavy fleet (blanket_runnable=False; the ultra harness aims them
        # at the reachability-resolved origin — see docs/ULTRA_PLAN.md phase 2/3).
        NmapScanner(),
        TestsslScanner(),
        WpscanScanner(),
        NiktoScanner(),
        WapitiScanner(),
        GobusterVhostScanner(),  # vhost/no-WAF-mirror discovery — origin-aimed
        RetireJsScanner(),  # JS-directory target — registered, not in the URL fleet
        # Specialist adapters (blanket_runnable=False — dedicated stage only):
        ClairvoyanceScanner(),  # GraphQL schema recovery (needs GQL endpoint)
        KiterunnerScanner(),   # API route discovery (needs wordlist)
        PurednsScanner(),      # wildcard-filtered DNS resolution (needs input list)
        GopherusScanner(),     # gopher SSRF payload generator (pure Python)
        GowitnessScanner(),    # mass web screenshots (needs URL list)
        # URL/DNS analysis fleet (blanket_runnable=False — needs caller input):
        GfScanner(),           # pattern-grep URL params (ssrf/lfi/xss/idor)
        DnsxScanner(),         # bulk DNS resolution + record enumeration
        GospiderScanner(),     # web spider (robots/sitemap/JS links)
        S3ScannerScanner(),    # S3 bucket permission audit
        UnfurlScanner(),       # URL decomposition (keys/domains/paths)
        # Injection/exploitation adapters (blanket_runnable=False — need specific targets):
        SstimapScanner(),      # SSTI detection + exploitation (injectable param)
        CrlfuzzScanner(),      # CRLF injection detection (URL or URL list)
        CommixScanner(),       # OS command injection detection + exploitation
        JwtToolScanner(),      # JWT security testing (needs a JWT token)
        Nomore403Scanner(),    # 403 bypass via 20+ techniques (needs 403 URL)
        # Recon specialist adapters (blanket_runnable=False — need host/subdomain list):
        HakoriginfinderScanner(),  # origin IP discovery behind CDN/WAF
        AlterxScanner(),       # subdomain permutation wordlist generation
    )
}


def get_scanner(name: str) -> BaseScanner:
    """Return the adapter registered under ``name``.

    Raises:
        KeyError: if no scanner is registered with that name.
    """
    try:
        return _SCANNERS[name]
    except KeyError as exc:
        raise KeyError(
            f"Unknown scanner '{name}'. Available: {', '.join(sorted(_SCANNERS))}"
        ) from exc


def all_scanners() -> list[BaseScanner]:
    """Return every registered scanner adapter."""
    return list(_SCANNERS.values())


def blanket_scanners() -> list[BaseScanner]:
    """Adapters safe to launch in the automatic "run everything" set.

    Installed + implemented + :attr:`~BaseScanner.blanket_runnable`. Excludes adapters
    that need caller-supplied input (schemathesis's schema URL), so they SKIP cleanly
    from ``full_scan``/``quick_scan``/``scan`` instead of always-FAILing on a bad
    invocation. Discovery/js-recon/exposure engines are appended by the callers.
    """
    return [
        s for s in _SCANNERS.values()
        if s.is_installed() and s.implemented and s.blanket_runnable
    ]


def blanket_scanner_options(names: list[str]) -> dict[str, dict]:
    """Merge each named adapter's static :meth:`BaseScanner.blanket_options`.

    Returns a ``scanner_options`` map carrying only the adapters that declare a
    non-empty default (e.g. ``{"naabu": {"ports": "6379,..."}}``), so the orchestrator
    provisions the required inputs those scanners would otherwise error without.
    """
    wanted = set(names)
    out: dict[str, dict] = {}
    for s in _SCANNERS.values():
        if s.name in wanted:
            opts = s.blanket_options()
            if opts:
                out[s.name] = dict(opts)
    return out


def scanner_names() -> list[str]:
    """Return the names of every registered scanner."""
    return list(_SCANNERS.keys())
