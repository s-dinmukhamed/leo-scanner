"""Reconstruction stubs for deep-scan stage symbols lost in the rebrand.

``docs/MISSING_MODULES.md`` catalogued the 32 missing ``leo.*`` modules, but the
deep-scan orchestrator also expects ~21 stage-level symbols (recon fan-out
stages, WordPress/CMS probes, an LLM red-team stage, the command-injection
scanner) that were lost with them. :func:`leo.deepscan.orchestration.bindings`
snapshots them off the orchestrator namespace, so every name must exist or the
package will not import.

Each stub here preserves the exact call signature and return arity the
orchestration layer unpacks, logs a one-time warning, and returns an empty
result — the scan runs end-to-end and simply reports these stages as skipped,
instead of crashing. Replace a stub with real logic to restore that stage.
"""

from __future__ import annotations

from typing import Any

from ..._recon_stub import StubResult, stub_warn

__all__ = [
    "CmdInjectScanner",
    "_admin_panel_discovery",
    "_historical_urls",
    "_openapi_ingest",
    "_robots_txt_recon",
    "_stage_js_config_hosts",
    "_stage_wordlist_builder",
    "_stage_apk_recon",
    "_stage_asn_vhost_hunt",
    "_stage_cert_san",
    "_stage_passive_subdomains",
    "_stage_recon_loop",
    "_stage_recursive_subdomains",
    "_stage_sibling_domains",
    "_stage_multi_engine_dorking",
    "_stage_cms_version_cve",
    "_stage_servicenow_rce",
    "_stage_wordpress_userenum",
    "_stage_wordpress_xmlrpc",
    "_stage_wp_batch_rce",
    "_stage_llm_redteam",
]


def _stats(name: str, **extra: Any) -> dict:
    s = {"ok": True, "skipped": "stub", "findings": 0, "stub_stage": name}
    s.update(extra)
    return s


# --- 3-tuple stages: (findings, stats, endpoints_to_merge) -------------------

async def _admin_panel_discovery(job: Any, endpoint_map: Any, *a: Any, **k: Any):
    stub_warn("deepscan._admin_panel_discovery")
    return [], _stats("admin_panel_discovery"), []


async def _historical_urls(endpoint_map: Any, *a: Any, **k: Any):
    stub_warn("deepscan._historical_urls")
    return [], _stats("historical_urls", recovered=0), []


async def _openapi_ingest(endpoint_map: Any, *a: Any, **k: Any):
    stub_warn("deepscan._openapi_ingest")
    return [], _stats("openapi_ingest"), []


async def _robots_txt_recon(endpoint_map: Any, *a: Any, **k: Any):
    stub_warn("deepscan._robots_txt_recon")
    return [], _stats("robots_txt_recon"), []


async def _stage_js_config_hosts(job: Any, endpoint_map: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_js_config_hosts")
    return [], _stats("js_config_hosts"), []


# --- 3-tuple: (findings, stats, wordlist) ------------------------------------

async def _stage_wordlist_builder(job: Any, endpoint_map: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_wordlist_builder")
    return [], _stats("wordlist_builder", words=0), []


# --- 2-tuple stages: (findings, stats) ---------------------------------------

async def _stage_apk_recon(job: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_apk_recon")
    return [], _stats("apk_recon")


async def _stage_asn_vhost_hunt(job: Any, wordlist: Any = None, *a: Any, **k: Any):
    stub_warn("deepscan._stage_asn_vhost_hunt")
    return [], _stats("asn_vhost_hunt")


async def _stage_cert_san(job: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_cert_san")
    return [], _stats("cert_san", in_scope_hosts=0)


async def _stage_passive_subdomains(job: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_passive_subdomains")
    return [], _stats("passive_subdomains", new_in_scope_hosts=0)


async def _stage_recon_loop(*a: Any, **k: Any):
    stub_warn("deepscan._stage_recon_loop")
    return [], _stats("recon_loop")


async def _stage_recursive_subdomains(job: Any, wordlist: Any = None, *a: Any, **k: Any):
    stub_warn("deepscan._stage_recursive_subdomains")
    return [], _stats("recursive_subdomains")


async def _stage_sibling_domains(job: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_sibling_domains")
    return [], _stats("sibling_domains", sibling_domains=0)


async def _stage_multi_engine_dorking(job: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_multi_engine_dorking")
    return [], _stats("multi_engine_dorking")


# --- _run_stage-style 2-tuple stages: (findings, stats) ----------------------

async def _stage_cms_version_cve(job: Any, endpoint_map: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_cms_version_cve")
    return [], _stats("cms_version_cve")


async def _stage_servicenow_rce(job: Any, endpoint_map: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_servicenow_rce")
    return [], _stats("servicenow_rce")


async def _stage_wordpress_userenum(job: Any, endpoint_map: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_wordpress_userenum")
    return [], _stats("wordpress_userenum")


async def _stage_wordpress_xmlrpc(job: Any, endpoint_map: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_wordpress_xmlrpc")
    return [], _stats("wordpress_xmlrpc")


async def _stage_wp_batch_rce(job: Any, endpoint_map: Any, *a: Any, **k: Any):
    stub_warn("deepscan._stage_wp_batch_rce")
    return [], _stats("wp_batch_rce")


async def _stage_llm_redteam(job: Any, endpoint_map: Any, active: Any = False, *a: Any, **k: Any):
    stub_warn("deepscan._stage_llm_redteam")
    return [], _stats("llm_redteam")


# --- command-injection scanner -----------------------------------------------

class CmdInjectScanner:
    """Stub OS-command-injection scanner: probes nothing, finds nothing."""

    def __init__(self, *a: Any, **k: Any) -> None:
        pass

    async def run(self, *a: Any, **k: Any) -> StubResult:
        stub_warn("CmdInjectScanner")
        return StubResult("cmdinject")
