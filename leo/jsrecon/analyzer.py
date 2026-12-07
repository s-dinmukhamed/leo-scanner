"""JS-bundle recon analyzer.

Fetches a target's page, pulls its JavaScript bundles, and statically extracts:

* **routes / API endpoints** the SPA calls (what a path-fuzzer can't find — this is
  how the real ``/api/*`` surface of a SPA is recovered), and
* **leaked secrets** (cloud keys, tokens, private keys), reported with the value
  *masked* — the full secret is never stored.

Read-only and same-host bounded. The HTTP client is injectable for testing.
"""

from __future__ import annotations

import logging
import re
import time
import tempfile
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx

from ..models import Finding, OracleType, Severity
from . import patterns as P
from .models import (ApiMethod, FeatureFlag, GraphQLOperation, HiddenParam, JsReconConfig, JsReconResult, SecretHit, SelfDocEndpoint)
from .artifacts import collect_artifacts
from .semantic import extract_semantic_api
from .secret_validation import validate_secret

logger = logging.getLogger("leo.jsrecon")
_CONFIG_HOST_RE = re.compile(r"https?://([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})", re.I)
_CONFIG_OBJ_RE = re.compile(r"(?:window|self|globalThis)\.([A-Za-z_$][\w$]*)\s*=\s*\{")

#: Secret types where a LIVE validation is proven takeover/data/comms/billing access →
#: escalate the hit to CRITICAL (a confirmed-live key IS proven impact, not a lead). Names
#: match jsrecon.patterns / secret_validation._VALIDATORS. AI-inference keys (OpenAI/
#: Anthropic/OpenRouter/HuggingFace) are deliberately NOT here — live = usage/billing abuse,
#: real but lower impact — so they keep their pattern severity.
_LIVE_CRIT_TYPES = frozenset({
    "Telegram Bot Token", "Stripe Secret Key", "Stripe Restricted Key",
    "GitHub Token", "GitHub Fine-grained PAT", "GitLab PAT", "Slack Token",
    "SendGrid API Key", "Mailgun API Key", "Bitrix24 Webhook",
    "Firebase Cloud Messaging Key",
})


class JsReconAnalyzer:
    """Analyzes a target's JS bundles for routes and secrets."""

    def __init__(self, config: JsReconConfig | None = None, client: httpx.AsyncClient | None = None) -> None:
        self._config = config or JsReconConfig()
        self._client = client or httpx.AsyncClient(timeout=self._config.request_timeout, follow_redirects=True)
        self._deadline = 0.0

    async def analyze(
        self, job_id: str, target: str, timeout: int | None = None, *,
        continuation_queue=None, is_allowed=None, artifact_loader=None,
        artifact_saver=None, auth_context: dict[str, str] | None = None,
        seed_artifacts=(),
    ) -> JsReconResult:
        """Analyze ``target``'s bundles and return routes + secrets as findings."""
        started = time.monotonic()
        budget = self._config.total_timeout if timeout is None else min(self._config.total_timeout, timeout)
        self._deadline = started + budget
        base_host = urlparse(target).hostname
        temporary_queue_dir = None
        if continuation_queue is None:
            # Backward-compatible direct use still goes through the same durable
            # queue implementation; managed CLI/MCP callers pass the canonical job queue.
            from ..continuation_queue import ContinuationQueue
            from ..models import ScanJob

            temporary_queue_dir = tempfile.TemporaryDirectory(prefix="leo-jsqueue-")
            continuation_queue = ContinuationQueue(
                ScanJob(job_id=job_id, target=target, scanners=[]),
                Path(temporary_queue_dir.name),
            )

        (artifacts, artifact_sources, unresolved_resources, source_map_references,
         source_map_sources, source_map_coverage) = await collect_artifacts(
            target=target, job_id=job_id, config=self._config, client=self._client,
            continuation_queue=continuation_queue, is_allowed=is_allowed,
            artifact_loader=artifact_loader, artifact_saver=artifact_saver,
            auth_context=auth_context, seed_artifacts=seed_artifacts,
        )
        if temporary_queue_dir is not None:
            temporary_queue_dir.cleanup()
        bundle_candidates = list(dict.fromkeys(
            url for url, kind, _, _ in artifact_sources
            if "script" in kind or "module" in kind or "chunk" in kind
            or "import" in kind or kind == "source_map_content"
            or urlparse(url).path.lower().endswith((".js", ".mjs", ".cjs"))
        ))
        bundles = bundle_candidates[: self._config.max_bundles]
        bundles_to_analyze = set(bundles)

        routes: set[str] = set()
        source_map_routes: set[str] = set()
        route_methods: dict[str, set[str]] = {}
        base_url: Optional[str] = None
        secrets: list[SecretHit] = []
        source_maps: set[str] = set()
        api_methods: list[ApiMethod] = []
        graphql_operations: list[GraphQLOperation] = []
        semantic_status: dict[str, str] = {}
        self_doc_endpoints: list[SelfDocEndpoint] = []
        feature_flags: list[FeatureFlag] = []
        hidden_params: list[HiddenParam] = []
        analyzed: list[str] = []
        template_base_urls: dict[str, str] = {}
        fetched: list[tuple[str, str]] = []  # (url, js) kept for the retire.js lib scan

        config_hosts: set[str] = set()
        config_objects: set[str] = set()
        for artifact_url, artifact_kind, artifact_body, _body_ref in artifact_sources:
            config_objects.update(_CONFIG_OBJ_RE.findall(artifact_body))
            config_hosts.update(host.lower() for host in _CONFIG_HOST_RE.findall(artifact_body))
            kind = (artifact_kind or "").lower()
            path = urlparse(artifact_url).path.lower()
            if kind in {"sourcemap", "sourcemap_section"} or (
                path.endswith(".map") and kind != "source_map_content"
            ):
                continue
            is_js = (
                kind.startswith(("html_script", "html_module", "inline_script", "inline_module",
                                 "modulepreload", "preload", "static_import", "dynamic_import",
                                 "chunk_table", "manifest_chunk", "captured_js",
                                 "source_map_content"))
                or path.endswith((".js", ".mjs", ".cjs"))
            )
            if not is_js:
                continue
            if artifact_url not in bundles_to_analyze:
                for artifact in artifacts:
                    if artifact.url == artifact_url and artifact.status == "completed":
                        artifact.status = "deferred"
                        artifact.unresolved_reason = "bundle_budget_exhausted"
                continue
            js = artifact_body[: self._config.max_bytes]
            if artifact_url not in analyzed and not artifact_url.split("#inline-", 1)[0].endswith(".json"):
                analyzed.append(artifact_url)
            if self._config.scan_libraries:
                fetched.append((artifact_url, js))
            routes |= P.extract_routes(js)
            if kind == "source_map_content":
                try:
                    from ..deepscan.helpers import _extract_api_paths_from_sourcemap
                    source_map_routes.update(
                        endpoint.path_template
                        for endpoint in _extract_api_paths_from_sourcemap(js, target)
                    )
                except Exception:
                    logger.debug("source map route extractor failed", exc_info=True)
                routes.update(source_map_routes)
            semantic_methods, semantic_graphql, parse_issue = extract_semantic_api(
                js, location=artifact_url,
                max_source_chars=self._config.semantic_max_source_chars,
                max_calls=self._config.semantic_max_calls,
            )
            semantic_status[artifact_url] = parse_issue or "parsed"
            graphql_operations.extend(GraphQLOperation(**row) for row in semantic_graphql)
            if parse_issue in {None, "call_limit"}:
                if semantic_methods:
                    for row in semantic_methods:
                        api_methods.append(ApiMethod(**row))
                        route_methods.setdefault(row["endpoint"], set()).add(row["http_method"])
                elif parse_issue is None:
                    # Preserve the legacy regex extractor as a constrained fallback
                    # for valid but unsupported call shapes. Never use it after a
                    # malformed token stream, where literals can form fake calls.
                    for path, methods in P.extract_method_routes(js).items():
                        route_methods.setdefault(path, set()).update(methods)
                    for raw in P.extract_api_methods(js, location=artifact_url):
                        api_methods.append(ApiMethod(**raw))

            # Template-literal extraction (Vite/esbuild/Rollup/modern-webpack SPAs
            # build API clients on backtick literals — `${he}/user/profile` — that
            # extract_routes/_METHOD_CALL_RE alone can miss entirely).
            url_var_map = P._build_url_var_map(js)
            tmpl_routes, _ = P.extract_template_routes(js, url_var_map=url_var_map)
            routes |= tmpl_routes
            for path, methods in P.extract_template_method_routes(js, url_var_map).items():
                route_methods.setdefault(path, set()).update(methods)
            template_base_urls.update(url_var_map)

            base_url = base_url or P.extract_base_url(js)
            if not base_url:
                candidates = P.extract_base_urls(js)
                if candidates:
                    base_url = candidates[0]
            if not base_url:
                for val in url_var_map.values():
                    if val.startswith(("https://", "http://")):
                        base_url = val
                        break
            for pattern, value in P.find_secrets(js, self._config.aggressive_secrets):
                hit = SecretHit(
                    type=pattern.name, masked=P.mask_secret(value),
                    severity=pattern.severity, public_by_design=pattern.public_by_design,
                    location=artifact_url,
                )
                if self._config.validate_secrets and not pattern.public_by_design:
                    res = await validate_secret(self._client, pattern.name, value)
                    if res.supported:
                        hit.validated = True
                        hit.live = res.live
                        hit.identity = res.identity
                        # A confirmed-live takeover-class key is proven access, not a lead
                        # → escalate to CRITICAL (the pattern's own severity may be lower).
                        if res.live is True and pattern.name in _LIVE_CRIT_TYPES:
                            hit.severity = Severity.CRITICAL
                secrets.append(hit)
            source_maps |= P.extract_source_maps(js)

            for raw in P.extract_self_doc_endpoints(js, base_url=base_url or "", location=artifact_url):
                self_doc_endpoints.append(SelfDocEndpoint(**raw))

            # Feature flags and hidden params — deduplicated by name across bundles
            ff_seen = {f.name for f in feature_flags}
            for raw in P.extract_feature_flags(js, location=artifact_url):
                if raw["name"] not in ff_seen:
                    ff_seen.add(raw["name"])
                    feature_flags.append(FeatureFlag(**raw))
            hp_seen = {p.name for p in hidden_params}
            for raw in P.extract_hidden_params(js, location=artifact_url):
                if raw["name"] not in hp_seen:
                    hp_seen.add(raw["name"])
                    hidden_params.append(HiddenParam(**raw))

        exposed_maps = sorted({reference.map_url for reference in source_map_references
                               if reference.status == "valid"})
        lib_findings = await self._scan_libraries(fetched)
        findings = self._build_findings(
            target, base_host or "", base_url, sorted(routes), secrets,
            exposed_maps, api_methods, self_doc_endpoints,
            feature_flags=feature_flags, hidden_params=hidden_params,
        )
        findings.extend(lib_findings)

        return JsReconResult(
            job_id=job_id, target=target, base_url=base_url, bundles_analyzed=analyzed,
            routes=sorted(routes),
            route_methods={p: sorted(m) for p, m in route_methods.items()},
            api_methods=api_methods,
            graphql_operations=graphql_operations,
            self_doc_endpoints=self_doc_endpoints,
            template_base_urls=template_base_urls,
            secrets=secrets, source_maps=exposed_maps,
            artifacts=artifacts,
            source_map_references=source_map_references,
            source_map_sources=source_map_sources,
            source_map_routes=sorted(source_map_routes),
            config_hosts=sorted(config_hosts),
            config_objects=sorted(config_objects),
            feature_flags=feature_flags, hidden_params=hidden_params,
            findings=findings,
            stats={
                "bundles": len(analyzed), "routes": len(routes),
                "secrets": len(secrets), "source_maps": len(exposed_maps),
                "source_map_coverage": source_map_coverage,
                "source_map_references": [row.model_dump(mode="json")
                                           for row in source_map_references],
                "source_map_sources": [row.model_dump(mode="json")
                                       for row in source_map_sources],
                "api_methods": len(api_methods),
                "graphql_operations": len(graphql_operations),
                "semantic_parse": semantic_status,
                "semantic_unresolved": sum(len(row.unresolved_expressions) for row in api_methods),
                "self_doc_endpoints": len(self_doc_endpoints),
                "feature_flags": len(feature_flags),
                "hidden_params": len(hidden_params),
                "artifacts": len(artifacts),
                "unresolved_resources": unresolved_resources,
                "pending_resources": [
                    {"url": item.url, "source": item.source,
                     "status": item.status, "reason": item.unresolved_reason}
                    for item in artifacts if item.status in {"pending", "deferred", "blocked", "failed"}
                ],
                "duration_s": round(time.monotonic() - started, 3),
            },
        )

    async def close(self) -> None:
        await self._client.aclose()

    # -- internals ---------------------------------------------------------

    async def _get(self, url: str) -> httpx.Response | None:
        if time.monotonic() >= self._deadline:
            return None
        try:
            return await self._client.get(url, timeout=self._config.request_timeout)
        except httpx.HTTPError as exc:
            logger.debug("jsrecon GET %s failed: %s", url, exc)
            return None

    async def _reachable_source_maps(self, maps: set[str], bundles: list[str], base_host) -> list[str]:
        if not self._config.check_source_maps or not maps:
            return []
        base = bundles[0] if bundles else ""
        reachable: list[str] = []
        for ref in maps:
            url = urljoin(base, ref)
            if urlparse(url).hostname != base_host:
                continue
            resp = await self._get(url)
            if resp is not None and 200 <= resp.status_code < 300:
                reachable.append(url)
        return reachable

    async def _scan_libraries(self, fetched: list[tuple[str, str]]) -> list[Finding]:
        """Run retire.js over the already-fetched bundles → known-vulnerable client libs.

        Reuses the bytes downloaded during analysis (no re-fetch): writes them to a
        throwaway temp dir and points the retire.js adapter at it. Fully defensive —
        returns ``[]`` when disabled, nothing was fetched, or the ``retire`` binary is
        absent (the adapter reports SKIPPED, never raises).
        """
        if not self._config.scan_libraries or not fetched:
            return []
        import shutil as _shutil
        import tempfile
        from pathlib import Path

        from ..scanners.retirejs import RetireJsScanner

        scanner = RetireJsScanner()
        if not scanner.is_installed():  # cheap PATH check → skip the temp-dir churn
            return []
        tmp = Path(tempfile.mkdtemp(prefix="leo-jslibs-"))
        js_dir = tmp / "js"
        try:
            js_dir.mkdir()
            for i, (url, js) in enumerate(fetched):
                stem = urlparse(url).path.rsplit("/", 1)[-1] or f"bundle{i}"
                stem = "".join(c for c in stem if c.isalnum() or c in "._-")[:60]
                if not stem.endswith(".js"):
                    stem += ".js"
                try:
                    (js_dir / f"{i:03d}_{stem}").write_text(js, encoding="utf-8", errors="ignore")
                except OSError:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
            # Honour the remaining analysis budget, not the full total_timeout — the
            # analyze loop already consumed part of it; don't let retire.js run 5x over.
            remaining = int(self._deadline - time.monotonic())
            budget = max(5, min(self._config.total_timeout, remaining)) if self._deadline else self._config.total_timeout
            result = await scanner.run(str(js_dir), work_dir=tmp, timeout=budget)
            return list(result.findings or [])
        except Exception:  # defensive: a lib scan must never break jsrecon
            logger.debug("jsrecon: retire.js library scan failed", exc_info=True)
            return []
        finally:
            _shutil.rmtree(tmp, ignore_errors=True)

    def _build_findings(self, target, host, base_url, routes, secrets, exposed_maps,
                        api_methods=None, self_doc_endpoints=None,
                        feature_flags=None, hidden_params=None) -> list[Finding]:
        findings: list[Finding] = []

        for s in secrets:
            severity = s.severity
            extra_tags: list[str] = []
            if s.validated and s.live is True:
                # Issuer-vouched live credential — the strongest possible signal.
                # Escalate to CRITICAL only for the takeover/data/comms classes in
                # _LIVE_CRIT_TYPES (mirrors the hit-time bump at line ~132); AI/billing
                # keys keep their pattern severity even when live. Both places MUST agree
                # — test_live_true_severity_matches_hit_time_bump guards the drift.
                extra_tags.append("secret-confirmed")
                if s.type in _LIVE_CRIT_TYPES:
                    severity = Severity.CRITICAL
                note = (
                    f"CONFIRMED LIVE — the provider echoed identity '{s.identity}' for this "
                    f"key. This is an active, exploitable credential. Rotate immediately."
                )
            elif s.validated and s.live is False:
                # Provider rejected it: rotated/invalid — demote so dead keys don't drown signal.
                severity = Severity.LOW
                extra_tags.append("secret-dead")
                note = "Provider rejected this key (rotated/invalid) — informational, not live."
            elif s.public_by_design:
                note = "Likely public-by-design — verify it is restricted."
            else:
                note = "Treat as sensitive: rotate if confirmed live."
            findings.append(Finding(
                scanner="jsrecon", category="secrets", target=target, host=host,
                endpoint=s.location,
                name=f"Exposed secret in JS bundle: {s.type}"
                     + (" (CONFIRMED LIVE)" if "secret-confirmed" in extra_tags else ""),
                description=f"Matched {s.type} ({s.masked}) in {s.location}. {note}",
                severity=severity,
                tags=["secret", "jsrecon", "exposure"]
                     + (["public-by-design"] if s.public_by_design else []) + extra_tags,
                remediation="Move secrets server-side / to environment variables; never ship them in client bundles. Rotate any real key.",
                raw={
                    "template-id": f"jsrecon-secret-{s.type}-{s.masked}",
                    "validated": s.validated, "live": s.live, "identity": s.identity,
                },
                oracle_type=OracleType.CONTENT,
            ))

        if routes:
            api_routes = [r for r in routes if r.startswith(("/api", "/rest", "/graphql", "/auth", "/v1", "/v2"))]
            shown = (api_routes or routes)[:40]
            findings.append(Finding(
                scanner="jsrecon", category="recon", target=target, host=host, endpoint=target,
                name="API routes discovered in JS bundle",
                description=(
                    f"Recovered {len(routes)} route literal(s) from the SPA bundle"
                    + (f" (axios baseURL: {base_url})" if base_url else "")
                    + ". These reveal the real attack surface a path-fuzzer misses: "
                    + ", ".join(shown)
                ),
                severity=Severity.INFO,
                tags=["recon", "jsrecon", "exposure"],
                remediation="Ensure every discovered endpoint enforces authentication and per-object authorization.",
                raw={"template-id": "jsrecon-routes", "routes": routes, "base_url": base_url},
                oracle_type=OracleType.CONTRACT,
            ))

        for m in exposed_maps:
            findings.append(Finding(
                scanner="jsrecon", category="exposure", target=target, host=host, endpoint=m,
                name="Exposed JavaScript source map",
                description=f"A source map is publicly reachable ({m}); it can reconstruct original source code.",
                severity=Severity.LOW,
                tags=["exposure", "jsrecon", "sourcemap"],
                remediation="Disable source map upload to production, or restrict access to .map files.",
                raw={"template-id": f"jsrecon-sourcemap-{m}"},
                oracle_type=OracleType.CONTENT,
            ))

        if api_methods:
            multipart_methods = [m for m in api_methods if m.content_type == "multipart"]
            write_methods = [m for m in api_methods if m.http_method in ("PUT", "PATCH", "DELETE", "POST")]
            findings.append(Finding(
                scanner="jsrecon", category="recon", target=target, host=host, endpoint=target,
                name="API client reverse-engineered from JS bundle",
                description=(
                    f"Extracted {len(api_methods)} API method(s) with full argument schema. "
                    + (f"{len(multipart_methods)} use multipart/form-data (use fmt='multipart' in probe_as). " if multipart_methods else "")
                    + f"{len(write_methods)} write endpoint(s). "
                    + "Methods: " + ", ".join(m.name for m in api_methods[:20])
                ),
                severity=Severity.INFO,
                tags=["recon", "jsrecon", "api-contract"],
                remediation="Ensure every extracted endpoint enforces server-side auth and per-object authorization.",
                raw={
                    "template-id": "jsrecon-api-methods",
                    "methods": [m.model_dump(mode="json") for m in api_methods],
                },
                oracle_type=OracleType.CONTRACT,
            ))

        if self_doc_endpoints:
            findings.append(Finding(
                scanner="jsrecon", category="recon", target=target, host=host,
                endpoint=self_doc_endpoints[0].url,
                name="Self-documenting API endpoint found in JS bundle",
                description=(
                    f"Found {len(self_doc_endpoints)} self-documenting endpoint(s) "
                    f"(types: {', '.join(set(e.type for e in self_doc_endpoints))}). "
                    "Call these FIRST — they return the full API surface: "
                    + ", ".join(e.url for e in self_doc_endpoints[:5])
                ),
                severity=Severity.MEDIUM,
                tags=["recon", "jsrecon", "self-doc", "high-priority"],
                remediation="Restrict access to API documentation/enumeration endpoints in production.",
                raw={
                    "template-id": "jsrecon-self-doc",
                    "endpoints": [e.model_dump(mode="json") for e in self_doc_endpoints],
                },
                oracle_type=OracleType.CONTRACT,
            ))

        if feature_flags:
            disabled = [f for f in feature_flags if f.value is False]
            sdk_name = next((f.sdk for f in feature_flags if f.sdk), None)
            findings.append(Finding(
                scanner="jsrecon", category="recon", target=target, host=host, endpoint=target,
                name="Feature flags detected in JS bundle",
                description=(
                    f"Found {len(feature_flags)} feature flag(s)"
                    + (f" via {sdk_name} SDK" if sdk_name else "")
                    + f". {len(disabled)} currently DISABLED — server may still read them as request params. "
                    + "Test each as a query/body param on associated endpoints: "
                    + ", ".join(f.name for f in feature_flags[:15])
                ),
                severity=Severity.MEDIUM,
                tags=["recon", "jsrecon", "feature-flags", "mass-assign"],
                remediation=(
                    "Feature flags must be enforced server-side, not client-side. "
                    "Test each disabled flag as a request parameter — sending flag_name=true "
                    "or flag_name=1 may unlock hidden functionality."
                ),
                raw={
                    "template-id": "jsrecon-feature-flags",
                    "flags": [f.model_dump(mode="json") for f in feature_flags],
                    "disabled_count": len(disabled),
                },
                oracle_type=OracleType.CONTRACT,
            ))

        if hidden_params:
            findings.append(Finding(
                scanner="jsrecon", category="recon", target=target, host=host, endpoint=target,
                name="Hidden security-sensitive parameters in JS request payloads",
                description=(
                    f"Found {len(hidden_params)} security-sensitive parameter(s) with falsy defaults "
                    "in API request builders. Server reads these fields — send with escalated values "
                    "on POST/PUT/PATCH endpoints (mass-assign / privilege-escalation vector): "
                    + ", ".join(f"{p.name}={p.default_value}" for p in hidden_params[:10])
                ),
                severity=Severity.MEDIUM,
                tags=["recon", "jsrecon", "mass-assign", "hidden-params", "privilege-escalation"],
                remediation=(
                    "Server must ignore client-supplied privileged fields (is_admin, role, debug, …). "
                    "Use an allowlist of user-settable fields on every write endpoint."
                ),
                raw={
                    "template-id": "jsrecon-hidden-params",
                    "params": [p.model_dump(mode="json") for p in hidden_params],
                },
                oracle_type=OracleType.CONTRACT,
            ))

        return findings
