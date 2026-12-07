"""The critical-exposure engine.

``ExposureChecker.run`` sweeps a target for the disclosures in
:data:`signatures.SIGNATURES` and returns confirmed/candidate findings. It runs
unauthenticated (these are pre-auth disclosures) and is bounded three ways:
a per-request timeout, an overall deadline, and a hard request budget.

A soft-404 baseline guards every verdict: many apps answer 200 for unknown
paths (SPA catch-alls, custom error pages), so a 2xx only counts as an exposure
when its body differs from that baseline — and, where the signature has a
content oracle, when the oracle also matches.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import secrets
import time
from urllib.parse import urlsplit, urlunsplit

import httpx

from ..models import Evidence, Finding, OracleType
from . import EXPOSURE_SCANNER
from .models import ExposureConfig, ExposureResult
from .signatures import SIGNATURES, ExposureSignature

logger = logging.getLogger("leo.exposure")

#: Response bodies larger than this are hashed/matched on a bounded prefix so a
#: single huge download cannot blow memory or the time budget.
_MAX_BODY = 512 * 1024


def _base_root(target: str) -> tuple[str, str]:
    """Return ``(root_url, host)`` for ``target``, defaulting to https."""
    parts = urlsplit(target if "://" in target else f"https://{target}")
    root = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    return root, parts.netloc


def _body_hash(body: str) -> str:
    return hashlib.sha1(body[:_MAX_BODY].encode("utf-8", "replace")).hexdigest()


class _Baseline:
    """A target's soft-404 fingerprint, used to reject catch-all 2xx responses."""

    def __init__(self, status: int | None, body_hash: str | None, length: int) -> None:
        self.status = status
        self.body_hash = body_hash
        self.length = length

    def looks_like(self, status: int, body_hash: str) -> bool:
        """True when a candidate response is indistinguishable from the 404 baseline."""
        if self.status is None:
            return False
        return status == self.status and body_hash == self.body_hash


class ExposureChecker:
    """Unauthenticated HTTP exposure sweep. One instance is reusable across runs."""

    def __init__(
        self,
        config: ExposureConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config or ExposureConfig()
        # Test seam: an injected transport (e.g. httpx.MockTransport) drives the
        # client directly and bypasses environment/system proxies. In production
        # it is None, so the client honours the operator's proxy settings.
        self._transport = transport

    async def run(self, job_id: str, target: str, timeout: int | None = None) -> ExposureResult:
        cfg = self._config
        root, host = _base_root(target)
        deadline = time.monotonic() + min(
            cfg.total_timeout, timeout if timeout and timeout > 0 else cfg.total_timeout
        )
        budget = {"left": cfg.max_requests}
        sem = asyncio.Semaphore(cfg.concurrency)
        headers = {"User-Agent": cfg.user_agent, "Accept": "*/*"}

        client_kwargs: dict = dict(
            verify=cfg.verify_tls,
            follow_redirects=False,
            timeout=cfg.request_timeout,
            headers=headers,
            limits=httpx.Limits(max_connections=cfg.concurrency),
        )
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
            client_kwargs["trust_env"] = False  # don't let a proxy shadow the mock
        async with httpx.AsyncClient(**client_kwargs) as client:
            baseline = await self._baseline(client, root, budget)

            async def _run_sig(sig: ExposureSignature) -> Finding | None:
                async with sem:
                    return await self._probe_signature(
                        client, root, host, target, sig, baseline, budget, deadline
                    )

            try:
                results = await asyncio.wait_for(
                    asyncio.gather(*(_run_sig(s) for s in SIGNATURES)),
                    timeout=max(1.0, deadline - time.monotonic()),
                )
            except asyncio.TimeoutError:
                logger.warning("Exposure sweep for job %s hit the overall deadline", job_id)
                results = []

        findings = [f for f in results if f is not None]
        issued = cfg.max_requests - budget["left"]
        return ExposureResult(
            target=target,
            findings=findings,
            stats={
                "requests": issued,
                "signatures": len(SIGNATURES),
                "confirmed": sum(1 for f in findings if f.oracle_type is not OracleType.CONTRACT),
            },
        )

    # -- internals --------------------------------------------------------

    async def _get(self, client: httpx.AsyncClient, url: str, budget: dict) -> httpx.Response | None:
        """GET ``url`` if the request budget allows, decrementing it. None on error/exhaustion."""
        if budget["left"] <= 0:
            return None
        budget["left"] -= 1
        try:
            return await client.get(url)
        except httpx.HTTPError as exc:
            logger.debug("Exposure GET %s failed: %s", url, exc)
            return None

    async def _baseline(self, client: httpx.AsyncClient, root: str, budget: dict) -> _Baseline:
        """Fingerprint the target's response to a path that should not exist."""
        rand = secrets.token_hex(8)
        resp = await self._get(client, f"{root}/{rand}-leo-404-probe.nonexistent", budget)
        if resp is None:
            return _Baseline(None, None, 0)
        body = resp.text or ""
        return _Baseline(resp.status_code, _body_hash(body), len(body))

    async def _probe_signature(
        self,
        client: httpx.AsyncClient,
        root: str,
        host: str,
        target: str,
        sig: ExposureSignature,
        baseline: _Baseline,
        budget: dict,
        deadline: float,
    ) -> Finding | None:
        """Try each path for ``sig`` in order; return a Finding on the first confirmed hit."""
        for path in sig.paths:
            if time.monotonic() >= deadline or budget["left"] <= 0:
                return None
            url = f"{root}{path}"
            resp = await self._get(client, url, budget)
            if resp is None:
                continue
            # Only a 2xx that is distinct from the soft-404 baseline can be an exposure.
            if not (200 <= resp.status_code < 300):
                continue
            body = (resp.text or "")[:_MAX_BODY]
            bhash = _body_hash(body)
            if baseline.looks_like(resp.status_code, bhash):
                continue
            markers: list[str] = []
            if sig.content is not None:
                m = sig.content.search(body)
                if not m:
                    continue  # reachable but not the real resource → not confirmed
                markers = [sig.id]
                oracle = OracleType.CONTENT
            else:
                if not body.strip():
                    continue  # empty 2xx proves nothing
                oracle = OracleType.BINARY
            return self._to_finding(target, host, url, sig, resp, body, bhash, oracle, markers)
        return None

    def _to_finding(
        self,
        target: str,
        host: str,
        url: str,
        sig: ExposureSignature,
        resp: httpx.Response,
        body: str,
        bhash: str,
        oracle: OracleType,
        markers: list[str],
    ) -> Finding:
        req_fp = hashlib.sha1(f"GET|{url}".encode()).hexdigest()
        return Finding(
            scanner=EXPOSURE_SCANNER,
            category="exposure",
            target=target,
            host=host,
            endpoint=url,
            name=sig.name,
            description=sig.description,
            severity=sig.severity,
            tags=list(sig.tags),
            remediation=sig.remediation or None,
            oracle_type=oracle,
            evidence=Evidence(
                req_fingerprint=req_fp,
                resp_status=resp.status_code,
                resp_len=len(body),
                resp_hash=bhash,
                content_markers=markers,
            ),
            raw={"sig_id": sig.id, "url": url, "status": resp.status_code},
        )
