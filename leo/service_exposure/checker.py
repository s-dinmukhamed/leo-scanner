"""The service/infra exposure engine.

For each allowlisted ``host:port`` it sends one read-only probe, classifies the
response, and emits a finding only when a service answered **with data and without
auth**. Auth-required services are demoted (not findings); unrealistic banners are
flagged as possible honeypots (``potential``).

Strictly scope-fenced (allowlist only) and rate-limited. Never sends a write/RCE
command — those live behind ``active`` + ``staging`` and are intentionally not
implemented as default probes.
"""

from __future__ import annotations

import logging
import time
from typing import Awaitable, Callable, Optional

from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from ..scope_guard import AllowEntry
from .models import (
    NetworkScanConfig,
    ProbeOutcome,
    ServiceExposureResult,
    ServiceVerdict,
)
from .signatures import SIG_BY_PORT, ServiceSig
from .transport import ServiceTransport

logger = logging.getLogger("leo.service_exposure")

Sleeper = Callable[[float], Awaitable[None]]


class ServiceExposureChecker:
    """Probes allowlisted network services and reports unauthenticated exposure."""

    def __init__(
        self,
        transport: ServiceTransport,
        allow: list[AllowEntry],
        sleep: Optional[Sleeper] = None,
    ) -> None:
        self._tx = transport
        self._allow = allow
        if sleep is not None:
            self._sleep = sleep
        else:
            import asyncio
            self._sleep = asyncio.sleep

    def _allowed(self, host: str) -> bool:
        return any(e.matches(host) for e in self._allow)

    async def run(
        self, job_id: str, target: str, config: NetworkScanConfig
    ) -> ServiceExposureResult:
        started = time.monotonic()
        findings: list[Finding] = []
        probes = 0
        rejected = 0
        protected = 0
        delay = 1.0 / config.rate_limit if config.rate_limit > 0 else 0.0

        for host in config.hosts:
            if not self._allowed(host):
                rejected += 1
                logger.warning("service_exposure: host %s not in allowlist; skipping.", host)
                continue
            for port in config.ports:
                if probes >= config.max_probes:
                    break
                sig = SIG_BY_PORT.get(port)
                if sig is None:
                    continue
                if probes > 0 and delay:
                    await self._sleep(delay)
                probes += 1
                outcome = await self._probe(host, port, sig, config)
                if outcome.verdict is ServiceVerdict.EXPOSED:
                    findings.append(self._finding(host, port, sig, outcome, honeypot=False))
                elif outcome.verdict is ServiceVerdict.HONEYPOT:
                    findings.append(self._finding(host, port, sig, outcome, honeypot=True))
                elif outcome.verdict is ServiceVerdict.PROTECTED:
                    protected += 1

        return ServiceExposureResult(
            job_id=job_id, target=target, findings=findings,
            stats={
                "probes": probes, "exposures": len(findings),
                "protected": protected, "rejected_out_of_scope": rejected,
                "duration_s": round(time.monotonic() - started, 3),
            },
        )

    # -- internals ---------------------------------------------------------

    async def _probe(
        self, host: str, port: int, sig: ServiceSig, config: NetworkScanConfig
    ) -> ProbeOutcome:
        try:
            if sig.scheme == "tcp":
                assert isinstance(sig.probe, bytes)
                resp = await self._tx.tcp(host, port, sig.probe,
                                          timeout=config.connect_timeout)
            else:
                assert isinstance(sig.probe, str)
                resp = await self._tx.http(host, port, sig.probe, sig.scheme,
                                           timeout=config.connect_timeout)
                # Scheme fallback: e.g. Vault defaults to TLS on 8200 but dev-mode serves
                # plain http — a dead first probe shouldn't mean "unreachable".
                if not resp.ok and sig.alt_scheme:
                    resp = await self._tx.http(host, port, sig.probe, sig.alt_scheme,
                                               timeout=config.connect_timeout)
        except Exception as exc:  # a single bad probe must not abort the scan
            logger.debug("probe %s %s:%s failed: %s", sig.id, host, port, exc)
            return ProbeOutcome(ServiceVerdict.UNREACHABLE)
        outcome = sig.classify(resp)

        # Enrichment: only on a confirmed EXPOSED lead, only for sigs that declare one,
        # and only HTTP (the two current cases — Docker, kubelet-via-body — are HTTP-ish).
        # One extra read-only GET; never fired on PROTECTED/UNKNOWN/UNREACHABLE so a dead
        # or auth-walled service costs no extra request.
        if outcome.verdict is ServiceVerdict.EXPOSED and sig.enrich_path and sig.enrich \
                and sig.scheme in ("http", "https"):
            try:
                enrich_resp = await self._tx.http(host, port, sig.enrich_path, sig.scheme,
                                                   timeout=config.connect_timeout)
            except Exception as exc:
                logger.debug("enrich probe %s %s:%s failed: %s", sig.id, host, port, exc)
                enrich_resp = None
            if enrich_resp is not None:
                merged = sig.enrich(enrich_resp, outcome)
                if merged is not None:
                    outcome = merged
        return outcome

    def _finding(
        self, host: str, port: int, sig: ServiceSig, outcome: ProbeOutcome, *, honeypot: bool
    ) -> Finding:
        # Indicator markers only (versions/counts) — never any stored data values.
        markers = [f"{k}={v}" for k, v in sorted(outcome.indicator.items())]
        endpoint = f"{host}:{port}"
        severity = Severity.LOW if honeypot else sig.severity
        name = (
            f"Possible honeypot: {sig.name} on {endpoint}" if honeypot
            else f"Unauthenticated {sig.name} exposed on {endpoint}"
        )
        desc = sig.description + (f" ({outcome.note})" if outcome.note else "")
        return Finding(
            scanner="service_exposure", category="infra-exposure",
            target=endpoint, host=host, endpoint=endpoint,
            name=name, description=desc, severity=severity,
            cvss=severity.baseline_cvss,
            tags=["infra-exposure", "network", sig.category, sig.id]
                 + (["honeypot"] if honeypot else ["unauthenticated", "must-not-ship"]),
            remediation=sig.remediation,
            raw={
                "template-id": f"svc-exposure-{sig.id}",
                "service": sig.id, "port": port,
                "verdict": outcome.verdict.value, "indicator": outcome.indicator,
            },
            oracle_type=OracleType.CONTENT,
            finding_status=FindingStatus.CONFIRMED if outcome.confirmed else FindingStatus.POTENTIAL,
            evidence=Evidence(content_markers=markers),
        )
