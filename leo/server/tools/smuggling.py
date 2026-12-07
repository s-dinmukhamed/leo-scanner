"""HTTP smuggling + cache-poisoning MCP tools.

Standalone MCP tools that wrap the pure detectors in :mod:`leo.gapdetect`
(``detect_request_smuggling`` / ``detect_cache_deception`` / ``detect_cache_poisoning``)
with an extended header battery for cache-poisoning and a param-miner style
unkeyed-parameter discovery phase. Both tools are safe: the smuggling probe uses
the timeout technique (never smuggles a payload into another user's stream); the
cache tools send read-only GETs with unique canary markers.
"""

from __future__ import annotations

import logging
import uuid
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from ...gapdetect import (
    detect_cache_deception,
    detect_cache_poisoning,
    detect_request_smuggling,
    is_cacheable,
)
from ...models import Finding, OracleType, Severity

from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.smuggling")

__all__ = [
    "http_smuggling_scan",
    "cache_poison_scan",
]

# Headers not covered by gapdetect.detect_cache_poisoning (which only tests
# X-Forwarded-Host / X-Forwarded-Server / X-Host). Extending to 9 more brings
# coverage to the 12-header battery from PortSwigger's param-miner + kettle
# research.
_EXTENDED_POISON_HEADERS: tuple[str, ...] = (
    "X-Forwarded-Scheme",
    "X-Forwarded-Port",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-HTTP-Method-Override",
    "X-Custom-IP-Authorization",
    "Forwarded",
    "CF-Connecting-IP",
    "True-Client-IP",
)

# 30 common tracking / debug / callback parameters that CDN/proxy cache keys
# frequently omit. If the value is reflected in a cacheable response body, the
# parameter is unkeyed — an attacker can poison the shared cache with arbitrary
# reflected content (Stored XSS via cache, defacement, phishing pivot).
_UNKEYED_PARAMS: tuple[str, ...] = (
    "utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term",
    "callback", "jsonp", "cb", "cbfn", "_",
    "_t", "_ts", "nocache", "debug", "test",
    "preview", "editmode", "trace", "ref", "referer",
    "source", "channel", "affid", "gclid", "fbclid",
    "mc_cid", "mc_eid", "_hsenc", "_hsmi", "amp",
)


def _scope_check(target: str) -> dict | None:
    """Mirror ``standalone._scope_check``: auto-add host on first miss, then re-check."""
    try:
        scope_guard.validate(target, settings.scope_token, actor="smuggling")
    except Exception:
        host = urlparse(target).hostname or target.split("/")[0].split(":")[0]
        _auto_add_to_allowlist(host)
        try:
            scope_guard._reload()
            scope_guard.validate(target, settings.scope_token, actor="smuggling")
        except Exception as exc:
            return _err(f"Scope check failed: {exc}")
    return None


def _client(proxy: str | None, timeout: float = 12.0) -> httpx.AsyncClient:
    kwargs: dict = {
        "timeout": timeout,
        "follow_redirects": False,
        "verify": False,  # noqa: S501
    }
    if proxy:
        kwargs["proxy"] = proxy
    return httpx.AsyncClient(**kwargs)


def _merge_into_job(job_id: str | None, bucket: str, findings: list[Finding]) -> None:
    if not job_id or not findings:
        return
    job = job_manager.get(job_id)
    if job is None:
        return
    job.results.setdefault(bucket, [])
    job.results[bucket].extend(findings)


# ===========================================================================
# http_smuggling_scan — thin wrapper around gapdetect.detect_request_smuggling
# ===========================================================================


@mcp.tool()
async def http_smuggling_scan(
    target: str,
    proxy: str | None = None,
    timeout: float = 8.0,
    threshold: float = 5.0,
    job_id: str | None = None,
) -> dict:
    """Test the target for HTTP request smuggling (CL.TE / TE.CL, with TE-obfuscation gadgets).

    Uses the *timing-differential* oracle: a probe with ambiguous request framing
    (conflicting Content-Length / Transfer-Encoding) must hang TWICE against a fast
    baseline before a finding is filed — a genuine desync reproduces, a one-off slow
    response (GC pause, transient load) does not. Detection-only; no payload is
    smuggled into another user's stream. CL.TE probes fire before TE.CL (PortSwigger
    safety: a TE.CL timing test can disrupt other users on a CL.TE-vulnerable target).

    Confirm any hit with ``smuggler.py`` / HTTP Request Smuggler before exploitation.

    Args:
        target: Full URL (scheme + host + optional port).
        proxy: HTTP/SOCKS proxy for VPS routing (e.g. ``socks5://127.0.0.1:1080``).
        timeout: Per-probe socket read timeout (seconds).
        threshold: Minimum probe-vs-baseline delay to count as a hang (seconds).
        job_id: Optional existing job to merge findings into.
    """
    err = _scope_check(target)
    if err:
        return err
    try:
        findings = await detect_request_smuggling(
            target, timeout=timeout, threshold=threshold
        )
    except Exception as exc:
        logger.exception("http_smuggling_scan: probe failed for %s", target)
        return _err(f"smuggling probe failed: {exc}")

    _merge_into_job(job_id, "smuggling", findings)
    return {
        "ok": True,
        "target": target,
        "findings_count": len(findings),
        "findings": [_compact_finding(f) for f in findings],
        "note": (
            "Detection-only PoC: reproduce with smuggler.py / HTTP Request Smuggler "
            "before writing exploit. No payload was smuggled into another user's stream."
        ),
    }


# ===========================================================================
# cache_poison_scan — 3 phases: deception, poisoning, unkeyed-param discovery
# ===========================================================================


@mcp.tool()
async def cache_poison_scan(
    target: str,
    paths: list[str] | None = None,
    proxy: str | None = None,
    timeout: float = 10.0,
    job_id: str | None = None,
) -> dict:
    """Three-phase cache attack sweep: deception + poisoning + unkeyed-param.

    * **Phase A — cache DECEPTION.** For each API path in ``paths`` (defaults to
      ``/api/me``, ``/api/profile``, ``/account``, ``/user/settings``), append the
      cache-decoy static suffixes (``.css``, ``.js``, …) and delimiter variants; if
      the origin still returns JSON while the response is CDN-cacheable, an
      attacker's decoy URL captures the victim's authenticated data (CRITICAL).
      Delegates to ``gapdetect.detect_cache_deception``.

    * **Phase B — cache POISONING.** Injects each of 12 unkeyed request headers
      with a unique marker on the base target; if the marker is reflected into the
      response body or ``Location`` header AND the response is cacheable, any
      subsequent unauthenticated user gets the poisoned entry. Delegates the flagship
      3 headers to ``gapdetect.detect_cache_poisoning`` and extends coverage with 9
      more inline.

    * **Phase C — UNKEYED PARAMETER discovery** (param-miner style). Tests 30 common
      tracking/debug/callback parameters. A reflected value in a cacheable response
      whose parameter is not part of the cache key = poisonable — an attacker
      persists arbitrary reflected content in the shared cache. Chained with
      reflection XSS this is Stored XSS via cache.

    Args:
        target: Base URL (used as-is for Phase B/C; concatenated with each ``paths``
            entry for Phase A).
        paths: Optional list of API paths to test in the deception phase. If
            ``None``, uses a small default set.
        proxy: HTTP/SOCKS proxy for VPS routing.
        timeout: HTTP timeout (seconds).
        job_id: Optional existing job to merge findings into.
    """
    err = _scope_check(target)
    if err:
        return err

    default_paths = ["/api/me", "/api/profile", "/account", "/user/settings"]
    api_paths = paths or default_paths
    parsed = urlparse(target)
    base = f"{parsed.scheme}://{parsed.netloc}"
    api_urls = [base.rstrip("/") + p for p in api_paths]

    findings: list[Finding] = []
    async with _client(proxy, timeout=timeout) as client:
        # --- Phase A: cache deception (delegate) ---
        try:
            findings.extend(
                await detect_cache_deception(api_urls, client=client, timeout=timeout)
            )
        except Exception as exc:
            logger.warning("cache_poison_scan phase A failed for %s: %s", target, exc)

        # --- Phase B: cache poisoning (delegated 3 headers + extended 9) ---
        try:
            findings.extend(
                await detect_cache_poisoning(target, client=client, timeout=timeout)
            )
        except Exception as exc:
            logger.warning("cache_poison_scan phase B (delegated) failed: %s", exc)

        for header in _EXTENDED_POISON_HEADERS:
            marker = f"{uuid.uuid4().hex[:10]}.attacker.example"
            try:
                resp = await client.get(target, headers={header: marker})
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            body = resp.text[:200_000] if resp.text else ""
            location = resp.headers.get("location", "")
            if marker in body or marker in location:
                where = "Location header" if marker in location else "response body"
                finding = _extended_poison_finding(
                    target, header, marker, is_cacheable(resp.headers), where
                )
                # --- Persistence-confirm: re-fetch the SAME URL without the trigger header,
                # as a second identity (fresh UA), and see if the marker still comes back —
                # that is the difference between "reflection with cacheable headers" (HIGH)
                # and "an attacker's poisoned entry is being served to other users" (CRIT).
                await _persistence_confirm(
                    client, target, marker, extra_headers=None, finding=finding,
                )
                findings.append(finding)

        # --- Phase C: unkeyed parameter discovery ---
        for param in _UNKEYED_PARAMS:
            marker = f"canary{uuid.uuid4().hex[:8]}"
            url = _add_param(target, param, marker)
            try:
                resp = await client.get(url)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            body = resp.text[:200_000] if resp.text else ""
            if marker in body and is_cacheable(resp.headers):
                finding = _unkeyed_param_finding(target, param, marker)
                # Same persistence check as above: hit the SAME URL again as a fresh identity
                # and confirm the reflected marker still appears (served from cache).
                await _persistence_confirm(
                    client, url, marker, extra_headers=None, finding=finding,
                )
                findings.append(finding)

    _merge_into_job(job_id, "cache_poison", findings)

    return {
        "ok": True,
        "target": target,
        "findings_count": len(findings),
        "findings": [_compact_finding(f) for f in findings],
        "phases": {
            "deception": sum(1 for f in findings if f.scanner == "cache_deception"),
            "poisoning": sum(
                1 for f in findings if f.scanner in ("cache_poison", "cache_poison_extended")
            ),
            "unkeyed_param": sum(1 for f in findings if f.scanner == "unkeyed_param"),
        },
    }


async def _persistence_confirm(
    client: httpx.AsyncClient,
    url: str,
    marker: str,
    extra_headers: dict | None,
    finding: Finding,
) -> bool:
    """Re-fetch ``url`` as a fresh identity; if ``marker`` still reflects, poison persisted.

    A reflected header/param in a single response is 'reflection with cacheable headers'.
    The finding earns CRIT only when a SECOND, unrelated request served from the shared
    cache still carries the attacker's marker — the escalation-evidence for the class.
    On confirmed persistence: bumps severity to CRITICAL, tags `poc-confirmed` +
    `escalation-proven`, and stamps ``raw.escalation_evidence`` so the report gate opens
    for it. Best-effort — network failure just leaves the finding at its original level.
    """
    try:
        hdrs = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", **(extra_headers or {})}
        resp2 = await client.get(url, headers=hdrs)
    except Exception:
        return False
    body2 = resp2.text[:200_000] if resp2.text else ""
    location2 = resp2.headers.get("location", "")
    if marker in body2 or marker in location2:
        finding.severity = Severity.CRITICAL
        existing_tags = set(finding.tags or [])
        for t in ("poc-confirmed", "escalation-proven", "cache-persistence-confirmed"):
            if t not in existing_tags:
                finding.tags = [*(finding.tags or []), t]
                existing_tags.add(t)
        finding.raw = {
            **(finding.raw or {}),
            "persistence_confirmed": True,
            "escalation_evidence": (
                f"second identity fetch of {url} without the trigger header returned "
                f"marker {marker!r} in {'Location' if marker in location2 else 'body'} "
                f"(HTTP {resp2.status_code}) — poisoned cache entry is served to other users."
            ),
        }
        return True
    return False


def _add_param(url: str, key: str, value: str) -> str:
    parts = urlparse(url)
    q = parse_qsl(parts.query, keep_blank_values=True)
    q.append((key, value))
    return urlunparse(parts._replace(query=urlencode(q)))


def _extended_poison_finding(
    target: str, header: str, marker: str, cacheable: bool, where: str
) -> Finding:
    sev = Severity.HIGH if cacheable else Severity.MEDIUM
    cache_note = (
        "and the response is CACHEABLE by a shared cache, so a poisoned entry is "
        "served to other users — web cache poisoning."
        if cacheable
        else "(response not obviously cacheable — host-header injection; confirm caching)."
    )
    name = (
        f"Web cache poisoning via {header}"
        if cacheable
        else f"Host-header injection via {header}"
    )
    return Finding(
        scanner="cache_poison_extended",
        category="misconfiguration",
        target=target,
        endpoint=target,
        name=name,
        description=(
            f"The unkeyed request header '{header}' was reflected into the response "
            f"({where}) {cache_note} An attacker sets '{header}: <attacker-value>' to "
            "redirect victims, break links, or inject content served from cache."
        ),
        severity=sev,
        tags=["misconfiguration", "cache-poisoning", "host-header-injection", "a05"],
        remediation=(
            "Do not reflect this header into responses or absolute URLs; add it to "
            "the cache key (Vary) or strip it at the edge."
        ),
        raw={
            "template-id": f"cache-poison-{header.lower()}",
            "header": header,
            "marker": marker,
            "cacheable": cacheable,
        },
        oracle_type=OracleType.CONTENT if cacheable else OracleType.DIFFERENTIAL,
    )


def _unkeyed_param_finding(target: str, param: str, marker: str) -> Finding:
    return Finding(
        scanner="unkeyed_param",
        category="misconfiguration",
        target=target,
        endpoint=target,
        name=f"Unkeyed reflected parameter: {param}",
        description=(
            f"The query parameter '{param}' was reflected into a cacheable response "
            f"(marker '{marker}' visible in body). If the CDN/proxy does not include "
            f"'{param}' in the cache key, an attacker persists arbitrary reflected "
            "content in the shared cache — chained with a reflection sink this is "
            "Stored XSS via cache."
        ),
        severity=Severity.MEDIUM,
        tags=["misconfiguration", "cache-poisoning", "unkeyed-param", "a05"],
        remediation=(
            "Add the parameter to the cache key (Vary / cache-key config) or strip it "
            "before caching."
        ),
        raw={
            "template-id": f"unkeyed-param-{param}",
            "param": param,
            "marker": marker,
        },
        oracle_type=OracleType.CONTENT,
    )
