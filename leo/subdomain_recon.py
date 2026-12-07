"""Subdomain / host harvesting from job state.

Reconstructed from call sites (``docs/MISSING_MODULES.md``). These are pure
helpers over an in-memory :class:`leo.models.ScanJob`: they read hostnames that
earlier scanners (subfinder et al.) already recorded as findings and hand them to
later stages (service-exposure fan-out, subdomain-takeover, re-sweep hints).

FQDN-only by design: IP literals are dropped here (the service-exposure stage
folds in leaked bare IPs separately — see its comment on POSTMORTEM A4).
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional
from urllib.parse import urlparse

#: Dotted IPv4 literal — excluded from FQDN host lists.
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
#: A plausible DNS hostname (at least one dot, no scheme, no path).
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _host_of(value: str) -> str:
    """Best-effort hostname from a bare host or a URL. Lowercased, port stripped."""
    v = (value or "").strip().lower()
    if not v:
        return ""
    if "://" in v:
        v = urlparse(v).hostname or ""
    else:
        v = v.split("/", 1)[0].split("@")[-1]
        v = v.rsplit(":", 1)[0] if v.count(":") == 1 else v
    return v.strip(". ")


def _is_fqdn(host: str) -> bool:
    return bool(host) and not _IPV4_RE.match(host) and bool(_HOST_RE.match(host))


def _all_hosts_from_job(job: Any) -> list[str]:
    """Every distinct FQDN seen in a job: its target plus all finding hosts/URLs.

    Deduped, lowercased, order-stable (target first). IP literals excluded.
    """
    out: list[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> None:
        h = _host_of(raw)
        if _is_fqdn(h) and h not in seen:
            seen.add(h)
            out.append(h)

    _add(getattr(job, "target", "") or "")
    for f in _iter_findings(job):
        _add(getattr(f, "host", "") or "")
        _add(getattr(f, "endpoint", "") or "")
        for ex in (getattr(f, "examples", None) or []):
            _add(ex)
    return out


def _subdomains_from_job(job: Any) -> list[str]:
    """Hosts discovered specifically by subdomain enumeration (subfinder et al.)."""
    out: list[str] = []
    seen: set[str] = set()
    for f in _iter_findings(job):
        tags = set(getattr(f, "tags", None) or [])
        scanner = (getattr(f, "scanner", "") or "").lower()
        if "subdomain" in tags or scanner in {"subfinder", "amass", "puredns", "dnsx"}:
            h = _host_of(getattr(f, "host", "") or "")
            if _is_fqdn(h) and h not in seen:
                seen.add(h)
                out.append(h)
    return out


def unscanned_discovered_hosts(job: Any, deep_summary: Optional[Any] = None) -> list[str]:
    """Discovered hosts (minus the apex) that have no deep pass yet.

    ``deep_summary`` is whatever the caller tracks for already-deep-scanned hosts
    (a mapping, an object exposing ``hosts``/``scanned``, or ``None`` = none yet).
    """
    apex = _host_of(getattr(job, "target", "") or "")
    scanned = _extract_hosts(deep_summary)
    out: list[str] = []
    for h in _all_hosts_from_job(job):
        if h == apex or h in scanned:
            continue
        out.append(h)
    return out


def _iter_findings(job: Any) -> Iterable[Any]:
    getter = getattr(job, "all_findings", None)
    if callable(getter):
        try:
            return list(getter())
        except Exception:
            return []
    return list(getattr(job, "findings", None) or [])


def _extract_hosts(summary: Any) -> set[str]:
    """Pull host-like strings out of an opaque deep-scan summary; empty on None."""
    hosts: set[str] = set()
    if summary is None:
        return hosts
    candidates: Iterable[Any] = ()
    if isinstance(summary, dict):
        candidates = summary.get("hosts") or summary.get("scanned") or summary.keys()
    else:
        candidates = getattr(summary, "hosts", None) or getattr(summary, "scanned", None) or ()
    for c in candidates or ():
        h = _host_of(str(c))
        if h:
            hosts.add(h)
    return hosts
