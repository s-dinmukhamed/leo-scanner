"""Origin-IP OSINT: surface the origin an attacker reaches *around* the WAF/CDN edge.

The apex almost always resolves to the WAF edge, so datastores (Redis/Mongo/…) and the
unfiltered app on the hidden origin are never reached by a hostname scan. This module
collects candidate origin IPs from passive-DNS / historical-A / SPF / MX / Shodan sources
and from bare IPs leaked in the job's own findings, feeding both the datastore probe
(``_stage_service_exposure``) and the HTTP origin-bypass probe (``_stage_origin_exposure``)
in :mod:`deepscan`.

Leaf module: it imports nothing from ``deepscan`` (deepscan re-imports these symbols), so
the two stay decoupled. Parsers are pure and unit-tested without sockets; every async
provider wrapper is best-effort and NEVER raises. The sync seams (:func:`_resolve_ips`,
:func:`_passive_origin_ips_sync`) are the test-injection points — patch them on THIS module.
"""

from __future__ import annotations
import logging

import asyncio
import hashlib
import ipaddress
import re
import socket
from typing import TYPE_CHECKING
from urllib.parse import urlparse

import httpx

if TYPE_CHECKING:  # avoid import cycles at runtime — string annotations only
    from .config import Settings
    from .models import ScanJob

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _registrable(host: str) -> str:
    """Naive registrable domain = last two labels (good enough for scope matching)."""
    labels = host.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def _is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_reserved
                or a.is_link_local or a.is_multicast or a.is_unspecified)


def _resolve_ips(host: str) -> set[str]:
    """Resolve a hostname to its IPv4 A-records. Never raises; empty set on failure.

    Kept sync + module-level so tests can monkeypatch it; callers invoke it via
    ``asyncio.to_thread`` so the blocking DNS lookup never stalls the event loop.
    """
    try:
        infos = socket.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except Exception:
        return set()
    return {i[4][0] for i in infos}


#: Cap on DNS-independent origin IPs fed into the datastore port scan (bounds probe cost).
_ORIGIN_IP_SCAN_MAX = 8

#: Rough IPv4 literal; every hit is validated with ``_is_public_ip`` before use. The
#: lookaround stops it matching inside a longer dotted run (version strings, 5+ octets).
_IPV4_LITERAL_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def _harvest_ips_from_job(job: "ScanJob") -> set[str]:
    """Public IPv4 literals mentioned anywhere in the job's own findings.

    Bare infra IPs routinely surface in scanner output — an admin panel on a bare IP,
    a leaked config/SPF record, a cert — but ``_all_hosts_from_job`` harvests only
    *hostnames* (``_sibling_hosts_in_text`` drops IP literals). Those IPs are exactly
    the un-fronted origins whose datastore ports the hostname scan can never reach: no
    hostname resolves to them, so nothing probes 6379/27017/… on them. Collect them so
    the service-exposure scan can hit them directly (the bare-IP infra panels seen on
    a reference target / a reference target were HTTP-flagged but their datastore ports never scanned).
    """
    ips: set[str] = set()
    for result in job.results:
        for finding in result.findings:
            blob = " ".join(
                str(x) for x in (
                    getattr(finding, "name", ""),
                    getattr(finding, "description", ""),
                    getattr(finding, "endpoint", ""),
                    getattr(finding, "host", "") or "",
                    getattr(finding, "raw", "") or "",
                    getattr(getattr(finding, "evidence", None), "content_markers", "") or "",
                )
            )
            for m in _IPV4_LITERAL_RE.findall(blob):
                if _is_public_ip(m):
                    ips.add(m)
    return ips


def _passive_origin_ips_sync(host: str) -> set[str]:
    """DNS-independent origin IPs for ``host`` (passive-DNS / IP history) — seam.

    Surfaces origin IPs that *current* DNS hides behind a CDN/WAF — the datastore-bearing
    origin an attacker reaches around the edge. Returns empty by default (no provider is
    wired without an API key/source); overridden in tests, and by a real historical-DNS
    lookup once one is configured. MUST never raise.
    """
    return set()


# --- origin OSINT providers ------------------------------------------------
# Passive-DNS / historical-A sources that surface origin IPs current DNS hides behind a
# CDN/WAF. Parsers are pure (unit-tested without sockets); each async wrapper is
# best-effort and NEVER raises. Keyless sources (OTX, hackertarget, SPF/MX via DoH) run
# when ``origin_osint_enabled``; keyed sources (Shodan dns/domain, Shodan favicon-hash
# pivot, SecurityTrails) only when the matching key is set.

def _parse_otx_ips(data: dict) -> set[str]:
    """IPv4 addresses from an AlienVault OTX passive_dns payload."""
    out: set[str] = set()
    for rec in (data.get("passive_dns") or []):
        ip = str(rec.get("address", "")).strip()
        if _IPV4_RE.match(ip):
            out.add(ip)
    return out


def _parse_hackertarget_ips(text: str) -> set[str]:
    """IPv4 addresses from the hackertarget ``host,ip`` CSV (the discarded 2nd column)."""
    out: set[str] = set()
    if "," not in text:
        return out
    for line in text.splitlines():
        parts = line.split(",")
        if len(parts) >= 2 and _IPV4_RE.match(parts[1].strip()):
            out.add(parts[1].strip())
    return out


def _parse_shodan_ips(data: dict) -> set[str]:
    """IPv4 A-records from a Shodan ``/dns/domain/{domain}`` payload."""
    out: set[str] = set()
    for rec in (data.get("data") or []):
        if rec.get("type") == "A":
            ip = str(rec.get("value", "")).strip()
            if _IPV4_RE.match(ip):
                out.add(ip)
    return out


def _parse_securitytrails_ips(data: dict) -> set[str]:
    """IPv4 A-records from a SecurityTrails ``/history/{host}/dns/a`` payload."""
    out: set[str] = set()
    for rec in (data.get("records") or []):
        for v in (rec.get("values") or []):
            ip = str(v.get("ip", "")).strip()
            if _IPV4_RE.match(ip):
                out.add(ip)
    return out


async def _otx_origin_ips(host: str, client: "httpx.AsyncClient") -> set[str]:
    try:
        r = await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/hostname/{host}/passive_dns")
        return _parse_otx_ips(r.json()) if r.status_code == 200 else set()
    except Exception:
        return set()


async def _hackertarget_origin_ips(domain: str, client: "httpx.AsyncClient") -> set[str]:
    try:
        r = await client.get(f"https://api.hackertarget.com/hostsearch/?q={domain}")
        return _parse_hackertarget_ips(r.text) if r.status_code == 200 else set()
    except Exception:
        return set()


async def _shodan_origin_ips(domain: str, client: "httpx.AsyncClient", key: str) -> set[str]:
    try:
        r = await client.get(f"https://api.shodan.io/dns/domain/{domain}?key={key}")
        return _parse_shodan_ips(r.json()) if r.status_code == 200 else set()
    except Exception:
        return set()


async def _securitytrails_origin_ips(host: str, client: "httpx.AsyncClient", key: str) -> set[str]:
    try:
        r = await client.get(f"https://api.securitytrails.com/v1/history/{host}/dns/a",
                             headers={"APIKEY": key})
        return _parse_securitytrails_ips(r.json()) if r.status_code == 200 else set()
    except Exception:
        return set()


# --- SPF / MX origin sources (keyless, via DNS-over-HTTPS JSON) -------------
# The mail server for a domain very often lives on the SAME origin as the web app (or an
# adjacent host in the same rack), and it is NOT fronted by the web WAF/CDN. SPF ``ip4:``
# mechanisms and MX A-records therefore leak candidate origin IPs. DoH (dns.google JSON)
# keeps this dependency-free and hermetically mockable — no ``dnspython``.

def _parse_doh_txt(data: dict) -> list[str]:
    """TXT record strings from a DoH (RFC 8484 JSON) answer (type 16), quotes stripped.

    DoH renders a TXT record's character-strings as adjacent quoted chunks
    (``"chunk-a" "chunk-b"``); we join them into one logical string.
    """
    out: list[str] = []
    for rec in (data.get("Answer") or []):
        if rec.get("type") == 16:
            raw = re.sub(r'"\s+"', "", str(rec.get("data", ""))).strip().strip('"')
            if raw:
                out.append(raw)
    return out


def _expand_spf_cidrs(txt_records: list[str], *, max_ips: int = 256) -> set[str]:
    """Expand ``ip4:`` CIDR ranges (/24 and /25) from SPF records into individual IPs.

    Ranges wider than /24 are skipped (too many hosts).  The total number of returned
    IPs is capped at *max_ips* (default 256) to avoid flooding the candidate list.
    Bare IPs and /32s are NOT included — those are handled by :func:`_parse_spf_ip4`.

    Pure function, never raises.
    """
    out: set[str] = set()
    for rec in txt_records:
        if "v=spf1" not in rec.lower():
            continue
        for tok in rec.split():
            if not tok.lower().startswith("ip4:"):
                continue
            val = tok[4:]
            if "/" not in val:
                continue  # bare IP — handled by _parse_spf_ip4
            try:
                net = ipaddress.IPv4Network(val, strict=False)
            except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
                continue
            if net.prefixlen < 24 or net.prefixlen >= 32:
                continue  # too wide (<24) or single-host (>=32)
            for addr in net.hosts():
                out.add(str(addr))
                if len(out) >= max_ips:
                    return out
    return out


def _parse_spf_ip4(txt_records: list[str]) -> set[str]:
    """Origin IP candidates from SPF ``ip4:`` mechanisms.

    Collects bare / ``/32`` addresses directly, and expands /24 and /25 CIDR ranges
    (capped at 256 IPs total from ranges) via :func:`_expand_spf_cidrs`.  Ranges wider
    than /24 are skipped to avoid flooding the candidate pool.
    """
    out: set[str] = set()
    for rec in txt_records:
        if "v=spf1" not in rec.lower():
            continue
        for tok in rec.split():
            if tok.lower().startswith("ip4:"):
                val = tok[4:]
                if val.endswith("/32"):
                    val = val[:-3]
                if "/" not in val and _IPV4_RE.match(val):
                    out.add(val)
    out |= _expand_spf_cidrs(txt_records)
    return out


def _parse_doh_mx_hosts(data: dict) -> list[str]:
    """Mail-exchanger hostnames from a DoH MX answer (type 15), trailing dot stripped.

    MX ``data`` is ``"<pref> <host>."`` — we keep the host and drop the preference.
    """
    out: list[str] = []
    for rec in (data.get("Answer") or []):
        if rec.get("type") == 15:
            parts = str(rec.get("data", "")).split()
            host = (parts[-1] if parts else "").rstrip(".").lower()
            if host and "." in host:
                out.append(host)
    return out


async def _doh_query(name: str, rtype: str, client: "httpx.AsyncClient") -> dict:
    """One DNS-over-HTTPS JSON lookup (never raises; empty dict on any failure)."""
    try:
        r = await client.get("https://dns.google/resolve",
                             params={"name": name, "type": rtype})
        return r.json() if r.status_code == 200 else {}
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return {}


async def _spf_origin_ips(domain: str, client: "httpx.AsyncClient") -> set[str]:
    """Origin IPs from the domain's SPF ``ip4:`` mechanisms (mail host often = web origin)."""
    return _parse_spf_ip4(_parse_doh_txt(await _doh_query(domain, "TXT", client)))


async def _mx_origin_ips(domain: str, client: "httpx.AsyncClient") -> set[str]:
    """Origin IPs = A-records of the domain's MX hosts (mail frequently shares the origin)."""
    hosts = _parse_doh_mx_hosts(await _doh_query(domain, "MX", client))
    ips: set[str] = set()
    for h in hosts[:4]:  # cap: a domain rarely fronts more than a couple of real MX hosts
        try:
            ips |= await asyncio.to_thread(_resolve_ips, h)
        except Exception:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            continue
    return ips


# --- Shodan favicon-hash pivot (keyed) -------------------------------------
# CloudFlair's cert pivot lost its free tier (Censys, late-2024); the favicon-hash pivot
# is the standing replacement. Shodan indexes each host by ``mmh3.hash`` of its
# base64-encoded favicon, so hashing the target's favicon and asking Shodan who else
# serves that exact icon surfaces origins hiding behind the CDN. We replicate mmh3 in
# pure Python to avoid a native dependency.

def _murmur3_x86_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit, returned SIGNED to match ``mmh3.hash(...)``."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded = length & ~3
    for i in range(0, rounded, 4):
        k1 = data[i] | (data[i + 1] << 8) | (data[i + 2] << 16) | (data[i + 3] << 24)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    k1 = 0
    tail = length & 3
    if tail >= 3:
        k1 ^= data[rounded + 2] << 16
    if tail >= 2:
        k1 ^= data[rounded + 1] << 8
    if tail >= 1:
        k1 ^= data[rounded]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 & 0x80000000 else h1


def _favicon_hash(content: bytes) -> int:
    """Shodan's favicon hash: mmh3 over the base64-encoded (newline-wrapped) icon bytes."""
    import base64
    return _murmur3_x86_32(base64.encodebytes(content))


def _parse_shodan_search_ips(data: dict) -> set[str]:
    """IPv4 addresses from a Shodan ``/shodan/host/search`` payload (``matches[].ip_str``)."""
    out: set[str] = set()
    for rec in (data.get("matches") or []):
        ip = str(rec.get("ip_str", "")).strip()
        if _IPV4_RE.match(ip):
            out.add(ip)
    return out


def _parse_censys_ips(data: dict) -> set[str]:
    """IPv4 addresses from a Censys Search v2 ``/hosts/search`` payload (``result.hits[].ip``)."""
    out: set[str] = set()
    for hit in ((data.get("result") or {}).get("hits") or []):
        ip = str(hit.get("ip", "")).strip()
        if _IPV4_RE.match(ip):
            out.add(ip)
    return out


async def _censys_origin_ips(
    domain: str, client: "httpx.AsyncClient", api_id: str, api_secret: str
) -> set[str]:
    """Origin IPs from Censys certificate common-name search (keyed, HTTP Basic auth)."""
    try:
        r = await client.get(
            "https://search.censys.io/api/v2/hosts/search",
            params={"q": f"services.tls.certificates.leaf_data.subject.common_name:{domain}"},
            auth=(api_id, api_secret),
        )
        return _parse_censys_ips(r.json()) if r.status_code == 200 else set()
    except Exception:
        return set()


async def _favicon_origin_ips(
    apex: str, scheme: str, client: "httpx.AsyncClient", key: str
) -> set[str]:
    """Origin IPs serving the SAME favicon as the target (Shodan favicon-hash pivot)."""
    try:
        fr = await client.get(f"{scheme}://{apex}/favicon.ico")
        if fr.status_code != 200 or not fr.content:
            return set()
        r = await client.get(
            "https://api.shodan.io/shodan/host/search",
            params={"key": key, "query": f"http.favicon.hash:{_favicon_hash(fr.content)}"},
        )
        return _parse_shodan_search_ips(r.json()) if r.status_code == 200 else set()
    except Exception:
        return set()


# --- crt.sh CT → resolve → CDN-subtract → verify (keyless origin discovery) ----
# The strongest keyless origin lead: crt.sh Certificate Transparency lists every subdomain
# that ever got a cert, and the origin box (staging.<apex>, direct.<apex>, mail.<apex>, a
# bare app node) is frequently among them with an A-record that current apex DNS hides
# behind the CDN. We resolve those subdomains, drop the ones that land in a known CDN edge
# range (Cloudflare/Akamai/Fastly/CloudFront — those ARE the WAF, not the origin), then
# *verify* each survivor is the real app: request it by IP with the apex Host header and
# confirm the site answers (title/body match) WITHOUT a CDN edge-header. Only verified IPs
# graduate to the result — an unverified A-record is just a random host, not a CRIT-grade
# origin. crt.sh routinely 502s / times out under load; every step is best-effort → set().

#: Published edge ranges for the major CDNs/WAFs. An A-record inside one of these is the
#: fronting edge, never the origin, so it is subtracted before verification. Not exhaustive
#: (Akamai/CloudFront are vast) — verification is the real gate; this only trims obvious edge.
_CDN_CIDRS: tuple[str, ...] = (
    # Cloudflare (official IPv4 list)
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    # Fastly (published ranges, subset)
    "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "104.156.80.0/20",
    "146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
    "172.111.64.0/18", "185.31.16.0/22", "199.232.0.0/16",
    # AWS CloudFront (global edge ranges, subset)
    "13.32.0.0/15", "13.35.0.0/16", "18.64.0.0/14", "52.46.0.0/18", "52.84.0.0/15",
    "54.182.0.0/16", "54.192.0.0/16", "99.84.0.0/16", "205.251.192.0/19",
    "216.137.32.0/19", "143.204.0.0/16", "144.220.0.0/16", "64.252.64.0/18",
    "70.132.0.0/18", "13.224.0.0/14",
    # Akamai (common ranges, subset)
    "23.0.0.0/12", "23.192.0.0/11", "104.64.0.0/10", "184.24.0.0/13", "2.16.0.0/13",
    "95.100.0.0/15", "96.6.0.0/15", "88.221.0.0/16", "92.122.0.0/15", "72.246.0.0/15",
    "23.32.0.0/11", "23.64.0.0/14",
)

#: Precomputed networks for the subtraction check (built once at import).
_CDN_NETWORKS: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.ip_network(c) for c in _CDN_CIDRS
)

#: Response headers that fingerprint a CDN/WAF edge — their presence means the reply came
#: from the front door, so the IP is edge, not origin. Matched case-insensitively by name.
_WAF_EDGE_HEADER_NAMES: frozenset[str] = frozenset((
    "cf-ray", "cf-cache-status", "x-akamai-transformed", "x-akamai-request-id",
    "x-amz-cf-id", "x-amz-cf-pop", "fastly-debug-digest", "x-fastly-request-id",
    "x-sucuri-id", "x-sucuri-cache",
))

#: ``Server:`` values that are themselves a CDN edge.
_WAF_EDGE_SERVERS: frozenset[str] = frozenset(("cloudflare", "akamaighost", "awselb/2.0"))

#: crt.sh subdomains resolved per pass, and origin candidates verified per pass (cost bounds).
_CRTSH_RESOLVE_MAX = 40
_ORIGIN_VERIFY_MAX = 12

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _is_cdn_ip(ip: str) -> bool:
    """True if ``ip`` falls in a known CDN/WAF edge range (i.e. the fronting edge, not origin)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _CDN_NETWORKS)


def _html_title(text: str) -> str | None:
    """Lower-cased ``<title>`` text of an HTML body, or ``None`` — the site-identity marker."""
    m = _TITLE_RE.search(text or "")
    if not m:
        return None
    title = re.sub(r"\s+", " ", m.group(1)).strip().lower()
    return title or None


async def _crtsh_subdomains(domain: str, client: "httpx.AsyncClient") -> set[str]:
    """Subdomains of ``domain`` from crt.sh Certificate Transparency (keyless, best-effort).

    ``GET https://crt.sh/?q=%25.<domain>&output=json`` → the ``name_value`` of each row,
    which may carry several newline-separated names with leading wildcards. crt.sh often
    502s / times out under load — any network/parse failure yields an empty set, never raises.
    """
    out: set[str] = set()
    try:
        r = await client.get(f"https://crt.sh/?q=%25.{domain}&output=json")
        if r.status_code != 200:
            return out
        for row in r.json():
            for name in str(row.get("name_value", "")).splitlines():
                h = name.strip().lower().lstrip("*.").strip(".")
                if h and "." in h:
                    out.add(h)
    except Exception:  # network, JSON, or schema failure — stay silent
        return out
    return out


async def _crtsh_candidate_ips(apex: str, client: "httpx.AsyncClient") -> set[str]:
    """crt.sh subdomains resolved to public, non-CDN IPs — UNVERIFIED origin candidates.

    Resolves each crt.sh subdomain (capped) and keeps only public IPs outside every known
    CDN edge range: a survivor is a plausible origin, but not yet proven — :func:`_verify_origin`
    is what promotes it. Best-effort; a dead crt.sh or a failed resolve just narrows the set.
    """
    domain = _registrable(apex) or apex
    subs = await _crtsh_subdomains(domain, client)
    ips: set[str] = set()
    for h in sorted(subs)[:_CRTSH_RESOLVE_MAX]:
        try:
            ips |= await asyncio.to_thread(_resolve_ips, h)
        except Exception:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            continue
    return {ip for ip in ips if _is_public_ip(ip) and not _is_cdn_ip(ip)}


async def _fetch_site_fingerprint(
    apex: str, client: "httpx.AsyncClient"
) -> tuple[str | None, str | None] | None:
    """``(title, body-sha1)`` of the REAL fronted site — the reference a candidate must match.

    Fetched once through the edge (the real apex). ``None`` on any failure, in which case
    verification falls back to the CDN-edge-header test alone. Never raises.
    """
    try:
        r = await client.get(f"https://{apex}/", follow_redirects=True)
        if not (200 <= r.status_code < 400):
            return None
        return _html_title(r.text), hashlib.sha1(r.content).hexdigest()
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return None


async def _verify_origin(
    ip: str,
    apex: str,
    client: "httpx.AsyncClient",
    reference: "tuple[str | None, str | None] | None" = None,
) -> bool:
    """Confirm ``ip`` is the target's real origin (not a random host / the CDN edge).

    Requests ``https://<ip>/`` with a ``Host: <apex>`` header, no redirects (the client is
    built ``verify=False`` — origin certs are self-signed / name-mismatched). Origin-confirmed
    when the status is 2xx/3xx AND EITHER the ``<title>`` / body hash matches the real site
    (``reference``) OR no CDN/WAF edge header is present (a bare origin answers without one).
    A candidate that only replies with an edge fingerprint and no content match is the edge,
    not the origin → ``False``. Never raises; any transport failure is a non-confirmation.
    """
    try:
        r = await client.get(f"https://{ip}/", headers={"Host": apex}, follow_redirects=False)
    except Exception:
        return False
    if not (200 <= r.status_code < 400):
        return False
    hdrs = {k.lower(): str(v).lower() for k, v in r.headers.items()}
    is_edge = (
        any(h in hdrs for h in _WAF_EDGE_HEADER_NAMES)
        or any(s in hdrs.get("server", "") for s in _WAF_EDGE_SERVERS)
    )
    if reference is not None:
        ref_title, ref_hash = reference
        title = _html_title(r.text)
        if ref_title and title and title == ref_title:
            return True
        try:
            if ref_hash and hashlib.sha1(r.content).hexdigest() == ref_hash:
                return True
        except Exception:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
    return not is_edge


async def _crtsh_verified_origin_ips(apex: str) -> set[str]:
    """Keyless crt.sh origin pipeline: CT subdomains → resolve → drop CDN edge → VERIFY.

    Only IPs that :func:`_verify_origin` confirms serve the target app graduate to the
    result — an unverified A-record is a random host, not a CRIT-grade origin. Runs its OWN
    ``verify=False`` client (origin certs mismatch — independent of the aggregator's
    ``verify=True`` client). Best-effort end to end: a dead crt.sh, an unreachable candidate,
    or a failed reference fetch each just shrink the confirmed set.
    """
    confirmed: set[str] = set()
    try:
        async with httpx.AsyncClient(
            timeout=8.0, verify=False, follow_redirects=False,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
        ) as vclient:
            candidates = await _crtsh_candidate_ips(apex, vclient)
            if not candidates:
                return confirmed
            reference = await _fetch_site_fingerprint(apex, vclient)
            targets = sorted(candidates)[:_ORIGIN_VERIFY_MAX]
            verdicts = await asyncio.gather(
                *(_verify_origin(ip, apex, vclient, reference) for ip in targets),
                return_exceptions=True,
            )
            for ip, ok in zip(targets, verdicts):
                if ok is True:
                    confirmed.add(ip)
    except Exception:  # client build / gather guard — never abort the stage
        return confirmed
    return confirmed


# --- ASN IP range expansion (keyless) -----------------------------------------
# For big-scope targets: look up the org's ASN(s) via bgp.he.net / RIPEstat, expand
# every announced prefix into individual IPs, and return them for vhost brute force.
# This is the exact technique that surfaces hidden vhosts on "dead" (connection-reset)
# IPs that nobody else probes.

_MAX_ASN_IPS = 2048  # cap total IPs from ASN expansion (safety + cost bound)


async def _ripestat_prefixes_for_asn(asn: int, client: "httpx.AsyncClient") -> list[str]:
    """Announced IPv4 prefixes for an ASN from RIPEstat (keyless, best-effort)."""
    try:
        r = await client.get(
            "https://stat.ripe.net/data/announced-prefixes/data.json",
            params={"resource": f"AS{asn}", "query_time": "now"},
        )
        if r.status_code != 200:
            return []
        data = r.json()
        return [
            p["prefix"]
            for p in (data.get("data", {}).get("prefixes") or [])
            if ":" not in p.get("prefix", "")  # IPv4 only
        ]
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return []


async def _ripestat_asns_for_org(domain: str, client: "httpx.AsyncClient") -> list[int]:
    """ASN(s) associated with a domain's IP via RIPEstat (keyless, best-effort).

    Resolves the domain, then queries RIPEstat for the ASN that announces the IP.
    Returns a list of unique ASNs.
    """
    try:
        ips = await asyncio.to_thread(_resolve_ips, domain)
        if not ips:
            return []
        asns: set[int] = set()
        for ip in sorted(ips)[:4]:
            r = await client.get(
                "https://stat.ripe.net/data/prefix-overview/data.json",
                params={"resource": ip, "query_time": "now"},
            )
            if r.status_code != 200:
                continue
            data = r.json()
            for asn_entry in (data.get("data", {}).get("asns") or []):
                a = asn_entry.get("asn")
                if isinstance(a, int):
                    asns.add(a)
        return sorted(asns)
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return []


async def _bgphe_asns_for_org(domain: str, client: "httpx.AsyncClient") -> list[int]:
    """ASN(s) for a domain from bgp.he.net search (keyless, HTML scrape, best-effort).

    Scrapes the search results page for AS numbers associated with the org name
    derived from the domain's registrable part.
    """
    try:
        org_name = _registrable(domain).split(".")[0]
        r = await client.get(
            f"https://bgp.he.net/search?search%5Bsearch%5D={org_name}&commit=Search",
            follow_redirects=True,
        )
        if r.status_code != 200:
            return []
        asns: set[int] = set()
        for m in re.finditer(r"AS(\d+)", r.text):
            asns.add(int(m.group(1)))
        return sorted(asns)[:10]  # cap to avoid grabbing unrelated ASNs
    except Exception:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return []


def _expand_prefix_to_ips(prefix: str, max_total: int) -> list[str]:
    """Expand an IPv4 CIDR prefix into individual host IPs (skip /16 and wider)."""
    try:
        net = ipaddress.IPv4Network(prefix, strict=False)
    except (ValueError, ipaddress.AddressValueError, ipaddress.NetmaskValueError):
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return []
    if net.prefixlen < 20:
        return []  # too wide — /20 = 4096 hosts, skip
    hosts = []
    for addr in net.hosts():
        hosts.append(str(addr))
        if len(hosts) >= max_total:
            break
    return hosts


async def _asn_ip_expansion(domain: str, client: "httpx.AsyncClient") -> list[str]:
    """Full ASN IP range expansion: domain -> ASN(s) -> prefixes -> individual IPs.

    Returns up to _MAX_ASN_IPS individual IPv4 addresses from the org's announced prefixes.
    """
    # Try RIPEstat first (more reliable), then bgp.he.net as fallback.
    asns = await _ripestat_asns_for_org(domain, client)
    if not asns:
        asns = await _bgphe_asns_for_org(domain, client)
    if not asns:
        return []

    all_ips: list[str] = []
    seen_prefixes: set[str] = set()
    for asn in asns[:5]:  # cap ASNs to probe
        prefixes = await _ripestat_prefixes_for_asn(asn, client)
        for pfx in prefixes:
            if pfx in seen_prefixes:
                continue
            seen_prefixes.add(pfx)
            remaining = _MAX_ASN_IPS - len(all_ips)
            if remaining <= 0:
                break
            all_ips.extend(_expand_prefix_to_ips(pfx, remaining))
        if len(all_ips) >= _MAX_ASN_IPS:
            break

    return all_ips[:_MAX_ASN_IPS]


async def _osint_origin_ips(apex: str, settings: "Settings") -> set[str]:
    """Aggregate public origin IPs for ``apex`` from every enabled OSINT source.

    Feeds BOTH the datastore probe (``_stage_service_exposure`` — the Redis-behind-WAF
    unlock) and the HTTP origin-bypass probe (``_stage_origin_exposure``). Best-effort:
    a dead/rate-limited source contributes nothing and never aborts the scan.
    """
    if not apex or _IPV4_RE.match(apex) or not getattr(settings, "origin_osint_enabled", False):
        return set()
    domain = _registrable(apex) or apex
    ips: set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=12.0, verify=True,
                                     headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}) as client:
            tasks = [
                _otx_origin_ips(apex, client),
                _hackertarget_origin_ips(domain, client),
                _spf_origin_ips(domain, client),
                _mx_origin_ips(domain, client),
                # crt.sh CT → resolve → CDN-subtract → verify; keyless, runs by default.
                # Its own verify=False client is spun up inside, so it is independent of
                # this verify=True aggregator client. Only VERIFIED origins come back.
                _crtsh_verified_origin_ips(apex),
            ]
            if getattr(settings, "shodan_api_key", ""):
                tasks.append(_shodan_origin_ips(domain, client, settings.shodan_api_key))
                tasks.append(_favicon_origin_ips(apex, "https", client, settings.shodan_api_key))
            if getattr(settings, "securitytrails_api_key", ""):
                tasks.append(_securitytrails_origin_ips(apex, client, settings.securitytrails_api_key))
            if getattr(settings, "censys_api_id", "") and getattr(settings, "censys_api_secret", ""):
                tasks.append(_censys_origin_ips(domain, client, settings.censys_api_id, settings.censys_api_secret))
            for res in await asyncio.gather(*tasks, return_exceptions=True):
                if isinstance(res, set):
                    ips |= res
    except Exception:  # client construction / gather guard — never abort the stage
        return set()
    return {ip for ip in ips if _is_public_ip(ip)}


async def _osint_origin_ips_for_job(job: "ScanJob", apex: str, settings: "Settings") -> set[str]:
    """OSINT origin IPs computed at most once per job and shared across stages.

    Both consumers (service-exposure and origin-exposure) query the same apex; without
    this the fan-out ran twice per deep scan. Cached on the job (a non-serialized
    PrivateAttr); the two stages never run concurrently, so no lock is needed.
    """
    cached = getattr(job, "_osint_origin_cache", None)
    if cached is not None:
        return cached
    result = await _osint_origin_ips(apex, settings)
    try:
        job._osint_origin_cache = result
    except Exception:  # job without the private attr (defensive) — just don't cache
        pass
    return result


async def _passive_origin_ips(
    host: str, settings: "Settings | None" = None, job: "ScanJob | None" = None
) -> set[str]:
    """Origin IPs from the sync seam plus (when ``settings`` given) OSINT providers.

    The sync seam (:func:`_passive_origin_ips_sync`) stays the test-injection point and is
    always consulted; the async OSINT fan-out runs only when a live ``settings`` is threaded
    in, so the origin unit tests (which call the stages without settings) stay hermetic. When
    a ``job`` is given the OSINT result is memoised on it (shared with the origin-exposure
    stage). Never raises, never stalls the chain.
    """
    ips: set[str] = set()
    try:
        ips |= await asyncio.to_thread(_passive_origin_ips_sync, host)
    except Exception:  # a provider hiccup must never abort the exposure stage
        pass
    if settings is not None:
        try:
            ips |= (await _osint_origin_ips_for_job(job, host, settings) if job is not None
                    else await _osint_origin_ips(host, settings))
        except Exception:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
    return ips


async def _origin_ips_for_service_scan(
    job: "ScanJob", hosts: list[str], settings: "Settings | None" = None
) -> list[str]:
    """Origin IPs to datastore-probe that NO current in-scope hostname already reaches.

    The hostname scan connects via ``open_connection(host, port)`` — it already resolves
    each hostname and hits its IP, so feeding those same IPs back adds nothing. The only
    additive targets are origins reachable *around* current DNS: bare IPs leaked in the
    job's findings and passive-DNS/OSINT history. We subtract every IP a current hostname
    resolves to (already covered) so the origin scan neither misses the datastore nor
    double-reports the same endpoint.
    """
    apex = (urlparse(job.target).hostname or "").strip().lower()
    candidates = _harvest_ips_from_job(job)
    if apex and not _IPV4_RE.match(apex):
        candidates |= await _passive_origin_ips(apex, settings, job=job)
    candidates = {ip for ip in candidates if _is_public_ip(ip)}
    if not candidates:
        return []
    covered: set[str] = set()
    for h in hosts:
        if _IPV4_RE.match(h):
            covered.add(h)
        else:
            covered |= await asyncio.to_thread(_resolve_ips, h)
    return sorted(candidates - covered)[:_ORIGIN_IP_SCAN_MAX]
