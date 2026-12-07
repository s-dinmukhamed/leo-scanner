"""Deep-scan stage family: service_exposure.

Carved out of ``orchestrator.py``. Self-contained ``_stage_*`` detectors — see
``deepscan.contract`` for the return contract. Pulled into the orchestrator via
``from .stages.service_exposure import *`` (hence the explicit ``__all__``).
"""
from __future__ import annotations

import asyncio
import logging
import re
from pathlib import Path
from typing import TYPE_CHECKING, Optional
from urllib.parse import urlparse

import httpx

from ...discovery.crawler import Crawler
from ...discovery.models import DiscoveryConfig
from ...exposure import ExposureChecker
from ...exposure.models import ExposureConfig
from ...models import Evidence, Finding, FindingStatus, OracleType, ScannerResult, ScannerStatus, Severity
from ...subtakeover import SubdomainTakeoverScanner
from ...wafdetect import WafFingerprint, response_waf
from ...origin_osint import _IPV4_RE, _is_public_ip, _resolve_ips, _osint_origin_ips_for_job, _origin_ips_for_service_scan, _harvest_ips_from_job
from ...subdomain_recon import _all_hosts_from_job, _subdomains_from_job

if TYPE_CHECKING:  # avoid import cycles at runtime
    from ...access_control import AccessControlAgent
    from ...bola import BolaAgent
    from ...config import Settings
    from ...auth import RoleManager
    from ...models import ScanJob

from ..constants import *  # noqa: F401,F403
from ..findings import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.deepscan.stages.service_exposure")

__all__ = [
    '_stage_service_exposure',
    '_stage_exposure_fanout',
    '_stage_origin_exposure',
    '_stage_host_fanout_deep',
    '_stage_s3_bucket_exposure',
    '_stage_sourcemap_exposure',
    '_stage_graphql_unauth',
    '_stage_subtakeover',
    '_stage_firebase',
]


async def _stage_service_exposure(
    job: "ScanJob", settings: "Settings | None" = None
) -> tuple[list[Finding], dict]:
    """Probe all discovered hosts for unauthenticated infrastructure services.

    Covers Redis, Memcached, MongoDB, Elasticsearch, CouchDB, Docker API, etcd,
    Kubernetes API, kubelet, RabbitMQ, Kafka, ZooKeeper, MySQL, PostgreSQL — the class of
    "forgot to firewall the datastore/mgmt port" criticals. Read-only probes only; no
    writes. Runs automatically in every deep pass.
    """
    from ...datastore_loot import loot_exposed, loot_port_keyed
    from ...scope_guard import AllowEntry
    from ...service_exposure import NetworkScanConfig, ServiceExposureChecker
    from ...service_exposure.models import DEFAULT_PORTS
    from ...service_exposure.transport import LiveServiceTransport

    hosts = _all_hosts_from_job(job)
    # DNS-independent origins the hostname scan can't reach (bare IPs leaked in findings
    # + passive-DNS history) — where "forgot to firewall the datastore" lives when the
    # apex sits behind a CDN/WAF and every hostname resolves to the edge.
    origin_ips = await _origin_ips_for_service_scan(job, hosts, settings)
    if not hosts and not origin_ips:
        return [], {"ok": True, "skipped": "no hosts discovered", "findings": 0}

    # OWNER MODE (--aggressive → settings.aggressive_ports): sweep the extended
    # ~110-port datastore/admin set and hammer harder, instead of the curated 25.
    _aggr = bool(getattr(settings, "aggressive_ports", False))
    if _aggr:
        from ...service_exposure.models import EXTENDED_PORTS
        ports = list(EXTENDED_PORTS)
    else:
        ports = list(DEFAULT_PORTS)
    _rate = 50.0 if _aggr else 10.0
    _maxp = 4000 if _aggr else 500
    transport = LiveServiceTransport()

    async def _scan(scan_hosts: list[str], timeout: float) -> list[Finding]:
        if not scan_hosts:
            return []
        allow = [AllowEntry(pattern=h) for h in scan_hosts]
        cfg = NetworkScanConfig(enabled=True, hosts=scan_hosts, ports=ports,
                                rate_limit=_rate, connect_timeout=timeout, max_probes=_maxp)
        try:
            result = await ServiceExposureChecker(transport, allow).run(
                job.job_id, job.target, cfg)
        except Exception as exc:  # one sub-scan failing must not sink the stage
            logger.debug("service_exposure sub-scan failed: %s", exc)
            return []
        return list(result.findings)

    # Hostnames go in ONE call (edge IPs RST closed ports fast); each origin IP gets its
    # OWN concurrent call with a short timeout, so a firewalled origin (datastore ports
    # silently dropped) can't serialise the stage — wall-clock is max(one IP), not the sum.
    tasks = [_scan(hosts, 4.0)] + [_scan([ip], 2.5) for ip in origin_ips]
    results = await asyncio.gather(*tasks)
    findings = [f for fs in results for f in fs]

    # DOJIM: an EXPOSED datastore banner is the ENTRANCE, not the CRIT — finish the proof
    # inline. Read each open Redis/ES/Mongo's real keyspace/indices/dbs unauthenticated over
    # the transport we already hold; a looted verdict yields a CONFIRMED CRIT carrying the
    # dumped names as evidence, so it clears the verify_findings proof gate instead of being
    # capped CRIT→HIGH. Isolated + read-only (see loot_exposed).
    loot_findings = await loot_exposed(transport, findings)
    findings += loot_findings

    # Port-keyed DOJIM for datastores that emit no EXPOSED banner (PostgreSQL classified
    # PROTECTED to keep the classifier FP-free; Meilisearch has no classifier). Probe
    # their well-known port directly on every scanned host+IP — the loot parser is the
    # zero-FP gate (PG needs a real trust session; Meili a keyless index list).
    pk_findings = await loot_port_keyed(transport, hosts + origin_ips)
    findings += pk_findings

    return findings, {
        "ok": True,
        "findings": len(findings),
        "hosts_probed": len(hosts),
        "origin_ips_probed": len(origin_ips),
        "ports_per_host": len(ports),
        "datastores_looted": len(loot_findings) + len(pk_findings),
    }
async def _stage_exposure_fanout(job: "ScanJob") -> tuple[list[Finding], dict]:
    """Run the HTTP exposure engine (admin panels / DB UIs) on EVERY discovered host.

    The surface-job exposure checker only probes the apex host. But the catastrophic
    "access to the admin panel / the DB UI" criticals routinely live on a *sibling*
    host — a WAF-less dev mirror (``dev-wp.*``, ``test-*``), an ``admin.*`` subdomain,
    or a bare IP — exactly what an apex-only scan misses (proven on a reference target &
    a reference target). This fans the same content-oracle checker (phpMyAdmin / Adminer /
    pgAdmin / Mongo-Express / Actuator / Jenkins / ...) across all discovered hosts,
    concurrently and bounded. Read-only GET; SPA-catch-all immune, so no false
    positives.
    """
    base = (urlparse(job.target).hostname or "").strip().lower()
    hosts = [h for h in _all_hosts_from_job(job) if h and h != base]
    if not hosts:
        return [], {"ok": True, "skipped": "no extra hosts beyond apex", "findings": 0}
    hosts = hosts[:_EXPOSURE_FANOUT_MAX_HOSTS]

    scheme = urlparse(job.target).scheme or "https"
    # Tight per-host budget — the fan-out trades depth-per-host for breadth-of-hosts.
    cfg = ExposureConfig(max_requests=120, request_timeout=8.0, total_timeout=45)
    sem = asyncio.Semaphore(8)

    async def _probe(host: str) -> list[Finding]:
        url = f"{scheme}://{host}/"
        checker = ExposureChecker(cfg)
        try:
            async with sem:
                result = await checker.run(job.job_id, url)
            return list(result.findings)
        except Exception:  # one host's failure must not sink the fan-out
            logger.exception("deep_scan: exposure fan-out failed for %s", url)
            return []
        finally:
            await checker.close()

    results = await asyncio.gather(*(_probe(h) for h in hosts))
    findings: list[Finding] = []
    hosts_with_exposure = 0
    for fs in results:
        if fs:
            hosts_with_exposure += 1
            findings.extend(fs)
    return findings, {
        "ok": True,
        "findings": len(findings),
        "hosts_probed": len(hosts),
        "hosts_with_exposure": hosts_with_exposure,
    }
async def _stage_origin_exposure(
    job: "ScanJob", *, apex_waf: WafFingerprint, settings: "Settings | None" = None
) -> tuple[list[Finding], dict]:
    """Find the WAF'd apex's origin answering directly on a bare IP (playbook #2, #1 ROI).

    The real bypass in every WAF engagement was reaching the origin *around* the edge, not
    through it. Candidate origin IPs = discovered bare IPs + resolved A-records of sibling
    hosts, minus the apex's own edge IP(s). Each is probed with ``Host: apex``; if it serves
    the same app (shared title/JS markers) with NO WAF signature, that's a direct-to-origin
    bypass. Read-only GETs; candidates come only from the job's own discovered surface.
    """
    apex = (urlparse(job.target).hostname or "").strip().lower()
    scheme = urlparse(job.target).scheme or "https"
    if not apex or _IPV4_RE.match(apex):
        return [], {"ok": True, "skipped": "target is not a hostname", "findings": 0}
    if not getattr(apex_waf, "present", False):
        return [], {"ok": True, "skipped": "apex not WAF-fronted — origin bypass N/A",
                    "findings": 0}

    edge_ips = await asyncio.to_thread(_resolve_ips, apex)
    seen_ip: set[str] = set(edge_ips)
    candidates: list[str] = []
    for h in _all_hosts_from_job(job):
        ips = {h} if _IPV4_RE.match(h) else await asyncio.to_thread(_resolve_ips, h)
        for ip in ips:
            if ip in seen_ip or not _is_public_ip(ip):
                continue
            seen_ip.add(ip)
            candidates.append(ip)
    # OSINT origin IPs (passive-DNS / historical A) — the origin an attacker reaches
    # around the edge when it never appears in current DNS. Same edge-IP exclusion.
    if settings is not None:
        for ip in sorted(await _osint_origin_ips_for_job(job, apex, settings)):
            if ip not in seen_ip and _is_public_ip(ip):
                seen_ip.add(ip)
                candidates.append(ip)
    candidates = candidates[:12]
    if not candidates:
        return [], {"ok": True, "skipped": "no candidate origin IPs behind the WAF",
                    "findings": 0}

    from ... import evasion as _evasion

    kwargs = _evasion.patch_client_kwargs({
        "follow_redirects": False, "timeout": 8.0, "verify": False,  # noqa: S501
    })
    base_headers = _evasion.get_headers()
    base_headers.setdefault("User-Agent", _LIVENESS_UA)
    findings: list[Finding] = []
    probed = 0
    async with httpx.AsyncClient(**kwargs) as client:
        apex_markers: set[str] = set()
        try:
            ar = await client.get(f"{scheme}://{apex}/", headers=base_headers)
            apex_markers = _distinctive_markers(ar.text)
        except Exception:
            logger.debug("suppressed exception", exc_info=True)
        for ip in candidates:
            for sch in ("https", "http"):
                headers = dict(base_headers)
                headers["Host"] = apex
                try:
                    resp = await client.get(f"{sch}://{ip}/", headers=headers)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                probed += 1
                if resp.status_code >= 400:
                    continue
                if response_waf(resp) is not None:
                    continue  # the WAF edge answers on this IP too — not the naked origin
                markers = _distinctive_markers(resp.text)
                shared = apex_markers & markers
                is_same_app = (
                    (apex_markers and len(shared) >= _ORIGIN_MARKER_MIN)
                    or (not apex_markers and len(markers) >= _ORIGIN_MARKER_MIN)
                )
                if is_same_app:
                    findings.append(_origin_exposed_finding(
                        job.target, apex, ip, sch, apex_waf, sorted(shared)))
                    break  # one scheme hit per IP is enough
    return findings, {
        "ok": True, "probed": probed, "candidates": len(candidates),
        "findings": len(findings),
    }
async def _stage_host_fanout_deep(
    job: "ScanJob",
    *,
    settings: "Settings",
    role_manager: "RoleManager",
    access_control_agent: "AccessControlAgent",
    apex_waf: WafFingerprint,
    work_dir: Path,
    active: bool,
    bola_agent: Optional["BolaAgent"] = None,
    roles: Optional[list[str]] = None,
) -> tuple[list[Finding], dict]:
    """Promote the highest-scored discovered hosts to first-class deep-scan targets.

    The apex is deep-scanned by the main chain, but unauth criticals live on the
    hosts nobody fronted with the WAF — dev/staging mirrors, admin/api subdomains,
    bare IPs. For the top-N ranked hosts (``settings.max_fanout_hosts``), **strictly
    sequentially** — never a parallel heavy fan-out, which would re-create the
    CPU/rate-limit saturation (and orphan risk) this is meant to surface — each host:

      * gets its OWN WAF fingerprint, so a no-WAF mirror receives the full Nuclei
        flood while the WAF'd apex stayed tag-limited;
      * if it is an unfronted twin of a WAF'd apex, that alone is a High finding;
      * is light-crawled and gets WAF-aware Nuclei over its own surface — CVEs,
        exposed panels, default-login and takeovers on the host that actually lacks
        the protection (the apex's exposure/service fan-outs already cover its
        admin/DB panels and datastore ports).
    """
    apex = (urlparse(job.target).hostname or "").strip().lower()
    scheme = urlparse(job.target).scheme or "https"
    max_hosts = int(getattr(settings, "max_fanout_hosts", 6) or 0)
    if max_hosts <= 0:
        return [], {"ok": True, "skipped": "host_fanout disabled (max_fanout_hosts=0)",
                    "findings": 0}

    from ...hostscore import rank_hosts

    candidates = [h for h in _all_hosts_from_job(job) if h and h != apex]
    # Fold leaked bare infra/origin IPs into the deep pass too. _all_hosts_from_job is
    # FQDN-only (drops IP literals), so an admin panel / API on a leaked bare IP — the
    # #1 empirically-missed crit class (POSTMORTEM_MATRIX A4) — otherwise gets only the
    # datastore-port + HTTP-identity probes, never a crawl / Nuclei / access_control /
    # BOLA pass. Safe: rank_hosts already scores IP literals (+6), and the liveness gate
    # + max_hosts cap below still bound the fan; these IPs were already in leo's output.
    candidates += [ip for ip in _harvest_ips_from_job(job) if ip != apex and ip not in candidates]
    ranked = rank_hosts(candidates, apex=apex)
    if not ranked:
        return [], {"ok": True, "skipped": "no extra hosts to fan out to", "findings": 0}
    # S1 liveness gate: probe a healthy margin of the top-ranked hosts and keep only
    # the live ones, so a full crawl + Nuclei is never spent on a dead subdomain.
    prelim = ranked[: max_hosts * 3]
    live = await _live_hosts(prelim, scheme)
    hosts = live[:max_hosts]
    if not hosts:
        # An apex behind a WAF with EVERY ranked subdomain unreachable is far more
        # likely an IP-ban/tarpit than N genuinely-dead hosts — surface that so a
        # blind fan-out reads as "ban" (rerun with --proxy / slower) instead of a
        # silent "clean". On a WAF-less apex, all-dead is plausibly real.
        ban_suspected = bool(getattr(apex_waf, "present", False))
        msg = f"no live hosts among {len(prelim)} ranked candidate(s)"
        if ban_suspected:
            msg += (" — WAF/IP-ban suspected (probes tarpitted); "
                    "rerun with --proxy or a slower profile")
        return [], {"ok": True, "skipped": msg,
                    "ban_suspected": ban_suspected, "findings": 0}

    per_host_timeout = int(getattr(settings, "fanout_per_host_timeout", 180) or 180)
    crawl_cfg = DiscoveryConfig(
        max_depth=1, max_requests=40, include_anonymous=True,
        total_timeout=min(per_host_timeout, 90),
    )
    findings: list[Finding] = []
    per_host: list[dict] = []

    for host in hosts:  # SEQUENTIAL — bounded, never a parallel fan-out
        base_url = f"{scheme}://{host}/"
        safe = re.sub(r"[^A-Za-z0-9]+", "_", host)
        h_stage: dict = {"host": host}
        try:
            waf = await _detect_waf(base_url)
            h_stage["waf"] = {"present": waf.present, "vendor": waf.vendor,
                              "tarpit": waf.tarpit}
            # WAF-fronted hosts get extra Nuclei headroom (see _fanout_host_timeout):
            # the flat budget otherwise kills a throttled run mid-flight (nuclei @180s).
            host_timeout = _fanout_host_timeout(per_host_timeout, waf.present)
            h_stage["scan_timeout"] = host_timeout
            # An unfronted twin of a WAF'd apex is a WAF-bypass finding on its own.
            if apex_waf.present and not waf.present:
                findings.append(_unfronted_mirror_finding(host, base_url, apex, apex_waf))
                h_stage["unfronted_mirror"] = True

            emap = await Crawler(role_manager, crawl_cfg).crawl(
                job.job_id, base_url, timeout=per_host_timeout
            )
            h_stage["endpoints"] = len(emap.endpoints)
            all_urls, _param = _surface_urls(emap)
            if not all_urls:
                all_urls = [base_url]

            # WAF-aware Nuclei over THIS host (no-WAF mirror → tech-targeted flood).
            nf, ns = await _run_surface_scanner(
                "nuclei", base_url=base_url, urls=all_urls, work_dir=work_dir,
                timeout=host_timeout, label=f"fanout_{safe}",
                severity="medium,high,critical",
                **waf.nuclei_options(active, automatic=_nuclei_automatic(settings, waf)),
            )
            findings.extend(nf)
            h_stage["nuclei"] = ns

            # Authz on the app host ITSELF: the apex authz pass only ever sees apex
            # endpoints, but the user data — and thus BOLA/IDOR/BFLA — lives on the
            # app/cabinet/admin host (e.g. cabinet.example.com). Run the access-control
            # agent over THIS host's surface (anonymous privileged-path reach always;
            # cross-role/IDOR too if sessions authenticate against it).
            if emap.endpoints:
                try:
                    ac = await access_control_agent.run(emap, timeout=per_host_timeout)
                    findings.extend(ac.findings)
                    h_stage["access_control"] = len(ac.findings)
                except Exception:  # defensive: authz must not abort the fan-out
                    logger.exception(
                        "deep_scan: host fan-out access_control failed for %s", host
                    )
                # P0-C: single-account BOLA on the app/dev/admin host itself — the
                # user-owned objects (and thus IDOR/BOLA) live on the sibling host,
                # not the apex. The apex authz pass never sees this host's surface.
                get_urls = [
                    e.examples[0] for e in emap.endpoints
                    if e.method.upper() == "GET" and e.examples
                ]
                if bola_agent is not None and roles and get_urls:
                    bola_n = 0
                    for role in roles:
                        try:
                            rep = await bola_agent.run(
                                job.job_id, role, get_urls, base_url,
                                timeout=per_host_timeout,
                            )
                            findings.extend(rep.findings)
                            bola_n += len(rep.findings)
                        except Exception:  # defensive: one role must not abort the host
                            logger.exception(
                                "deep_scan: host fan-out BOLA failed for %s on %s",
                                role, host,
                            )
                    h_stage["bola"] = bola_n
        except Exception as exc:  # defensive: a host must never abort the fan-out
            logger.exception("deep_scan: host fan-out failed for %s", host)
            h_stage["error"] = str(exc)
        per_host.append(h_stage)

    return findings, {
        "ok": True,
        "findings": len(findings),
        "hosts_ranked": len(hosts),      # hosts actually scanned (post-liveness, capped)
        "candidates": len(ranked),       # ranked non-apex candidates before liveness/cap
        "live_probed": len(prelim),      # how many of the top candidates we liveness-probed
        "hosts": per_host,
    }
async def _stage_s3_bucket_exposure(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Detect misconfigured public cloud storage buckets (S3/GCS/Azure/R2).

    Strategy:
    1. Scan JS and HTML responses from the surface (and the apex) for cloud-storage
       hostnames using a regex pattern.
    2. For each unique bucket URL discovered, request it directly with an
       anonymous GET.
    3. Oracle A (LIST open): ``<ListBucketResult>`` in the response → bucket is
       publicly listable → CRITICAL.
    4. Oracle B (READ open): no 403/404 → try a file URL inside the bucket
       (e.g., ``?list-type=2&max-keys=3``); if content is returned without a
       ListBucketResult but also without an access-denied error, that's still
       HIGH-worth reporting for human review.
    5. Oracle C (DANGLING): ``NoSuchBucket`` → the bucket name is free to
       register — classic subdomain/storage takeover → CRITICAL.

    Read-only. Never stores file content.
    """
    base = endpoint_map.base_url.rstrip("/")
    findings: list[Finding] = []
    probed = 0
    recursed = 0
    seen_buckets: set[str] = set()

    # Collect text from surface pages to mine for bucket references.
    corpus_urls = [base + "/"]
    for e in endpoint_map.endpoints:
        if e.method.upper() == "GET" and e.examples:
            url = e.examples[0]
            low = urlparse(url).path.lower()
            if any(low.endswith(ext) for ext in (".html", ".js", ".json", "/")):
                corpus_urls.append(url)
    corpus_urls = corpus_urls[:10]  # bound corpus fetch

    # Mine bucket references from the crawled surface pages AND the shipped homepage / JS
    # bundles — bucket URLs (esp. Yandex/Selectel/VK on RU targets) commonly live in a
    # webpack chunk the crawler never linked.
    corpus_bodies: list[str] = list(await _fetch_home_and_js(job.target))

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=8.0, verify=False  # noqa: S501
    ) as client:
        for page_url in corpus_urls:
            try:
                resp = await client.get(
                    page_url,
                    headers={"User-Agent": _LIVENESS_UA},
                    timeout=8.0,
                )
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            corpus_bodies.append(resp.text)

        # Step 1: collect bucket references from every mined body.
        bucket_urls: list[str] = []
        for body in corpus_bodies:
            for m in _S3_BUCKET_RE.finditer(body):
                # First non-None group is the bucket name; reconstruct the URL.
                bucket_name = next((g for g in m.groups() if g), None)
                if not bucket_name:
                    continue
                bucket_host = m.group(0).strip()
                bucket_url = f"https://{bucket_host}/"
                if bucket_url not in bucket_urls:
                    bucket_urls.append(bucket_url)

        # Step 2: probe each bucket directly.
        for bucket_url in bucket_urls[:10]:
            if bucket_url in seen_buckets:
                continue
            seen_buckets.add(bucket_url)
            try:
                resp = await client.get(
                    bucket_url,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
                    timeout=8.0,
                )
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            host = urlparse(bucket_url).hostname or ""
            # Oracle C: NoSuchBucket → dangling (takeover possible).
            if _S3_ERROR_ORACLE.search(resp.text) and "NoSuchBucket" in resp.text:
                findings.append(Finding(
                    scanner="s3_bucket_exposure",
                    category="cloud-misconfiguration",
                    target=job.target,
                    host=host,
                    endpoint=bucket_url,
                    name=f"Dangling cloud storage bucket: {host}",
                    description=(
                        f"The URL {bucket_url!r} returns 'NoSuchBucket'. The bucket name "
                        "is referenced in the application's front-end but the bucket no "
                        "longer exists. An attacker can register a bucket with the same name "
                        "and serve arbitrary content under the target's domain / CDN (storage "
                        "takeover)."
                    ),
                    severity=Severity.CRITICAL,
                    cvss=9.3,
                    tags=["cloud-storage", "takeover", "s3", "a05", "dangling"],
                    remediation=(
                        "Remove the dangling bucket reference from your code/CDN config. "
                        "Register or re-create the bucket in your own account with private "
                        "access to prevent squatting."
                    ),
                    raw={"url": bucket_url, "oracle": "NoSuchBucket"},
                    oracle_type=OracleType.CONTENT,
                    finding_status=FindingStatus.CONFIRMED,
                ))
                continue
            # Oracle A: bucket is listable.
            if resp.status_code == 200 and _S3_LIST_ORACLE.search(resp.text):
                findings.append(Finding(
                    scanner="s3_bucket_exposure",
                    category="cloud-misconfiguration",
                    target=job.target,
                    host=host,
                    endpoint=bucket_url,
                    name=f"Public cloud storage bucket (listable): {host}",
                    description=(
                        f"Anonymous GET to {bucket_url!r} returns an S3/GCS/Azure "
                        "XML bucket listing. All objects in this bucket are publicly "
                        "enumerable and may be downloadable without authentication."
                    ),
                    severity=Severity.CRITICAL,
                    cvss=9.1,
                    tags=["cloud-storage", "public-bucket", "s3", "a05", "info-disclosure"],
                    remediation=(
                        "Set bucket ACL to private. Remove 's3:ListBucket' and "
                        "'s3:GetObject' from the public 'Principal: *' policy. "
                        "Enable S3 Block Public Access at the account level."
                    ),
                    raw={"url": bucket_url, "oracle": "ListBucketResult"},
                    oracle_type=OracleType.CONTENT,
                    finding_status=FindingStatus.CONFIRMED,
                ))
                # An open listing means the files themselves are pullable — fetch a bounded
                # set of interesting keys and secret-scan them (a reference target C1: AD creds in a
                # crm.php sitting in the open bucket). The listable finding alone misses this.
                if recursed < _BUCKET_MAX_RECURSE:
                    recursed += 1
                    findings.extend(
                        await _scan_open_bucket_files(client, bucket_url, resp.text))

            # Oracle D: anon WRITE (PUT canary + read-back). A bucket that accepts
            # anonymous writes is CRIT — the attacker can overwrite existing assets or
            # plant malicious content served under the target's domain.
            canary_key = "write-check.txt"
            canary_body = "s3-write-test"
            canary_url = bucket_url.rstrip("/") + "/" + canary_key
            try:
                put_resp = await client.put(
                    canary_url,
                    content=canary_body.encode(),
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                        "Content-Type": "text/plain",
                    },
                    timeout=8.0,
                )
                if put_resp.status_code in (200, 201, 204):
                    # Verify: read it back
                    get_resp = await client.get(canary_url, timeout=8.0)
                    if get_resp.status_code == 200 and canary_body in get_resp.text:
                        findings.append(Finding(
                            scanner="s3_bucket_exposure",
                            category="cloud-misconfiguration",
                            target=job.target,
                            host=host,
                            endpoint=bucket_url,
                            name=f"Anonymous WRITE to cloud storage bucket: {host}",
                            description=(
                                f"Anonymous PUT to {canary_url!r} succeeded and "
                                "the canary file is readable back. An attacker can "
                                "overwrite any object in the bucket or plant malicious "
                                "content served under the target's domain/CDN."
                            ),
                            severity=Severity.CRITICAL,
                            cvss=9.8,
                            tags=["cloud-storage", "public-write", "s3", "a05", "rce-adjacent"],
                            remediation=(
                                "Revoke anonymous PUT/DELETE on the bucket. Restrict write "
                                "access to authenticated IAM principals only. Enable S3 "
                                "Block Public Access."
                            ),
                            raw={"url": canary_url, "oracle": "anon-PUT-readback",
                                 "put_status": put_resp.status_code,
                                 "readback_status": get_resp.status_code},
                            oracle_type=OracleType.CONTENT,
                            finding_status=FindingStatus.CONFIRMED,
                            evidence=Evidence(content_markers=[
                                f"PUT {canary_url} -> {put_resp.status_code}",
                                "GET readback confirmed canary content"]),
                        ))
            except Exception:
                logger.debug("suppressed exception", exc_info=True)

    return findings, {
        "ok": True,
        "probed": probed,
        "buckets_found": len(seen_buckets),
        "buckets_recursed": recursed,
        "findings": len(findings),
    }
async def _stage_sourcemap_exposure(
    job: "ScanJob", endpoint_map, *, js_result=None
) -> tuple[list[Finding], dict, list]:
    """Report only source maps structurally validated by the shared JS graph.

    Map fetching and parsing belongs to JsReconAnalyzer's canonical continuation
    queue; this stage is a compatibility view over those persisted results.
    """
    if js_result is None:
        return [], {"ok": True, "status": "partial",
                    "reason": "shared_js_sourcemap_results_unavailable",
                    "findings": 0, "probed": 0}, []

    references = list(getattr(js_result, "source_map_references", []) or [])
    valid_by_url = {}
    for reference in references:
        if reference.status == "valid":
            valid_by_url.setdefault(reference.map_url, []).append(reference)
    findings = []
    host = urlparse(endpoint_map.base_url).hostname or ""
    for map_url, rows in sorted(valid_by_url.items()):
        bundles = sorted({row.bundle_url for row in rows})
        findings.append(Finding(
            scanner="sourcemap_exposure", category="information-disclosure",
            target=job.target, host=host, endpoint=map_url,
            name=f"Source map exposed: {urlparse(map_url).path}",
            description=(
                "A structurally valid version 3 source map was retrieved through the "
                "scoped JS artifact graph. It can reconstruct original client source."
            ),
            severity=Severity.HIGH, cvss=7.5,
            tags=["source-map", "information-disclosure", "a05", "frontend"],
            remediation=(
                "Exclude source maps from production deployments or restrict access at "
                "the CDN/edge layer."
            ),
            raw={"url": map_url, "bundle_urls": bundles,
                 "source_count": sum(1 for source in js_result.source_map_sources
                                     if source.map_url == map_url)},
            oracle_type=OracleType.CONTENT,
            finding_status=FindingStatus.CONFIRMED,
        ))
    coverage = dict(getattr(js_result, "stats", {}).get("source_map_coverage", {}))
    return findings, {
        "ok": True, "status": "done", "probed": 0,
        "maps_checked": len(references), "valid_maps": len(valid_by_url),
        "findings": len(findings),
        "api_paths_extracted": len(getattr(js_result, "source_map_routes", []) or []),
        "coverage": coverage,
    }, []
async def _stage_graphql_unauth(
    job: "ScanJob", endpoint_map
) -> tuple[list[Finding], dict]:
    """Probe GraphQL endpoints without authentication.

    Sends the standard introspection query as an anonymous caller. A schema
    response means the full API surface is readable without credentials — an
    attacker can enumerate all query/mutation names, types, and relationships,
    then craft targeted data-extraction queries.

    Oracle: JSON body contains ``__schema`` key + ``queryType`` → confirmed.
    Read-only; zero-FP (structural JSON key, not a content keyword).
    """
    base = endpoint_map.base_url.rstrip("/")
    # Collect candidate URLs from surface first, then fall back to fixed corpus.
    surface_graphql = {
        e.examples[0].split("?")[0]
        for e in endpoint_map.endpoints
        if e.examples and ("graphql" in e.examples[0].lower() or
                           "graphiql" in e.examples[0].lower() or
                           "/gql" in e.examples[0].lower())
    }
    candidate_urls = list(surface_graphql) + [f"{base}{p}" for p in _GRAPHQL_ENDPOINTS]

    findings: list[Finding] = []
    seen: set[str] = set()
    probed = 0
    # First full-introspection body we recover, kept so we can auto-ingest the
    # schema for the downstream cross-principal BOLA stage (P0.5) — otherwise
    # _stage_graphql_bola skips for want of a manual ingest_schema call.
    introspection: Optional[tuple[str, dict]] = None
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    }

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=10.0, verify=False  # noqa: S501
    ) as client:
        for url in candidate_urls:
            if url in seen:
                continue
            seen.add(url)
            if len(seen) > 20:
                break
            # Quick schema probe first (minimal bandwidth).
            try:
                resp = await client.post(
                    url, content=_GRAPHQL_INTROSPECTION_QUERY.encode(),
                    headers=headers, timeout=10.0,
                )
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed += 1
            if resp.status_code not in (200, 201):
                continue
            try:
                body = resp.json()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            data = body.get("data") or {}
            if not isinstance(data, dict):
                continue
            schema = data.get("__schema")
            if not schema:
                continue
            # Introspection confirmed — try to get the full schema for richer evidence.
            types_count = 0
            mutations = False
            try:
                full_resp = await client.post(
                    url, content=_GRAPHQL_FULL_INTROSPECTION.encode(),
                    headers=headers, timeout=10.0,
                )
                if full_resp.status_code == 200:
                    full_body = full_resp.json()
                    full_data = (full_body.get("data") or {}).get("__schema", {})
                    types_count = len(full_data.get("types") or [])
                    mutations = bool(full_data.get("mutationType"))
                    if full_data and introspection is None:
                        introspection = (url, full_body)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)

            sev = Severity.HIGH
            host = urlparse(url).hostname or ""
            mut_note = (
                " Mutations are present — an attacker may be able to modify data "
                "without any credentials."
                if mutations else ""
            )
            findings.append(Finding(
                scanner="graphql_unauth",
                category="exposure",
                target=job.target,
                host=host,
                endpoint=url,
                name=f"GraphQL introspection enabled without authentication ({host})",
                description=(
                    f"POST {url} responds to the GraphQL introspection query with the "
                    f"full schema ({types_count} types) as an anonymous caller.{mut_note} "
                    "Introspection exposes the complete API surface — every query, mutation, "
                    "subscription, type, and relationship — giving an attacker a perfect "
                    "blueprint for targeted data-extraction and privilege-escalation queries."
                ),
                severity=sev,
                cvss=sev.baseline_cvss,
                tags=["graphql", "introspection", "information-disclosure", "unauthenticated", "a05"],
                remediation=(
                    "Disable GraphQL introspection in production "
                    "(most frameworks have a single flag: `introspection: false`). "
                    "Restrict the /graphql endpoint to authenticated users. "
                    "Deploy depth-limiting and query-complexity analysis."
                ),
                raw={"url": url, "types": types_count, "mutations": mutations},
                oracle_type=OracleType.CONTENT,
                finding_status=FindingStatus.CONFIRMED,
            ))

    # P0.5: auto-ingest the recovered introspection schema so the downstream
    # cross-principal GraphQL BOLA stage can run without a separate manual
    # ingest_schema call. Additive + idempotent — only when nothing was ingested
    # yet (never clobbers an operator's richer OpenAPI/manual ingest), and never
    # fatal to this stage.
    schema_ingested = False
    graphql_ops = 0
    if introspection is not None and not _graphql_surface_from_job(job)[0]:
        try:
            from ...schema_ingest.ingester import ingest_document
            _url, body = introspection
            result = ingest_document(body, job_id=job.job_id, target=job.target,
                                     graphql_endpoint=_url)
            if result.graphql_operations:
                job.results.append(ScannerResult(
                    scanner="schema_ingest", category="surface",
                    status=ScannerStatus.DONE,
                    findings=[Finding(
                        scanner="schema_ingest", category="surface",
                        target=job.target, host=urlparse(job.target).hostname or "",
                        name="GraphQL schema auto-ingested (introspection)",
                        description=(
                            f"{result.stats.graphql_operations} GraphQL operations and "
                            f"{result.stats.links} producer→consumer links recovered from "
                            f"the live introspection at {_url} — seeds cross-principal BOLA."
                        ),
                        severity=Severity.INFO, oracle_type=OracleType.CONTRACT,
                        raw={
                            "links": [l.model_dump(mode="json") for l in result.links],
                            "graphql_operations": [
                                o.model_dump(mode="json") for o in result.graphql_operations
                            ],
                            "stats": result.stats.model_dump(mode="json"),
                        },
                    )],
                    summary=f"{result.stats.graphql_operations} GraphQL operations from introspection",
                ))
                schema_ingested = True
                graphql_ops = result.stats.graphql_operations
        except Exception:  # defensive: ingest failure must never break the probe
            logger.debug("graphql_unauth: schema auto-ingest failed", exc_info=True)

    return findings, {
        "ok": True,
        "probed": probed,
        "findings": len(findings),
        "candidates": len(seen),
        "schema_auto_ingested": schema_ingested,
        "graphql_operations": graphql_ops,
    }
async def _stage_subtakeover(job: "ScanJob") -> tuple[list, dict]:
    """Subdomain-takeover sweep over the target + discovered subdomains.

    Fully unauthenticated and WAF-immune (the confirming GET hits the delegated
    third-party service, not the target), so it runs in every profile — passive or
    active. Emits only on a decisive claimable fingerprint (zero-FP).
    """
    subdomains = _subdomains_from_job(job)
    report = await SubdomainTakeoverScanner().run(
        job.job_id, job.target, subdomains=subdomains
    )
    return list(report.findings), {
        "ok": True, "findings": len(report.findings),
        "hosts_checked": report.checked, "subdomains_seen": len(subdomains),
    }


# --------------------------------------------------------------------------- #
# Firebase — BaaS one-shot-to-CRIT. A web app ships firebase.initializeApp({...})
# in its bundle; when the project's Security Rules are the common footguns
# (`.read: true` or `.read: "auth != null"`), the RTDB/Firestore are world-readable.
# This stage recovers the config from the JS (self-fetch, like the S3 twin), then
# reads the real data UNAUTHENTICATED — a proven cross-owner dump, zero LLM dependency.
# v1 is READ-ONLY: it never signs up an anon account (the "auth != null" escalation is
# a write and is deferred to a v2 that can gate on `active`). Read-only + bounded.
# --------------------------------------------------------------------------- #

#: High-value Firestore collections to try (no listing API for collections without auth).
_FIREBASE_COLLECTIONS = (
    "users", "user", "profiles", "accounts", "orders", "payments", "transactions",
    "messages", "chats", "customers", "subscriptions", "invoices", "bookings",
    "admin", "config", "tokens",
)
#: Fields that identify a record's owner — ≥2 DISTINCT owner values in one unauth read
#: proves the data is not self-scoped (the cross-owner mass-read oracle, low-FP).
_FB_OWNER_FIELDS = ("uid", "userId", "owner", "ownerId", "email", "user_id", "createdBy")
#: Presence of any of these keys marks a record as PII/sensitive.
_FB_PII_FIELDS = ("email", "phone", "name", "password", "passwordHash", "token",
                  "apiKey", "iin", "ssn", "amount", "price", "role", "address")


def _flatten_firestore_doc(doc: dict) -> dict:
    """Firestore REST wraps each field value in a type object ({"stringValue": ...}).
    Flatten one document's ``fields`` to ``{name: stringified_value}`` for the oracle."""
    out: dict[str, str] = {}
    for k, v in (doc.get("fields") or {}).items():
        if isinstance(v, dict) and v:
            out[k] = str(next(iter(v.values())))[:80]
        else:
            out[k] = str(v)[:80]
    return out


def _firebase_verdict(data) -> tuple[str, list[str], list[str]]:
    """('CRIT'|'HIGH', sample, distinct_owners) for a 200 unauth read.

    CRIT only on the cross-owner oracle — PII-shaped records with ≥2 DISTINCT owner ids
    (self-scoped/single-owner reads and empty dbs are HIGH, not CRIT — open rule, impact
    not proven cross-owner). Callers never invoke this on a locked (401/403) response.
    """
    if data in (None, {}, []):
        return "HIGH", [], []            # 200 but empty → open read rule, no data yet
    records = list(data.values()) if isinstance(data, dict) else data
    owners: set[str] = set()
    has_pii = False
    sample: list[str] = []
    for rec in records if isinstance(records, list) else []:
        if not isinstance(rec, dict):
            sample.append(str(rec)[:60])
            continue
        sample.append(str(list(rec.keys())[:6]))
        # ONE owner id per record (first owner-type field present) — so ">=2 distinct
        # owners" means >=2 different records/owners, not one record with both email+uid.
        for f in _FB_OWNER_FIELDS:
            if rec.get(f):
                owners.add(str(rec[f])[:80])
                break
        if any(k in rec for k in _FB_PII_FIELDS):
            has_pii = True
    if has_pii and len(owners) >= 2:
        return "CRIT", sample[:15], sorted(owners)[:5]
    return "HIGH", sample[:15], sorted(owners)[:5]


def _build_firebase_finding(job, service: str, url: str, verdict: str,
                            sample: list[str], owners: list[str], node: str) -> Finding:
    host = urlparse(url).hostname or ""
    if verdict == "CRIT":
        return Finding(
            scanner="firebase", category="cloud-misconfiguration",
            target=job.target, host=host, endpoint=url,
            name=f"Unauthenticated {service} read — cross-owner data dump at {host}",
            description=(
                f"Anonymous GET to {url!r} returns real records with NO auth. "
                f"Dumped {len(sample)} entries across {len(owners)} distinct owners; "
                f"sample keys/fields: {sample[:15]}; owner ids: {owners[:5]}. "
                f"Any unauthenticated party reads (and, absent write rules, writes) this data."
            ),
            severity=Severity.CRITICAL, cvss=Severity.CRITICAL.baseline_cvss,
            tags=["firebase", service.lower(), "unauthenticated", "data-exposure", "a01", "verified"],
            remediation=(
                "Firebase Security Rules must filter by request.auth.uid / a tenant field, "
                "not `allow read: if request.auth != null` and never `if true`. Lock the "
                f"{node!r} node/collection and audit RTDB, Firestore and Storage rules."
            ),
            raw={"template-id": f"firebase-{service.lower()}", "url": url, "node": node,
                 "sample_keys": sample[:15], "distinct_owners": owners[:5],
                 "oracle": "cross-owner-dump"},
            oracle_type=OracleType.CONTENT, finding_status=FindingStatus.CONFIRMED,
        )
    return Finding(
        scanner="firebase", category="cloud-misconfiguration",
        target=job.target, host=host, endpoint=url,
        name=f"Public {service} read rule at {host}",
        description=(
            f"{url!r} returns 200 to an unauthenticated GET (public read rule: .read:true / "
            f"auth!=null with anon enabled / no owner constraint). Data read unauth but not "
            f"proven cross-owner PII here ({node!r} empty or self-scoped) — misconfiguration, "
            f"finish the proof (dump a populated node / an owner-scoped collection)."
        ),
        severity=Severity.HIGH, cvss=Severity.HIGH.baseline_cvss,
        tags=["firebase", service.lower(), "unauthenticated", "misconfiguration", "a05"],
        remediation="Require request.auth + owner/tenant scoping in Security Rules before data lands.",
        raw={"template-id": f"firebase-{service.lower()}-open", "url": url, "node": node,
             "oracle": "200-open"},
        oracle_type=OracleType.CONTENT, finding_status=FindingStatus.CONFIRMED,
    )


async def _stage_firebase(job: "ScanJob", endpoint_map) -> tuple[list[Finding], dict]:
    """Detect a Firebase project in the JS and read its RTDB/Firestore UNAUTHENTICATED.

    Self-fetches the homepage + JS (the S3-stage idiom), recovers the firebase config
    (projectId gates everything, apiKey signs Firestore calls), then probes read-only:
    RTDB ``/.json`` (shallow → dump top nodes) and Firestore ``documents/<collection>``.
    A cross-owner PII dump is a CONFIRMED CRIT with the dumped evidence; an open-but-empty
    rule is HIGH; a locked project yields nothing. Never writes (anon-auth escalation = v2).
    """
    from ...jsrecon.patterns import extract_firebase_config

    cfg: dict[str, str] = {}
    for body in await _fetch_home_and_js(job.target):
        cfg = extract_firebase_config(body)
        if cfg:
            break
    if not cfg:
        return [], {"ok": True, "detected": False, "findings": 0}

    project = cfg["projectId"]
    api_key = cfg.get("apiKey", "")
    findings: list[Finding] = []
    probed: list[str] = []

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=8.0, verify=False  # noqa: S501
    ) as client:
        # ---- RTDB (highest hit-rate; try the configured URL, then default + legacy host) ----
        db_hosts: list[str] = []
        if cfg.get("databaseURL"):
            db_hosts.append(cfg["databaseURL"].rstrip("/"))
        db_hosts.append(f"https://{project}-default-rtdb.firebaseio.com")
        db_hosts.append(f"https://{project}.firebaseio.com")
        for base in list(dict.fromkeys(db_hosts))[:4]:
            shallow_url = f"{base}/.json?shallow=true"
            try:
                r = await client.get(shallow_url, headers={"User-Agent": _LIVENESS_UA})
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            if r.status_code in (401, 403):
                break  # locked (rules require auth) — v2 anon-signUp escalation goes here
            if r.status_code != 200:
                continue  # 404 → wrong host/region, try next
            try:
                shallow = r.json()
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            probed.append(shallow_url)
            if not isinstance(shallow, dict) or not shallow:
                findings.append(_build_firebase_finding(job, "RTDB", f"{base}/.json", "HIGH", [], [], "/"))
                break
            got_crit = False
            for node in list(shallow.keys())[:2]:
                node_url = f"{base}/{node}.json"
                try:
                    nr = await client.get(node_url, headers={"User-Agent": _LIVENESS_UA})
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if nr.status_code != 200:
                    continue
                try:
                    data = nr.json()
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                probed.append(node_url)
                verdict, sample, owners = _firebase_verdict(data)
                if verdict == "CRIT":
                    findings.append(_build_firebase_finding(job, "RTDB", node_url, "CRIT", sample, owners, node))
                    got_crit = True
            if not got_crit:
                findings.append(_build_firebase_finding(job, "RTDB", f"{base}/.json", "HIGH", [], [], "/"))
            break  # one reachable RTDB host is enough

        # ---- Firestore (needs the apiKey to sign the REST call) ----
        if api_key:
            for coll in _FIREBASE_COLLECTIONS:
                url = (f"https://firestore.googleapis.com/v1/projects/{project}/databases/"
                       f"(default)/documents/{coll}?pageSize=10&key={api_key}")
                try:
                    r = await client.get(url, headers={"User-Agent": _LIVENESS_UA})
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if r.status_code != 200:
                    continue  # 403 = locked for this collection; 400 = bad key
                try:
                    docs = (r.json() or {}).get("documents") or []
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                if not docs:
                    continue
                probed.append(url)
                records = [_flatten_firestore_doc(d) for d in docs]
                verdict, sample, owners = _firebase_verdict(records)
                if verdict == "CRIT":
                    findings.append(_build_firebase_finding(job, "Firestore", url, "CRIT", sample, owners, coll))
                    break  # one proven cross-owner collection is enough

    return findings, {
        "ok": True, "detected": True, "project_id": project,
        "probed": len(probed), "findings": len(findings),
    }
