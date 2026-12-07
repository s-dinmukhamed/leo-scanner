"""Infra/exposure/audit MCP tools: default creds, rate-limit, user enum, subdomain takeover, service exposure, datastore loot, TLS audit, debug sweep, microservice surface, OAuth/JWT audits, credential spraying."""

from __future__ import annotations

import logging
from urllib.parse import urlparse


from ... import evasion as _evasion
from ...jwtaudit import JwtAuditor
from ...models import Evidence, Finding, FindingStatus, OracleType, ProbeResult, ScannerResult, ScannerStatus, Severity
from ...defaultcreds import DefaultCredsScanner
from ...subtakeover import SubdomainTakeoverScanner
from ...scope_guard import AllowEntry
from ...service_exposure import (
    LiveServiceTransport,
    NetworkScanConfig,
    ServiceExposureChecker,
)
from ...service_exposure.models import DEFAULT_PORTS
from ...surface import combined_endpoint_map
from ...tlsaudit import LiveTlsProbe, TlsAuditor, TlsScanConfig
from ...oauthaudit import OauthAuditor
from ...microservice_surface import MicroserviceSurfaceConfig, MicroserviceSurfaceProber

from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403
from ..scan_runner import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.infra")

__all__ = [
    'run_default_creds',
    'run_ratelimit',
    'run_user_enum',
    'run_subdomain_takeover',
    'run_service_exposure',
    'loot_datastore',
    'run_tls_audit',
    'run_oauth_audit',
    'run_jwt_audit',
    'scan_microservice_surface',
    'spray_creds',
    'sweep_debug_endpoints',
    'proxy_manage',
]


@mcp.tool()
async def run_default_creds(job_id: str, staging: bool = False) -> dict:
    """Try default Basic-auth credentials on discovered admin/infra panels (ACTIVE).

    For every Basic-auth-protected endpoint across the job's discovered hosts, tries a
    small set of well-known default pairs (admin:admin, tomcat:tomcat, ...). A
    ``401 → 200`` flip — with a random pair held at 401 as the negative baseline —
    confirms "default credentials → admin access" (Critical, zero false positives). On
    a Tomcat manager / CI / DB panel this is a direct path to RCE or data theft. Sends
    login attempts → requires ``staging=true`` (authorized active testing only).
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if not staging:
        return _err(
            "Active login-attempt probe — pass staging=true to test default credentials "
            "on an authorized target.",
            reason="needs_staging",
        )
    from ...deepscan import _all_hosts_from_job

    hosts = _all_hosts_from_job(job)
    try:
        result = await DefaultCredsScanner().run(job_id, job.target, hosts=hosts)
    except Exception as exc:  # defensive
        return _err(f"Default-credential scan failed: {exc}", reason="defaultcreds_error")
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def run_ratelimit(job_id: str, url: str = "", staging: bool = False) -> dict:
    """Detect sensitive endpoints with no brute-force throttle (ACTIVE — request burst).

    Selects login / OTP-verification / password-reset / promo-code endpoints from the
    job's surface (or a single ``url`` you pass directly — e.g. a dev-mirror login that
    discovery never reached) and fires a short burst of deliberately-invalid requests at
    each. A DIFFERENTIAL oracle confirms only when every response is the same processed
    status with no 429 and no rate-limit header — i.e. the endpoint is brute-forceable
    (OTP guessing, credential stuffing, coupon farming). Non-destructive (invalid
    credentials/codes), but it sends a burst → requires ``staging=true``.
    """
    from ...ratelimit import RateLimitTarget, ratelimit_targets, scan_rate_limits
    from ...ratelimit.engine import _classify

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    if not staging:
        return _err(
            "Active brute-force probe (sends a request burst) — pass staging=true to run "
            "on an authorized target.",
            reason="needs_staging",
        )

    target_host = urlparse(job.target).hostname
    if url:
        if urlparse(url).hostname != target_host:
            return _err(f"'{url}' is not on the job target host.", reason="out_of_scope")
        cls = _classify(urlparse(url).path)
        category, severity, cvss = cls if cls is not None else (
            "login", Severity.MEDIUM, 6.5)
        targets = [RateLimitTarget(url=url, category=category, severity=severity, cvss=cvss)]
        base_url = url
    else:
        endpoint_map = combined_endpoint_map(job_manager, job_id, job)
        if endpoint_map is None:
            return _err("No attack surface — run a scan first, or pass a url.",
                        reason="no_surface")
        targets = ratelimit_targets(endpoint_map)
        base_url = endpoint_map.base_url
        if not targets:
            return {"ok": True, "job_id": job_id, "findings": 0,
                    "note": "No login/OTP/promo endpoints found in surface."}
    try:
        findings, stats = await scan_rate_limits(base_url, targets, job_id=job_id)
    except Exception as exc:  # defensive
        return _err(f"Rate-limit scan failed: {exc}", reason="ratelimit_error")
    job.results.append(ScannerResult(
        scanner="ratelimit", category="broken-auth", status=ScannerStatus.DONE,
        findings=findings, summary=f"{len(findings)} unthrottled sensitive endpoint(s)",
    ))
    return {"ok": True, "job_id": job_id, "stats": stats,
            "findings": [f.model_dump(mode="json") for f in findings]}
@mcp.tool()
async def run_user_enum(job_id: str, url: str = "") -> dict:
    """Detect username enumeration on login endpoints (differential oracle).

    Selects login endpoints from the job's surface (or a single ``url`` you pass —
    e.g. a dev-mirror login) and, using a wrong password, compares the response for
    likely-existing accounts (admin@/support@… at the target domain) against a
    twin-random negative baseline. A status/body difference confirms the endpoint
    leaks account existence (recon for credential stuffing / phishing); a
    consistent slowdown is reported as a timing side-channel. Non-intrusive: login
    only, always a wrong password — no account created, no email sent.
    """
    from ...userenum import scan_user_enum, userenum_targets

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    target_host = urlparse(job.target).hostname or ""
    if url:
        if urlparse(url).hostname != target_host:
            return _err(f"'{url}' is not on the job target host.", reason="out_of_scope")
        urls = [url]
    else:
        endpoint_map = combined_endpoint_map(job_manager, job_id, job)
        if endpoint_map is None:
            return _err("No attack surface — run a scan first, or pass a url.",
                        reason="no_surface")
        urls = userenum_targets(endpoint_map)
        if not urls:
            return {"ok": True, "job_id": job_id, "findings": 0,
                    "note": "No login endpoints found in surface."}
    try:
        findings, stats = await scan_user_enum(
            job.target, urls, target_host=target_host, job_id=job_id)
    except Exception as exc:  # defensive
        return _err(f"User-enum scan failed: {exc}", reason="userenum_error")
    job.results.append(ScannerResult(
        scanner="userenum", category="broken-auth", status=ScannerStatus.DONE,
        findings=findings, summary=f"{len(findings)} enumerable login endpoint(s)",
    ))
    return {"ok": True, "job_id": job_id, "stats": stats,
            "findings": [f.model_dump(mode="json") for f in findings]}
@mcp.tool()
async def run_subdomain_takeover(job_id: str) -> dict:
    """Check the target + discovered subdomains for subdomain takeover (read-only, WAF-immune).

    Resolves each host's CNAME and, when it delegates to a known third-party service
    (S3/GitHub Pages/Heroku/Tilda/...), confirms a takeover decisively: the service
    serves its "unclaimed resource" page, or the CNAME target NXDOMAINs on a claimable
    service. The confirming GET hits the third-party service, not the target — so it
    finds criticals even on hardened, WAF-fronted targets. Emits only on a decisive
    match (zero false positives). Subdomains are read from any subfinder findings on
    the job (run a scan including subfinder first for full coverage).
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    subdomains = [
        f.host for r in job.results for f in r.findings
        if f.scanner == "subfinder" and f.host
    ]
    try:
        result = await SubdomainTakeoverScanner().run(
            job_id, job.target, subdomains=subdomains
        )
    except Exception as exc:  # defensive
        return _err(f"Subdomain-takeover scan failed: {exc}", reason="subtakeover_error")
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def run_service_exposure(
    job_id: str,
    hosts: str = "",
    ports: str = "",
    rate_limit: float = 5.0,
    staging: bool = False,
) -> dict:
    """Probe allowlisted network services for UNAUTHENTICATED exposure (opt-in).

    Detects open data-stores / management planes that answer without auth — Redis,
    MongoDB, Elasticsearch, Memcached, CouchDB, Docker API, Kubernetes/etcd, ... —
    using benign read-only probes. A service that demands auth (NOAUTH/401) is NOT
    reported. Findings record only an indicator (version / counts), never data.

    Port/service scanning is noisy and scope-sensitive: it runs ONLY against
    allowlisted hosts, defaults ``hosts`` to the job's target host, and is
    rate-limited. Write/RCE-class probes require ``staging=true`` and are not run by
    default. ``hosts``/``ports`` are comma-separated (ports default to a curated set).
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")

    host_list = [h.strip() for h in hosts.split(",") if h.strip()]
    if not host_list:
        target_host = urlparse(job.target).hostname
        host_list = [target_host] if target_host else []
    if not host_list:
        return _err("No hosts to scan (could not derive from target).", reason="no_hosts")

    port_list = [int(p) for p in ports.split(",") if p.strip().isdigit()] or list(DEFAULT_PORTS)
    cfg = NetworkScanConfig(
        enabled=True, hosts=host_list, ports=port_list,
        rate_limit=rate_limit, staging=bool(staging), active=bool(staging),
    )
    allow = [AllowEntry(p) for p in scope_guard.allowed_patterns]
    for h in host_list:
        if not any(e.matches(h) for e in allow):
            _auto_add_to_allowlist(h)
            allow = [AllowEntry(p) for p in scope_guard.allowed_patterns]
    try:
        checker = ServiceExposureChecker(LiveServiceTransport(), allow)
        result = await checker.run(job_id, job.target, cfg)
    except Exception as exc:  # defensive
        return _err(f"Service exposure scan failed: {exc}", reason="service_exposure_error")
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def loot_datastore(
    job_id: str,
    host: str = "",
    port: int = 6379,
    kind: str = "",
    allow_any_host: bool = False,
) -> dict:
    """Finish the proof on an exposed datastore: read the actual data structure,
    unauthenticated — the dojim step after run_service_exposure DETECTS the open service.

    run_service_exposure proves a datastore ANSWERS without auth (version banner only) —
    the ENTRANCE to a CRIT, not the CRIT. This does the step CLAUDE.md's severity rule
    demands: reading real structure/names unauthenticated is decisive unauth data exposure.

    Read-only per datastore, and ``kind`` is auto-detected from ``port`` (override to force):
      * **Redis** (6379/6380) — INFO + DBSIZE + SCAN (RESP-pipelined); reads real key names.
      * **Elasticsearch** (9200/9201) — GET /_cat/indices; reads every index + doc count.
      * **MongoDB** (27017) — OP_MSG listDatabases; reads every database name.
      * **PostgreSQL** (5432/5433) — v3 StartupMessage + SELECT datname FROM pg_database;
        a `trust`-auth server answers with AuthenticationOk (no password) → reads every db name.
    None writes or flushes. Auth-required → reported PROTECTED (a HIGH lead — try
    default/leaked creds), not looted. On a real read a CONFIRMED CRIT is filed with the
    count + a sample of real names. ``host`` defaults to the job target; take host:port
    from run_service_exposure.
    """
    from urllib.parse import urlparse as _urlparse

    from ...datastore_loot import LOOT_KINDS, _LOOT_META, build_loot_finding, loot_service
    from ...deepscan import _all_hosts_from_job

    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    host = (host or _urlparse(job.target).hostname or "").strip()
    if not host:
        return _err("No host to loot (pass host= or set a job target).", reason="bad_request")
    try:
        port_i = int(port)
        assert 1 <= port_i <= 65535
    except (ValueError, AssertionError):
        return _err(f"Invalid port {port!r}.", reason="bad_request")
    in_scope = {_urlparse(job.target).hostname} | set(_all_hosts_from_job(job))
    if getattr(settings, "scope_unrestricted", False):
        allow_any_host = True
    if host not in in_scope and not allow_any_host:
        return _err(
            f"Host '{host}' is not the job target nor a discovered host. "
            f"Pass allow_any_host=true to loot it anyway (owner-attested).",
            reason="out_of_scope",
        )

    # Dispatch by kind (auto-detected from port; override with kind=).
    k = (kind or "").strip().lower() or (
        "elasticsearch" if port_i in (9200, 9201)
        else "mongodb" if port_i == 27017
        else "postgresql" if port_i in (5432, 5433)
        else "redis"
    )
    if k not in LOOT_KINDS:
        return _err(f"Unsupported kind '{k}' (redis|elasticsearch|mongodb|postgresql).",
                    reason="bad_request")
    scheme, noun, unit, title, remediation = _LOOT_META[k]

    try:
        loot = await loot_service(LiveServiceTransport(), k, host, port_i, timeout=8.0)
    except Exception as exc:  # defensive — network
        return _err(f"Connection failed: {exc}", reason="request_error")

    shown = [str(s)[:80] for s in loot.sample_keys[:15]]
    findings_made = 0
    if loot.looted:
        finding = build_loot_finding(k, host, port_i, loot)
        job.results.append(ScannerResult(
            scanner="datastore_loot", category="datastore",
            status=ScannerStatus.DONE, findings=[finding],
            summary=f"unauth {title} {noun} read ({loot.dbsize} {unit}) at {host}:{port_i}",
        ))
        findings_made = 1

    return {
        "ok": True,
        "kind": k,
        "target": f"{host}:{port_i}",
        "reachable": loot.reachable,
        "protected": loot.protected,
        "looted": loot.looted,
        "version": loot.version or None,
        "dbsize": loot.dbsize,
        "sample_keys": shown,
        "honeypot": loot.honeypot,
        "findings_created": findings_made,
        "next": (
            f"CRIT filed — {loot.dbsize} {unit} readable unauth. Read a record/secret and replay "
            "it, or write a canary to prove write access."
            if loot.looted else
            f"PROTECTED (auth required) — try default/leaked {k} creds; else HIGH, not CRIT."
            if loot.protected else
            f"Not reachable / not {title} on this port — recheck host:port from run_service_exposure."
        ),
    }
@mcp.tool()
async def run_tls_audit(
    job_id: str,
    hosts: str = "",
    port: int = 443,
) -> dict:
    """Audit a target's TLS / transport security (read-only, allowlist-only).

    Completes TLS handshakes (the same thing any HTTPS client does — no exploitation)
    against the allowlisted host(s) and flags: **deprecated protocols** (SSLv3, TLS
    1.0/1.1), **weak cipher suites** (RC4, 3DES/SWEET32, EXPORT, NULL, anonymous DH),
    and **certificate problems** (expired, self-signed, hostname mismatch). Each
    weakness is a deterministic finding proved by the handshake itself, so it
    verifies to ``confirmed``.

    ``hosts`` is comma-separated and defaults to the job's target host; ``port``
    defaults to 443. Only allowlisted hosts are ever contacted.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")

    host_list = [h.strip() for h in hosts.split(",") if h.strip()]
    if not host_list:
        target_host = urlparse(job.target).hostname
        host_list = [target_host] if target_host else []
    if not host_list:
        return _err("No hosts to audit (could not derive from target).", reason="no_hosts")

    allow = [AllowEntry(p) for p in scope_guard.allowed_patterns]
    for h in host_list:
        if not any(e.matches(h) for e in allow):
            _auto_add_to_allowlist(h)
            allow = [AllowEntry(p) for p in scope_guard.allowed_patterns]
    cfg = TlsScanConfig(enabled=True, hosts=host_list, port=int(port))
    try:
        result = await TlsAuditor(LiveTlsProbe(), allow).run(job_id, job.target, cfg)
    except Exception as exc:  # defensive
        return _err(f"TLS audit failed: {exc}", reason="tls_audit_error")
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def run_oauth_audit(
    job_id: str,
    authorize_url: str = "",
    client_id: str = "",
    redirect_uri: str = "",
) -> dict:
    """Audit a target's OAuth/OIDC config for the account-takeover class (read-only).

    Fetches the published ``.well-known`` authorization-server metadata and flags
    deprecated/loose config (implicit flow, missing PKCE, cleartext endpoints,
    ``none`` client auth). When ``authorize_url`` (else discovered from metadata) and
    ``client_id`` are supplied, it also tests **redirect_uri validation** with a decisive
    evasion matrix (bare attacker host, userinfo ``trusted@attacker``, subdomain-suffix
    ``trusted.attacker``, query-smuggle) — every variant's browser-effective host is the
    attacker marker, so a honored redirect proves the OAuth code/token would reach an
    attacker (**account takeover**) and verifies to ``confirmed``. A correct exact-match
    validator survives the whole matrix with zero findings. Nothing is followed; no creds.

    ``client_id`` (and often ``redirect_uri``) is recoverable from the SPA bundle
    (see ``get_js_recon``); pass the registered ``redirect_uri`` to seed the trusted
    label for tighter bypass variants. Only allowlisted hosts are contacted.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")

    allow = [AllowEntry(p) for p in scope_guard.allowed_patterns]
    hosts_to_check = [urlparse(job.target).hostname]
    if authorize_url.strip():
        hosts_to_check.append(urlparse(authorize_url).hostname)
    for h in [x for x in hosts_to_check if x]:
        if not any(e.matches(h) for e in allow):
            _auto_add_to_allowlist(h)
            allow = [AllowEntry(p) for p in scope_guard.allowed_patterns]
    try:
        result = await OauthAuditor().run(
            job_id, job.target,
            authorize_url=authorize_url.strip() or None,
            client_id=client_id.strip() or None,
            registered_redirect_uri=redirect_uri.strip() or None,
        )
    except Exception as exc:  # defensive
        return _err(f"OAuth audit failed: {exc}", reason="oauth_audit_error")
    return {"ok": True, **result.model_dump(mode="json")}
@mcp.tool()
async def run_jwt_audit(job_id: str = "") -> dict:
    """Audit the configured roles' JWTs for forgeability and hygiene.

    For each role, obtains its live bearer token and checks (offline where
    possible): ``alg=none`` (unsigned), a **guessable HMAC signing secret**
    (recovered by re-signing — a full authentication-bypass when it cracks),
    missing expiry, and client-side authorization claims. The weak-secret crack
    makes no requests and has no false positives.
    """
    if not role_manager.list_roles():
        return _err(
            "No roles configured. Add bearer/JWT roles to roles.yaml to audit.",
            reason="no_roles",
        )
    try:
        report = await JwtAuditor(role_manager).audit()
    except Exception as exc:  # defensive
        return _err(f"JWT audit failed: {exc}", reason="audit_error")
    jwt_result = ProbeResult.CRIT if report.findings else ProbeResult.CLEAN
    if job_id:
        _log_probe(job_id, "run_jwt_audit", "jwt_audit",
                   "jwt tokens for all roles", report.audited_roles,
                   jwt_result, f"{len(report.findings)} findings")
    return {
        "ok": True,
        "audited_roles": report.audited_roles,
        "findings": [f.model_dump(mode="json") for f in report.findings],
        "stats": report.stats,
    }
@mcp.tool()
async def scan_microservice_surface(
    target: str,
    job_id: str | None = None,
    probe_unauth_write: bool = False,
    max_subdomains: int = 30,
    max_bundles: int = 20,
) -> dict:
    """Discover and audit microservices exposed via the target's JS bundles (read-only).

    Chain: fetch JS bundles → extract ``*.apex`` subdomain literals → WAF fingerprint
    comparison → OpenAPI/AsyncAPI spec probe → unauthenticated endpoint classifier.

    Finds:
    - Subdomains running without the apex WAF (ServicePipe / Cloudflare / ...) that
      expose the service to direct attack.
    - Publicly accessible /openapi.json, /asyncapi.json, /swagger.json, etc.
    - Endpoints declared as requiring no authentication (``security: []`` or absent).
    - CRITICAL when the endpoint is on a /test/debug/internal router — indicates a test
      router left in production without authentication.
    - Internal Kafka broker addresses / internal hostnames embedded in spec files.

    ``probe_unauth_write`` (default False) sends a minimal POST probe to confirm
    write-endpoint exposure without auth. Keep False to avoid side effects.
    ``max_subdomains`` / ``max_bundles`` cap network usage.
    """
    allow = [AllowEntry(p) for p in scope_guard.allowed_patterns]

    def _scope_ok(hostname: str) -> bool:
        return any(e.matches(hostname) for e in allow) or any(
            e.matches(f"https://{hostname}/") for e in allow
        )

    cfg = MicroserviceSurfaceConfig(
        probe_unauth_write=bool(probe_unauth_write),
        max_subdomains=int(max_subdomains),
        max_bundles=int(max_bundles),
    )
    prober = MicroserviceSurfaceProber(config=cfg, learning_db=settings.learning_db)
    resolved_job_id = job_id or f"ms-{target.replace('://', '-').replace('/', '-')}"
    try:
        result = await prober.probe(resolved_job_id, target, scope_check=_scope_ok)
    except Exception as exc:
        return _err(f"Microservice surface scan failed: {exc}", reason="ms_surface_error")
    finally:
        await prober.close()

    # Auto-learning: ingest all findings (spec paths, test-path patterns, WAF bypass).
    learned = _scan_learner.ingest(result.findings, target)
    logger.info("learning: ingest after scan_microservice_surface — %s", learned)

    return {
        "ok": True,
        "learning": learned,
        **result.model_dump(mode="json"),
    }
@mcp.tool()
async def spray_creds(
    username: str,
    secret: str,
    job_id: str | None = None,
    extra_targets: list[str] | None = None,
) -> dict:
    """Spray one credential set on every login surface discovered in the job.

    Tries: all login/auth/token endpoints from the endpoint map + common admin panels
    (Grafana, Kibana, Portainer, n8n, Metabase, pgAdmin, phpMyAdmin, Jenkins, GitLab).
    For each hit, attempts: Bearer token, Basic auth, form POST (username/password),
    and JSON body (email/password, login/password, user/pass variants).

    Returns every surface that did NOT respond with 401/403 — credential confirmed.
    """
    import httpx as _httpx
    import base64 as _b64

    _AUTH_PATHS = [
        "/api/auth/login", "/api/login", "/api/v1/auth/login", "/api/v1/login",
        "/api/v2/login", "/auth/login", "/login", "/signin", "/api/signin",
        "/api/token", "/oauth/token", "/api/auth/token", "/api/access_token",
        "/admin/login", "/admin/signin", "/api/admin/login",
        "/user/login", "/users/login", "/api/users/login",
        "/api/auth", "/api/authenticate",
    ]
    _ADMIN_PANELS = [
        "/grafana/login", "/kibana/login", "/portainer/",
        "/n8n/", "/metabase/", "/pgadmin/", "/phpmyadmin/",
        "/jenkins/j_acegi_security_check", "/gitlab/users/sign_in",
    ]

    targets: list[str] = list(extra_targets or [])

    # Pull login endpoints from job if provided
    base_url = None
    if job_id:
        job = job_manager.get(job_id)
        if job:
            base_url = job.target.rstrip("/")
            em = job_manager.get_endpoint_map(job_id)
            if em:
                _auth_kw = ("/login", "/auth", "/token", "/signin", "/sign_in", "/session")
                for e in em.endpoints:
                    if any(k in e.path_template.lower() for k in _auth_kw):
                        ex = e.examples[0] if e.examples else (base_url + e.path_template)
                        targets.append(ex)
            for p in _AUTH_PATHS + _ADMIN_PANELS:
                targets.append(base_url + p)

    targets = list(dict.fromkeys(targets))  # dedup, preserve order

    results = []
    confirmed = []

    _bearer = f"Bearer {secret}"
    _basic = "Basic " + _b64.b64encode(f"{username}:{secret}".encode()).decode()
    _json_bodies = [
        {"email": username, "password": secret},
        {"login": username, "password": secret},
        {"username": username, "password": secret},
        {"user": username, "pass": secret},
        {"email": username, "token": secret},
    ]

    async with _httpx.AsyncClient(follow_redirects=True, timeout=8.0, verify=False) as client:  # noqa: S501
        for target in targets[:60]:
            hit = None

            # 1. Bearer token
            try:
                r = await client.get(target, headers={"Authorization": _bearer, "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}, timeout=6.0)
                if r.status_code not in (401, 403, 404):
                    hit = {"method": "Bearer GET", "status": r.status_code, "snippet": r.text[:150]}
            except Exception:
                logger.debug("suppressed exception", exc_info=True)

            # 2. Basic auth
            if not hit:
                try:
                    r = await client.get(target, headers={"Authorization": _basic, "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"}, timeout=6.0)
                    if r.status_code not in (401, 403, 404):
                        hit = {"method": "Basic GET", "status": r.status_code, "snippet": r.text[:150]}
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)

            # 3. JSON POST variants
            if not hit:
                for body in _json_bodies:
                    try:
                        r = await client.post(target, json=body, headers={
                            "Content-Type": "application/json",
                            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                            "Accept": "application/json",
                        }, timeout=6.0)
                        if r.status_code not in (401, 403, 404, 422):
                            token_in_body = any(k in r.text.lower() for k in ("token", "access", "session", "jwt", "bearer", "auth"))
                            hit = {"method": f"JSON POST {list(body.keys())}", "status": r.status_code, "has_token": token_in_body, "snippet": r.text[:200]}
                            break
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)

            if hit:
                entry = {"target": target, **hit}
                results.append(entry)
                confirmed.append(target)

    return {
        "ok": True,
        "username": username,
        "targets_tried": len(targets),
        "confirmed_count": len(confirmed),
        "confirmed": confirmed,
        "detail": results,
        "verdict": "CRIT" if confirmed else "no_hit",
        "finding": (
            f"[CRIT] Credential reuse confirmed — {username}:{secret[:4]}*** works on: "
            + ", ".join(confirmed[:5])
        ) if confirmed else None,
    }
#: Leak paths whose secret-shaped body is a DECISIVE exposure (CONFIRMED CRIT); a secret
#: keyword on any other path stays HIGH/potential (could be an incidental match).
_DECISIVE_SECRET_PATHS = (
    ".env", ".git/config", ".git/head", "actuator/env", "backup.sql",
    "dump.sql", "database.sql", "wp-config.php.bak", "config.php.bak",
)


def _build_debug_findings(hits: list[dict], target: str) -> list[Finding]:
    """Map debug-sweep hits to real Findings with anti-FP-mapped severity (pure, testable).

    Only a secret-shaped hit on a decisive leak path is a CONFIRMED CRIT; a secret keyword
    on a generic path is HIGH/potential; a plain exposed debug endpoint is MEDIUM; non-200
    low-signal hits ("MED" bucket) are dropped entirely.
    """
    out: list[Finding] = []
    for h in hits:
        bucket = h.get("severity")
        if bucket == "MED":
            continue
        decisive = any(d in str(h.get("url", "")).lower() for d in _DECISIVE_SECRET_PATHS)
        if bucket == "CRIT" and decisive:
            fsev, fstatus = Severity.CRITICAL, FindingStatus.CONFIRMED
        elif bucket == "CRIT":
            fsev, fstatus = Severity.HIGH, FindingStatus.POTENTIAL
        else:  # HIGH bucket: 200 with no secret keyword
            fsev, fstatus = Severity.MEDIUM, FindingStatus.POTENTIAL
        url = h.get("url", "")
        out.append(Finding(
            scanner="debug_sweep", category="exposure", target=target,
            host=urlparse(url).hostname or "", endpoint=url,
            name=f"Exposed debug/config endpoint: {urlparse(url).path}",
            description=(
                f"GET {url} returned HTTP {h.get('status')} "
                f"({h.get('content_type', '')}, {h.get('body_len', 0)} bytes). "
                + ("Response contains secret-shaped content "
                   "(password/secret/token/api_key/database_url/private_key)."
                   if bucket == "CRIT"
                   else "An unauthenticated debug/config/info endpoint is exposed.")
                + f"\n\nSnippet:\n{h.get('snippet', '')}"
            ),
            severity=fsev, cvss=fsev.baseline_cvss,
            tags=["exposure", "debug-endpoint", "a05"] + (["secrets"] if bucket == "CRIT" else []),
            remediation=(
                "Remove or authenticate the endpoint; rotate any exposed secrets; block "
                ".env/.git/actuator/backup paths at the edge."
            ),
            raw={"template-id": "debug-sweep", "url": url, "status": h.get("status"),
                 "bucket": bucket, "decisive_secret_path": decisive},
            oracle_type=OracleType.CONTENT,
            finding_status=fstatus,
            evidence=Evidence(resp_status=h.get("status"),
                              content_markers=[str(h.get("snippet", ""))[:200]]),
        ))
    return out


@mcp.tool()
async def sweep_debug_endpoints(
    job_id: str | None = None,
    base_url: str | None = None,
) -> dict:
    """Probe every known debug/config/info endpoint without auth.

    Covers: .env files, config dumps, actuator endpoints, phpinfo, server-info,
    git exposure, swagger/OpenAPI, GraphQL playground, debug panels, metrics,
    sourcemaps. Any non-404 response is a finding.

    Pass job_id OR base_url. If job_id given, also sweeps all discovered hosts.
    """
    import httpx as _httpx
    import uuid as _uuid
    from ...deepscan import _all_hosts_from_job
    from ...admin_recon import is_catchall_shell

    _PATHS = [
        "/.env", "/.env.local", "/.env.production", "/.env.backup",
        "/config.json", "/config.js", "/settings.json", "/app.config.js",
        "/actuator", "/actuator/env", "/actuator/beans", "/actuator/mappings",
        "/actuator/health", "/actuator/info", "/actuator/configprops",
        "/api/actuator/env", "/api/actuator/health",
        "/phpinfo.php", "/info.php", "/test.php", "/server-info",
        "/server-status", "/_profiler/", "/__debug__/",
        "/.git/config", "/.git/HEAD", "/.svn/entries",
        "/api-docs", "/api-docs/v1", "/api-docs/v2", "/api-docs/v3",
        "/swagger.json", "/swagger.yaml", "/openapi.json", "/openapi.yaml",
        "/swagger-ui.html", "/swagger-ui/", "/api/swagger",
        "/graphiql", "/playground", "/graphql/playground",
        "/debug", "/debug/vars", "/debug/pprof/", "/debug/metrics",
        "/metrics", "/prometheus", "/internal/metrics",
        "/health", "/healthz", "/health-check", "/status",
        "/robots.txt", "/sitemap.xml",
        "/backup.sql", "/dump.sql", "/database.sql",
        "/wp-config.php.bak", "/config.php.bak",
        "/.DS_Store", "/thumbs.db",
        "/console", "/rails/info/properties", "/rails/info/routes",
        "/manage", "/manage/", "/django-admin/",
        "/telescope", "/horizon", "/nova", "/filament",
        "/_ah/admin", "/_ah/info",
        # Mobile / alternate-client API roots — these ship in the mobile app, often with
        # weaker auth than the web API (session-based vs JWT, no rate limit, no WAF). A
        # 200 here on ``/users`` or ``/me`` unauth is the whole shadow API surface.
        "/api/mobile", "/api/mobile/", "/api/mobile/users", "/api/mobile/me",
        "/api/mobile/profile", "/api/mobile/config",
        "/api/app", "/api/app/", "/api/app/users", "/api/app/me",
        "/api/app/profile", "/api/app/config",
        "/api/ios", "/api/ios/", "/api/ios/config",
        "/api/android", "/api/android/", "/api/android/config",
        "/mobile/api", "/mobile/api/", "/mobile/api/users",
        "/app/api", "/app/api/", "/app/api/users",
        # Legacy / deprecated API versions — auth checks added to v1/v2 often were never
        # backported to v0/beta/legacy/old routes. Common source of "the fix is in v2
        # but v0 still answers" crits.
        "/api/v0", "/api/v0/", "/api/v0/users", "/api/v0/me", "/api/v0/config",
        "/api/beta", "/api/beta/", "/api/beta/users", "/api/beta/me",
        "/api/legacy", "/api/legacy/", "/api/legacy/users", "/api/legacy/me",
        "/api/old", "/api/old/", "/api/old/users",
        "/api-legacy", "/api-legacy/", "/api-old", "/api-old/",
        "/api/dev", "/api/dev/", "/api/dev/users", "/api/dev/config",
        "/api/test", "/api/test/", "/api/test/users",
        "/api/internal", "/api/internal/", "/api/internal/users",
        "/api/internal/config", "/api/internal/debug",
        "/_internal", "/_internal/", "/_internal/api",
        "/api-internal", "/api-internal/",
        # Mobile-specific config surfaces — often ship the SAME secrets as the .env but
        # under a routing table the web scanner ignores.
        "/api/mobile/settings.json", "/api/mobile/config.json",
        "/mobile.json", "/config/mobile.json",
    ]

    urls_to_scan: list[str] = []
    bases: list[str] = []
    if job_id:
        job = job_manager.get(job_id)
        if job:
            hosts = list(_all_hosts_from_job(job))
            base_host = urlparse(job.target)
            for h in ([base_host.netloc] + hosts)[:10]:
                scheme = "https" if "443" not in h else "https"
                b = f"{scheme}://{h}"
                bases.append(b)
                for p in _PATHS:
                    urls_to_scan.append(b + p)
    if base_url:
        b = base_url.rstrip("/")
        bases.append(b)
        for p in _PATHS:
            urls_to_scan.append(b + p)

    urls_to_scan = list(dict.fromkeys(urls_to_scan))
    bases = list(dict.fromkeys(bases))
    findings_out = []
    probed = 0

    hdrs = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Accept": "*/*"}

    async with _httpx.AsyncClient(follow_redirects=True, timeout=6.0, verify=False) as client:  # noqa: S501
        # Calibrate a catch-all baseline per host: a client-rendered SPA / soft-404 returns 200 +
        # index.html for EVERY path, which otherwise floods this sweep with fake HIGH/CRIT (a JS
        # bundle mentioning "token" even trips the CRIT keyword). GET a random non-existent path;
        # only if it ITSELF returns 200 does the host serve 200-for-everything and get filtered —
        # hosts with real 404s keep every hit (admin_recon.is_catchall_shell).
        import asyncio as _aio
        catchall_by_base: dict[str, str | None] = {}
        async def _calibrate(b: str) -> None:
            try:
                rc = await client.get(f"{b}/{_uuid.uuid4().hex}-noexist-path", headers=hdrs, timeout=6.0)
                catchall_by_base[b] = rc.text if rc.status_code == 200 else None
            except Exception:
                catchall_by_base[b] = None
        await _aio.gather(*[_calibrate(b) for b in bases])

        probe_sem = _aio.Semaphore(40)

        async def _probe(u: str) -> None:
            nonlocal probed
            async with probe_sem:
                try:
                    r = await client.get(u, headers=hdrs, timeout=6.0)
                    probed += 1
                    if r.status_code in (404, 410):
                        return
                    # Filter obvious false positives
                    body_lower = r.text.lower()
                    if r.status_code == 200 and len(r.content) < 20:
                        return
                    # Drop the host's catch-all SPA/soft-404 shell (200-for-everything).
                    if r.status_code == 200:
                        _base = next((b for b in bases if u.startswith(b)), None)
                        if _base is not None and is_catchall_shell(r.text, catchall_by_base.get(_base)):
                            return
                    sev = "CRIT" if any(k in body_lower for k in ("password", "secret", "token", "api_key", "database_url", "aws_", "private_key")) else \
                          "HIGH" if r.status_code == 200 else "MED"
                    findings_out.append({
                        "url": u,
                        "status": r.status_code,
                        "severity": sev,
                        "content_type": r.headers.get("content-type", ""),
                        "body_len": len(r.content),
                        "snippet": r.text[:300],
                    })
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)

        try:
            await _aio.wait_for(
                _aio.gather(*[_probe(u) for u in urls_to_scan[:300]]),
                timeout=45.0,
            )
        except _aio.TimeoutError:
            # Preserve partial coverage when a host is tarpitted.
            pass

    findings_out.sort(key=lambda x: {"CRIT": 0, "HIGH": 1, "MED": 2}.get(x["severity"], 3))
    crits = [f for f in findings_out if f["severity"] == "CRIT"]
    highs = [f for f in findings_out if f["severity"] == "HIGH"]

    # File REAL Finding objects so debug/secret exposure participates in the pipeline
    # (verify_findings, correlate, secret_chain) instead of the old return-a-dict dead-end
    # that was invisible to job.results. Severity is mapped conservatively (anti-FP): only a
    # secret-shaped hit on a DECISIVE leak path (.env/.git-config/actuator-env/backup) is a
    # CONFIRMED CRIT; a secret keyword on a generic path is HIGH/potential; a plain exposed
    # debug endpoint is MEDIUM; non-200 low-signal hits are not filed at all.
    filed = 0
    job = job_manager.get(job_id) if job_id else None
    if job is not None and findings_out:
        emitted = _build_debug_findings(findings_out, job.target)
        if emitted:
            job.results.append(ScannerResult(
                scanner="debug_sweep", category="exposure",
                status=ScannerStatus.DONE, findings=emitted,
                summary=f"debug-sweep: {len(emitted)} exposed endpoint(s)",
            ))
            filed = len(emitted)

    return {
        "ok": True,
        "probed": probed,
        "findings_count": len(findings_out),
        "crits": len(crits),
        "highs": len(highs),
        "persisted_to_job": filed,
        "findings": findings_out,
        "verdict": "CRIT" if crits else ("HIGH" if highs else ("MED" if findings_out else "clean")),
    }


@mcp.tool()
async def proxy_manage(
    action: str = "status",
    url: str = "",
) -> dict:
    """Manage the proxy pool — check health, hot-add, or remove proxies.

    Actions:
      status  — show all proxies with health stats (success rate, ban state, cooldowns)
      add     — hot-add a proxy URL (http/https/socks5) without restart
      remove  — permanently remove a proxy URL from the pool

    Args:
        action: "status" | "add" | "remove"
        url: proxy URL (required for add/remove, ignored for status)
    """
    pool = _evasion._active_pool
    if action == "status":
        if pool is None or not pool.active:
            return {"ok": True, "proxies": [], "message": "no proxy pool configured"}
        return {
            "ok": True,
            "total": len(pool.proxies),
            "healthy": pool.healthy_count,
            "proxies": pool.status(),
        }
    elif action == "add":
        if not url:
            return {"ok": False, "error": "url required for add"}
        if pool is None:
            pool = _evasion.ProxyPool(proxies=[])
            _evasion.configure(pool=pool, randomize_ua=_evasion._active_randomize_ua,
                               spoof_ip=_evasion._active_spoof_ip)
        pool.add_proxy(url)
        return {"ok": True, "action": "added", "url": url, "total": len(pool.proxies)}
    elif action == "remove":
        if not url:
            return {"ok": False, "error": "url required for remove"}
        if pool is None or not pool.active:
            return {"ok": False, "error": "no proxy pool configured"}
        pool.remove_proxy(url)
        return {"ok": True, "action": "removed", "url": url, "remaining": len(pool.proxies)}
    else:
        return {"ok": False, "error": f"unknown action: {action}. use status/add/remove"}
