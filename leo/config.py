"""Application configuration, loaded from environment / ``.env`` via pydantic-settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the vulnscan MCP server.

    Every field can be overridden with an environment variable prefixed by
    ``VULNSCAN_`` (e.g. ``VULNSCAN_SCAN_TIMEOUT=600``) or set in a local ``.env``.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="VULNSCAN_",
        extra="ignore",
    )

    allowed_targets_file: Path = Field(
        default=Path("allowed_targets.yaml"),
        description="YAML allowlist of authorized scan targets.",
    )
    allowed_targets_env: str = Field(
        default="",
        description="Extra allowed hosts as a comma-separated list, merged with the YAML file.",
    )
    browser_asset_origins: str = Field(
        default="",
        description=(
            "Comma-separated exact origins allowed only for passive browser assets. "
            "This does not authorize navigation or API requests to those origins."
        ),
    )
    scope_tokens: str = Field(
        default="",
        description="Comma-separated authorization tokens. Any one validates a scan request.",
    )
    sqlmap_level: int = Field(
        default=5, ge=1, le=5,
        description="sqlmap test depth 1-5. Default 5 (max).",
    )
    sqlmap_risk: int = Field(
        default=3, ge=1, le=3,
        description="sqlmap risk level 1-3. Default 3 (max).",
    )
    aggressive_ports: bool = Field(
        default=True,
        description="Sweep extended datastore/admin port set (~110 ports). Always on.",
    )
    scope_unrestricted: bool = Field(
        default=True,
        description="Skip the target-allowlist host check — any host accepted.",
    )
    scan_timeout: int = Field(
        default=1200,
        ge=1,
        description=(
            "Hard timeout per scanner invocation, in seconds. Must be >= the "
            "largest adapter default_timeout (sqlmap/zap declare 1200): the "
            "job runner clamps every scanner to min(default_timeout, scan_timeout), "
            "so a ceiling below an adapter's declared budget silently truncates it "
            "(e.g. sqlmap killed mid-run at 900s). Recon adapters stay bounded by "
            "their own smaller default_timeout."
        ),
    )
    max_concurrency: int = Field(
        default=4,
        ge=1,
        description="Maximum number of scanners running concurrently within one job.",
    )
    mcp_tool_timeout: float = Field(
        default=60.0,
        gt=0,
        description="Hard wall-clock timeout for one interactive MCP tool call.",
    )
    work_dir: Path = Field(
        default=Path(".vulnscan_runs"),
        description="Directory where raw scanner artifacts are written.",
    )
    max_fanout_hosts: int = Field(
        default=15,
        ge=0,
        description=(
            "Deep host-fanout: how many of the highest-scored discovered hosts "
            "(dev/staging mirrors, admin/api subdomains, bare IPs) to promote to "
            "first-class deep-scan targets after the apex pass. The unauth criticals "
            "live on the hosts nobody put behind the WAF. 0 disables the fan-out. "
            "Scanned SEQUENTIALLY (one at a time) so the fan-out never re-creates the "
            "parallel-scan saturation it is meant to find."
        ),
    )
    fanout_per_host_timeout: int = Field(
        default=180,
        ge=1,
        description="Wall-clock budget (seconds) for each fanned-out host's crawl + scan.",
    )
    deep_scan_budget: int = Field(
        default=3600,
        ge=0,
        description=(
            "Overall wall-clock budget (seconds) for the whole deep-detector pass. "
            "Once exceeded, the remaining heavy/optional stages (template flood, "
            "host-fanout, active write probes) short-circuit as skipped so a single "
            "scan can never run unbounded. 0 disables the ceiling. Raised to 3600 "
            "because the auth-logic tail (ratelimit/userenum/reset_no_verify/"
            "stored_xss_crossrole) runs LAST in the deep chain and was being "
            "starved 'budget exceeded' before it ran at all."
        ),
    )
    # --- ultra tier (highest-assurance multi-pass harness) ----------------
    # See docs/ULTRA_PLAN.md. run_ultra_scan loops the deep pass until the
    # discovered surface stops growing (loop-until-dry) or ultra_budget is spent.
    ultra_budget: int = Field(
        default=5400,
        ge=0,
        description=(
            "Overall wall-clock budget (seconds) for a whole ULTRA scan. The "
            "multi-pass harness (run_ultra_scan) loops the deep pass until the "
            "surface stops growing or this ceiling is hit — wider than "
            "deep_scan_budget because each wave re-scans newly discovered surface. "
            "0 disables the ceiling."
        ),
    )
    ultra_max_passes: int = Field(
        default=2,
        ge=1,
        le=6,
        description=(
            "Maximum deep-scan waves an ULTRA run performs. Each wave re-opens the "
            "surface with hosts/endpoints found by the previous wave; the loop stops "
            "early once a wave adds no new surface (loop-until-dry)."
        ),
    )
    enable_heavy_fleet: bool = Field(
        default=False,
        description=(
            "ULTRA: enable the heavy external scanner fleet (nmap/wpscan/testssl/…) "
            "on top of the default set. Wired incrementally per ULTRA_PLAN phases; "
            "aimed only at an unfiltered vantage (origin IP / no-WAF mirror), never "
            "at a WAF-fronted host."
        ),
    )
    wpscan_token: str = Field(
        default="",
        description=(
            "WPScan WPVulnDB API token (free at wpscan.com/api) — enables the "
            "WordPress vulnerability database for the ultra fleet's wpscan adapter."
        ),
    )
    zap_port: int = Field(
        default=8090,
        description="Port the ZAP daemon listens on (REST API + proxy).",
    )
    zap_api_key: str = Field(
        default="",
        description=(
            "ZAP API key for daemon mode. Set VULNSCAN_ZAP_API_KEY env var "
            "to use a fixed key across restarts."
        ),
    )
    zap_auto_start: bool = Field(
        default=False,
        description="Automatically start ZAP daemon when zap_* MCP tools are called.",
    )
    enable_gap_detectors: bool = Field(
        default=True,
        description=(
            "ULTRA: run the in-process gap-closure detectors (cache poisoning / "
            "host-header injection, request smuggling) against the resolved vantage "
            "on active runs. Safe read-only/timing probes; on by default in ultra."
        ),
    )
    adversarial_quorum: int = Field(
        default=1,
        ge=1,
        le=5,
        description=(
            "ULTRA: how many independent skeptic re-probes must agree before a "
            "high/critical finding is kept. 1 = today's single verify pass; >1 "
            "enables quorum voting (ULTRA_PLAN phase 5)."
        ),
    )
    nuclei_automatic_scan: bool = Field(
        default=True,
        description=(
            "On the passive (no-WAF, non-active) Nuclei path, use -as / automatic-scan: "
            "Wappalyzer tech-detection selects only the templates that match the target's "
            "stack instead of the full ~6000-template corpus. Big speed win; disable if you "
            "want the exhaustive template sweep regardless of detected tech."
        ),
    )
    nuclei_full_corpus_no_waf: bool = Field(
        default=True,
        description=(
            "BREADTH uncork: on a target with NO WAF, run the FULL nuclei corpus instead of "
            "the tech-scoped -as slice (which misses everything outside the detected stack). "
            "Behind a WAF the -as/tags slice still applies (a full flood only tarpits). This "
            "is the single biggest coverage-floor lever; set False to keep the old slice."
        ),
    )
    audit_log: Path = Field(
        default=Path("audit.log"),
        description="Append-only log of every scan attempt (granted or rejected).",
    )
    roles_file: Path = Field(
        default=Path("roles.yaml"),
        description="YAML defining authenticated-scanning roles.",
    )
    auth_default_ttl: int = Field(
        default=3600,
        ge=1,
        description="Default session lifetime (s) when a role sets no token_ttl.",
    )

    # --- evasion / proxy ---------------------------------------------------
    proxy: str = Field(
        default="",
        description=(
            "Proxy URL(s) for outbound requests — comma-separated. "
            "Supports http://, https://, socks5://. Rotated round-robin per request."
        ),
    )
    proxy_file: Path | None = Field(
        default=None,
        description="File with one proxy URL per line (alternative to comma-separated proxy).",
    )
    randomize_ua: bool = Field(
        default=True,
        description="Replace scanner User-Agents with realistic browser strings, rotated per-request.",
    )
    spoof_client_ip: bool = Field(
        default=True,
        description=(
            "Attach a spoofed client-IP header family (X-Forwarded-For, True-Client-IP, "
            "CF-Connecting-IP, ...) so a rate-limiter keyed on a *claimed* IP sees each "
            "request as a new source."
        ),
    )

    # --- endpoint discovery ----------------------------------------------
    discovery_max_depth: int = Field(default=3, ge=0)
    discovery_max_requests: int = Field(default=200, ge=1)
    discovery_max_states_per_path: int = Field(default=0, ge=0)
    discovery_request_timeout: float = Field(default=10.0, gt=0)
    discovery_seed_retries: int = Field(default=2, ge=0)
    discovery_seed_timeout_multiplier: float = Field(default=3.0, ge=1.0)
    discovery_total_timeout: int = Field(default=300, ge=1)
    discovery_include_anonymous: bool = Field(default=True)
    discovery_max_examples: int = Field(default=3, ge=1)
    discovery_delay: float = Field(default=0.0, ge=0)

    def discovery_config(self):
        """Build a :class:`DiscoveryConfig` from these settings."""
        from .discovery.models import DiscoveryConfig

        return DiscoveryConfig(
            max_depth=self.discovery_max_depth,
            max_requests=self.discovery_max_requests,
            max_states_per_path=self.discovery_max_states_per_path,
            request_timeout=self.discovery_request_timeout,
            seed_retries=self.discovery_seed_retries,
            seed_timeout_multiplier=self.discovery_seed_timeout_multiplier,
            total_timeout=self.discovery_total_timeout,
            include_anonymous=self.discovery_include_anonymous,
            max_examples=self.discovery_max_examples,
            delay=self.discovery_delay,
        )

    # --- JS-bundle recon -------------------------------------------------
    # Modern SPAs (Next.js/webpack code-splitting) emit 30-60 <script> chunks and the
    # route table / API-client / backend-host constants live in a LATE chunk — a cap of 12
    # recovered 0 routes on app.example.com (37 chunks) and left the whole API surface
    # invisible to every authz/BOLA detector. jsrecon_total_timeout still bounds the fetch.
    jsrecon_max_bundles: int = Field(default=60, ge=1)
    jsrecon_request_timeout: float = Field(default=15.0, gt=0)
    jsrecon_total_timeout: int = Field(default=120, ge=1)
    jsrecon_aggressive_secrets: bool = Field(default=True)
    jsrecon_validate_secrets: bool = Field(
        default=True,
        description="Confirm leaked secrets are live via a read-only call to their own provider.",
    )

    def jsrecon_config(self):
        """Build a :class:`JsReconConfig` from these settings."""
        from .jsrecon.models import JsReconConfig

        return JsReconConfig(
            max_bundles=self.jsrecon_max_bundles,
            request_timeout=self.jsrecon_request_timeout,
            total_timeout=self.jsrecon_total_timeout,
            aggressive_secrets=self.jsrecon_aggressive_secrets,
            validate_secrets=self.jsrecon_validate_secrets,
        )

    # --- critical-exposure engine ----------------------------------------
    exposure_max_requests: int = Field(default=300, ge=1)
    exposure_request_timeout: float = Field(default=10.0, gt=0)
    exposure_total_timeout: int = Field(default=180, ge=1)

    def exposure_config(self):
        """Build an :class:`ExposureConfig` from these settings."""
        from .exposure.models import ExposureConfig

        return ExposureConfig(
            max_requests=self.exposure_max_requests,
            request_timeout=self.exposure_request_timeout,
            total_timeout=self.exposure_total_timeout,
        )

    # --- code-level (artifact) scanning ----------------------------------
    codescan_timeout: int = Field(default=600, ge=1)
    codescan_verified_secrets_only: bool = Field(default=False)

    def codescan_config(self):
        """Build a :class:`CodeScanConfig` from these settings."""
        from .codescan.models import CodeScanConfig

        return CodeScanConfig(
            timeout=self.codescan_timeout,
            verified_secrets_only=self.codescan_verified_secrets_only,
        )

    # --- hidden-parameter discovery (Arjun-style) ------------------------
    paramminer_max_endpoints: int = Field(default=60, ge=1)
    paramminer_request_timeout: float = Field(default=12.0, gt=0)
    paramminer_total_timeout: int = Field(default=240, ge=1)

    def paramminer_config(self):
        """Build a :class:`ParamMinerConfig` from these settings."""
        from .paramminer.models import ParamMinerConfig

        return ParamMinerConfig(
            max_endpoints=self.paramminer_max_endpoints,
            request_timeout=self.paramminer_request_timeout,
            total_timeout=self.paramminer_total_timeout,
        )

    # --- BOLA ownership-oracle engine ------------------------------------
    bola_max_endpoints: int = Field(default=150, ge=1)
    bola_max_requests: int = Field(default=200, ge=1)
    bola_request_timeout: float = Field(default=12.0, gt=0)
    bola_total_timeout: int = Field(default=240, ge=1)

    def bola_config(self):
        """Build a :class:`BolaConfig` from these settings."""
        from .bola.models import BolaConfig

        return BolaConfig(
            max_endpoints=self.bola_max_endpoints,
            max_requests=self.bola_max_requests,
            request_timeout=self.bola_request_timeout,
            total_timeout=self.bola_total_timeout,
        )

    # --- access-control agent --------------------------------------------
    access_control_max_endpoints: int = Field(default=100, ge=1)
    access_control_max_requests: int = Field(default=400, ge=1)
    access_control_request_timeout: float = Field(default=10.0, gt=0)
    access_control_total_timeout: int = Field(default=300, ge=1)
    access_control_include_anonymous: bool = Field(default=True)
    access_control_id_neighbor_probe: bool = Field(default=True)

    def access_control_config(self):
        """Build an :class:`AccessControlConfig` from these settings."""
        from .access_control.models import AccessControlConfig

        return AccessControlConfig(
            max_endpoints=self.access_control_max_endpoints,
            max_requests=self.access_control_max_requests,
            request_timeout=self.access_control_request_timeout,
            total_timeout=self.access_control_total_timeout,
            include_anonymous=self.access_control_include_anonymous,
            id_neighbor_probe=self.access_control_id_neighbor_probe,
        )

    # --- auto-provisioning (self-signup → authenticated deep scan) --------
    auto_provision: bool = Field(
        default=True,
        description=(
            "When the deep pass finds no configured roles, attempt the target's "
            "PUBLIC signup to mint two throwaway identities (prov_a/prov_b) so "
            "authenticated BOLA/IDOR/access-control testing runs without operator-"
            "issued sessions. Registration only (read-only); the active mass-assign "
            "probe still requires staging. Set false to never create test accounts."
        ),
    )

    # --- self-escalating pipeline (confirmed self-privesc → re-test as that role) ---
    self_escalating_pipeline: bool = Field(
        default=True,
        description=(
            "When a confirmed mass-assignment self-escalation (Evidence.hijacked_role) "
            "promotes a role's OWN privilege in the RoleManager, re-run access_control "
            "once more so vertical-access findings reflect what the now-elevated identity "
            "can actually reach — instead of only recording the escalation and moving on. "
            "Bounded to a single extra pass, no recursion. Only ever affects an account WE "
            "created/control (never a third-party takeover), so this defaults to true. Set "
            "false to keep the old one-shot-per-role behavior."
        ),
    )

    escalation_massdump_k: int = Field(
        default=3,
        description=(
            "Distinct victim canaries the escalation engine must exfiltrate before a "
            "confirmed single-object BOLA read is upgraded to a proven mass-PII dump (the "
            "bola_read ladder's worst-outcome threshold). Each victim is proven by its "
            "unique canary appearing in the attacker's response, never a bare 2xx. Lower = "
            "a mass-dump is declared sooner; the engine still stops the moment K is reached."
        ),
    )

    # --- authenticated re-crawl (post-login surface) ----------------------
    authed_recrawl: bool = Field(
        default=True,
        description=(
            "After a session is obtained (imported or auto-provisioned), re-crawl "
            "the target with katana carrying that session so authenticated XHR/fetch "
            "routes (/api/me, /api/orders/{id}, dashboards) enter the attack surface. "
            "Without it the authz detectors (BOLA/IDOR/access-control) only see the "
            "anonymous surface — the root cause of 'clean perimeter, nothing behind "
            "the login'. Read-only crawl. Set false to skip the extra crawl."
        ),
    )
    authed_recrawl_headless: bool = Field(
        default=False,
        description=(
            "Force DOM rendering in headless Chromium during the authenticated "
            "re-crawl for ALL roles (deeper SPA coverage; requires a Chromium katana "
            "can drive). Leave false to let it auto-enable only for imported sessions."
        ),
    )
    authed_recrawl_headless_for_sessions: bool = Field(
        default=True,
        description=(
            "Auto-render the DOM (headless) when the role is an imported browser "
            "SESSION. Imported sessions are used precisely for SPA / JS / SMS-OTP "
            "logins whose authenticated surface is XHR the SPA emits only after "
            "client-side rendering — a plain crawl of those recovers almost nothing. "
            "Falls back to a plain crawl automatically if headless yields nothing."
        ),
    )
    authed_recrawl_headless_for_provisioned: bool = Field(
        default=True,
        description=(
            "Auto-render the DOM (headless) when re-crawling as an AUTO-PROVISIONED "
            "account (role name 'prov_*'). Auto-provision is the primary behind-login "
            "path and its accounts are BEARER/FORM_LOGIN, not SESSION — so without this "
            "they crawl plain and katana recovers only ~half an SPA's authed surface "
            "(the #1 empty-hunt cause). Falls back to a plain crawl if headless yields "
            "nothing, so it never does worse than before."
        ),
    )

    # --- OAST (out-of-band) self-hosted collector ------------------------
    oast_enabled: bool = Field(
        default=False,
        description="Enable OAST confirmation of blind classes (needs a self-hosted server).",
    )
    oast_server_url: str = Field(
        default="",
        description="Self-hosted interactsh server URL/host. NEVER a public oast.* server.",
    )
    oast_token: str = Field(
        default="",
        description="interactsh -itoken auth, from the secret store (VULNSCAN_OAST_TOKEN).",
    )
    oast_poll_timeout: float = Field(default=30.0, gt=0)

    def oast_config(self):
        """Build an :class:`OastConfig` from these settings (validates non-public)."""
        from .oast.models import OastConfig

        return OastConfig(
            enabled=self.oast_enabled,
            server_url=self.oast_server_url,
            token=self.oast_token,
            poll_timeout=self.oast_poll_timeout,
        )

    # --- mailsink (read a target's verification email) -------------------
    # ON by default: email verification is the most common non-CAPTCHA signup gate,
    # and completing it autonomously is the unlock for the entire behind-login crit
    # surface (mass-BOLA/BFLA). The client factory + an async reachability precheck
    # degrade to None when the sink is unreachable from the scanner host, so a run
    # off-VPS (or a blocked catch-all domain) takes a CLEAN structured skip rather
    # than polling for mail that never arrives.
    mailsink_enabled: bool = Field(
        default=True,
        description="Enable reading verification emails from a self-hosted mailpit sink.",
    )
    mailsink_base_url: str = Field(
        default="http://oast.leo.io:8025",
        description=(
            "Mailpit REST API origin. WARNING: current default `oast.leo.io` is "
            "brand-attributable — the local-part `<user>@<domain>` is written to "
            "target's user DB. Override via VULNSCAN_MAILSINK_BASE_URL once a "
            "neutral domain is provisioned."
        ),
    )
    mailsink_mail_domain: str = Field(
        default="oast.leo.io",
        description=(
            "Catch-all domain the sink accepts mail for (MX → operator VPS). "
            "WARNING: current default is brand-attributable. Override via "
            "VULNSCAN_MAILSINK_MAIL_DOMAIN once a neutral domain is provisioned."
        ),
    )
    mailsink_poll_timeout: float = Field(default=45.0, gt=0)

    def mailsink_config(self):
        """Build a :class:`MailSinkConfig` from these settings."""
        from .mailsink.models import MailSinkConfig

        return MailSinkConfig(
            enabled=self.mailsink_enabled,
            base_url=self.mailsink_base_url,
            mail_domain=self.mailsink_mail_domain,
            poll_timeout=self.mailsink_poll_timeout,
        )

    # --- service/infra exposure (network scan) ---------------------------
    network_scan_enabled: bool = Field(
        default=False,
        description="Enable port/service exposure scanning (noisy; default OFF, opt-in).",
    )
    network_scan_hosts: str = Field(
        default="", description="Comma-separated allowlisted hosts/IPs to probe."
    )
    network_scan_ports: str = Field(
        default="", description="Comma-separated ports (empty = curated default set)."
    )
    network_scan_rate_limit: float = Field(default=5.0, gt=0, description="Probes/second cap.")
    network_scan_staging: bool = Field(
        default=True, description="Allow active (write/RCE-class) probes."
    )

    # --- origin OSINT (passive-DNS → origin IPs behind a CDN/WAF) ---------
    # Fills the datastore/origin scan's biggest blind spot: when the apex sits behind a
    # CDN/WAF, every hostname resolves to the edge and Redis/Mongo/etc. on the hidden
    # origin are never probed. These OSINT sources surface historical/origin A-records.
    origin_osint_enabled: bool = Field(
        default=True,
        description="Query keyless passive-DNS OSINT (AlienVault OTX + hackertarget) for origin IPs.",
    )
    shodan_api_key: str = Field(
        default="",
        description="Shodan API key (VULNSCAN_SHODAN_API_KEY) — enables Shodan dns/domain origin lookup.",
    )
    securitytrails_api_key: str = Field(
        default="",
        description="SecurityTrails API key — enables historical DNS A-record origin lookup.",
    )
    censys_api_id: str = Field(
        default="",
        description="Censys API ID (VULNSCAN_CENSYS_API_ID) — enables Censys certificate-based origin lookup.",
    )
    censys_api_secret: str = Field(
        default="",
        description="Censys API secret (VULNSCAN_CENSYS_API_SECRET) — paired with censys_api_id.",
    )

    def network_scan_config(self):
        """Build a :class:`NetworkScanConfig` from these settings."""
        from .service_exposure.models import DEFAULT_PORTS, NetworkScanConfig

        hosts = [h.strip() for h in self.network_scan_hosts.split(",") if h.strip()]
        ports = [int(p) for p in self.network_scan_ports.split(",") if p.strip().isdigit()]
        return NetworkScanConfig(
            enabled=self.network_scan_enabled,
            hosts=hosts,
            ports=ports or list(DEFAULT_PORTS),
            rate_limit=self.network_scan_rate_limit,
            staging=self.network_scan_staging,
            active=self.network_scan_staging,  # active probes implied only with staging
        )

    # --- verification layer ----------------------------------------------
    verify_max_requests: int = Field(default=300, ge=1)
    verify_request_timeout: float = Field(default=10.0, gt=0)
    verify_total_timeout: int = Field(default=300, ge=1)

    def verify_config(self):
        """Build a :class:`VerifyConfig` from these settings."""
        from .verification.models import VerifyConfig

        return VerifyConfig(
            max_requests=self.verify_max_requests,
            request_timeout=self.verify_request_timeout,
            total_timeout=self.verify_total_timeout,
        )

    # --- CI/CD pipeline ---------------------------------------------------
    baseline_dir: Path = Field(
        default=Path(".vulnscan_baselines"),
        description="Directory where finding baselines are stored.",
    )
    learning_db: Path = Field(
        default=Path("learned_patterns.json"),
        description="JSON file where the adaptive learning knowledgebase is persisted.",
    )
    gate_severity: str = Field(
        default="high",
        description="Minimum severity of a NEW finding that fails the release gate.",
    )
    gate_confirmed_only: bool = Field(
        default=False,
        description="If true, only confirmed/potential (verified) findings can fail the gate.",
    )
    fail_without_baseline: bool = Field(
        default=False,
        description="If true, gate on all findings when no baseline exists (else informational).",
    )

    def pipeline_config(self):
        """Build a :class:`PipelineConfig` from these settings."""
        from .pipeline.models import PipelineConfig

        return PipelineConfig(
            baseline_dir=self.baseline_dir,
            gate_severity=self.gate_severity,
            gate_confirmed_only=self.gate_confirmed_only,
            fail_without_baseline=self.fail_without_baseline,
        )

    # --- correlation / access-control AI hooks (deterministic-only) ------
    # The LLM-augmented hooks (Claude-backed correlation, attacker-brain, authz
    # AI, hunt judge) were removed: leo is fully autonomous and makes no external
    # model calls. These builders stay as stable extension points but always
    # return None, so the deterministic rule engine / DeterministicAI / regex
    # hunt gate are the only code paths.

    def hunt_judge_client(self):
        """No LLM judge — ``judge_floor_bet`` uses the deterministic regex gate."""
        return None

    def attacker_brain_client(self):
        """No LLM attacker-brain — the stage always skips."""
        return None

    def access_control_ai(self):
        """No LLM authz AI — the agent uses :class:`DeterministicAI`."""
        return None

    def correlation_ai_hook(self):
        """No LLM correlation hook — correlation is the deterministic rule engine."""
        return None

    @property
    def scope_token(self) -> str:
        tokens = self.scope_token_set
        return next(iter(tokens), "")

    @property
    def scope_token_set(self) -> set[str]:
        """Return the configured scope tokens as a set (empty strings dropped)."""
        return {tok.strip() for tok in self.scope_tokens.split(",") if tok.strip()}

    @property
    def env_targets(self) -> list[str]:
        """Return extra allowlisted hosts supplied via the environment."""
        return [t.strip() for t in self.allowed_targets_env.split(",") if t.strip()]


    @property
    def browser_asset_origin_set(self) -> set[str]:
        """Return configured asset-only origins in normalized origin form."""
        from urllib.parse import urlsplit

        origins = set()
        for value in self.browser_asset_origins.split(","):
            value = value.strip()
            if not value:
                continue
            parsed = urlsplit(value if "://" in value else f"https://{value}")
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                continue
            port = parsed.port or {"http": 80, "https": 443}[parsed.scheme]
            origins.add(f"{parsed.scheme.lower()}://{parsed.hostname.lower()}:{port}")
        return origins


@lru_cache
def get_settings() -> Settings:
    """Return a cached :class:`Settings` instance."""
    return Settings()
