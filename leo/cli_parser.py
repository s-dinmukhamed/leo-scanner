"""Argument parser construction for the Leo CLI."""

import argparse


def build_parser(command_handlers) -> argparse.ArgumentParser:
    cmd_access_control = command_handlers['cmd_access_control']
    cmd_admin_discovery = command_handlers['cmd_admin_discovery']
    cmd_bola = command_handlers['cmd_bola']
    cmd_codescan = command_handlers['cmd_codescan']
    cmd_correlate = command_handlers['cmd_correlate']
    cmd_cors = command_handlers['cmd_cors']
    cmd_csrf = command_handlers['cmd_csrf']
    cmd_deep = command_handlers['cmd_deep']
    cmd_default_creds = command_handlers['cmd_default_creds']
    cmd_endpoint_map = command_handlers['cmd_endpoint_map']
    cmd_graphql = command_handlers['cmd_graphql']
    cmd_import_session = command_handlers['cmd_import_session']
    cmd_ingest_schema = command_handlers['cmd_ingest_schema']
    cmd_js_recon = command_handlers['cmd_js_recon']
    cmd_jwt = command_handlers['cmd_jwt']
    cmd_massassign = command_handlers['cmd_massassign']
    cmd_oauth = command_handlers['cmd_oauth']
    cmd_param_discover = command_handlers['cmd_param_discover']
    cmd_projects = command_handlers['cmd_projects']
    cmd_quick = command_handlers['cmd_quick']
    cmd_ratelimit = command_handlers['cmd_ratelimit']
    cmd_report = command_handlers['cmd_report']
    cmd_results = command_handlers['cmd_results']
    cmd_scan = command_handlers['cmd_scan']
    cmd_scanners = command_handlers['cmd_scanners']
    cmd_security_headers = command_handlers['cmd_security_headers']
    cmd_service_exposure = command_handlers['cmd_service_exposure']
    cmd_sessions = command_handlers['cmd_sessions']
    cmd_ssrf = command_handlers['cmd_ssrf']
    cmd_status = command_handlers['cmd_status']
    cmd_takeover = command_handlers['cmd_takeover']
    cmd_tls = command_handlers['cmd_tls']
    cmd_user_enum = command_handlers['cmd_user_enum']
    cmd_verify = command_handlers['cmd_verify']
    cmd_webhook_audit = command_handlers['cmd_webhook_audit']
    cmd_webinject = command_handlers['cmd_webinject']
    p = argparse.ArgumentParser(
        prog="leo",
        description="Authorized vulnerability scanner CLI",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    # scan
    s = sub.add_parser("scan", help="Full scan (surface + deep)")
    s.add_argument("target")
    s.add_argument("--profile", choices=["fast", "balanced", "deep"], default="",
                   help="Speed preset (overrides --no-deep / --no-active)")
    s.add_argument("--no-deep", action="store_true", help="Skip deep critical-detector chain")
    s.add_argument("--no-active", action="store_true", help="Skip payload-sending scanners")
    s.add_argument("--role", help="Authenticated role from roles.yaml")
    s.add_argument("--headless", action="store_true",
                   help="katana: render the DOM in headless Chromium (~2x surface on SPAs)")
    s.add_argument("--aggressive", "--owner", dest="aggressive", action="store_true",
                   help="OWNER-ATTESTED max-recall mode: forces active+staging, headless "
                        "crawl, aggressive+entropy secret scan, host fan-out, larger time "
                        "budget. Only for infrastructure you own / are authorized to test.")
    s.add_argument("--katana-depth", dest="katana_depth", type=int,
                   help="katana crawl depth (default 3)")
    s.add_argument("--proxy", default="",
                   help="Proxy URL(s), comma-separated (http/socks5). Rotated round-robin.")
    s.add_argument("--proxy-file", dest="proxy_file", default="",
                   help="File with one proxy URL per line")
    s.add_argument("--randomize-ua", dest="randomize_ua", action="store_true",
                   help="Replace scanner UAs with realistic browser strings (WAF evasion)")
    s.add_argument("--bg", "--background", dest="bg", action="store_true",
                   help="Detach and return a job_id immediately; scan runs to completion "
                        "in the background (poll with `leo status <job_id>`)")
    s.add_argument("--bg-job-id", dest="bg_job_id", default="", help=argparse.SUPPRESS)
    s.set_defaults(func=cmd_scan, async_cmd=True)

    # quick
    s = sub.add_parser("quick", help="Quick scan (~10 min, no heavy scanners)")
    s.add_argument("target")
    s.add_argument("--role", help="Authenticated role")
    s.add_argument("--headless", action="store_true",
                   help="katana: render the DOM in headless Chromium (~2x surface on SPAs)")
    s.add_argument("--katana-depth", dest="katana_depth", type=int,
                   help="katana crawl depth (default 3)")
    s.add_argument("--proxy", default="",
                   help="Proxy URL(s), comma-separated (http/socks5). Rotated round-robin.")
    s.add_argument("--proxy-file", dest="proxy_file", default="",
                   help="File with one proxy URL per line")
    s.add_argument("--randomize-ua", dest="randomize_ua", action="store_true",
                   help="Replace scanner UAs with realistic browser strings (WAF evasion)")
    s.set_defaults(func=cmd_quick, async_cmd=True)

    # import-session
    s = sub.add_parser("import-session", help="Import a browser session for behind-login testing")
    s.add_argument("role", help="Role name (e.g. student_a)")
    s.add_argument("--cookie", default="", help="Cookie header value from DevTools")
    s.add_argument("--authorization", default="", help="Authorization header (Bearer ...)")
    s.add_argument("--origin", default="", help="Exact credential origin (scheme and port included)")
    s.add_argument("--canary", default="", help="Unique string in this account's data (email/username)")
    s.add_argument("--privilege", type=int, default=1, help="Privilege level (1=user, 2=admin)")
    s.set_defaults(func=cmd_import_session, async_cmd=False)

    # deep
    s = sub.add_parser("deep", help="Re-run deep critical-detector chain on a finished job")
    s.add_argument("job_id", nargs="?", help="Job ID (defaults to latest)")
    s.add_argument("--roles", help="Comma-separated roles to use")
    s.add_argument("--no-active", action="store_true", help="Skip payload-sending scanners")
    s.add_argument("--auto-provision", dest="auto_provision", action="store_true", default=None)
    s.set_defaults(func=cmd_deep, async_cmd=True)

    # status
    s = sub.add_parser("status", help="Show job status")
    s.add_argument("job_id", nargs="?", help="Job ID (defaults to latest)")
    s.set_defaults(func=cmd_status, async_cmd=False)

    # results
    s = sub.add_parser("results", help="Show raw findings for a job")
    s.add_argument("job_id", nargs="?", help="Job ID (defaults to latest)")
    s.set_defaults(func=cmd_results, async_cmd=False)

    # report
    s = sub.add_parser("report", help="Generate a prioritized report")
    s.add_argument("job_id", nargs="?", help="Job ID (defaults to latest)")
    s.add_argument("--format", choices=["markdown", "json", "html"], default="markdown")
    s.set_defaults(func=cmd_report, async_cmd=False)

    # access-control
    s = sub.add_parser("access-control", help="Run broken-access-control detector")
    s.add_argument("job_id", nargs="?")
    s.set_defaults(func=cmd_access_control, async_cmd=True)

    # bola
    s = sub.add_parser("bola", help="Run BOLA/IDOR scan")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--role", help="Role to use (defaults to first configured role)")
    s.set_defaults(func=cmd_bola, async_cmd=True)

    # ssrf
    s = sub.add_parser("ssrf", help="Run SSRF/metadata scan")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--role", default="anonymous")
    s.set_defaults(func=cmd_ssrf, async_cmd=True)

    # cors
    s = sub.add_parser("cors", help="Run CORS misconfiguration scan")
    s.add_argument("job_id", nargs="?")
    s.set_defaults(func=cmd_cors, async_cmd=True)

    # csrf
    s = sub.add_parser("csrf", help="Run CSRF scan")
    s.add_argument("job_id", nargs="?")
    s.set_defaults(func=cmd_csrf, async_cmd=True)

    # jwt
    s = sub.add_parser("jwt", help="Audit JWT tokens (alg=none, weak HMAC)")
    s.add_argument("job_id", nargs="?")
    s.set_defaults(func=cmd_jwt, async_cmd=True)

    # oauth
    s = sub.add_parser("oauth", help="Audit OAuth/OIDC posture")
    s.add_argument("job_id", nargs="?")
    s.set_defaults(func=cmd_oauth, async_cmd=True)

    # tls
    s = sub.add_parser("tls", help="Audit TLS configuration")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--url", help="Audit this host directly (no prior scan needed)")
    s.set_defaults(func=cmd_tls, async_cmd=True)

    # webinject
    s = sub.add_parser("webinject", help="Run web injection scanners (SQLi/XSS/SSTI)")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--staging", action="store_true")
    s.set_defaults(func=cmd_webinject, async_cmd=True)

    # takeover
    s = sub.add_parser("takeover", help="Run subdomain takeover scan")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--url", help="Check this host directly (no prior scan needed)")
    s.set_defaults(func=cmd_takeover, async_cmd=True)

    # default-creds
    s = sub.add_parser("default-creds", help="Test default credentials on discovered panels")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--staging", action="store_true")
    s.set_defaults(func=cmd_default_creds, async_cmd=True)

    # massassign
    s = sub.add_parser("massassign", help="Run mass assignment / privilege escalation scan (ACTIVE)")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--role", help="Role to use (defaults to first configured role)")
    s.add_argument("--update-url", dest="update_url", help="Self-account write endpoint (auto-detected if omitted)")
    s.add_argument("--profile-url", dest="profile_url", help="Self-account read endpoint (auto-detected if omitted)")
    s.add_argument("--marker-field", dest="marker_field", default="isAdmin",
                   help="Privilege marker field to smuggle (default: isAdmin)")
    s.add_argument("--staging", action="store_true", help="Required: this WRITES to the caller's object")
    s.set_defaults(func=cmd_massassign, async_cmd=True)

    # graphql
    s = sub.add_parser("graphql", help="Run GraphQL introspection scan (+ BOLA if 2+ roles)")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--endpoint", help="GraphQL URL (auto-detected from surface if omitted)")
    s.add_argument("--role", default="anonymous", help="Role to probe as")
    s.add_argument("--staging", action="store_true", help="Also test query batching (active)")
    s.set_defaults(func=cmd_graphql, async_cmd=True)

    # param-discover
    s = sub.add_parser("param-discover", help="Discover hidden parameters")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--role")
    s.set_defaults(func=cmd_param_discover, async_cmd=True)

    # service-exposure
    s = sub.add_parser("service-exposure", help="Scan for exposed services (Redis, MongoDB, etc.)")
    s.add_argument("job_id", nargs="?")
    s.set_defaults(func=cmd_service_exposure, async_cmd=True)

    # ratelimit
    s = sub.add_parser("ratelimit",
                       help="Detect missing brute-force throttle on login/OTP/promo (ACTIVE)")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--url", help="Probe this endpoint directly (no prior scan needed)")
    s.add_argument("--attempts", type=int, help="Burst size per endpoint (default 15)")
    s.add_argument("--staging", action="store_true",
                   help="Required: sends a burst of requests to the target")
    s.set_defaults(func=cmd_ratelimit, async_cmd=True)

    # security-headers
    s = sub.add_parser("security-headers",
                       help="Audit HSTS/CSP/X-Frame-Options/... (read-only)")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--url", help="Audit this host directly (no prior scan needed)")
    s.set_defaults(func=cmd_security_headers, async_cmd=True)

    # admin-discovery
    s = sub.add_parser("admin-discovery",
                       help="Brute a custom-admin-path corpus (open panels / dev mirrors)")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--url", help="Probe this host directly (no prior scan needed)")
    s.set_defaults(func=cmd_admin_discovery, async_cmd=True)

    # webhook-audit
    s = sub.add_parser("webhook-audit",
                       help="Payment/notification webhooks missing HMAC validation (ACTIVE)")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--staging", action="store_true",
                   help="Required: sends structured webhook payloads")
    s.set_defaults(func=cmd_webhook_audit, async_cmd=True)

    # user-enum
    s = sub.add_parser("user-enum",
                       help="Detect username enumeration on login endpoints (differential)")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--url", help="Probe this login endpoint directly (no prior scan needed)")
    s.set_defaults(func=cmd_user_enum, async_cmd=True)

    # verify
    s = sub.add_parser("verify", help="Re-verify findings (false-positive filter)")
    s.add_argument("job_id", nargs="?")
    s.set_defaults(func=cmd_verify, async_cmd=True)

    # correlate
    s = sub.add_parser("correlate", help="Correlate findings into attack chains")
    s.add_argument("job_id", nargs="?")
    s.set_defaults(func=cmd_correlate, async_cmd=False)

    # ingest-schema
    s = sub.add_parser("ingest-schema", help="Ingest OpenAPI/GraphQL schema into job surface")
    s.add_argument("job_id", nargs="?")
    s.add_argument("--url", help="URL to fetch schema from (must be on job target host)")
    s.add_argument("--file", help="Path to schema file")
    s.add_argument("--text", help="Schema text (paste inline)")
    s.set_defaults(func=cmd_ingest_schema, async_cmd=True)

    # endpoint-map
    s = sub.add_parser("endpoint-map", help="Show discovered endpoint map")
    s.add_argument("job_id", nargs="?")
    s.set_defaults(func=cmd_endpoint_map, async_cmd=False)

    # js-recon
    s = sub.add_parser("js-recon", help="Show JS bundle recon results")
    s.add_argument("job_id", nargs="?")
    s.set_defaults(func=cmd_js_recon, async_cmd=False)

    # codescan
    s = sub.add_parser("codescan", help="Static code scan for secrets / vulnerabilities")
    s.add_argument("path", help="Directory or file to scan")
    s.add_argument("--verified-only", dest="verified_only", action="store_true")
    s.set_defaults(func=cmd_codescan, async_cmd=True)

    # projects
    s = sub.add_parser("projects", help="List configured projects")
    s.set_defaults(func=cmd_projects, async_cmd=False)

    # scanners
    s = sub.add_parser("scanners", help="List available scanners")
    s.set_defaults(func=cmd_scanners, async_cmd=False)

    # sessions
    s = sub.add_parser("sessions", help="List imported sessions")
    s.set_defaults(func=cmd_sessions, async_cmd=False)

    return p
