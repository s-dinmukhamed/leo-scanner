"""Reporting layer.

Turns raw + correlated findings into a prioritized, human-first report. Supports
``markdown`` (for humans) and ``json`` (for machines). The Markdown output leads
with an executive summary and the correlated attack chains — never a wall of raw
JSON.
"""

from __future__ import annotations

from datetime import datetime, timezone

from .models import CorrelationResult, ScanJob, Severity

_SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
    Severity.UNKNOWN,
]

_SEVERITY_EMOJI = {
    Severity.CRITICAL: "🟥",
    Severity.HIGH: "🟧",
    Severity.MEDIUM: "🟨",
    Severity.LOW: "🟦",
    Severity.INFO: "⬜",
    Severity.UNKNOWN: "⬜",
}


def build_report(
    job: ScanJob,
    correlation: CorrelationResult,
    fmt: str = "markdown",
    coverage: dict | None = None,
) -> str | dict:
    """Render a report for ``job`` using its ``correlation`` result.

    Args:
        job: the finished scan job.
        correlation: output of the correlation engine for the job.
        fmt: ``"markdown"`` or ``"json"``.
        coverage: optional deep-scan coverage verdict (``authenticated`` /
            ``identities`` / ``authz_classes_run`` / ``reason``). When present the
            report leads with whether authenticated authz testing actually ran — so
            "clean" is never confused with "we only scanned the perimeter".

    Returns:
        A Markdown string, or a JSON-serializable dict when ``fmt == "json"``.
    """
    fmt = fmt.lower().strip()
    if fmt == "json":
        return _json_report(job, correlation, coverage)
    if fmt == "markdown":
        return _markdown_report(job, correlation, coverage)
    raise ValueError(f"Unsupported report format '{fmt}'. Use 'markdown' or 'json'.")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _severity_counts(correlation: CorrelationResult) -> dict[str, int]:
    counts = {s.value: 0 for s in _SEVERITY_ORDER}
    for finding in correlation.deduped_findings:
        counts[finding.severity.value] += 1
    return counts


_STATUS_BADGE = {
    "confirmed": "✅ confirmed",
    "potential": "🟡 potential",
    "unverified": "▫️ unverified",
    "false_positive": "❌ false positive",
}


def _status_badge(status: str) -> str:
    return _STATUS_BADGE.get(status, status)


_IMPACT_MAP: list[tuple[tuple[str, ...], str]] = [
    (
        ("rce", "remote-code-execution", "command-injection"),
        "Full server compromise — attacker can execute arbitrary code, install malware, "
        "exfiltrate all data, and pivot to internal infrastructure.",
    ),
    (
        ("sqli", "sql-injection", "injection"),
        "Full database dump — all user credentials, PII, and business data can be "
        "extracted; attacker may escalate to OS-level access via SQL commands.",
    ),
    (
        ("idor", "bola", "broken-object-level-authorization", "broken-access-control"),
        "Horizontal privilege escalation — attacker iterates object IDs to read, modify, "
        "or delete any other user's records (profiles, orders, documents, messages).",
    ),
    (
        ("bfla", "broken-function-level-authorization"),
        "Vertical privilege escalation — attacker calls admin/internal API functions "
        "without authorization (e.g., grant roles, access billing, delete accounts).",
    ),
    (
        ("mass-assignment", "massassign"),
        "Privilege escalation via crafted JSON — attacker self-grants admin role or "
        "manipulates internal fields (balance, subscription tier, is_admin).",
    ),
    (
        ("xss", "cross-site-scripting"),
        "Session hijacking and credential theft — attacker injects scripts that steal "
        "auth tokens of every visitor; can be used to impersonate users or admins.",
    ),
    (
        ("ssrf", "server-side-request-forgery"),
        "Internal network recon and cloud metadata exposure — attacker reads AWS/GCP "
        "instance metadata (IAM keys), probes internal services, and may pivot to RCE.",
    ),
    (
        ("csrf", "cross-site-request-forgery"),
        "Forced actions on behalf of authenticated users — attacker tricks users into "
        "submitting requests (transfers, data changes, account deletion).",
    ),
    (
        ("open-redirect", "redirect"),
        "Phishing under trusted domain — attacker sends a link from the official domain "
        "that silently redirects to a malicious site to steal credentials.",
    ),
    (
        ("subdomain-takeover", "takeover"),
        "Attacker controls official subdomain — can serve phishing pages, steal session "
        "cookies scoped to the parent domain, or send email as the brand.",
    ),
    (
        ("cors",),
        "Cross-origin data theft — malicious website can silently read authenticated API "
        "responses (session tokens, PII, private data) on behalf of any logged-in user.",
    ),
    (
        ("jwt", "authentication-bypass"),
        "Authentication bypass — attacker forges tokens to impersonate any user including "
        "admins without knowing credentials; full account takeover for entire user base.",
    ),
    (
        ("oauth",),
        "Account takeover via OAuth — attacker hijacks the OAuth flow to receive the "
        "authorization code intended for the victim and gain full account access.",
    ),
    (
        ("credential", "secret", "api-key", "hardcoded"),
        "Exposed credentials — attacker uses leaked keys/tokens to authenticate as a "
        "service account or admin, potentially compromising the entire platform.",
    ),
    (
        ("information-disclosure", "exposure", "debug", "directory-listing"),
        "Sensitive data leak — internal paths, stack traces, config values, or "
        "credentials are exposed, giving attackers a map of the application internals.",
    ),
    (
        ("tls", "ssl", "certificate", "weak-cipher"),
        "Man-in-the-middle — attacker on a shared network can intercept and modify "
        "traffic between users and the server, including session tokens and passwords.",
    ),
    (
        ("dos", "denial-of-service", "rate-limit"),
        "Service disruption — attacker can take the application offline or degrade "
        "performance for all users with minimal resources.",
    ),
    (
        ("xxe", "xml-external-entity"),
        "Internal file read and SSRF — attacker reads server files (/etc/passwd, "
        "configs) and can probe internal services via crafted XML payloads.",
    ),
    (
        ("path-traversal", "lfi", "local-file-inclusion"),
        "Arbitrary file read — attacker accesses sensitive files outside the web root "
        "(source code, config with DB credentials, private keys).",
    ),
]

_SEVERITY_FALLBACK_IMPACT = {
    "critical": (
        "Critical-severity issue — successful exploitation gives an attacker significant "
        "control over the application or its data, likely leading to a severe breach."
    ),
    "high": (
        "High-severity issue — exploitation enables unauthorized access to sensitive "
        "functionality or data, with direct impact on user privacy or system integrity."
    ),
    "medium": (
        "Medium-severity issue — exploitation requires some precondition but can expose "
        "sensitive information or enable partial privilege escalation."
    ),
    "low": (
        "Low-severity issue — limited direct impact in isolation, but may assist "
        "an attacker in chaining a more significant attack."
    ),
}


def _impact_for_finding(finding) -> str:
    """Generate a business-impact statement from a finding's tags and name."""
    tags = {t.lower() for t in (finding.tags or [])}
    name_lower = (finding.name or "").lower()
    combined = tags | {name_lower}

    for keywords, impact in _IMPACT_MAP:
        if any(kw in text for kw in keywords for text in combined):
            return impact

    return _SEVERITY_FALLBACK_IMPACT.get(
        getattr(finding.severity, "value", "low").lower(),
        "Exploitation may expose sensitive data or allow unauthorized actions.",
    )


def _impact_for_chain(chain) -> str:
    """Generate a business-impact statement for an attack chain."""
    name_lower = chain.name.lower()
    narrative_lower = (chain.narrative or "").lower()
    combined_text = f"{name_lower} {narrative_lower}"

    for keywords, impact in _IMPACT_MAP:
        if any(kw in combined_text for kw in keywords):
            return impact

    return _SEVERITY_FALLBACK_IMPACT.get(
        getattr(chain.severity, "value", "high").lower(),
        "Chained exploitation significantly increases the attacker's capabilities.",
    )


def _status_counts(correlation: CorrelationResult) -> dict[str, int]:
    counts = {"confirmed": 0, "potential": 0, "unverified": 0}
    for f in correlation.deduped_findings:
        counts[f.status] = counts.get(f.status, 0) + 1
    return counts


# --- hygiene de-emphasis ---------------------------------------------------
# Low/info hardening hygiene (missing headers, TLS versions, version/banner
# disclosure, readme, cookie flags) is real but drowns the signal when it's 80%
# of the table. We collapse it into a single row in the *presentation* layer only
# — correlation, the gate and the JSON output keep every finding intact.
_HYGIENE_KW = (
    "security header", "hsts", "strict-transport", "content-security", "csp",
    "x-frame", "clickjacking", "x-content-type", "referrer-policy",
    "permissions-policy", "deprecated tls", "deprecated protocol", "tls 1.0",
    "tls 1.1", "ssl/tls", "weak cipher", "readme", "version disclos",
    "version is disclosed", "banner", "x-powered-by", "samesite", "cookie",
    "login reachable", "namespaces", "directory listing",
)


def _is_hygiene(cf) -> bool:
    """A low/info hardening item (never an authz/injection/exposure critical).

    Collapse is driven by *severity*, not just a keyword list: any unconfirmed
    INFO item is surface hygiene by definition (a keyword list will always miss
    some — e.g. it let "Subdomain discovered" through as signal). LOW items still
    collapse on the hardening keyword list. HIGH+, confirmed, and attack-class
    findings are always shown individually.
    """
    if cf.severity.rank >= Severity.HIGH.rank:
        return False
    if str(getattr(cf, "status", "")).lower() == "confirmed":
        return False
    tags = set(cf.tags)
    if {"broken-access-control", "access-control", "idor", "ssrf", "sqli",
        "rce", "xss", "injection"} & tags:
        return False
    if cf.severity == Severity.INFO:
        return True
    text = f"{cf.name} {' '.join(cf.tags)}".lower()
    return any(kw in text for kw in _HYGIENE_KW)


_VERDICT_BADGE: dict[str, str] = {
    "WAF_BANNED":       "🚫 WAF_BANNED — scanner IP was blocked mid-scan; authz coverage unreliable",
    "NO_SESSION":       "🔒 NO_SESSION — perimeter-only; BOLA/IDOR/BFLA behind login NOT tested",
    "PROBE_BLIND":      "🕳️ PROBE_BLIND — internal crawler reached 0 endpoints; surface may be empty",
    "SHALLOW_SURFACE":  "⚠️ SHALLOW_SURFACE — authenticated crawl added 0 endpoints (SPA routes missing?)",
    "FULL_COVERAGE":    "✅ FULL_COVERAGE — authenticated + surface recovered; all authz classes ran",
}


def _coverage_lines(coverage: dict | None) -> list[str]:
    """Render the authenticated-coverage banner (the 'did we test authz?' verdict)."""
    if not coverage:
        return []
    lines = ["## Authorization coverage", ""]
    verdict = coverage.get("verdict")
    if verdict and verdict in _VERDICT_BADGE:
        lines.append(f"**Scan verdict:** {_VERDICT_BADGE[verdict]}")
        lines.append("")
    for warning in coverage.get("warnings") or []:
        lines.append(f"> 🚨 **BLIND SCAN** — {warning}")
        lines.append(">")
    if coverage.get("authenticated"):
        ids = ", ".join(coverage.get("identities") or []) or "—"
        classes = ", ".join(coverage.get("authz_classes_run") or []) or "—"
        lines.append(f"✅ **Authenticated testing ran** as: {ids}.")
        lines.append(f"- Authorization classes exercised: {classes}")
        added = coverage.get("authed_endpoints_added") or 0
        if added:
            lines.append(
                f"- Post-login surface recovered by authenticated re-crawl: "
                f"{added} endpoint(s) an anonymous visitor never reaches"
            )
        prov = coverage.get("provisioned") or {}
        if prov.get("accounts"):
            lines.append(
                f"- Identities self-provisioned via public signup: "
                f"{', '.join(prov['accounts'])}"
            )
    else:
        lines.append(
            "> ⚠️ **PERIMETER-ONLY SCAN** — BOLA / IDOR / BFLA / mass-assignment "
            "were **NOT tested**."
        )
        lines.append(">")
        lines.append(f"> Reason: {coverage.get('reason', 'no authenticated session')}.")
        lines.append(
            "> The real critical bugs on a hardened target live behind login. "
            f"{coverage.get('how_to', 'Provide a session via import_session(role=..., cookie=...) and re-run.')}"
        )
    lines.append("")
    return lines


def _executive_summary(job: ScanJob, correlation: CorrelationResult) -> str:
    counts = _severity_counts(correlation)
    status = _status_counts(correlation)
    n = len(correlation.deduped_findings)
    crit_high = counts["critical"] + counts["high"]
    chains = len(correlation.attack_chains)

    if n == 0:
        return (
            f"Scanned **{job.target}** with {len(job.scanners)} scanner(s); "
            "no findings were reported."
        )

    chain_clause = (
        f" The correlation engine assembled **{chains}** attack chain(s) worth "
        "prioritizing."
        if chains
        else ""
    )
    # Lead with confirmed if verification has run; otherwise nudge to verify.
    if status["confirmed"] or status["potential"]:
        verify_clause = (
            f" **{status['confirmed']}** are confirmed and "
            f"**{status['potential']}** potential (after verification)."
        )
    else:
        verify_clause = " Run `verify_findings` to confirm these and cut noise."
    return (
        f"Scanned **{job.target}** and found **{n}** distinct issue(s) "
        f"(deduplicated from {correlation.total_raw_findings} raw findings), of "
        f"which **{crit_high}** are high or critical severity.{verify_clause}"
        f"{chain_clause}"
    )


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def _json_report(
    job: ScanJob, correlation: CorrelationResult, coverage: dict | None = None
) -> dict:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "job": {
            "job_id": job.job_id,
            "target": job.target,
            "scanners": job.scanners,
            "status": job.status.value,
        },
        "coverage": coverage,
        "summary": {
            "executive_summary": _executive_summary(job, correlation),
            "scan_verdict": (coverage or {}).get("verdict"),
            "authenticated": bool((coverage or {}).get("authenticated")),
            "severity_counts": _severity_counts(correlation),
            "status_counts": _status_counts(correlation),
            "total_raw_findings": correlation.total_raw_findings,
            "recon_artifacts": getattr(correlation, "recon_artifacts", 0),
            "deduped_findings": len(correlation.deduped_findings),
            "attack_chains": len(correlation.attack_chains),
        },
        "scanner_status": [
            {
                "scanner": r.scanner,
                "status": r.status.value,
                "findings": len(r.findings),
                "error": r.error,
                "duration_s": r.duration_s,
            }
            for r in job.results
        ],
        "attack_chains": [c.model_dump() for c in correlation.attack_chains],
        "findings": [f.model_dump() for f in correlation.deduped_findings],
    }


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def _markdown_report(
    job: ScanJob, correlation: CorrelationResult, coverage: dict | None = None
) -> str:
    lines: list[str] = []
    add = lines.append

    add(f"# Vulnerability Scan Report — {job.target}")
    add("")
    add(f"_Job `{job.job_id}` · generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}_")
    add("")

    # Executive summary
    add("## Executive summary")
    add("")
    add(_executive_summary(job, correlation))
    add("")
    counts = _severity_counts(correlation)
    badge = " · ".join(
        f"{_SEVERITY_EMOJI[s]} {s.value} {counts[s.value]}"
        for s in _SEVERITY_ORDER
        if counts[s.value]
    )
    if badge:
        add(badge)
        add("")
    recon_n = getattr(correlation, "recon_artifacts", 0)
    if recon_n:
        add(
            f"🔍 {recon_n} surface artifact(s) (subdomains, live hosts, open ports, "
            "crawled endpoints) were mapped and fed to the detectors — they are "
            "recorded in the endpoint map, not counted as findings."
        )
        add("")

    # Authorization coverage banner — did authenticated authz testing run at all?
    for line in _coverage_lines(coverage):
        add(line)

    # Scanner status
    add("## Scanner coverage")
    add("")
    add("| Scanner | Status | Findings | Time (s) | Note |")
    add("| --- | --- | --- | --- | --- |")
    for r in job.results:
        note = (r.error or "").replace("\n", " ")[:80]
        add(f"| {r.scanner} | {r.status.value} | {len(r.findings)} | {r.duration_s} | {note} |")
    add("")

    # Correlated attack chains (top of the report by design)
    add("## Correlated attack chains")
    add("")
    if not correlation.attack_chains:
        add("_No multi-step attack chains were correlated from the current findings._")
        add("")
    else:
        for i, chain in enumerate(correlation.attack_chains, 1):
            add(f"### {i}. {chain.name} — `{chain.host}`")
            add("")
            add(f"- **Severity:** {chain.severity.value}  ·  **Score:** {chain.score}/10")
            add(f"- **Path:** {' → '.join(chain.steps)}")
            add(f"- **What an attacker can do:** {chain.narrative}")
            add(f"- **Potential damage:** {_impact_for_chain(chain)}")
            add("")

    # Prioritized findings — hygiene collapsed into one row so signal isn't buried.
    add("## Prioritized findings")
    add("")
    if not correlation.deduped_findings:
        add("_No individual findings to report._")
        return "\n".join(lines)

    signal = [f for f in correlation.deduped_findings if not _is_hygiene(f)]
    hygiene = [f for f in correlation.deduped_findings if _is_hygiene(f)]

    add("| # | Priority | Status | Severity | Source(s) | Endpoint | Issue |")
    add("| --- | --- | --- | --- | --- | --- | --- |")
    for i, f in enumerate(signal, 1):
        endpoint = (f.endpoint or f.host or "—")[:60]
        sources = ", ".join(f.sources)
        add(
            f"| {i} | {f.priority_score} ({f.priority_label}) | "
            f"{_status_badge(f.status)} | "
            f"{_SEVERITY_EMOJI[f.severity]} {f.severity.value} | {sources} | "
            f"`{endpoint}` | {f.name} |"
        )
    if hygiene:
        add(
            f"| — | (hygiene) | ▫️ unverified | {_SEVERITY_EMOJI[Severity.LOW]} low | "
            f"hardening | (site-wide) | **Security hardening hygiene "
            f"({len(hygiene)} item(s))** — collapsed, see details |"
        )
    add("")

    if not signal:
        add(
            "_No high-signal findings — only low/info hardening hygiene was reported "
            "(collapsed above). On a hardened target this usually means the real "
            "bugs are behind login; see the authorization-coverage banner._"
        )
        add("")

    # Per-finding detail (signal first; hygiene summarized once at the end).
    add("### Details")
    add("")
    for i, f in enumerate(signal, 1):
        add(f"#### {i}. {f.name}")
        add("")
        add(f"- **Status:** {_status_badge(f.status)}")
        add(f"- **Severity / CVSS:** {f.severity.value} / {f.cvss}")
        add(
            f"- **Priority:** {f.priority_score} "
            f"(severity {f.severity_score} × exploitability {f.exploitability} "
            f"× asset {f.asset_value})"
        )
        add(f"- **Source(s):** {', '.join(f.sources)} ({f.occurrences} occurrence(s))")
        add(f"- **Endpoint:** {f.endpoint or '—'}")
        if f.description:
            add(f"- **Description:** {f.description}")
        add(f"- **Potential damage:** {_impact_for_finding(f)}")
        if f.tags:
            add(f"- **Tags:** {', '.join(f.tags)}")
        add("")

    if hygiene:
        add(f"#### Security hardening hygiene ({len(hygiene)} item(s))")
        add("")
        add(
            "Low/info hardening items, collapsed — fix as a batch; none is "
            "individually high-signal:"
        )
        for f in hygiene:
            ep = f.endpoint or f.host or "—"
            add(
                f"- {_SEVERITY_EMOJI[f.severity]} {f.severity.value} — {f.name} "
                f"(`{ep}`)"
            )
        add("")

    return "\n".join(lines)
