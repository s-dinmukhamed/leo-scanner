"""ZAP proxy/daemon MCP tools — session capture, spider, active scan, replay."""

from __future__ import annotations

import logging

from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403
from ..scan_runner import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.zap_proxy")

__all__ = [
    "zap_start_daemon",
    "zap_search_history",
    "zap_import_session",
    "zap_spider",
    "zap_active_scan",
    "zap_get_alerts",
    "zap_replay",
]

_zap_client = None


def _get_zap_client(port: int = 0, api_key: str = ""):
    global _zap_client
    from ...scanners.zap_daemon import ZapDaemonClient

    effective_port = port or getattr(settings, "zap_port", 8090)
    effective_key = api_key or getattr(settings, "zap_api_key", "")
    auto_start = getattr(settings, "zap_auto_start", False)

    if _zap_client is None or _zap_client._port != effective_port:
        _zap_client = ZapDaemonClient(
            port=effective_port,
            api_key=effective_key,
            auto_start=auto_start,
        )
    return _zap_client


@mcp.tool()
async def zap_start_daemon(port: int = 0, api_key: str = "") -> dict:
    """Start ZAP daemon (or verify it is running) and return connection info.

    ZAP runs as a local proxy + scanner daemon. Once started, configure your
    browser to proxy through localhost:<port> to capture traffic, then use
    zap_search_history / zap_import_session to extract sessions for BOLA scanning.

    The daemon persists across tool calls. If already running, returns the
    existing connection without restarting.

    Args:
        port: daemon port (default from config, typically 8090).
        api_key: ZAP API key (default from VULNSCAN_ZAP_API_KEY env var).
    """
    try:
        client = _get_zap_client(port, api_key)
        info = await client.ensure_running()
        info["proxy_url"] = f"http://127.0.0.1:{client._port}"
        return info
    except Exception as exc:
        return _err(str(exc))


@mcp.tool()
async def zap_search_history(
    query: str = "",
    target: str | None = None,
    count: int = 50,
) -> dict:
    """Search ZAP proxy history — find captured requests by URL pattern.

    Returns requests ZAP captured while acting as a proxy. Use after browsing
    through ZAP to find auth sessions, API endpoints the crawler missed, or
    interesting traffic patterns.

    Args:
        query: regex to match against URLs (empty = all).
        target: filter to this target host only.
        count: max results (default 50).
    """
    try:
        client = _get_zap_client()
        messages = await client.search_history(regex=query, base_url=target, count=count)
        return {"count": len(messages), "messages": messages}
    except Exception as exc:
        return _err(str(exc))


@mcp.tool()
async def zap_import_session(
    role: str,
    request_id: int,
    privilege: int = 1,
    canary: str = "",
) -> dict:
    """Extract auth from a ZAP proxy history entry and import as a leo session.

    Browse through ZAP proxy, find an authenticated request via
    zap_search_history, then pass its ID here. Extracts Cookie and Authorization
    headers and imports them — the session is immediately usable for BOLA/IDOR
    scanning.

    Session-capture workflow: browse via ZAP proxy, find auth request, import here.

    Args:
        role: name for this principal (e.g. "user_a", "admin").
        request_id: ZAP message ID from zap_search_history results.
        privilege: role privilege level (default 1).
        canary: unique string for this account for IDOR confirmation.
    """
    try:
        client = _get_zap_client()
        auth = await client.extract_auth(request_id)
        cookie = auth.get("cookie", "")
        authorization = auth.get("authorization", "")
        if not cookie and not authorization:
            return _err(
                f"No Cookie or Authorization header found in ZAP message {request_id}. "
                "Pick a request that carries auth credentials."
            )
        _register_session(role, cookie=cookie, authorization=authorization,
                          privilege=privilege, canary=canary,
                          origin=auth.get("url", ""))
        return {
            "ok": True,
            "role": role,
            "source_url": auth.get("url", ""),
            "has_cookie": bool(cookie),
            "has_authorization": bool(authorization),
        }
    except Exception as exc:
        return _err(str(exc))


@mcp.tool()
async def zap_spider(
    target: str,
    ajax: bool = False,
    max_duration_min: int = 5,
) -> dict:
    """Launch ZAP spider on target, wait for completion, return discovered URLs.

    Standard spider follows links. Set ajax=True for JavaScript-heavy SPAs
    (uses ZAP's AJAX Spider with a headless browser — slower but more thorough).

    Args:
        target: URL to spider.
        ajax: use AJAX Spider for SPAs (default False).
        max_duration_min: max spider time in minutes (default 5).
    """
    scope_err = _url_in_scope(target)
    if scope_err:
        return _err(scope_err)
    try:
        client = _get_zap_client()
        urls = await client.spider_full(target, ajax=ajax, timeout_s=max_duration_min * 60)
        return {"ok": True, "urls_found": len(urls), "urls": urls[:500]}
    except Exception as exc:
        return _err(str(exc))


@mcp.tool()
async def zap_active_scan(
    target: str,
    policy: str | None = None,
    max_duration_min: int = 30,
) -> dict:
    """Launch ZAP active scan via daemon API, wait, return findings.

    Sends attack payloads (SQLi, XSS, CSRF, path traversal, etc.) to the target.
    Runs through ZAP's daemon API with progress monitoring. Findings returned
    in leo format.

    Args:
        target: URL to scan (active payloads will be sent).
        policy: ZAP scan policy name (None = default policy).
        max_duration_min: max scan duration in minutes (default 30).
    """
    scope_err = _url_in_scope(target)
    if scope_err:
        return _err(scope_err)
    try:
        client = _get_zap_client()
        findings = await client.active_scan_full(
            target, policy=policy, timeout_s=max_duration_min * 60,
        )
        return {
            "ok": True,
            "findings_count": len(findings),
            "findings": [_compact_finding(f) for f in findings],
        }
    except Exception as exc:
        return _err(str(exc))


@mcp.tool()
async def zap_get_alerts(
    target: str | None = None,
    min_risk: str = "low",
) -> dict:
    """Get ZAP alerts — everything the daemon has found so far.

    Returns alerts from all ZAP scanning activity (passive proxy analysis +
    active scans). Use after browsing through ZAP proxy or after zap_active_scan.

    Args:
        target: filter to alerts for this URL (None = all).
        min_risk: minimum risk level: "info", "low", "medium", "high".
    """
    try:
        client = _get_zap_client()
        findings = await client.get_alerts_as_findings(base_url=target, min_risk=min_risk)
        return {
            "count": len(findings),
            "findings": [_compact_finding(f) for f in findings],
        }
    except Exception as exc:
        return _err(str(exc))


@mcp.tool()
async def zap_replay(
    request_id: int,
    mutations: dict | None = None,
    as_role: str | None = None,
) -> dict:
    """Replay a ZAP-captured request with optional mutations.

    Fetch a request from ZAP proxy history, optionally mutate it (headers, body,
    method, query params), and replay through leo's replay engine. Returns
    baseline + mutated response diff when mutations are provided.

    Args:
        request_id: ZAP message ID from zap_search_history.
        mutations: what to change — {"headers": {...}, "method": "...", "body": "...",
                   "query": {...}, "replace": {"marker": "value"}}.
        as_role: replay as this leo role (inject its session headers).
    """
    try:
        from ...hacktools import HttpRequest, replay

        client = _get_zap_client()
        msg = await client.get_message(request_id)
        req_header = msg.get("request_header", "")
        req_body = msg.get("request_body", "")

        lines = req_header.strip().splitlines()
        if not lines:
            return _err(f"Empty request header in ZAP message {request_id}")

        parts = lines[0].split(" ", 2)
        method = parts[0] if parts else "GET"
        path = parts[1] if len(parts) >= 2 else "/"

        host = ""
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" not in line:
                continue
            name, val = line.split(":", 1)
            headers[name.strip()] = val.strip()
            if name.strip().lower() == "host":
                host = val.strip()

        scheme = "https" if ":443" in host else "http"
        url = f"{scheme}://{host}{path}"

        role_headers: dict[str, str] = {}
        if as_role:
            role_cfg = _resolve_role(as_role)
            if role_cfg and hasattr(role_cfg, "session_headers"):
                role_headers = dict(role_cfg.session_headers or {})
            if role_cfg and hasattr(role_cfg, "session_cookie") and role_cfg.session_cookie:
                role_headers["Cookie"] = role_cfg.session_cookie

        result = await replay(
            HttpRequest(url=url, method=method, headers={**headers, **role_headers},
                        body=req_body or None),
            mutation=mutations,
        )
        return result
    except Exception as exc:
        return _err(str(exc))
