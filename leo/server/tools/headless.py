"""Headless-browser SPA crawl — Playwright over CDP.

Fills the katana-headless gap: katana's ``-headless`` mode uses go-rod, which
does not run the app's own event handlers past the initial paint. On a
React/Vue/Angular SPA that means half the routes and most XHR/fetch calls stay
invisible — the "authed_recrawl ok=false" regression that has been chasing us
across LMS/chatbot targets.

This tool:

* boots headless Chromium via Playwright with stealth defaults;
* runs an optional ``auth_actions`` sequence (multi-step signup, OAuth flows,
  captcha-adjacent forms — the "get me into behind-login" primitive);
* crawls the SPA, executing JS, intercepting every XHR / ``fetch()`` call, and
  harvesting cookies / localStorage / ``Authorization`` headers;
* returns the discovered endpoints + captured tokens, ready to feed to
  :func:`~leo.server.helpers._register_session` and the deep-scan pass.

Playwright is an *optional* runtime dependency: if not installed the tool
returns a clean error envelope instead of crashing at import time.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import inspect
import json
import logging
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urljoin, urlparse

from ...browser_policy import BrowserRequestPolicy, origin_key
from ..state import *  # noqa: F401,F403
from ..helpers import *  # noqa: F401,F403

logger = logging.getLogger("leo.server.tools.headless")

__all__ = ["headless_crawl", "ingest_burp_history"]


# Anti-headless JS: unset ``navigator.webdriver``, populate ``navigator.plugins``,
# fake ``navigator.languages``. Enough to defeat the top-3 detection scripts
# (Distil, Datadome basic, Cloudflare's IUAM v1). Not a bulletproof bypass; use
# for authorized targets only.
_STEALTH_JS = """
Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
Object.defineProperty(navigator, 'plugins', {get: () => [1, 2, 3, 4, 5]});
Object.defineProperty(navigator, 'languages', {get: () => ['en-US', 'en']});
window.chrome = {runtime: {}};
"""

# Realistic desktop UA — Chromium 128-ish, matches what a real user would send.
_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
)

_TOKEN_HEADERS: tuple[str, ...] = (
    "authorization", "x-access-token", "x-auth-token",
    "x-api-key", "x-api-token", "access-token", "cookie",
)

# JS variables commonly used to expose an auth token to the SPA. Extracted from
# the page's ``window`` object after the SPA settles.
_TOKEN_JS_KEYS: tuple[str, ...] = (
    "__TOKEN__", "__AUTH__", "AUTH_TOKEN", "authToken",
    "accessToken", "access_token", "apiKey", "API_KEY",
)


def _scope_check(target: str, job_id: str | None = None) -> Optional[dict]:
    try:
        scope_guard.validate(target, settings.scope_token, actor="headless")
    except Exception as exc:
        if job_id:
            try:
                job_manager.record_stage(job_id, "playwright", {
                    "ok": False, "status": "blocked", "error": str(exc),
                    "coverage": {"blocked_actions": [{
                        "url": target, "method": "GET", "reason": "scope_rejected",
                        "principal": "anonymous",
                    }]},
                })
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
        return _err(f"Scope check failed: {exc}", reason="scope_rejected")
    return None


_BLOCK_UNREQUESTED_FORMS_JS = r"""(() => {
  if (window.__leoFormGuardInstalled) return;
  window.__leoFormGuardInstalled = true;
  window.__leoAllowedFormAction = false;
  window.__leoBlockedForms = [];
  document.addEventListener('submit', event => {
    const method = (event.target.method || 'GET').toUpperCase();
    // GET forms (search, filters) are read-only — let them through always.
    if (method === 'GET' || window.__leoAllowedFormAction === true) return;
    event.preventDefault();
    const form = event.target;
    window.__leoBlockedForms.push({
      action: form.action || location.href,
      method: method,
      fields: Array.from(form.querySelectorAll('input,select,textarea'))
        .map(input => input.name).filter(Boolean)
    });
  }, true);
})();"""


def _try_import_playwright():
    """Return the ``async_playwright`` context manager, or None if missing."""
    try:
        from playwright.async_api import async_playwright  # type: ignore
        return async_playwright
    except ImportError:
        logger.debug("suppressed exception", exc_info=True)
        return None


def _is_proxy_connection_error(exc: Exception) -> bool:
    """Distinguish proxy connection failures from a slow or broken target page."""
    message = str(exc).lower()
    return any(marker in message for marker in (
        "err_proxy_connection_failed", "err_tunnel_connection_failed",
        "err_no_supported_proxies", "ns_error_proxy_connection_refused",
        "ns_error_unknown_proxy_host", "proxy connect", "proxy refused",
    ))


@mcp.tool()
async def headless_crawl(
    target: str,
    proxy: Optional[str] = None,
    auth_actions: Optional[list[dict]] = None,
    max_pages: int = 100,
    extract_tokens: bool = True,
    screenshot: bool = False,
    timeout: int = 60,
    register_role: Optional[str] = None,
    job_id: Optional[str] = None,
    proxy_mode: str = "direct",
    trusted_ca_path: Optional[str] = None,
    burp_history: Optional[list[dict]] = None,
    session_role: Optional[str] = None,
    navigation_timeout: float = 30,
) -> dict:
    """Headless SPA crawl. Discovers XHR/fetch endpoints, extracts tokens, runs
    optional auth-action sequences.

    Args:
        target: Full URL to start crawling from.
        proxy: HTTP/SOCKS proxy for VPS routing (e.g. ``socks5://127.0.0.1:1080``).
        proxy_mode: ``direct`` (default) or ``burp``. Burp mode fails closed unless
            both ``proxy`` and ``trusted_ca_path`` are supplied.
        trusted_ca_path: PEM CA certificate to trust in an isolated Firefox profile
            when ``proxy_mode="burp"``. TLS verification remains enabled.
        auth_actions: Optional list of ``{action, selector, value}`` dicts that
            replay an explicit UI flow before the crawl starts. Navigation and
            tab actions do not require registering a new role. Interaction and
            its requested waits allow delayed form submissions; discovered
            write forms are not automatically submitted. Supported
            actions: ``navigate``, ``click``, ``type``, ``fill``, ``wait``,
            ``keypress``, ``eval``, ``extract_token``.
        max_pages: Cap on total pages fetched (default 100). Prevents runaway
            crawls on infinite-scroll surfaces.
        extract_tokens: When True (default), harvest cookies + localStorage +
            sessionStorage + Authorization headers + ``window.*`` token vars.
        screenshot: When True, capture a full-page PNG of the final state
            (returned as base64 in the result).
        timeout: Total scan timeout in seconds (default 60).
        register_role: Optional role name to register the extracted session
            under (via ``_register_session``) — makes the discovered auth
            immediately usable by downstream authz scans.
        job_id: Optional existing job to merge findings into.
        burp_history: Optional normalized, read-only history items obtained through
            the official Burp MCP ``get_proxy_http_history`` tool. These records are
            imported, never replayed. Each item may contain id, method, url, headers,
            body, evidence_ref and role_context.
        session_role: Optional existing browser-backed role whose cookies and web
            storage may be seeded for this exact origin. Does not log in or widen scope.
        navigation_timeout: Per-page navigation timeout in seconds (default 30).
            Zero disables the per-page timer; the total timeout still applies.
    """
    err = _scope_check(target, job_id)
    if err:
        return err
    if navigation_timeout < 0:
        return _err("navigation_timeout must be non-negative.", reason="invalid_navigation_timeout")

    proxy_mode = (proxy_mode or "direct").strip().lower()
    if proxy_mode not in {"direct", "burp"}:
        return _err("proxy_mode must be 'direct' or 'burp'.", reason="invalid_proxy_mode")
    if proxy_mode == "burp" and (not proxy or not trusted_ca_path):
        result = _err(
            "Burp mode requires explicit proxy and trusted_ca_path; no direct fallback was attempted.",
            reason="burp_configuration_required",
        )
        result["status"] = "blocked"
        if job_id:
            job_manager.record_stage(job_id, "playwright", {
                "ok": False, "status": "blocked", "error": result["error"],
            })
        return result

    async_playwright = _try_import_playwright()
    if async_playwright is None:
        return _err(
            "playwright not installed on this host. Install with: "
            "pip install playwright && playwright install chromium --with-deps "
            "(and install Firefox for Burp mode)"
        )

    if proxy_mode == "burp":
        ca_path = Path(trusted_ca_path or "").expanduser()
        certutil = shutil.which("certutil")
        try:
            ca_pem = ca_path.read_text(errors="ignore")
        except OSError:
            ca_pem = ""
        if (not ca_path.is_file() or not certutil
                or "-----BEGIN CERTIFICATE-----" not in ca_pem
                or "PRIVATE KEY" in ca_pem):
            message = "Burp mode needs a readable PEM CA certificate and certutil for an isolated browser trust store."
            if job_id:
                job_manager.record_stage(job_id, "playwright", {
                    "ok": False, "status": "blocked", "error": message,
                    "proxy_mode": "burp", "direct_fallback": False,
                })
            result = _err(message, reason="burp_ca_unavailable")
            result["status"] = "blocked"
            return result

    endpoints_discovered: set[str] = set()
    xhr_requests: list[dict] = []
    browser_events: list[dict] = []
    forms_found: list[dict] = []
    scripts_found: list[dict] = []
    opened_tabs: list[str] = []
    tab_candidates: set[str] = set()
    popup_pages: list[Any] = []
    console_errors: list[str] = []
    explicit_action_active = False
    active_role = register_role or session_role
    policy = BrowserRequestPolicy(
        scope_guard, settings.scope_token, target,
        principal=active_role or "anonymous", actor="headless",
    )
    browser_session = None
    if session_role:
        try:
            browser_session = role_manager.browser_session(
                session_role, target_origin=origin_key(target) or "",
            )
        except Exception:
            browser_session = None
        if browser_session is None:
            return _err(
                "No browser session is available for the target origin.",
                reason="browser_session_origin_mismatch", status="blocked",
            )
    tokens: dict[str, Any] = {
        "cookies": {}, "localStorage": {}, "sessionStorage": {},
        "browser_cookies": [], "headers": {}, "js_vars": {},
    }


    screenshot_b64: Optional[str] = None
    proxy_error: Optional[str] = None
    crawl_queue_state: list[str] = []
    visited_states: list[str] = []
    timed_out = False
    visited_count = 0
    uncertain_pages: list[str] = []
    current_page_task: str | None = None
    try:
        job_queue = job_manager.continuation_queue(job_id) if job_id else None
    except Exception as exc:
        return _err(f"Unknown canonical job_id for browser crawl: {exc}", reason="unknown_job")

    def _queue_page(url: str) -> None:
        identity = _crawl_identity(url)
        if not identity:
            return
        if job_queue is not None:
            from urllib.parse import urlsplit
            context = ({"role": active_role, "auth_state": "authenticated"}
                       if active_role else {"auth_state": "anonymous"})
            job_queue.enqueue(
                action="page", object_ref=url,
                input_version=hashlib.sha256(
                    (identity + "\0" + (active_role or "anonymous")).encode()
                ).hexdigest(),
                principal_ref=active_role, auth_context=context,
                collector="playwright", host_key=urlsplit(url).hostname or "",
                request_mode="fetch",
            )

    async def _run() -> None:
        nonlocal proxy_error, visited_count, current_page_task
        async with async_playwright() as pw:
            profile = tempfile.TemporaryDirectory(prefix="leo-burp-firefox-") if proxy_mode == "burp" else None
            browser = None
            context = None
            if proxy_mode == "burp":
                profile_path = Path(profile.name)  # type: ignore[union-attr]
                db = f"sql:{profile_path}"
                for command in (
                    [shutil.which("certutil") or "certutil", "-N", "-d", db, "--empty-password"],
                    [shutil.which("certutil") or "certutil", "-A", "-d", db,
                     "-n", "Leo Burp Proxy CA", "-t", "C,,", "-i", str(Path(trusted_ca_path or "").expanduser())],
                ):
                    proc = await asyncio.create_subprocess_exec(
                        *command, stdin=asyncio.subprocess.DEVNULL,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    _out, _errout = await proc.communicate()
                    if proc.returncode:
                        profile.cleanup()  # type: ignore[union-attr]
                        raise RuntimeError(
                            "cannot prepare isolated Burp CA trust store: "
                            + _errout.decode(errors="replace")[:500]
                        )
                # Firefox's profile-local NSS database trusts only this explicit
                # CA in addition to its normal roots. No OS/global trust is changed.
                try:
                    context = await pw.firefox.launch_persistent_context(
                        user_data_dir=str(profile_path), headless=True,
                        proxy={"server": proxy}, user_agent=_UA,
                        viewport={"width": 1920, "height": 1080},
                        ignore_https_errors=False, service_workers="block",
                    )
                except BaseException:
                    profile.cleanup()  # type: ignore[union-attr]
                    raise
            else:
                launch_kwargs: dict = {
                    "headless": True,
                    "args": ["--no-sandbox", "--disable-blink-features=AutomationControlled"],
                }
                if proxy:
                    launch_kwargs["proxy"] = {"server": proxy}
                browser = await pw.chromium.launch(**launch_kwargs)
                context = await browser.new_context(
                    user_agent=_UA,
                    viewport={"width": 1920, "height": 1080},
                    ignore_https_errors=False,
                    service_workers="block",
                )
            try:
                if browser_session is not None:
                    cookie_rows = [
                        {"name": cookie.get("name"), "value": cookie.get("value", ""),
                         "url": target, "path": cookie.get("path") or "/",
                         "secure": bool(cookie.get("secure")),
                         **({"httpOnly": True} if cookie.get("httpOnly") else {}),
                         **({"sameSite": cookie["sameSite"]} if cookie.get("sameSite") in
                            {"Strict", "Lax", "None"} else {})}
                        for cookie in browser_session.browser_cookies
                        if cookie.get("name")
                    ] or [
                        {"name": name, "value": value, "url": target,
                         "secure": urlparse(target).scheme == "https"}
                        for name, value in browser_session.cookies.items()
                    ]
                    if cookie_rows:
                        await context.add_cookies(cookie_rows)
                    authorization = (browser_session.headers.get("Authorization")
                                     or browser_session.headers.get("authorization"))
                    if authorization:
                        await context.set_extra_http_headers({"Authorization": authorization})
                    local_storage = json.dumps(browser_session.local_storage)
                    session_storage = json.dumps(browser_session.session_storage)
                    expected_origin = json.dumps(origin_key(target))
                    await context.add_init_script(f"""(() => {{
                        if (location.origin !== {expected_origin}) return;
                        const local = {local_storage};
                        const session = {session_storage};
                        for (const [k, v] of Object.entries(local)) localStorage.setItem(k, v);
                        for (const [k, v] of Object.entries(session)) sessionStorage.setItem(k, v);
                    }})();""")
                await context.add_init_script(_STEALTH_JS)
                await context.add_init_script(_BLOCK_UNREQUESTED_FORMS_JS)

                async def _route_request(route) -> None:
                    request = route.request
                    url = request.url
                    try:
                        headers = await request.all_headers()
                    except Exception:
                        headers = {}
                    decision = policy.authorize(
                        url=url, method=request.method,
                        resource_type=request.resource_type,
                        is_navigation=request.is_navigation_request(),
                        headers=headers, explicit_action=explicit_action_active,
                    )
                    try:
                        if decision.allowed:
                            await route.continue_(headers=decision.headers)
                        else:
                            await route.abort("blockedbyclient")
                    except Exception:
                        # A cancelled page can race a route callback during shutdown.
                        return

                await context.route("**/*", _route_request)
                page = await context.new_page()

                def _attach_page(new_page) -> None:
                    try:
                        new_page.on("popup", _attach_page)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                    try:
                        new_page.on("request", _on_request)
                        new_page.on("response", _on_response)
                        new_page.on("console", _on_console)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                    try:
                        new_page.on("close", lambda: None)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)

                def _on_new_page(new_page) -> None:
                    # Page creation is a browser event, not an authorization grant.
                    # Navigation requests still pass through the context route policy.
                    try:
                        popup_pages.append(new_page)
                        _attach_page(new_page)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)

                try:
                    context.on("page", _on_new_page)
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)

                # Intercept every XHR / fetch call.
                async def _on_request(req) -> None:
                    url = req.url
                    try:
                        request_headers = await req.all_headers()
                    except Exception:
                        request_headers = {}
                    body = req.post_data or ""
                    browser_events.append({
                        "method": req.method, "url": url, "body": body,
                        "headers": request_headers,
                        "resource_type": req.resource_type,
                        "principal_ref": register_role or session_role,
                        "ref": f"playwright:{job_id or 'ephemeral'}:{register_role or session_role or 'anonymous'}:request:{len(browser_events)}",
                    })
                    if req.resource_type in ("xhr", "fetch"):
                        endpoints_discovered.add(url)
                        xhr_requests.append({
                            "method": req.method, "url": url,
                            "resource_type": req.resource_type,
                            "headers": {k: v for k, v in request_headers.items()
                                        if k.lower() in _TOKEN_HEADERS},
                            "content_type": request_headers.get("content-type", ""),
                            "post_data": body[:2000],
                        })

                async def _on_response(resp) -> None:
                    # Grab Authorization / Set-Cookie from responses too — some SPAs
                    # receive their token as a response header the JS reads.
                    try:
                        request = resp.request
                        content_type = str(resp.headers.get("content-type", "")).lower()
                        is_script = (
                            getattr(request, "resource_type", "") == "script"
                            or "javascript" in content_type or "ecmascript" in content_type
                        )
                        is_sourcemap = urlparse(str(resp.url)).path.lower().endswith(".map")
                        if job_id and (is_script or is_sourcemap) and resp.status < 400:
                            raw = await resp.body()
                            if raw and len(raw) <= 2_000_000:
                                asset_url = str(resp.url)
                                ref = "playwright:" + job_id + ":" + hashlib.sha256(
                                    (asset_url + "\0" + (active_role or "anonymous")).encode()
                                ).hexdigest()
                                try:
                                    parent_url = request.frame.page.url or target
                                except Exception:
                                    parent_url = page.url or target
                                job_manager.save_recon_artifact(job_id, ref, raw)
                                job_manager.enqueue_js_artifact(
                                    job_id, url=asset_url,
                                    parent_ref=parent_url,
                                    artifact_ref=ref,
                                    content_hash="sha256:" + hashlib.sha256(raw).hexdigest(),
                                    source="playwright",
                                    artifact_kind="sourcemap" if is_sourcemap else "captured_js",
                                    auth_context=({"role": active_role,
                                                   "auth_state": "authenticated"}
                                                  if active_role else {"auth_state": "anonymous"}),
                                )
                        # Small schema/documentation responses observed by the
                        # browser join the same persisted continuation queue.
                        # Their bodies are analyzed offline; this never replays
                        # the captured request or grants scope to referenced URLs.
                        path = urlparse(str(resp.url)).path.lower()
                        schema_media = any(token in content_type for token in (
                            "vnd.oai.openapi", "application/schema+json",
                            "application/graphql", "text/yaml", "application/yaml",
                        ))
                        schema_path = path.endswith((".yaml", ".yml", ".graphql", ".gql")) or any(
                            token in path for token in ("openapi", "swagger", "schema", "graphql")
                        )
                        possible_graphql_capture = (
                            str(getattr(request, "method", "GET")).upper() == "POST"
                            and "json" in content_type
                        )
                        if (job_id and resp.status < 400 and resp.status != 304
                                and (schema_media or schema_path or possible_graphql_capture)):
                            raw_schema = await resp.body()
                            if raw_schema and len(raw_schema) <= 1_000_000:
                                text_body = raw_schema.decode("utf-8", "replace")
                                is_schema_payload = (schema_media or schema_path or
                                    ("__schema" in text_body and "graphql" in content_type.lower()) or
                                    (possible_graphql_capture and "__schema" in text_body))
                                if is_schema_payload:
                                    schema_url = str(resp.url)
                                    schema_ref = "playwright:schema:" + hashlib.sha256(
                                        (schema_url + "\0" + (active_role or "anonymous")
                                         + "\0" + hashlib.sha256(raw_schema).hexdigest()).encode()
                                    ).hexdigest()
                                    job_manager.save_recon_artifact(job_id, schema_ref, raw_schema)
                                    job_manager.enqueue_schema_artifact(
                                        job_id, url=schema_url, artifact_ref=schema_ref,
                                        content_hash="sha256:" + hashlib.sha256(raw_schema).hexdigest(),
                                        source="playwright", parent_ref=page.url or target,
                                        auth_context=({"role": active_role,
                                                       "auth_state": "authenticated"}
                                                      if active_role else {"auth_state": "anonymous"}),
                                    )
                        if origin_key(resp.url) != policy.target_origin:
                            return
                        auth = resp.headers.get("authorization", "")
                        set_cookie = resp.headers.get("set-cookie", "")
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                        return
                    if auth and "authorization" not in tokens["headers"]:
                        tokens["headers"]["authorization"] = auth
                    if set_cookie and "set-cookie" not in tokens["headers"]:
                        tokens["headers"]["set-cookie"] = set_cookie[:1000]

                def _on_console(msg) -> None:
                    if msg.type == "error":
                        console_errors.append(msg.text[:500])

                _attach_page(page)

                # Crawl rendered states to a bounded fixpoint. The visit key
                # retains query and hash-router state, unlike endpoint reporting.
                visited: set[str] = set()
                attempted: set[str] = set()
                queued: set[str] = set()
                queue: list[str] = []

                def add_candidates(candidates: list[Any]) -> None:
                    for row in candidates:
                        candidate = row.get("url") if isinstance(row, dict) else row
                        target_hint = row.get("target") if isinstance(row, dict) else ""
                        if not isinstance(candidate, str):
                            continue
                        identity = _crawl_identity(candidate)
                        if identity and identity not in visited and identity not in attempted and identity not in queued:
                            path = urlparse(candidate).path.lower()
                            if path.endswith((".js", ".mjs", ".cjs", ".css", ".png", ".jpg", ".jpeg", ".svg", ".woff", ".woff2", ".ico")):
                                continue
                            decision = policy.authorize(
                                url=candidate, method="GET", resource_type="document",
                                is_navigation=True, headers={},
                                explicit_action=explicit_action_active,
                            )
                            if not decision.allowed:
                                continue
                            queued.add(identity)
                            queue.append(candidate)
                            if str(target_hint).lower() == "_blank":
                                tab_candidates.add(identity)
                            _queue_page(candidate)
                crawl_queue_state[:] = list(queue)

                async def _settle_page(active_page=page) -> None:
                    # Let hydration and a short burst of client-side navigation
                    # settle. This is bounded and does not execute page controls.
                    try:
                        await active_page.wait_for_load_state("domcontentloaded", timeout=2_000)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                    try:
                        await active_page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
                    try:
                        await active_page.wait_for_load_state("networkidle", timeout=1_200)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)

                async def _collect_scripts(active_page=page) -> None:
                    try:
                        rows = await active_page.evaluate("""() => Array.from(document.querySelectorAll('script[src],script[type="module"]')).map(s => ({
                            src: s.getAttribute('src') || '', type: s.getAttribute('type') || '',
                            inline: !s.getAttribute('src'), text: !s.getAttribute('src') ? (s.textContent || '').slice(0, 20000) : ''
                        }))""")
                        if isinstance(rows, list):
                            for row in rows:
                                if isinstance(row, dict):
                                    src = str(row.get("src") or "")
                                    if src:
                                        row["url"] = urljoin(active_page.url or target, src)
                                    row["page_url"] = str(active_page.url or target)
                                    if row not in scripts_found:
                                        scripts_found.append(row)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)

                async def _collect_forms(active_page=page) -> None:
                    try:
                        forms = await active_page.evaluate("""() => {
                            return Array.from(document.querySelectorAll('form')).map(f => ({
                                action: f.getAttribute('action') || '',
                                method: (f.getAttribute('method') || 'GET').toUpperCase(),
                                fields: Array.from(f.querySelectorAll('input,select,textarea'))
                                    .map(i => i.getAttribute('name')).filter(Boolean),
                            }));
                        }""")
                        if isinstance(forms, list):
                            forms_found.extend(forms)
                        auto_blocked = await active_page.evaluate(
                            "() => window.__leoBlockedForms || []"
                        )
                        if isinstance(auto_blocked, list):
                            forms_found.extend(auto_blocked)
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)

                processed_popups: set[int] = set()

                async def _consume_popups() -> None:
                    for popup in list(popup_pages):
                        if id(popup) in processed_popups:
                            continue
                        processed_popups.add(id(popup))
                        popup_url = str(popup.url or "")
                        if not popup_url.startswith(("http://", "https://")):
                            continue
                        if popup_url not in opened_tabs:
                            opened_tabs.append(popup_url)
                        state_ref = _reporting_browser_state(popup_url)
                        if state_ref and state_ref not in visited_states:
                            visited_states.append(state_ref)
                        # The context route policy has already guarded popup egress.
                        await _settle_page(popup)
                        endpoints_discovered.add(popup_url)
                        await _collect_forms(popup)
                        await _collect_scripts(popup)
                        add_candidates(await _harvest_links(popup, popup_url))

                async def _after_transition() -> None:
                    nonlocal visited_count
                    await _settle_page()
                    current = str(page.url or target)
                    identity = _crawl_identity(current)
                    if identity:
                        visited.add(identity)
                        visited_count = len(visited)
                        state_ref = _reporting_browser_state(current)
                        if state_ref and state_ref not in visited_states:
                            visited_states.append(state_ref)
                        endpoints_discovered.add(current)
                    await _collect_forms()
                    await _collect_scripts()
                    add_candidates(await _harvest_links(page, current))
                    await _consume_popups()

                async def _action_error(action: str, url: str) -> None:
                    if url and url not in uncertain_pages:
                        uncertain_pages.append(url)

                # Start at the target before actions that omit an explicit navigation.
                if not any((a.get("action") or "").lower() == "navigate" for a in (auth_actions or [])):
                    try:
                        await page.goto(target, wait_until="domcontentloaded", timeout=int(navigation_timeout * 1000))
                    except Exception as exc:
                        logger.warning("headless_crawl: initial nav failed: %s", exc)
                        uncertain_pages.append(target)
                        if proxy_mode == "burp" and _is_proxy_connection_error(exc):
                            raise RuntimeError(f"proxied initial navigation failed: {exc}") from exc

                # Explicitly requested UI actions may change the rendered state.
                # Recollect after each action. Explicit interaction permission
                # lasts through its async work and requested waits, and ends
                # before autonomous link traversal starts.
                if auth_actions:
                    async def set_action_active(value: bool) -> None:
                        nonlocal explicit_action_active
                        explicit_action_active = value
                        try:
                            await page.evaluate(
                                "window.__leoAllowedFormAction = "
                                + ("true" if value else "false")
                            )
                        except Exception:
                            logger.debug("suppressed exception", exc_info=True)

                    await _run_auth_actions(
                        page, target, auth_actions, set_action_active,
                        on_transition=_after_transition,
                        strict_navigation=(proxy_mode == "burp"),
                        navigation_timeout_ms=int(navigation_timeout * 1000),
                        on_action_error=_action_error,
                    )

                await _settle_page()
                initial_url = str(page.url or target)
                visited.add(_crawl_identity(initial_url))
                visited_count = len(visited)
                state_ref = _reporting_browser_state(initial_url)
                if state_ref and state_ref not in visited_states:
                    visited_states.append(state_ref)
                endpoints_discovered.add(initial_url)
                await _collect_forms()
                await _collect_scripts()
                add_candidates(await _harvest_links(page, initial_url))
                await _consume_popups()
                if job_queue is not None:
                    for task in job_queue.job.continuation_tasks:
                        if (task.action == "page" and task.collector == "playwright"
                                and task.state.value == "pending"
                                and task.object_ref not in visited
                                and task.object_ref not in queue):
                            queue.append(task.object_ref)
                            queued.add(_crawl_identity(task.object_ref))
                    crawl_queue_state[:] = list(queue)

                while queue and len(visited) < max_pages:
                    url = queue.pop(0)
                    identity = _crawl_identity(url)
                    queued.discard(identity)
                    crawl_queue_state[:] = list(queue)
                    if identity in visited:
                        continue
                    attempted.add(identity)
                    continuation = None
                    if job_queue is not None:
                        continuation = next((task for task in job_queue.job.continuation_tasks
                                             if task.action == "page"
                                             and task.collector == "playwright"
                                             and task.object_ref == url
                                             and task.state.value == "pending"), None)
                        if continuation is not None:
                            job_queue.claim(continuation.task_id)
                    current_page_task = url
                    try:
                        # Each goto triggers context.route, where scope, method,
                        # redirect and principal policy are checked before egress.
                        active_page = page
                        if identity in tab_candidates:
                            active_page = await context.new_page()
                            active_page.on("console", _on_console)
                            opened_tabs.append(url)
                        await active_page.goto(url, wait_until="domcontentloaded", timeout=int(navigation_timeout * 1000))
                        await _settle_page(active_page)
                        visited.add(identity)
                        visited_count = len(visited)
                        state_ref = _reporting_browser_state(str(active_page.url or url))
                        if state_ref and state_ref not in visited_states:
                            visited_states.append(state_ref)
                        if continuation is not None:
                            job_queue.complete(continuation.task_id)
                        current_page_task = None
                    except Exception as exc:
                        # The page may already have emitted useful XHR and DOM
                        # evidence. Keep it, record the uncertain navigation and
                        # let independent queued pages proceed. Do not immediately
                        # replay an uncertain page at the front of the queue.
                        if continuation is not None:
                            job_queue.fail(continuation.task_id, str(exc), uncertain_outcome=True)
                        if url not in uncertain_pages:
                            uncertain_pages.append(url)
                        current_page_task = None
                        if proxy_mode == "burp":
                            if _is_proxy_connection_error(exc):
                                raise RuntimeError(f"proxied state navigation failed for {url}: {exc}") from exc
                            logger.warning("headless_crawl[burp]: page error %s — %s; continuing", url, exc)
                        await _collect_forms(active_page)
                        await _collect_scripts(active_page)
                        add_candidates(await _harvest_links(active_page, str(active_page.url or url)))
                        await _consume_popups()
                        continue
                    endpoints_discovered.add(url)
                    await _collect_forms(active_page)
                    await _collect_scripts(active_page)
                    add_candidates(await _harvest_links(active_page, str(active_page.url or url)))
                    await _consume_popups()

                # 5) Token extraction (cookies, storage, headers, JS vars).
                if extract_tokens and origin_key(page.url) == policy.target_origin:
                    await _extract_tokens(page, context, tokens, target_url=target)

                # 6) Screenshot (optional).
                nonlocal screenshot_b64
                if screenshot:
                    try:
                        import base64
                        png_bytes = await page.screenshot(full_page=True)
                        screenshot_b64 = base64.b64encode(png_bytes).decode()
                    except Exception:
                        logger.debug("suppressed exception", exc_info=True)
            finally:
                if context:
                    closed = context.close()
                    if inspect.isawaitable(closed):
                        await closed
                if browser:
                    closed = browser.close()
                    if inspect.isawaitable(closed):
                        await closed
                if profile:
                    profile.cleanup()

    try:
        await asyncio.wait_for(_run(), timeout=timeout)
    except asyncio.TimeoutError:
        # Return partial results — a hang mid-crawl still yields useful data.
        timed_out = True
        logger.warning("headless_crawl: hit %ss timeout; returning partial data", timeout)
        if job_queue is not None:
            running = [t for t in job_queue.job.continuation_tasks
                       if t.action == "page" and t.collector == "playwright"
                       and t.state.value == "running"]
            for task in running:
                job_queue.fail(task.task_id, "crawl_timeout", uncertain_outcome=True)
        if current_page_task:
            uncertain_pages.append(current_page_task)
    except Exception as exc:
        proxy_error = f"{type(exc).__name__}: {exc}"
        logger.warning("headless_crawl: browser/proxy setup failed: %s", proxy_error)
        if job_id:
            job_manager.record_stage(job_id, "playwright", {
                "ok": False, "status": "blocked" if proxy_mode == "burp" else "failed",
                "error": proxy_error, "proxy_mode": proxy_mode,
                "direct_fallback": False,
            })
        # Import traffic already captured even if the proxy fails later. The
        # final envelope still exposes the failure and never falls back direct.

    # Auto-register the harvested session as a scan principal when requested.
    session_registered = False
    if register_role and (tokens["cookies"] or tokens["headers"].get("authorization")
                          or tokens["localStorage"] or tokens["sessionStorage"]):
        try:
            cookie_str = "; ".join(f"{k}={v}" for k, v in tokens["cookies"].items())
            _register_session(
                role=register_role,
                cookie=cookie_str,
                authorization=tokens["headers"].get("authorization", ""),
                privilege=1,
                canary="",
                origin=target,
                browser_session_ref=f"playwright:{job_id or 'ephemeral'}:{register_role}:{origin_key(target)}",
                local_storage=tokens["localStorage"],
                session_storage=tokens["sessionStorage"],
                browser_cookies=tokens["browser_cookies"],
            )
            session_registered = True
        except Exception as exc:
            logger.warning("headless_crawl: failed to register role %r: %s", register_role, exc)

    # In-scope endpoint filter — a SPA fetches CDNs / third-party analytics too;
    # only routes on the target host are useful for the deep-scan pass.
    endpoints_in_scope = sorted(
        e for e in endpoints_discovered
        if origin_key(e) in policy.authorized_origins
    )

    # Attach the browser's traffic observations to the existing canonical job.
    # Tokens and request bodies are deliberately excluded; only parameter names,
    # known methods, role context and stable evidence references are imported.
    observation_import = None
    burp_correlations: list[dict] = []
    if job_id:
        try:
            from ...discovery.models import Endpoint, EndpointObservation, Param, ParamLocation
            from ...discovery.normalizer import normalize_path

            rows: list[Endpoint] = []
            role_context = {"role": active_role} if active_role else {}
            stored_job = job_manager.get(job_id)
            existing_fingerprints = (
                stored_job.stages.get("playwright", {}).get("browser_request_fingerprints", [])
                if stored_job and isinstance(stored_job.stages, dict) else []
            )
            for req in xhr_requests:
                url = req.get("url")
                parsed = urlparse(url or "")
                if origin_key(url or "") not in policy.authorized_origins:
                    continue
                method = str(req.get("method") or "UNKNOWN").upper()
                params = _observed_request_params(
                    parsed.query, req.get("post_data", ""),
                    {**(req.get("headers", {}) if isinstance(req.get("headers"), dict) else {}),
                     "content-type": req.get("content_type", "")},
                )
                rows.append(Endpoint(
                    path_template=normalize_path(parsed.path or "/"), method=method,
                    params=params, examples=[url], source="playwright", observed=True,
                    observations=[EndpointObservation(
                        source="playwright", route_type="observed", method=method,
                        original_url=url, resolved_url=url,
                        evidence_ref=f"playwright:{job_id}:xhr:{method}:{url}",
                        role_context=role_context,
                    )],
                ))
            # Navigated same-host pages are real browser GET observations.
            xhr_urls = {str(req.get("url") or "") for req in xhr_requests}
            for url in endpoints_in_scope:
                if url in xhr_urls:
                    continue
                parsed = urlparse(url)
                if origin_key(url) in policy.authorized_origins:
                    rows.append(Endpoint(
                        path_template=normalize_path(parsed.path or "/"), method="GET",
                        params=[Param(name=name, location=ParamLocation.QUERY,
                                      example_source="observed_name")
                                for name in sorted(parse_qs(parsed.query, keep_blank_values=True))],
                        examples=[url], source="playwright", observed=True,
                        observations=[EndpointObservation(
                            source="playwright", route_type="observed", method="GET",
                            original_url=url, resolved_url=url,
                            evidence_ref=f"playwright:{job_id}:navigation:{url}",
                            role_context=role_context,
                        )],
                    ))
            for form in forms_found:
                action = urljoin(target, str(form.get("action") or ""))
                parsed = urlparse(action)
                if origin_key(action) not in policy.authorized_origins:
                    continue
                method = str(form.get("method") or "GET").upper()
                rows.append(Endpoint(
                    path_template=normalize_path(parsed.path or "/"), method=method,
                    params=[Param(name=str(name), location=ParamLocation.BODY,
                                  example_source="none")
                            for name in sorted(set(form.get("fields") or []))],
                    examples=[action], source="playwright", observed=False,
                    observations=[EndpointObservation(
                        source="playwright", route_type="declared", method=method,
                        original_url=str(form.get("action") or action), resolved_url=action,
                        evidence_ref=f"playwright:{job_id}:form:{method}:{action}",
                        role_context=role_context,
                    )],
                ))
            for index, item in enumerate(burp_history or []):
                parsed_item = _normalize_burp_history_item(item, index)
                if parsed_item is None:
                    burp_correlations.append({"status": "unknown", "reason": "unparseable_history_item"})
                    continue
                method = parsed_item["method"]
                url = parsed_item["url"]
                match_state, browser_ref = _correlate_burp_event(parsed_item, browser_events, job_id)
                burp_correlations.append({
                    "evidence_ref": parsed_item["evidence_ref"],
                    "status": match_state, "browser_event_ref": browser_ref,
                })
                parsed_url = urlparse(url or parsed_item["original_url"])
                correlated_event = next((event for event in browser_events
                                         if event.get("ref") == browser_ref), None)
                role_context = ({"role": correlated_event["principal_ref"],
                                 "attribution": "unique_request_fingerprint"}
                                if match_state == "matched" and correlated_event
                                and correlated_event.get("principal_ref") else {})
                rows.append(Endpoint(
                    path_template=normalize_path(parsed_url.path or "/"), method=method,
                    params=_observed_request_params(
                        parsed_url.query, parsed_item["body"], parsed_item["headers"],
                    ),
                    examples=[url] if url else [], source="burp_mcp", observed=method != "UNKNOWN",
                    scheme=parsed_item["scheme"], host=parsed_item["host"],
                    effective_port=parsed_item["port"],
                    observations=[EndpointObservation(
                        source="burp_mcp", route_type="observed", method=method,
                        original_url=parsed_item["original_url"], resolved_url=url or None,
                        evidence_ref=parsed_item["evidence_ref"], role_context=role_context,
                    )],
                ))
            if rows:
                job_manager.import_observations(
                    job_id, rows, stage="playwright",
                    status={"ok": not bool(proxy_error), "status": "partial" if proxy_error or timed_out or crawl_queue_state or uncertain_pages else "done",
                            "error": proxy_error,
                            "observations": len(rows),
                            "burp_correlations": burp_correlations,
                            "browser_request_fingerprints": _browser_fingerprints(
                                browser_events, job_id, existing=existing_fingerprints),
                            "coverage": _browser_coverage(policy),
                            "states_examined": list(visited_states),
                            "pending_states": list(crawl_queue_state),
                            "uncertain_states": [_reporting_browser_state(url) for url in uncertain_pages]},
                )
                observation_import = {"ok": True, "observations": len(rows)}
            else:
                job_manager.record_stage(job_id, "playwright", {
                    "ok": not bool(proxy_error), "status": "blocked" if proxy_error and proxy_mode == "burp" else
                    "partial" if proxy_error or timed_out or crawl_queue_state or uncertain_pages else "done", "observations": 0,
                    "error": proxy_error,
                    "burp_correlations": burp_correlations,
                    "browser_request_fingerprints": _browser_fingerprints(
                        browser_events, job_id, existing=existing_fingerprints),
                    "coverage": _browser_coverage(policy),
                    "states_examined": list(visited_states),
                    "pending_states": list(crawl_queue_state),
                    "uncertain_states": [_reporting_browser_state(url) for url in uncertain_pages],
                })
                observation_import = {"ok": True, "observations": 0}
        except Exception as exc:
            logger.exception("headless_crawl: failed to import job observations")
            try:
                job_manager.record_stage(job_id, "playwright", {
                    "ok": False, "status": "failed", "error": str(exc),
                })
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
            observation_import = {"ok": False, "error": str(exc)}

    # --- Escalation hint: a registered role + discovered XHR/fetch surface = the exact
    # inputs run_bola_scan wants. Name it in the return so the caller does not stop
    # at "session registered" — the session is a new capability, not a destination.
    bola_hint: dict | None = None
    if session_registered and endpoints_in_scope:
        bola_hint = {
            "next_tool": "run_bola_scan",
            "role": register_role,
            "endpoints": endpoints_in_scope[:20],
            "how": (
                f"Session registered as role={register_role!r}; the SPA's XHR/fetch "
                f"surface ({len(endpoints_in_scope)} in-scope endpoints) is now "
                "authed-testable. Fire run_bola_scan(job_id, role=<role>) or "
                "enumerate_objects(<id-taking endpoint>, session_cookie=...) to walk "
                "read→write→delete→cross-tenant→admin from this session."
            ),
        }

    return {
        "ok": not bool(proxy_error),
        "error": proxy_error,
        "status": "blocked" if proxy_error and proxy_mode == "burp" and not browser_events else
                  "PARTIAL" if proxy_error or timed_out or crawl_queue_state or uncertain_pages else "COMPLETE",
        "reason": "burp_proxy_unavailable" if proxy_error and proxy_mode == "burp" else None,
        "proxy_mode": proxy_mode,
        "direct_fallback": False,
        "target": target,
        "endpoints_discovered": endpoints_in_scope,
        "endpoints_all_count": len(endpoints_discovered),
        "endpoints_in_scope_count": len(endpoints_in_scope),
        "xhr_requests": xhr_requests[:500],
        "xhr_count": len(xhr_requests),
        "forms_found": forms_found,
        "scripts_found": scripts_found,
        "opened_tabs": opened_tabs,
        "pending_pages": list(crawl_queue_state),
        "uncertain_pages": list(uncertain_pages),
        "crawl_coverage": {
            "visited_states": visited_count,
            "pending_states": len(crawl_queue_state),
            "uncertain_states": len(uncertain_pages),
            "stop_reason": "time_budget_exhausted" if timed_out else
                           "page_budget_exhausted" if crawl_queue_state else
                           "navigation_outcome_uncertain" if uncertain_pages else None,
        },
        "coverage": _browser_coverage(policy),
        "tokens": tokens if extract_tokens else {},
        "console_errors": console_errors[:20],
        "session_registered": session_registered,
        "session_verification": (role_manager.verification_of(active_role)
                                 if active_role and hasattr(role_manager, "verification_of")
                                 else {"status": "unknown", "identity": {}}),
        "crawl_status": "partial" if timed_out or crawl_queue_state or uncertain_pages else
                        "failed" if proxy_error else "completed",
        "observation_import": observation_import,
        "burp_correlations": burp_correlations,
        "bola_hint": bola_hint,
        "screenshot_b64": screenshot_b64,
    }


@mcp.tool()
def ingest_burp_history(job_id: str, history: list[dict]) -> dict:
    """Import read-only items returned by the official Burp MCP proxy history tool.

    This merges evidence into the existing canonical job and queues analysis-only
    continuations through its normal importer. It never sends or replays a captured
    request and never expands scope.
    """
    job = job_manager.get(job_id)
    if job is None:
        return _err(f"Unknown job_id '{job_id}'.", reason="not_found")
    from ...discovery.models import Endpoint, EndpointObservation, Param, ParamLocation
    from ...discovery.normalizer import normalize_path

    rows: list[Endpoint] = []
    unresolved_origin = 0
    rejected = 0
    persisted_fingerprints = (job.stages.get("playwright", {}).get(
        "browser_request_fingerprints", []) if isinstance(job.stages, dict) else [])
    correlations: list[dict] = []
    history_timestamps: list[str] = []
    history_sessions: set[str] = set()
    artifacts_saved = 0
    oversized_artifacts = 0
    for index, item in enumerate(history or []):
        normalized = _normalize_burp_history_item(item, index)
        if normalized is None:
            rejected += 1
            continue
        if normalized.get("timestamp"):
            history_timestamps.append(normalized["timestamp"])
        if normalized.get("history_session"):
            history_sessions.add(normalized["history_session"])
        response_body = normalized.get("response_body")
        if isinstance(response_body, str) and response_body:
            body_bytes = response_body.encode("utf-8", "replace")
            if len(body_bytes) <= 2_000_000:
                job_manager.save_recon_artifact(job_id, normalized["evidence_ref"], body_bytes)
                artifacts_saved += 1
            else:
                oversized_artifacts += 1
        parsed = urlparse(normalized["url"] or normalized["original_url"])
        path = parsed.path or "/"
        if not normalized["scheme"]:
            unresolved_origin += 1
        method = normalized["method"]
        correlation, browser_ref = _correlate_burp_event(
            normalized,
            [{"fingerprint": row.get("fingerprint"), "ref": row.get("ref")}
             for row in persisted_fingerprints if isinstance(row, dict)],
            job_id,
        )
        correlations.append({
            "evidence_ref": normalized["evidence_ref"],
            "status": correlation, "browser_event_ref": browser_ref,
        })
        matched_row = next((row for row in persisted_fingerprints
                            if isinstance(row, dict) and row.get("ref") == browser_ref), None)
        attributed_context = ({"role": matched_row.get("principal_ref"),
                               "attribution": "unique_request_fingerprint"}
                              if correlation == "matched" and matched_row
                              and matched_row.get("principal_ref") else {})
        rows.append(Endpoint(
            path_template=normalize_path(path), method=method,
            params=[Param(name=name, location=ParamLocation.QUERY,
                          example_source="observed_name")
                    for name in sorted(parse_qs(parsed.query, keep_blank_values=True))],
            examples=[normalized["url"]] if normalized["url"] else [],
            source="burp_mcp", observed=method != "UNKNOWN",
            scheme=normalized["scheme"], host=normalized["host"],
            effective_port=normalized["port"],
            observations=[EndpointObservation(
                source="burp_mcp", route_type="observed", method=method,
                original_url=normalized["original_url"],
                resolved_url=normalized["url"] or None,
                evidence_ref=normalized["evidence_ref"],
                role_context=attributed_context,
            )],
        ))
    job_manager.import_observations(
        job_id, rows, stage="burp_mcp", status={
            "ok": True, "status": "done", "observations": len(rows),
            "rejected": rejected, "unresolved_origin": unresolved_origin,
            "response_artifacts_saved": artifacts_saved,
            "response_artifacts_oversized": oversized_artifacts,
            "mode": "read_only_import", "request_replay": False,
            "correlations": correlations, "mcp_availability": "unknown",
            "capability_status": "unknown", "capabilities": [],
            "history_session": sorted(history_sessions) if history_sessions else "unknown",
            "history_interval": {"start": min(history_timestamps), "end": max(history_timestamps)} if history_timestamps else "unknown",
            "import_gaps": (["Some history rows were rejected"] if rejected else []) +
                           (["Some imported rows had unresolved origins"] if unresolved_origin else []),
        },
    )
    return {
        "ok": True, "job_id": job_id, "imported": len(rows),
        "rejected": rejected, "unresolved_origin": unresolved_origin,
        "mode": "read_only_import", "request_replay": False,
        "correlations": correlations,
    }


async def _run_auth_actions(page, target: str, actions: list[dict], set_action_active=None,
                            on_transition=None, strict_navigation: bool = False,
                            navigation_timeout_ms: int = 30_000, on_action_error=None) -> None:
    """Run explicit UI work, including its async effects, before autonomous crawl.

    A click/fill/type/keypress/eval grants form submission for the remaining
    explicit sequence on this document. Requested waits can therefore observe
    delayed submissions. Navigation and completion revoke that permission.
    """
    try:
        for step in actions:
            action = (step.get("action") or "").lower()
            selector = step.get("selector") or ""
            value = step.get("value") or ""
            try:
                if set_action_active:
                    if action == "navigate":
                        await set_action_active(False)
                    elif action in {"click", "fill", "type", "keypress", "eval"}:
                        await set_action_active(True)
                if action == "navigate":
                    url = value or target
                    await page.goto(url, wait_until="domcontentloaded", timeout=navigation_timeout_ms)
                elif action == "click" and selector:
                    await page.click(selector, timeout=10_000)
                elif action == "type" and selector:
                    await page.type(selector, value, delay=30)
                elif action == "fill" and selector:
                    await page.fill(selector, value)
                elif action == "wait":
                    delay_ms = int(value or "1000")
                    await page.wait_for_timeout(delay_ms)
                elif action == "keypress" and value:
                    await page.keyboard.press(value)
                elif action == "eval":
                    await page.evaluate(value)
                elif action == "extract_token":
                    # Extraction runs in the main flow; retain this ordering marker.
                    pass
                else:
                    logger.info("headless_crawl: unknown action %r — skipped", action)
            except Exception as exc:
                logger.warning("headless_crawl: auth_actions step %r failed: %s", action, exc)
                if on_action_error:
                    await on_action_error(action, (value or target) if action == "navigate" else str(page.url or target))
                if strict_navigation and _is_proxy_connection_error(exc):
                    raise RuntimeError(f"proxied auth navigation/action failed: {exc}") from exc
            if on_transition:
                try:
                    await on_transition()
                except Exception as exc:
                    logger.debug("headless_crawl: state collection after %r failed: %s", action, exc)
    finally:
        if set_action_active:
            await set_action_active(False)


async def _harvest_links(page, base: str) -> list[dict[str, str]]:
    """Extract same-origin ``<a href>`` + ``onclick`` navigable targets."""
    try:
        raw_links = await page.evaluate("""() => {
            const out = [];
            document.querySelectorAll('a[href]').forEach(a => {
                const h = a.getAttribute('href');
                if (h) out.push({href: h, target: a.getAttribute('target') || ''});
            });
            document.querySelectorAll('area[href]').forEach(a => {
                const h = a.getAttribute('href');
                if (h) out.push({href: h, target: a.getAttribute('target') || ''});
            });
            return out;
        }""")
    except Exception:
        raw_links = []
    if not isinstance(raw_links, list):
        return []
    resolved: list[dict[str, str]] = []
    for item in raw_links:
        h = item.get("href") if isinstance(item, dict) else item
        target = str(item.get("target") or "") if isinstance(item, dict) else ""
        if not isinstance(h, str) or not h.strip():
            continue
        if h.startswith(("javascript:", "mailto:", "tel:")):
            continue
        try:
            resolved.append({"url": urljoin(base, h), "target": target})
        except Exception:
            logger.debug("suppressed exception", exc_info=True)
            continue
    # Dedup preserving order.
    seen: set[str] = set()
    return [row for row in resolved if not (row["url"] in seen or seen.add(row["url"]))]


def _crawl_identity(url: str) -> str:
    """State identity retains query and hash-router state; report templates do not."""
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    try:
        parsed = urlsplit(str(url))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return ""
        scheme = parsed.scheme.lower()
        host = parsed.hostname.lower()
        port = parsed.port
        netloc = host if port is None or (scheme, port) in {
            ("http", 80), ("https", 443),
        } else f"{host}:{port}"
        # Canonicalize key ordering while preserving the order of repeated values
        # for the same key (some applications assign it meaning).
        query = urlencode(sorted(
            parse_qsl(parsed.query, keep_blank_values=True), key=lambda pair: pair[0]
        ), doseq=True)
        return urlunsplit((scheme, netloc, parsed.path or "/", query, parsed.fragment))
    except (TypeError, ValueError):
        logger.debug("suppressed exception", exc_info=True)
        return ""


def _observed_request_params(query: str, body: str, headers: dict):
    """Keep parameter names from requests already observed; never retain values."""
    from ...discovery.models import Param, ParamLocation

    names: set[tuple[str, str]] = {
        ("query", name) for name in parse_qs(query, keep_blank_values=True)
    }
    if isinstance(body, str) and body and len(body) <= 64_000:
        normalized_headers = {str(key).lower(): str(value) for key, value in (headers or {}).items()}
        content_type = normalized_headers.get("content-type", "").lower()
        if "application/json" in content_type or "+json" in content_type:
            try:
                payload = json.loads(body)
            except (TypeError, ValueError):
                payload = None
            def add_json_keys(value: object, prefix: str = "", depth: int = 0) -> None:
                if depth >= 4 or not isinstance(value, dict):
                    return
                for key, child in list(value.items())[:100]:
                    if not isinstance(key, str) or not key:
                        continue
                    name = f"{prefix}.{key}" if prefix else key
                    names.add(("body", name[:200]))
                    add_json_keys(child, name, depth + 1)
            add_json_keys(payload)
        elif "application/x-www-form-urlencoded" in content_type:
            names.update(("body", name) for name in parse_qs(body, keep_blank_values=True))
        elif "multipart/form-data" in content_type:
            names.update(("body", name[:200]) for name in re.findall(
                r'(?im)^Content-Disposition:[^\r\n]*?\bname="([^"]{1,200})"', body,
            ))
    return [Param(name=name, location=ParamLocation(location), example_source="observed_name")
            for location, name in sorted(names)]


def _reporting_browser_state(url: str) -> str:
    """Return a value-free browser state label suitable for persisted coverage."""
    try:
        from urllib.parse import parse_qsl, urlsplit
        parsed = urlsplit(str(url))
        host = parsed.hostname or ""
        if not host or parsed.scheme not in {"http", "https"}:
            return ""
        if ":" in host:
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port else ""
        sensitive = re.compile(r"(?i)(token|secret|password|passwd|auth|session|code|key)")
        query_keys = sorted({key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)
                             if not sensitive.search(key)})
        crawl_identity = _crawl_identity(url)
        state_id = hashlib.sha256(crawl_identity.encode("utf-8", "replace")).hexdigest()[:20]
        return json.dumps({"state_id": state_id, "origin": f"{parsed.scheme.lower()}://{host.lower()}{port}",
                           "path": parsed.path or "/", "query_keys": query_keys,
                           "has_hash_route": bool(parsed.fragment)}, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        logger.debug("suppressed exception", exc_info=True)
        return ""


def _normalize_burp_history_item(item: Any, index: int) -> dict | None:
    """Normalize the read-only shape returned by Burp MCP history adapters."""
    if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
        item = item["text"]
    if isinstance(item, str):
        try:
            item = json.loads(item)
        except (TypeError, ValueError):
            logger.debug("suppressed exception", exc_info=True)
            return None
    if not isinstance(item, dict):
        return None
    request_value = item.get("request")
    request = request_value if isinstance(request_value, dict) else {}
    raw_request = request_value if isinstance(request_value, str) else ""
    url = str(item.get("url") or item.get("request_url") or request.get("url") or "")
    method = str(item.get("method") or request.get("method") or "UNKNOWN").strip().upper()
    headers = item.get("headers") or request.get("headers") or {}
    body = item.get("body", request.get("body", ""))
    original_url = str(item.get("original_url") or request.get("original_url") or url)
    host = str(item.get("host") or "")
    scheme = str(item.get("scheme") or "").lower()
    port = item.get("port")
    if raw_request:
        prelude, separator, raw_body = raw_request.partition("\r\n\r\n")
        if not separator:
            prelude, separator, raw_body = raw_request.partition("\n\n")
        lines = prelude.replace("\r\n", "\n").split("\n")
        request_line = lines[0].split() if lines else []
        pseudo = {}
        parsed_headers = {}
        for line in lines if lines and lines[0].startswith(":") else lines[1:]:
            if line.startswith(":"):
                key, sep, value = line[1:].partition(":")
                if sep:
                    pseudo[key.strip().lower()] = value.strip()
            else:
                name, sep, value = line.partition(":")
                if sep:
                    parsed_headers[name.strip().lower()] = value.strip()
        if pseudo:
            method = method if method != "UNKNOWN" else pseudo.get("method", "UNKNOWN").upper()
            scheme = scheme or pseudo.get("scheme", "").lower()
            host = host or pseudo.get("authority", "").split(":", 1)[0]
            original_url = pseudo.get("path", original_url)
            if port is None and pseudo.get("authority", "").count(":") == 1:
                try:
                    port = int(pseudo["authority"].rsplit(":", 1)[1])
                except ValueError:
                    logger.debug("suppressed exception", exc_info=True)
            if not url and scheme in {"http", "https"} and pseudo.get("authority"):
                url = f"{scheme}://{pseudo['authority']}{pseudo.get('path', '/') }"
        elif len(request_line) >= 2:
            method = method if method != "UNKNOWN" else request_line[0].upper()
            request_target = request_line[1]
            if not url:
                if urlparse(request_target).scheme in {"http", "https"}:
                    url = request_target
                else:
                    original_url = request_target
        if not headers:
            headers = parsed_headers
        host_header = parsed_headers.get("host", "")
        if host_header:
            host = host or host_header.split(":", 1)[0]
        if port is None and host_header.count(":") == 1:
            try:
                port = int(host_header.rsplit(":", 1)[1])
            except ValueError:
                logger.debug("suppressed exception", exc_info=True)
        if not body:
            body = raw_body
    response_value = item.get("response")
    response_body = ""
    response_headers: dict[str, str] = {}
    if isinstance(response_value, dict):
        raw_response_body = response_value.get("body", response_value.get("response_body", ""))
        response_headers_value = response_value.get("headers", {})
        response_headers = ({str(key).lower(): str(value) for key, value in response_headers_value.items()}
                            if isinstance(response_headers_value, dict) else {})
        response_body = raw_response_body if isinstance(raw_response_body, str) else (
            json.dumps(raw_response_body, sort_keys=True, separators=(",", ":"))
            if raw_response_body is not None else "")
    elif isinstance(response_value, str):
        _status, separator, raw_response_body = response_value.partition("\r\n\r\n")
        if not separator:
            _status, separator, raw_response_body = response_value.partition("\n\n")
        response_body = raw_response_body if separator else response_value
        response_head = _status.replace("\r\n", "\n").split("\n")[1:]
        for line in response_head:
            name, sep, value = line.partition(":")
            if sep:
                response_headers[name.strip().lower()] = value.strip()
    explicit_response_body = item.get("response_body")
    if isinstance(explicit_response_body, str):
        response_body = explicit_response_body
    if len(response_body.encode("utf-8", "replace")) > 2_000_000:
        response_body = ""

    service = item.get("httpService") or item.get("service") or {}
    if isinstance(service, dict):
        host = host or str(service.get("host") or "")
        port = port if port is not None else service.get("port")
        if not scheme and "secure" in service:
            scheme = "https" if service.get("secure") else "http"
    if url:
        parsed_origin = urlparse(url)
        if parsed_origin.scheme not in {"http", "https"}:
            url = ""
        else:
            scheme = scheme or parsed_origin.scheme
            host = host or parsed_origin.hostname or ""
            port = port if port is not None else parsed_origin.port
    if not url and host and scheme in {"http", "https"}:
        target = original_url if original_url.startswith("/") else "/"
        url = f"{scheme}://{host}{':' + str(port) if port else ''}{target}"
    if not url and not (raw_request or host or original_url):
        return None
    if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "UNKNOWN"}:
        method = "UNKNOWN"
    if isinstance(headers, list):
        headers = {str(row.get("name", "")).lower(): str(row.get("value", ""))
                   for row in headers if isinstance(row, dict)}
    elif isinstance(headers, dict):
        headers = {str(key).lower(): str(value) for key, value in headers.items()}
    else:
        headers = {}
    if not isinstance(body, str):
        body = json.dumps(body, sort_keys=True, separators=(",", ":")) if body is not None else ""
    evidence = str(item.get("evidence_ref") or item.get("id") or item.get("history_id") or "")
    if not evidence:
        material = json.dumps({"method": method, "url": url or original_url,
                               "body": body, "host": host, "port": port,
                               "response": item.get("response"),
                               "notes": item.get("notes")}, sort_keys=True, default=str)
        evidence = "burp_mcp:" + hashlib.sha256(material.encode()).hexdigest()
    timestamp_value = item.get("timestamp", item.get("time", item.get("created_at")))
    timestamp = ""
    if isinstance(timestamp_value, str):
        try:
            parsed_time = datetime.fromisoformat(timestamp_value.replace("Z", "+00:00"))
            if parsed_time.tzinfo is None:
                parsed_time = parsed_time.replace(tzinfo=timezone.utc)
            timestamp = parsed_time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            timestamp = ""
    session_value = item.get("session_id", item.get("history_session"))
    history_session = ("session:" + hashlib.sha256(str(session_value).encode()).hexdigest()[:16]
                       if isinstance(session_value, str) and session_value else "")
    role = item.get("role_context") if isinstance(item.get("role_context"), dict) else {}
    safe_role = {str(k): v for k, v in role.items()
                 if k in {"role", "principal", "auth_state", "session_ref", "tenant_ref"}}
    return {
        "method": method, "url": url,
        "original_url": original_url or url,
        "scheme": scheme or None, "host": host or None,
        "port": int(port) if str(port or "").isdigit() else None,
        "headers": headers, "body": body, "evidence_ref": evidence,
        "role_context": safe_role, "timestamp": timestamp or None,
        "history_session": history_session or None,
        "response_body": response_body or None, "response_headers": response_headers,
    }


def _request_fingerprint(method: str, url: str, body: str, headers: dict) -> str | None:
    stable_names = ("content-type", "origin", "referer", "x-requested-with", "user-agent")
    stable = tuple((name, str(headers[name]).strip()) for name in stable_names if headers.get(name))
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    normalized_url = parsed._replace(fragment="").geturl()
    body_hash = hashlib.sha256(body.encode()).hexdigest() if body else ""
    # Body-bearing requests need one stable context header; bodyless requests
    # need at least two. URL plus time is never a match key.
    if (not stable and not body_hash) or (not body_hash and len(stable) < 2):
        return None
    material = json.dumps((method.upper(), normalized_url, body_hash, stable),
                          separators=(",", ":"))
    return hashlib.sha256(material.encode()).hexdigest()


def _browser_fingerprints(browser_events: list[dict], job_id: str,
                          existing: list[dict] | None = None) -> list[dict[str, str]]:
    rows = [row for row in (existing or []) if isinstance(row, dict)]
    seen = {row.get("ref") for row in rows}
    for index, event in enumerate(browser_events):
        fingerprint = _request_fingerprint(
            str(event.get("method") or "UNKNOWN"), str(event.get("url") or ""),
            str(event.get("body") or ""), event.get("headers") or {},
        )
        ref = event.get("ref") or f"playwright:{job_id}:request:{index}"
        if fingerprint and ref not in seen:
            rows.append({"ref": ref,
                         "fingerprint": fingerprint,
                         "principal_ref": event.get("principal_ref") or ""})
            seen.add(ref)
    return rows


def _correlate_burp_event(item: dict, browser_events: list[dict], job_id: str) -> tuple[str, str | None]:
    """Only link a unique request fingerprint; URL and time are insufficient."""
    if not item.get("url"):
        return "unknown", None
    burp_key = _request_fingerprint(
        item["method"], item["url"], item["body"], item["headers"],
    )
    if not burp_key:
        return "unknown", None
    matches = []
    for index, event in enumerate(browser_events):
        event_key = event.get("fingerprint") if isinstance(event, dict) else None
        if not event_key:
            event_key = _request_fingerprint(
                str(event.get("method") or "UNKNOWN"), str(event.get("url") or ""),
                str(event.get("body") or ""), event.get("headers") or {},
            )
        if event_key == burp_key:
            matches.append((index, event.get("ref")))
    if len(matches) != 1:
        return "unknown", None
    index, ref = matches[0]
    return "matched", ref or f"playwright:{job_id}:request:{index}"


async def _extract_tokens(page, context, tokens: dict, *, target_url: str) -> None:
    """Populate ``tokens`` with cookies, storage entries, and known JS vars."""
    try:
        cookies = await context.cookies([target_url])
        target_host = (urlparse(target_url).hostname or "").lower()
        for c in cookies or []:
            domain = str(c.get("domain") or "").lstrip(".").lower() if isinstance(c, dict) else ""
            if isinstance(c, dict) and c.get("name") and domain in {"", target_host}:
                tokens["cookies"][c["name"]] = c.get("value", "")
                tokens["browser_cookies"].append({
                    key: c[key] for key in ("name", "value", "path", "expires",
                                           "httpOnly", "secure", "sameSite")
                    if key in c
                })
    except Exception:
        logger.debug("suppressed exception", exc_info=True)

    try:
        local = await page.evaluate("""() => {
            const out = {};
            for (let i = 0; i < localStorage.length; i++) {
                const k = localStorage.key(i);
                out[k] = localStorage.getItem(k);
            }
            return out;
        }""")
        if isinstance(local, dict):
            tokens["localStorage"].update(local)
    except Exception:
        logger.debug("suppressed exception", exc_info=True)

    try:
        session = await page.evaluate("""() => {
            const out = {};
            for (let i = 0; i < sessionStorage.length; i++) {
                const k = sessionStorage.key(i);
                out[k] = sessionStorage.getItem(k);
            }
            return out;
        }""")
        if isinstance(session, dict):
            tokens["sessionStorage"].update(session)
    except Exception:
        logger.debug("suppressed exception", exc_info=True)

    for key in _TOKEN_JS_KEYS:
        try:
            val = await page.evaluate(f"() => window[{key!r}] || null")
            if val is not None and isinstance(val, (str, int, float, bool)):
                tokens["js_vars"][key] = val
        except Exception:
            logger.debug("suppressed exception", exc_info=True)
            continue


def _browser_coverage(policy: BrowserRequestPolicy) -> dict:
    return {
        "requests_checked": policy.checked,
        "authorized_origins": sorted(policy.authorized_origins),
        "blocked_actions": list(policy.blocked),
    }
