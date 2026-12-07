"""Async client for the OWASP ZAP REST API (daemon mode).

ZAP exposes a REST API when running as a daemon::

    zap.sh -daemon -port 8090 -config api.key=SECRET

This client wraps that API for interactive proxy use: session capture from
proxy history, spider, active scan, alert retrieval, and request replay.
Used by the ``zap_*`` MCP tools in ``server/tools/zap_proxy.py``.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
from pathlib import Path
from urllib.parse import urlparse

import httpx

from ..models import Finding
from .zap import alert_to_finding

logger = logging.getLogger(__name__)

_ZAP_KNOWN_PATHS = (
    "/Applications/ZAP.app/Contents/Java/zap.sh",
    "/usr/share/zaproxy/zap.sh",
    "/opt/zaproxy/zap.sh",
    "/snap/zaproxy/current/zap.sh",
)

_RISK_MAP = {"info": 0, "low": 1, "medium": 2, "high": 3}


class ZapDaemonError(RuntimeError):
    """Base error for ZAP daemon operations."""


class ZapNotInstalledError(ZapDaemonError):
    """ZAP binary not found on PATH or known install locations."""


class ZapConnectionError(ZapDaemonError):
    """Daemon unreachable after startup attempt."""


class ZapApiKeyError(ZapDaemonError):
    """API key rejected by the daemon (401/403)."""


class ZapDaemonClient:
    """Async client for the ZAP REST API.

    Lazy: constructor does no I/O. Call :meth:`ensure_running` (or any
    public method, which calls it internally) to connect.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8090,
        api_key: str = "",
        auto_start: bool = False,
    ) -> None:
        self._host = host
        self._port = port
        self._api_key = api_key
        self._auto_start = auto_start
        self._base = f"http://{host}:{port}"
        self._client: httpx.AsyncClient | None = None
        self._process: asyncio.subprocess.Process | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(base_url=self._base, timeout=30.0)
        return self._client

    async def _api(self, path: str, **params) -> dict:
        """Call a ZAP REST endpoint. Adds apikey param automatically."""
        if self._api_key:
            params["apikey"] = self._api_key
        client = await self._get_client()
        try:
            resp = await client.get(path, params=params)
        except httpx.ConnectError as exc:
            raise ZapConnectionError(f"Cannot reach ZAP daemon at {self._base}: {exc}") from exc
        if resp.status_code in (401, 403):
            raise ZapApiKeyError(
                f"ZAP API key rejected (HTTP {resp.status_code}). "
                "Check VULNSCAN_ZAP_API_KEY or pass api_key to zap_start_daemon."
            )
        resp.raise_for_status()
        return resp.json()

    async def _action(self, path: str, **params) -> dict:
        """POST-style action (ZAP uses GET for actions too, with apikey in query)."""
        return await self._api(path, **params)

    # -- lifecycle -----------------------------------------------------------

    async def ensure_running(self) -> dict:
        """Health-check the daemon; auto-start if configured and unreachable."""
        try:
            data = await self._api("/JSON/core/view/version/")
            return {"ok": True, "version": data.get("version", "unknown"), "port": self._port}
        except (ZapConnectionError, httpx.ConnectError):
            if not self._auto_start:
                raise ZapConnectionError(
                    f"ZAP daemon not running on port {self._port}. Start it manually:\n"
                    f"  zap.sh -daemon -port {self._port} -config api.key=YOUR_KEY\n"
                    "Or set zap_auto_start=True in config."
                )
            await self._start_daemon()
            data = await self._api("/JSON/core/view/version/")
            return {"ok": True, "version": data.get("version", "unknown"), "port": self._port, "auto_started": True}

    async def _start_daemon(self) -> None:
        zap_bin = self._find_zap_binary()
        if not zap_bin:
            raise ZapNotInstalledError(
                "ZAP not found. Install: brew install --cask zap (macOS), "
                "apt install zaproxy (Debian), or docker pull ghcr.io/zaproxy/zaproxy:stable"
            )
        cmd = [zap_bin, "-daemon", "-port", str(self._port)]
        if self._api_key:
            cmd += ["-config", f"api.key={self._api_key}"]
        cmd += ["-config", "api.addrs.addr.name=.*", "-config", "api.addrs.addr.regex=true"]
        logger.info("Starting ZAP daemon: %s", " ".join(cmd))
        self._process = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        for attempt in range(15):
            await asyncio.sleep(min(2 ** attempt * 0.5, 4))
            try:
                await self._api("/JSON/core/view/version/")
                logger.info("ZAP daemon healthy on port %d", self._port)
                return
            except (ZapConnectionError, httpx.ConnectError, httpx.HTTPError):
                logger.debug("suppressed exception", exc_info=True)
                continue
        raise ZapConnectionError(
            f"ZAP daemon did not become healthy after ~30s on port {self._port}"
        )

    @staticmethod
    def _find_zap_binary() -> str | None:
        found = shutil.which("zap.sh")
        if found:
            return found
        for p in _ZAP_KNOWN_PATHS:
            if Path(p).is_file():
                return p
        return None

    async def shutdown(self) -> None:
        """Gracefully shut down the ZAP daemon."""
        try:
            await self._action("/JSON/core/action/shutdown/")
        except (ZapConnectionError, httpx.HTTPError):
            logger.debug("suppressed exception", exc_info=True)
        if self._process:
            try:
                self._process.terminate()
                await asyncio.wait_for(self._process.wait(), timeout=10)
            except (ProcessLookupError, asyncio.TimeoutError):
                logger.debug("suppressed exception", exc_info=True)
            self._process = None
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    # -- spider --------------------------------------------------------------

    async def spider(
        self, target: str, *, ajax: bool = False, subtree_only: bool = True,
    ) -> str:
        """Launch spider on target. Returns scan ID."""
        await self.ensure_running()
        if ajax:
            data = await self._action(
                "/JSON/ajaxSpider/action/scan/",
                url=target, subtreeOnly=str(subtree_only).lower(),
            )
            return data.get("scan", data.get("scanId", "0"))
        data = await self._action(
            "/JSON/spider/action/scan/",
            url=target, subtreeOnly=str(subtree_only).lower(),
        )
        return data.get("scan", data.get("scanId", "0"))

    async def spider_status(self, scan_id: str, *, ajax: bool = False) -> dict:
        if ajax:
            data = await self._api("/JSON/ajaxSpider/view/status/")
            return {"status": data.get("status", "unknown")}
        data = await self._api("/JSON/spider/view/status/", scanId=scan_id)
        return {"progress": int(data.get("status", "0"))}

    async def spider_results(self, scan_id: str) -> list[str]:
        data = await self._api("/JSON/spider/view/results/", scanId=scan_id)
        return data.get("results", [])

    async def spider_full(
        self, target: str, *, ajax: bool = False, timeout_s: int = 300,
    ) -> list[str]:
        """Spider and wait for completion, return discovered URLs."""
        scan_id = await self.spider(target, ajax=ajax)
        deadline = asyncio.get_event_loop().time() + timeout_s
        while asyncio.get_event_loop().time() < deadline:
            status = await self.spider_status(scan_id, ajax=ajax)
            if ajax:
                if status.get("status", "").lower() in ("stopped", ""):
                    break
            else:
                if int(status.get("progress", 0)) >= 100:
                    break
            await asyncio.sleep(3)
        return await self.spider_results(scan_id)

    # -- active scan ---------------------------------------------------------

    async def active_scan(
        self, target: str, *, policy: str | None = None, recurse: bool = True,
    ) -> str:
        """Launch active scan. Returns scan ID."""
        await self.ensure_running()
        params: dict = {"url": target, "recurse": str(recurse).lower()}
        if policy:
            params["scanPolicyName"] = policy
        data = await self._action("/JSON/ascan/action/scan/", **params)
        return data.get("scan", data.get("scanId", "0"))

    async def active_scan_status(self, scan_id: str) -> dict:
        data = await self._api("/JSON/ascan/view/status/", scanId=scan_id)
        return {"progress": int(data.get("status", "0"))}

    async def active_scan_stop(self, scan_id: str) -> None:
        await self._action("/JSON/ascan/action/stop/", scanId=scan_id)

    async def active_scan_full(
        self, target: str, *, policy: str | None = None, timeout_s: int = 1800,
    ) -> list[Finding]:
        """Active scan and wait, return findings."""
        scan_id = await self.active_scan(target, policy=policy)
        deadline = asyncio.get_event_loop().time() + timeout_s
        while asyncio.get_event_loop().time() < deadline:
            status = await self.active_scan_status(scan_id)
            if int(status.get("progress", 0)) >= 100:
                break
            await asyncio.sleep(5)
        else:
            await self.active_scan_stop(scan_id)
        return await self.get_alerts_as_findings(base_url=target)

    # -- history (proxy traffic) ---------------------------------------------

    async def search_history(
        self,
        regex: str = "",
        base_url: str | None = None,
        start: int = 0,
        count: int = 100,
    ) -> list[dict]:
        """Search proxy history by URL regex or list all messages."""
        await self.ensure_running()
        if regex:
            data = await self._api(
                "/JSON/search/view/messagesByUrlRegex/",
                regex=regex, baseurl=base_url or "", start=str(start), count=str(count),
            )
            messages = data.get("messagesByUrlRegex", data.get("messages", []))
        else:
            params: dict = {"start": str(start), "count": str(count)}
            if base_url:
                params["baseurl"] = base_url
            data = await self._api("/JSON/core/view/messages/", **params)
            messages = data.get("messages", [])
        return [
            {
                "id": int(m.get("id", 0)),
                "method": m.get("requestHeader", "").split(" ")[0] if m.get("requestHeader") else "",
                "url": _extract_url(m),
                "status": _extract_status(m),
                "timestamp": m.get("timestamp", ""),
                "content_length": len(m.get("responseBody", "")),
            }
            for m in messages
            if isinstance(m, dict)
        ]

    async def get_message(self, msg_id: int) -> dict:
        """Full request + response for a proxy history entry."""
        await self.ensure_running()
        data = await self._api("/JSON/core/view/message/", id=str(msg_id))
        msg = data.get("message", data)
        return {
            "id": msg_id,
            "request_header": msg.get("requestHeader", ""),
            "request_body": msg.get("requestBody", ""),
            "response_header": msg.get("responseHeader", ""),
            "response_body": msg.get("responseBody", ""),
        }

    async def extract_auth(self, msg_id: int) -> dict:
        """Extract Cookie and Authorization headers from a proxy history entry."""
        msg = await self.get_message(msg_id)
        headers_raw = msg.get("request_header", "")
        cookie = ""
        authorization = ""
        for line in headers_raw.splitlines():
            lower = line.lower()
            if lower.startswith("cookie:"):
                cookie = line.split(":", 1)[1].strip()
            elif lower.startswith("authorization:"):
                authorization = line.split(":", 1)[1].strip()
        return {
            "cookie": cookie,
            "authorization": authorization,
            "url": _url_from_header(headers_raw),
        }

    # -- alerts --------------------------------------------------------------

    async def get_alerts(
        self,
        base_url: str | None = None,
        start: int = 0,
        count: int = 500,
        min_risk: str = "info",
    ) -> list[dict]:
        """Raw ZAP alerts as dicts."""
        await self.ensure_running()
        params: dict = {"start": str(start), "count": str(count)}
        if base_url:
            params["baseurl"] = base_url
        risk_id = _RISK_MAP.get(min_risk.lower(), 0)
        if risk_id:
            params["riskId"] = str(risk_id)
        data = await self._api("/JSON/alert/view/alerts/", **params)
        return data.get("alerts", [])

    async def get_alerts_as_findings(
        self, base_url: str | None = None, min_risk: str = "info",
    ) -> list[Finding]:
        """Alerts converted to leo :class:`Finding` objects."""
        alerts = await self.get_alerts(base_url=base_url, min_risk=min_risk)
        target = base_url or self._base
        host = urlparse(target).hostname or ""
        return [alert_to_finding(a, host, target, "zap-daemon") for a in alerts]

    # -- context/scope -------------------------------------------------------

    async def set_context_include(self, context: str, regex: str) -> None:
        await self._action(
            "/JSON/context/action/includeInContext/",
            contextName=context, regex=regex,
        )

    async def set_context_exclude(self, context: str, regex: str) -> None:
        await self._action(
            "/JSON/context/action/excludeFromContext/",
            contextName=context, regex=regex,
        )


# -- helpers -----------------------------------------------------------------

def _extract_url(msg: dict) -> str:
    header = msg.get("requestHeader", "")
    if not header:
        return ""
    lines = header.splitlines()
    if not lines:
        return ""
    parts = lines[0].split(" ")
    if len(parts) >= 2:
        return parts[1]
    return ""


def _extract_status(msg: dict) -> int:
    header = msg.get("responseHeader", "")
    if not header:
        return 0
    parts = header.splitlines()[0].split(" ", 2) if header else []
    if len(parts) >= 2:
        try:
            return int(parts[1])
        except ValueError:
            logger.debug("suppressed exception", exc_info=True)
    return 0


def _url_from_header(header: str) -> str:
    """Extract full URL from request header (first line + Host header)."""
    lines = header.splitlines()
    if not lines:
        return ""
    parts = lines[0].split(" ")
    path = parts[1] if len(parts) >= 2 else "/"
    host = ""
    for line in lines[1:]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    if host:
        scheme = "https" if ":443" in host else "http"
        return f"{scheme}://{host}{path}"
    return path
