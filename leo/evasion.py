"""Request evasion layer — proxy rotation and User-Agent randomization.

Plugs into httpx.AsyncClient via event hooks or by wrapping the transport.
Designed to survive WAFs that IP-ban after N requests from the same source.
"""

from __future__ import annotations

import asyncio
import hashlib
import itertools
import logging
import random
import time
import threading
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("leo.evasion")

# Realistic browser User-Agents (Chrome/Firefox/Safari on Win/Mac/Linux).
_BROWSER_UAS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
)

# Client-IP header family. A WAF/app rate-limiter keyed on a *claimed* client IP (rather
# than the real socket peer — e.g. Azure Front Door's ``RemoteAddr``, or any app that trusts
# ``X-Forwarded-For`` verbatim) can be made to see each request as a fresh source. Purely a
# reachability aid: it does NOT defeat behavioural/JA3 detection, and loud use still self-bans.
_SPOOF_IP_HEADERS: tuple[str, ...] = (
    "X-Forwarded-For", "X-Real-IP", "X-Client-IP", "X-Originating-IP",
    "X-Remote-IP", "X-Remote-Addr", "True-Client-IP", "CF-Connecting-IP",
    "Fastly-Client-IP", "X-Cluster-Client-IP",
)

# Module-level state set once by CLI bootstrap, read by all modules.
_active_pool: ProxyPool | None = None
_active_randomize_ua: bool = False
_active_spoof_ip: bool = False


def _random_public_ip() -> str:
    """A random routable IPv4, avoiding private / reserved / documentation ranges."""
    while True:
        octets = [random.randint(1, 223)] + [random.randint(0, 255) for _ in range(3)]
        a, b = octets[0], octets[1]
        if a in (10, 127) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168):
            continue          # RFC1918
        if a == 169 and b == 254:
            continue          # link-local
        if a == 192 and b == 0:
            continue          # documentation / special-use
        return ".".join(str(o) for o in octets)


def spoof_ip_headers(ip: str | None = None) -> dict[str, str]:
    """The client-IP header family, all set to one (random, public) claimed IP."""
    ip = ip or _random_public_ip()
    return {h: ip for h in _SPOOF_IP_HEADERS}


def configure(
    pool: ProxyPool | None = None, randomize_ua: bool = False, spoof_ip: bool = False
) -> None:
    """Set the global evasion config (called once at CLI startup)."""
    global _active_pool, _active_randomize_ua, _active_spoof_ip
    _active_pool = pool
    _active_randomize_ua = randomize_ua
    _active_spoof_ip = spoof_ip
    if pool and pool.active:
        logger.info("Proxy rotation active: %d proxies (%d healthy)",
                    len(pool.proxies), pool.healthy_count)
    if randomize_ua:
        logger.info("User-Agent randomization active")
    if spoof_ip:
        logger.info("Client-IP header spoofing active (X-Forwarded-For family)")


DEFAULT_PROXY_FILE = Path("/etc/leo/proxies.txt")


def configure_from_settings(settings: Any) -> None:
    """Activate evasion from a Settings-like object (proxy / proxy_file / randomize_ua).

    Lets the MCP server turn on proxy rotation / UA randomization the same way the CLI
    does — without this the MCP scan path always hits from one (bannable) IP, which is
    exactly what blinded the a reference target scan through a WAF IP-ban.

    When ``settings.proxy_file`` is unset AND the operator's canonical pool file at
    ``/etc/leo/proxies.txt`` exists, that file is used automatically — so
    ``full_scan(target=...)`` picks up the IPRoyal pool without an explicit param.
    Missing default file logs a WARN and continues without proxies (never crashes).
    """
    pool: ProxyPool | None = None
    pf = getattr(settings, "proxy_file", None)
    explicit = bool(pf)
    if not explicit:
        try:
            if DEFAULT_PROXY_FILE.exists():
                pf = DEFAULT_PROXY_FILE
        except OSError as e:
            logger.warning("cannot stat %s (%s) — continuing without default proxy pool", DEFAULT_PROXY_FILE, e)
    if pf:
        pf_path = pf if isinstance(pf, Path) else Path(pf)
        try:
            pool = ProxyPool.from_file(pf_path)
        except FileNotFoundError:
            if explicit:
                logger.warning("proxy_file %s not found — continuing without proxies", pf_path)
            pool = None
        except Exception:
            logger.warning("proxy_file %s load failed — continuing without proxies", pf_path, exc_info=True)
            pool = None
    if pool is None and getattr(settings, "proxy", ""):
        pool = ProxyPool.from_string(settings.proxy)
    configure(
        pool=pool,
        randomize_ua=bool(getattr(settings, "randomize_ua", False)),
        spoof_ip=bool(getattr(settings, "spoof_client_ip", False)),
    )


def random_ua() -> str:
    return random.choice(_BROWSER_UAS)


def get_headers(**extra: Any) -> dict[str, str]:
    """Return a headers dict with a randomized UA / spoofed client-IP if evasion is active.

    Explicit ``extra`` always wins (``setdefault``), so a caller that pins ``Host`` or its
    own ``X-Forwarded-For`` is never overridden.
    """
    h: dict[str, str] = dict(extra)
    if _active_randomize_ua:
        h.setdefault("User-Agent", random_ua())
    if _active_spoof_ip:
        for name, val in spoof_ip_headers().items():
            h.setdefault(name, val)
    return h


# ---------------------------------------------------------------------------
# Provider tagging + TLD→country affinity
# ---------------------------------------------------------------------------

# Hostname substring → provider tag. Any host not matched falls back to hostname.
_PROVIDER_HOST_MAP: tuple[tuple[str, str], ...] = (
    ("iproyal.com", "iproyal"),
    ("webshare.io", "webshare"),
    ("smartproxy.com", "smartproxy"),
    ("brightdata.com", "brightdata"),
    ("oxylabs.io", "oxylabs"),
    ("decodo.com", "decodo"),
    ("packetstream.io", "packetstream"),
    ("nimbleway.com", "nimble"),
    ("soax.com", "soax"),
)


def _derive_provider_tag(url: str) -> str:
    """Extract a stable provider tag from a proxy URI hostname.

    Falls back to the hostname itself when unknown so single-provider users still
    get sane grouping. Empty string only for genuinely unparseable URIs.
    """
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        logger.debug("suppressed exception", exc_info=True)
        return ""
    if not host:
        return ""
    for needle, tag in _PROVIDER_HOST_MAP:
        if needle in host:
            return tag
    return host


# TLD → preferred country slug (matched against 'country-XX' in proxy URI).
# .ru / .by can't be sourced directly from IPRoyal (removed post-2022) — Kazakhstan
# is the operator-verified CIS-friendly exit for those. Editable at module scope.
TLD_COUNTRY_MAP: dict[str, str] = {
    "ru": "kz",
    "by": "kz",
    "kz": "kz",
    "ua": "ua",
    "us": "us",
    "ca": "us",
    "uk": "gb",
    "co": "gb",
    "de": "de",
    "nl": "nl",
    "fr": "fr",
    "io": "us",
    "com": "us",
    "org": "us",
    "net": "us",
    "app": "us",
    "ai": "us",
}


def country_for_target(target: str) -> str | None:
    """Infer the preferred proxy country slug from a target URL/host."""
    try:
        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = (parsed.hostname or target).lower()
    except Exception:
        logger.debug("suppressed exception", exc_info=True)
        return None
    tld = host.rsplit(".", 1)[-1]
    return TLD_COUNTRY_MAP.get(tld)


# ---------------------------------------------------------------------------
# ProxyHealth — per-proxy ban/failure tracking
# ---------------------------------------------------------------------------

@dataclass
class _ProxyHealth:
    """Track health state of a single proxy URL."""
    url: str
    provider_tag: str = ""
    consecutive_failures: int = 0
    total_failures: int = 0
    total_successes: int = 0
    banned_until: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    # Escalating cooldowns: 30s, 2m, 5m, 15m
    _COOLDOWNS: tuple[float, ...] = (30.0, 120.0, 300.0, 900.0)

    def record_success(self) -> None:
        with self._lock:
            self.consecutive_failures = 0
            self.total_successes += 1

    def record_failure(self, ban: bool = False) -> None:
        with self._lock:
            self.consecutive_failures += 1
            self.total_failures += 1
            if ban or self.consecutive_failures >= 3:
                idx = min(self.consecutive_failures // 3, len(self._COOLDOWNS) - 1)
                self.banned_until = time.monotonic() + self._COOLDOWNS[idx]
                logger.warning(
                    "proxy %s excluded for %.0fs (consecutive_failures=%d, ban_signal=%s)",
                    self.url, self._COOLDOWNS[idx], self.consecutive_failures, ban,
                )

    @property
    def is_healthy(self) -> bool:
        if self.banned_until <= 0:
            return True
        if time.monotonic() >= self.banned_until:
            self.banned_until = 0.0
            return True
        return False

    @property
    def success_rate(self) -> float:
        total = self.total_successes + self.total_failures
        if total == 0:
            return 1.0
        return self.total_successes / total


@dataclass
class ProxyPool:
    """Health-aware proxy rotator with auto-exclusion of banned/dead proxies.

    Replaces naive round-robin: proxies that return 429/403-challenge/timeout
    get excluded with escalating cooldowns (30s -> 2m -> 5m -> 15m). When
    cooldown expires, proxy is retried. If all proxies are excluded, falls
    through to best-available (shortest remaining cooldown).
    """

    proxies: list[str] = field(default_factory=list)
    sticky_keepalive_sec: float = 45.0
    _health: dict[str, _ProxyHealth] = field(default_factory=dict, init=False, repr=False)
    _cycle: itertools.cycle | None = field(default=None, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    # Provider-tag failover state (Patch C).
    #   _tag_bans[tag] -> deque[float] of recent ban timestamps (last 60s)
    #   _tag_disabled_until[tag] -> monotonic epoch when the tag comes back online
    _tag_bans: dict[str, deque] = field(default_factory=dict, init=False, repr=False)
    _tag_disabled_until: dict[str, float] = field(default_factory=dict, init=False, repr=False)
    _TAG_BURST_WINDOW: float = 60.0
    _TAG_BAN_FRACTION: float = 0.30
    _TAG_FAILOVER_COOLDOWN: float = 900.0
    _TAG_MIN_SAMPLE: int = 3

    # Sticky keep-alive state (Patch B).
    #   _sticky_touched[proxy] -> monotonic timestamp of last sticky_for() hit
    _sticky_touched: dict[str, float] = field(default_factory=dict, init=False, repr=False)
    _keepalive_task: Any = field(default=None, init=False, repr=False)
    _keepalive_probe_url: str = field(default="", init=False, repr=False)

    def __post_init__(self):
        if self.proxies:
            self._cycle = itertools.cycle(self.proxies)
            self._health = {
                url: _ProxyHealth(url=url, provider_tag=_derive_provider_tag(url))
                for url in self.proxies
            }

    @classmethod
    def from_file(cls, path: Path) -> "ProxyPool":
        lines = [
            ln.strip() for ln in path.read_text().splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        return cls(proxies=lines)

    @classmethod
    def from_string(cls, spec: str) -> "ProxyPool":
        parts = [p.strip() for p in spec.split(",") if p.strip()]
        return cls(proxies=parts)

    @property
    def active(self) -> bool:
        return bool(self.proxies)

    @property
    def healthy_count(self) -> int:
        return sum(1 for h in self._health.values() if h.is_healthy)

    def next(self, country: str | None = None) -> str:
        """Pick next healthy proxy (round-robin among healthy ones).

        If ``country`` is given (e.g. ``"kz"``), prefer proxies whose URI contains
        ``country-<slug>`` — matches the IPRoyal ``_country-XX`` password modifier
        without hard-coding a specific provider's slug format. Falls back to any
        healthy proxy if no per-country match is available.

        Also skips proxies whose provider tag is in a burst-ban failover cooldown
        (Patch C). If everything is excluded, returns the one closest to recovery.
        """
        if not self._cycle:
            raise RuntimeError("ProxyPool is empty")

        with self._lock:
            country_needle = f"country-{country.lower()}" if country else None
            # Two passes: first honour country filter, then fall back without it.
            for require_country in (True, False) if country_needle else (False,):
                for _ in range(len(self.proxies)):
                    url = next(self._cycle)
                    health = self._health.get(url)
                    if health is None:
                        continue
                    if not health.is_healthy:
                        continue
                    if not self._tag_ok(health.provider_tag):
                        continue
                    if require_country and country_needle and country_needle not in url:
                        continue
                    return url

            # All banned — pick the one closest to recovery (ignore tag cooldown too)
            now = time.monotonic()
            best = min(
                self._health.values(),
                key=lambda h: h.banned_until - now,
            )
            logger.warning(
                "all %d proxies excluded, forcing %s (recovers in %.0fs)",
                len(self.proxies), best.url, max(0, best.banned_until - now),
            )
            return best.url

    def sticky_for(self, key: str) -> str | None:
        """Deterministic per-key proxy pick (Patch A).

        Same ``key`` always resolves to the same healthy proxy, so a
        BOLA-farmer's victim/attacker identity binds its whole session-cookie
        lifetime to one exit IP. Returns ``None`` only when the pool is empty
        (an all-unhealthy pool still returns the deterministic best-recovery
        pick, matching ``next()`` behaviour).
        """
        if not self.proxies:
            return None
        with self._lock:
            candidates = [
                url for url, h in self._health.items()
                if h.is_healthy and self._tag_ok(h.provider_tag)
            ]
            if not candidates:
                candidates = list(self._health.keys())
            # Stable hash — MD5 not for security, just for cross-process determinism
            # (Python's built-in hash() is randomized per interpreter start).
            digest = hashlib.md5(key.encode("utf-8", errors="replace")).digest()
            idx = int.from_bytes(digest[:4], "big") % len(candidates)
            candidates.sort()  # stable ordering across dict-key iteration
            picked = candidates[idx]
            self._sticky_touched[picked] = time.monotonic()
            return picked

    # -- Patch C: provider-tag burst-ban tracking + failover --------------

    def _record_tag_ban(self, tag: str) -> None:
        """Note a ban for ``tag``; if 30%+ of tagged proxies ban in 60s → cooldown."""
        if not tag:
            return
        now = time.monotonic()
        dq = self._tag_bans.setdefault(tag, deque())
        dq.append(now)
        # Evict outside 60s window.
        cutoff = now - self._TAG_BURST_WINDOW
        while dq and dq[0] < cutoff:
            dq.popleft()

        tagged = [h for h in self._health.values() if h.provider_tag == tag]
        if len(tagged) < self._TAG_MIN_SAMPLE:
            return
        # Count DISTINCT tagged proxies currently in cooldown OR that saw a ban in window.
        recently_banned = sum(1 for h in tagged if not h.is_healthy)
        if recently_banned / len(tagged) >= self._TAG_BAN_FRACTION:
            self._tag_disabled_until[tag] = now + self._TAG_FAILOVER_COOLDOWN
            logger.warning(
                "provider %s failover: %d/%d proxies banned in <%ds → cooldown %.0fs",
                tag, recently_banned, len(tagged),
                int(self._TAG_BURST_WINDOW), self._TAG_FAILOVER_COOLDOWN,
            )

    def _tag_ok(self, tag: str) -> bool:
        """False iff the whole provider tag is in a burst-failover cooldown."""
        if not tag:
            return True
        until = self._tag_disabled_until.get(tag, 0.0)
        if until <= 0:
            return True
        if time.monotonic() >= until:
            self._tag_disabled_until.pop(tag, None)
            self._tag_bans.pop(tag, None)
            return True
        return False

    # -- Patch B: sticky keep-alive --------------------------------------

    def start_keepalive(self, probe_url: str = "https://ipv4.icanhazip.com") -> None:
        """Start a background asyncio task that pings recently-used sticky proxies.

        IPRoyal / Decodo sticky sessions drop at ~60s idle. A slow authenticated
        chain (BOLA read → next-page → PATCH) can then land on a fresh exit IP
        mid-sequence and break the session-cookie binding. Only pings proxies
        touched inside the last 5 min to spare bandwidth.

        Safe no-op when there's no running event loop yet (e.g. import-time
        wiring); caller can invoke again once inside asyncio.run().
        """
        self._keepalive_probe_url = probe_url
        if self._keepalive_task is not None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            logger.debug("suppressed exception", exc_info=True)
            return
        self._keepalive_task = loop.create_task(
            self._keepalive_loop(), name="leo-sticky-keepalive"
        )

    async def stop_keepalive(self) -> None:
        if self._keepalive_task is None:
            return
        self._keepalive_task.cancel()
        try:
            await self._keepalive_task
        except (asyncio.CancelledError, Exception):
            logger.debug("suppressed exception", exc_info=True)
        self._keepalive_task = None

    async def _keepalive_loop(self) -> None:
        idle_cutoff = 300.0  # only touch sticky proxies used in the last 5 min
        while True:
            try:
                await asyncio.sleep(self.sticky_keepalive_sec)
                now = time.monotonic()
                due = [
                    url for url, ts in list(self._sticky_touched.items())
                    if now - ts <= idle_cutoff
                ]
                for url in due:
                    try:
                        async with httpx.AsyncClient(
                            proxy=url, timeout=10.0, verify=False,
                        ) as c:
                            await c.head(self._keepalive_probe_url)
                    except Exception:
                        pass  # keep-alive failures are informational, not a ban signal
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.debug("sticky keepalive tick failed", exc_info=True)

    def random(self) -> str:
        healthy = [url for url, h in self._health.items() if h.is_healthy]
        if healthy:
            return random.choice(healthy)
        return random.choice(self.proxies)

    def report_success(self, proxy_url: str) -> None:
        health = self._health.get(proxy_url)
        if health:
            health.record_success()

    def report_failure(self, proxy_url: str, *, ban: bool = False) -> None:
        health = self._health.get(proxy_url)
        if not health:
            return
        health.record_failure(ban=ban)
        if ban:
            self._record_tag_ban(health.provider_tag)

    def status(self) -> list[dict[str, Any]]:
        """Snapshot of all proxy health for diagnostics."""
        now = time.monotonic()
        return [
            {
                "url": h.url,
                "provider_tag": h.provider_tag,
                "tag_disabled_until": (
                    self._tag_disabled_until.get(h.provider_tag, 0.0) - now
                    if self._tag_disabled_until.get(h.provider_tag, 0.0) > now
                    else None
                ),
                "healthy": h.is_healthy,
                "success_rate": round(h.success_rate, 2),
                "consecutive_failures": h.consecutive_failures,
                "total": h.total_successes + h.total_failures,
                "banned_until": h.banned_until if h.banned_until > 0 else None,
            }
            for h in self._health.values()
        ]

    def add_proxy(self, url: str) -> None:
        """Hot-add a proxy without restarting."""
        with self._lock:
            if url not in self._health:
                self.proxies.append(url)
                self._health[url] = _ProxyHealth(
                    url=url, provider_tag=_derive_provider_tag(url),
                )
                self._cycle = itertools.cycle(self.proxies)
                logger.info("proxy added: %s (total: %d)", url, len(self.proxies))

    def remove_proxy(self, url: str) -> None:
        """Permanently remove a proxy."""
        with self._lock:
            if url in self._health:
                self.proxies = [p for p in self.proxies if p != url]
                del self._health[url]
                self._sticky_touched.pop(url, None)
                self._cycle = itertools.cycle(self.proxies) if self.proxies else None
                logger.info("proxy removed: %s (remaining: %d)", url, len(self.proxies))


# WAF/ban response signals — reused from resilience.py patterns
_BAN_STATUS_CODES = {429, 403, 406, 503}
_BAN_BODY_PATTERNS = (
    "qrator", "cf-ray", "cloudflare", "attention required", "checking your browser",
    "ddos-guard", "servicepipe", "ngenix", "incapsula", "imperva", "sucuri",
    "akamai", "request blocked", "access denied", "you have been blocked",
    "bot detection", "captcha", "challenge-platform",
)


def _is_ban_response(status_code: int, body: str = "") -> bool:
    if status_code == 429:
        return True
    if status_code in _BAN_STATUS_CODES:
        lower = (body or "").lower()
        return any(p in lower for p in _BAN_BODY_PATTERNS)
    return False


class EvasionTransport(httpx.AsyncHTTPTransport):
    """Custom transport that rotates proxies per-request with health feedback."""

    def __init__(self, pool: ProxyPool, **kwargs):
        self._pool = pool
        self._base_kwargs = kwargs
        super().__init__(**kwargs)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        proxy_url = self._pool.next()
        transport = httpx.AsyncHTTPTransport(proxy=proxy_url, **self._base_kwargs)
        try:
            response = await transport.handle_async_request(request)

            # Feed health signal back to pool
            body_peek = ""
            if response.status_code in _BAN_STATUS_CODES:
                try:
                    body_peek = (response.content or b"")[:2048].decode("utf-8", errors="replace")
                except Exception:
                    logger.debug("suppressed exception", exc_info=True)
            if _is_ban_response(response.status_code, body_peek):
                self._pool.report_failure(proxy_url, ban=True)
            else:
                self._pool.report_success(proxy_url)

            return response
        except (httpx.TimeoutException, httpx.ConnectError, ConnectionError, OSError):
            self._pool.report_failure(proxy_url)
            raise
        except Exception:
            self._pool.report_failure(proxy_url)
            raise
        finally:
            await transport.aclose()


def _ua_hook(randomize: bool):
    """Return an httpx event-hook that replaces scanner UAs with browser ones."""
    async def _inject_ua(request: httpx.Request):
        ua = request.headers.get("user-agent", "")
        if not ua or "AppleWebKit/537.36" in ua or ua.startswith("python-httpx/"):
            request.headers["user-agent"] = random_ua()
    return _inject_ua


def build_evasion_client(
    *,
    proxy_pool: ProxyPool | None = None,
    randomize_ua: bool = False,
    timeout: float = 30.0,
    follow_redirects: bool = True,
) -> httpx.AsyncClient:
    """Build an httpx.AsyncClient with proxy rotation and/or UA randomization."""

    event_hooks: dict[str, list] = {"request": [], "response": []}

    if randomize_ua:
        event_hooks["request"].append(_ua_hook(True))

    kwargs: dict = {
        "timeout": timeout,
        "follow_redirects": follow_redirects,
        "event_hooks": event_hooks,
        "verify": False,
    }

    if proxy_pool and proxy_pool.active:
        kwargs["transport"] = EvasionTransport(proxy_pool)

    return httpx.AsyncClient(**kwargs)


def patch_client_kwargs(kwargs: dict) -> dict:
    """Inject proxy transport and UA hook into an ``httpx.AsyncClient(**kwargs)`` dict.

    Call this before constructing short-lived clients in deepscan stages so they
    inherit the global evasion config without refactoring every call site.
    """
    if _active_pool and _active_pool.active:
        kwargs.setdefault("transport", EvasionTransport(_active_pool))
    if _active_randomize_ua:
        hooks = kwargs.setdefault("event_hooks", {"request": [], "response": []})
        hooks.setdefault("request", []).append(_ua_hook(True))
    return kwargs


def proxy_status() -> list[dict[str, Any]] | None:
    """Return health snapshot of active proxies, or None if no pool configured."""
    if _active_pool and _active_pool.active:
        return _active_pool.status()
    return None
