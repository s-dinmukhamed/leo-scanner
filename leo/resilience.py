"""Scan resilience — WAF/IP-ban survival, ported from hexstrike's error engine.

hexstrike's ``IntelligentErrorHandler`` / ``GracefulDegradation`` (594+227 lines) were
built for a fleet of external CLI tools: classify a tool's stderr, swap to an alternate
binary, escalate to a human, tune nmap `-T` flags. leo is one in-process engine hitting
a remote SaaS behind a WAF, so most of that has no analogue. What DOES transfer — and maps
straight onto leo's documented #1 self-inflicted failure (loud-first-wave Qrator/
Cloudflare self-ban) — is three concepts, re-keyed here:

* :func:`classify_error`   — regex/exception → :class:`ErrorClass`, re-keyed to remote-WAF
                             signals (429/403 challenge, timeout-blind liveness) instead of
                             local CLI exit codes.
* :class:`BanSentinel`     — a rolling-window live 429/ban detector that says pause or
                             reroute-through-VPS before the burst gets the IP banned.
* :func:`guard_stage`      — wrap a detector so one crash stamps the stage UNTESTED and the
                             run continues, instead of zeroing the whole scan.

Deliberately DROPPED (see docs/HEXSTRIKE_PORT_MANIFEST.md §2.2): tool-alternative
substitution (fleet anti-pattern; leo is one engine), ``escalate_to_human`` (autonomous
worker), fabricated ``success_probability`` scoring, psutil host telemetry, and
``GracefulDegradation._basic_security_check`` (auto-emits "missing header = MEDIUM", the
exact noise CLAUDE.md forbids). This module emits **no Finding** — it is pure infrastructure
and must never touch the hunt/report path.
"""

from __future__ import annotations

import logging
import re
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Awaitable, Callable

logger = logging.getLogger(__name__)


class ErrorClass(str, Enum):
    """Failure taxonomy relevant to a remote web/API engagement."""

    RATE_LIMITED = "rate_limited"      # 429 / explicit throttle
    WAF_BLOCK = "waf_block"            # edge challenge / block page (Qrator, Cloudflare…)
    TIMEOUT = "timeout"                # no response in budget (possibly a silent IP ban)
    NETWORK = "network"               # connection refused/reset/unreachable
    AUTH_FAILED = "auth_failed"        # 401/expired token mid-scan
    TARGET_DOWN = "target_down"        # DNS gone / host not responding at all
    PARSING = "parsing"               # malformed response body
    UNKNOWN = "unknown"


#: Ordered (regex, class) — first match wins. Lowercased haystack.
_ERROR_PATTERNS: tuple[tuple[re.Pattern[str], ErrorClass], ...] = tuple(
    (re.compile(p, re.I), c) for p, c in (
        (r"429|too many requests|rate.?limit|throttled|quota exceeded|slow down",
         ErrorClass.RATE_LIMITED),
        # Edge-WAF challenge / block signatures leo meets constantly (RU/CIS + global).
        (r"qrator|cf-ray|cloudflare|attention required|checking your browser|"
         r"ddos.?guard|servicepipe|ngenix|incapsula|imperva|sucuri|akamai|"
         r"request (?:was )?blocked|access denied|you have been blocked|"
         r"bot detection|captcha|challenge-platform",
         ErrorClass.WAF_BLOCK),
        (r"timeout|timed out|read timeout|connection timeout|operation timed out",
         ErrorClass.TIMEOUT),
        (r"connection refused|connection reset|network unreachable|no route to host|"
         r"host unreachable",
         ErrorClass.NETWORK),
        (r"401|unauthorized|invalid token|expired token|authentication failed|"
         r"login failed",
         ErrorClass.AUTH_FAILED),
        (r"dns resolution failed|host not found|name or service not known|"
         r"target unreachable|nxdomain",
         ErrorClass.TARGET_DOWN),
        (r"json decode|xml parse|invalid json|malformed|parse error|parsing failed",
         ErrorClass.PARSING),
    )
)


def classify_error(message: str, exception: BaseException | None = None) -> ErrorClass:
    """Classify a failure from its message (and optional exception type).

    Exception type is a strong prior (``TimeoutError`` → TIMEOUT); otherwise the message
    is matched against :data:`_ERROR_PATTERNS`. Returns :attr:`ErrorClass.UNKNOWN` when
    nothing matches — callers must not invent a class.
    """
    if exception is not None:
        if isinstance(exception, TimeoutError):
            return ErrorClass.TIMEOUT
        if isinstance(exception, ConnectionError):
            return ErrorClass.NETWORK
    text = (message or "").lower()
    for pattern, cls in _ERROR_PATTERNS:
        if pattern.search(text):
            return cls
    return ErrorClass.UNKNOWN


def classify_response(status_code: int, body: str = "") -> ErrorClass | None:
    """Classify an HTTP *response* as a block signal, or ``None`` if it looks healthy.

    A 429 is RATE_LIMITED; a 403/503 whose body carries a WAF/challenge signature is a
    WAF_BLOCK (a plain application 403 with no challenge markers is NOT — that is real
    authz, the signal leo hunts, and must not be mistaken for a ban).
    """
    if status_code == 429:
        return ErrorClass.RATE_LIMITED
    if status_code in (403, 406, 503):
        for pattern, cls in _ERROR_PATTERNS:
            if cls is ErrorClass.WAF_BLOCK and pattern.search((body or "").lower()):
                return ErrorClass.WAF_BLOCK
    return None


class BanState(str, Enum):
    OK = "ok"
    THROTTLED = "throttled"   # some blocks — back off, keep going
    BANNED = "banned"        # sustained blocks / silent timeouts — pause or reroute


@dataclass
class BanSentinel:
    """Rolling-window detector: is the target starting to ban us?

    Feed every request outcome via :meth:`observe`. The verdict escalates from OK →
    THROTTLED → BANNED as block/timeout density rises, so the orchestrator can slow down
    or reroute through the VPS proxy (CLAUDE.md VPS-first rule) BEFORE a loud burst gets
    the source IP null-routed — the exact failure that made past runs perimeter-blind.
    """

    window: int = 12
    #: Consecutive WAF_BLOCK/RATE_LIMITED needed to declare BANNED.
    consecutive_ban: int = 4
    #: Consecutive timeouts *after at least one success* → silent IP ban (timeout-blind).
    consecutive_timeout_ban: int = 5
    #: Block ratio within the window that trips THROTTLED.
    throttle_ratio: float = 0.34

    _events: deque[ErrorClass | None] = field(default_factory=lambda: deque(maxlen=12))
    _had_success: bool = False

    def __post_init__(self) -> None:
        # Honor a custom window size (deque was created with the default maxlen).
        self._events = deque(self._events, maxlen=self.window)

    def observe(self, outcome: ErrorClass | None) -> None:
        """Record one request outcome. ``None`` (or a non-block class) means healthy."""
        self._events.append(outcome)
        if outcome is None:
            self._had_success = True

    def observe_response(self, status_code: int, body: str = "") -> ErrorClass | None:
        """Convenience: classify an HTTP response and record it. Returns the class/None."""
        cls = classify_response(status_code, body)
        self.observe(cls)
        return cls

    def _tail_run(self, *classes: ErrorClass) -> int:
        """Length of the trailing run of events all in ``classes``."""
        n = 0
        for ev in reversed(self._events):
            if ev in classes:
                n += 1
            else:
                break
        return n

    def verdict(self) -> BanState:
        """Current ban assessment from the rolling window."""
        if not self._events:
            return BanState.OK
        if self._tail_run(ErrorClass.RATE_LIMITED, ErrorClass.WAF_BLOCK) >= self.consecutive_ban:
            return BanState.BANNED
        # Timeout-blind: a stretch of timeouts *after* we'd been getting responses is a
        # silent IP ban, not a dead host.
        if self._had_success and self._tail_run(ErrorClass.TIMEOUT) >= self.consecutive_timeout_ban:
            return BanState.BANNED
        blocks = sum(1 for e in self._events
                     if e in (ErrorClass.RATE_LIMITED, ErrorClass.WAF_BLOCK))
        if blocks / len(self._events) >= self.throttle_ratio:
            return BanState.THROTTLED
        return BanState.OK

    def recommend_delay(self) -> float:
        """Suggested inter-request delay (seconds) for the current state."""
        return {BanState.OK: 0.0, BanState.THROTTLED: 2.0, BanState.BANNED: 15.0}[self.verdict()]

    def should_reroute(self) -> bool:
        """True when the target is banning us and traffic should move to the VPS proxy."""
        return self.verdict() is BanState.BANNED


def backoff_delay(attempt: int, *, base: float = 2.0, cap: float = 60.0) -> float:
    """Plain exponential backoff ``base ** attempt`` capped at ``cap``.

    Replaces hexstrike's ``success_probability``-weighted strategy selection — those priors
    were fabricated constants. A deterministic ladder is honest and good enough.
    """
    if attempt <= 0:
        return 0.0
    return min(cap, float(base) ** attempt)


async def guard_stage(
    name: str,
    coro: Awaitable[tuple[list, dict]],
    *,
    on_error: Callable[[str, BaseException], None] | None = None,
) -> tuple[list, dict]:
    """Run a detector stage; on ANY crash stamp it UNTESTED and let the scan continue.

    leo stages return ``(findings, meta)``. A single detector raising must never zero the
    run (the anti-false-clean rule): we swallow the exception, log it LOUDLY (a silent
    detector failure reads as "clean" — the worst outcome), and return an empty finding list
    with ``meta.ok=False``/``meta.untested=True`` so the report can honestly mark the surface
    UNTESTED rather than CLEAN.
    """
    try:
        return await coro
    except Exception as exc:  # noqa: BLE001 — deliberately broad: no stage may kill the run
        cls = classify_error(str(exc), exc)
        logger.error("stage %r FAILED (%s) — marking UNTESTED, continuing: %s",
                     name, cls.value, exc)
        if on_error is not None:
            try:
                on_error(name, exc)
            except Exception:  # noqa: BLE001 — callback must not re-crash the guard
                logger.exception("guard_stage on_error callback for %r raised", name)
        return [], {"ok": False, "untested": True, "stage": name,
                    "error": str(exc), "error_class": cls.value}
