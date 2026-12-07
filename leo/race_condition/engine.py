"""Race-condition / TOCTOU engine.

Decisive oracle (low false-positive by construction):

  1. Fire ``concurrency`` identical requests *at once*. Count how many the server
     accepted (``S``).
  2. Fire ONE more request *sequentially*, after the burst has settled.

Interpretation:
  * ``S >= 2`` and the sequential follow-up is REJECTED → the server enforces the
    limit sequentially (the follow-up proves the action is genuinely limited) but
    the concurrent burst bypassed it. That gap is the race condition — reported.
  * follow-up ACCEPTED → the action isn't actually limited (idempotent/unlimited),
    so multiple successes are expected and there is no invariant to violate → no
    finding, however many succeeded.
  * ``S < 2`` → the limit held under concurrency (or the action just failed) → no
    finding.

This never needs to understand the resource's meaning (money, seats, promo uses):
it only compares the app's own sequential rule against its concurrent behaviour.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Optional

import httpx

from ..auth import RoleManager
from ..models import Evidence, Finding, FindingStatus, OracleType, Severity
from .models import RaceConditionConfig, RaceConditionResult

logger = logging.getLogger("leo.race_condition")

#: Body substrings that mark a request as REJECTED even on a 2xx (an app that
#: returns 200 with ``{"error": "promo already used"}``). Kept broad but specific
#: to limit/duplicate/denial language so a normal success body is never flagged.
_REJECT_MARKERS: tuple[str, ...] = (
    "already used", "already redeemed", "already applied", "already claimed",
    "limit reached", "limit exceeded", "too many", "no longer available",
    "out of stock", "sold out", "insufficient", "not allowed", "denied",
    "duplicate", "has expired", "expired", "invalid code", "quota",
)


class RaceConditionScanner:
    """Fire a concurrent burst at one limited-use action and detect an overrun."""

    def __init__(self, roles: RoleManager) -> None:
        self._roles = roles

    async def run(
        self, job_id: str, target: str, config: RaceConditionConfig, role: Optional[str],
    ) -> RaceConditionResult:
        started = time.monotonic()
        if not config.active_enabled:
            return RaceConditionResult(
                job_id=job_id, target=target,
                skipped_reason="fires a concurrent write burst; requires active=true "
                               "+ staging=true",
            )

        # 1) Concurrent burst — the same request N times, all in flight together.
        burst = await asyncio.gather(
            *(self._send(role, config) for _ in range(config.concurrency)),
            return_exceptions=True,
        )
        accepted = sum(1 for r in burst if self._is_accepted(r, config))
        errored = sum(1 for r in burst if isinstance(r, BaseException))

        # 2) Sequential follow-up establishes whether the action is actually limited.
        follow = await self._send(role, config)
        follow_accepted = self._is_accepted(follow, config)

        stats = {
            "concurrency": config.concurrency,
            "accepted_in_burst": accepted,
            "errored_in_burst": errored,
            "followup_accepted": follow_accepted,
        }

        # Race only when the burst overran a limit the server DOES enforce
        # sequentially (proven by the rejected follow-up).
        if accepted >= 2 and not follow_accepted:
            findings = [self._finding(target, config, accepted, role)]
        else:
            findings = []
            if accepted >= 2 and follow_accepted:
                stats["note"] = ("multiple successes but action is unlimited "
                                 "(follow-up also accepted) — no invariant violated")
            elif accepted < 2:
                stats["note"] = "limit held under concurrency (or action failed)"

        stats["duration_s"] = round(time.monotonic() - started, 3)
        return RaceConditionResult(job_id=job_id, target=target, findings=findings, stats=stats)

    # -- internals ---------------------------------------------------------

    async def _send(self, role: Optional[str], config: RaceConditionConfig) -> httpx.Response:
        kwargs = {"json": config.body} if config.fmt == "json" else {"data": config.body}
        return await self._roles.request_as(
            role, config.method, config.url, timeout=config.request_timeout, **kwargs
        )

    def _is_accepted(self, resp: object, config: RaceConditionConfig) -> bool:
        """True if the server applied the action: success status + no rejection marker."""
        if isinstance(resp, BaseException) or not isinstance(resp, httpx.Response):
            return False
        if resp.status_code not in config.success_statuses:
            return False
        body = (resp.text or "").lower()
        return not any(marker in body for marker in _REJECT_MARKERS)

    def _finding(
        self, target: str, config: RaceConditionConfig, accepted: int, role: Optional[str],
    ) -> Finding:
        host = httpx.URL(config.url).host
        return Finding(
            scanner="race_condition", category="business-logic",
            target=target, host=host, endpoint=config.url,
            name=f"Race condition (TOCTOU) on limited action: {config.method} {config.url}",
            description=(
                f"Firing {config.concurrency} identical {config.method} requests at "
                f"{config.url} concurrently, {accepted} were accepted — but a single "
                "follow-up request sent afterwards was rejected, proving the server "
                "DOES enforce a per-action limit sequentially. The concurrent burst "
                "bypassed that limit: a check-then-act with no lock/atomic guard let "
                "every request pass the check before any committed. Depending on the "
                "action this means a one-per-user promo redeemed many times, a balance "
                "debited past zero, the same seat/stock sold twice, or a single-use "
                "token consumed repeatedly."
            ),
            severity=Severity.HIGH, cvss=Severity.HIGH.baseline_cvss,
            tags=["race-condition", "toctou", "business-logic", "api6",
                  *( [role] if role else [] )],
            remediation=(
                "Make the limited action atomic: a DB unique constraint / conditional "
                "UPDATE (`WHERE uses < limit`), `SELECT ... FOR UPDATE`, or an atomic "
                "decrement — never check-then-act across separate statements. Idempotency "
                "keys and per-user locks also close the window."
            ),
            raw={
                "template-id": "race-condition-toctou",
                "url": config.url, "method": config.method,
                "concurrency": config.concurrency, "accepted_in_burst": accepted,
            },
            oracle_type=OracleType.CONTENT,
            finding_status=FindingStatus.CONFIRMED,
            evidence=Evidence(
                content_markers=[f"accepted-concurrently:{accepted}",
                                 "sequential-followup-rejected"],
            ),
        )
