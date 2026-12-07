"""Hidden-parameter discovery (Arjun-style).

For a URL, learn a baseline response, then send chunks of candidate parameters and
detect which ones the server *reacts* to — by value reflection or by a response
that differs from the baseline (status / length). A reacting chunk is binary-
searched down to the individual parameter(s). All GET, read-only.
"""

from __future__ import annotations

import logging
import time
import uuid
from dataclasses import dataclass

import httpx

from .models import ParamMinerConfig
from .wordlist import INTERESTING, WORDLIST

logger = logging.getLogger("leo.paramminer")


@dataclass
class _Baseline:
    status: int
    length: int
    canary_reflects: bool  # does the server reflect a random param's value?


class ParamMiner:
    """Discovers accepted/effective query parameters on an endpoint."""

    def __init__(self, config: ParamMinerConfig | None = None, client: httpx.AsyncClient | None = None) -> None:
        self._config = config or ParamMinerConfig()
        self._client = client or httpx.AsyncClient(timeout=self._config.request_timeout, follow_redirects=False)
        self._requests = 0
        self._deadline = 0.0

    async def mine(self, url: str, headers: dict | None = None, deadline: float | None = None) -> list[str]:
        """Return the parameter names ``url`` reacts to."""
        self._requests = 0
        self._deadline = deadline if deadline is not None else time.monotonic() + self._config.total_timeout
        headers = headers or {}
        canary = f"zq{uuid.uuid4().hex[:10]}"

        baseline = await self._baseline(url, headers, canary)
        if baseline is None:
            return []

        found: list[str] = []
        for i in range(0, len(WORDLIST), self._config.chunk_size):
            if self._budget_exhausted():
                break
            await self._scan(url, headers, WORDLIST[i : i + self._config.chunk_size], baseline, canary, found)
        return sorted(dict.fromkeys(found))

    async def close(self) -> None:
        await self._client.aclose()

    # -- internals ---------------------------------------------------------

    async def _baseline(self, url, headers, canary) -> _Baseline | None:
        junk = {f"x{uuid.uuid4().hex[:8]}": canary}
        r1 = await self._get(url, junk, headers)
        if r1 is None:
            return None
        r2 = await self._get(url, {f"y{uuid.uuid4().hex[:8]}": canary}, headers)
        # A server that reflects a *junk* param's value reflects everything ->
        # reflection isn't a usable signal.
        reflects = canary in r1.text or (r2 is not None and canary in r2.text)
        return _Baseline(status=r1.status_code, length=len(r1.content), canary_reflects=reflects)

    async def _scan(self, url, headers, params, baseline, canary, found) -> None:
        """Test a chunk; if it reacts, binary-search to the responsible params."""
        if not params or self._budget_exhausted():
            return
        resp = await self._get(url, {p: canary for p in params}, headers)
        if resp is None or not self._reacts(resp, baseline, canary):
            return
        if len(params) == 1:
            found.append(params[0])
            return
        mid = len(params) // 2
        await self._scan(url, headers, params[:mid], baseline, canary, found)
        await self._scan(url, headers, params[mid:], baseline, canary, found)

    def _reacts(self, resp: httpx.Response, baseline: _Baseline, canary: str) -> bool:
        if resp.status_code != baseline.status:
            return True
        if abs(len(resp.content) - baseline.length) > self._config.min_length_tolerance:
            return True
        # Reflection only counts if junk params did NOT reflect in the baseline.
        if not baseline.canary_reflects and canary in resp.text:
            return True
        return False

    async def _get(self, url, params, headers) -> httpx.Response | None:
        if self._budget_exhausted():
            return None
        self._requests += 1
        try:
            return await self._client.get(url, params=params, headers=headers, timeout=self._config.request_timeout)
        except httpx.HTTPError as exc:
            logger.debug("paramminer GET %s failed: %s", url, exc)
            return None

    def _budget_exhausted(self) -> bool:
        return self._requests >= self._config.max_requests_per_endpoint or time.monotonic() >= self._deadline


def classify(params: list[str]) -> list[str]:
    """Return the subset of ``params`` that are IDOR/privilege-relevant."""
    return [p for p in params if p in INTERESTING or p.lower().endswith(("id", "_id"))]
