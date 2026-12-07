"""The role-aware endpoint discovery crawler.

For each principal (anonymous + every configured role) it does a bounded
breadth-first crawl of the target, recording each endpoint's normalized path,
method, parameters and the principal's access result. Observations from all
principals are merged into a single :class:`EndpointMap`.

Safety:
* Stays on the seed host (already scope-validated upstream).
* Bounded by depth, per-principal request budget and an overall deadline.
* GET-only probing. Non-GET forms are *mapped* (method + body params) but never
  submitted — no destructive requests are ever sent.
"""

from __future__ import annotations

import asyncio
import random
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from urllib.parse import parse_qs, parse_qsl, urlparse

import httpx

from ..auth import AuthError, RoleManager
from .models import (
    AccessResult,
    DiscoveryConfig,
    DiscoveryStats,
    Endpoint,
    EndpointMap,
    EndpointObservation,
    Param,
    ParamLocation,
    RoleAccess,
    access_from_status,
)
from .normalizer import (
    extract_forms,
    extract_links,
    normalize_path,
    path_signature,
    same_host,
)

logger = logging.getLogger("leo.discovery")

_ANONYMOUS = "anonymous"

#: If this many consecutive requests fail during a single-principal crawl,
#: we assume the scanner IP got WAF-banned and abort early instead of burning
#: the remaining request budget against a wall.
_BAN_ABORT_THRESHOLD = 5
_STATE_QUERY_KEYS = frozenset({"mode", "view", "tab", "state", "section", "filter", "sort", "page", "lang", "locale"})


def _crawl_signature(url: str) -> str:
    """Distinguish bounded navigation states without enumerating object IDs."""
    base = path_signature("GET", url)
    states = sorted((key, value) for key, value in parse_qsl(
        urlparse(url).query, keep_blank_values=True,
    ) if key.lower() in _STATE_QUERY_KEYS and len(value) <= 40)
    return base + "|" + repr(states)


@dataclass
class _Acc:
    """Mutable accumulator for one endpoint while crawling."""

    method: str
    path_template: str
    examples: list[str] = field(default_factory=list)
    query: set[str] = field(default_factory=set)
    body: set[str] = field(default_factory=set)
    access: dict[str, RoleAccess] = field(default_factory=dict)

    def add_example(self, url: str, limit: int) -> None:
        if url not in self.examples and len(self.examples) < limit:
            self.examples.append(url)

    def set_access(self, role: str, access: RoleAccess, overwrite: bool = True) -> None:
        if overwrite or role not in self.access:
            self.access[role] = access


class Crawler:
    """Discovers endpoints across all configured roles for a single target."""

    def __init__(
        self, roles: RoleManager, config: DiscoveryConfig | None = None,
        authorize_request=None,
    ) -> None:
        self._roles = roles
        self._config = config or DiscoveryConfig()
        # authorize_request kept as ignored param for API compat; scope is pre-authorized

    async def crawl(self, job_id: str, base_url: str, timeout: int | None = None) -> EndpointMap:
        """Crawl ``base_url`` as every principal and return a merged endpoint map."""
        started = time.monotonic()
        budget = self._config.total_timeout
        if timeout is not None:
            budget = min(budget, timeout)
        deadline = started + budget

        principals: list[str | None] = []
        if self._config.include_anonymous:
            principals.append(None)
        principals.extend(self._roles.list_roles())

        acc: dict[tuple[str, str], _Acc] = {}
        stats = DiscoveryStats()
        crawled: list[str] = []

        for principal in principals:
            label = principal or _ANONYMOUS
            if principal is not None:
                # Force a login up front so an unusable role is skipped cleanly.
                try:
                    await self._roles.get_session(principal)
                except AuthError as exc:
                    logger.warning("Discovery: skipping role '%s': %s", principal, exc)
                    stats.failed_roles.append(principal)
                    continue
            made, truncated = await self._crawl_principal(
                principal, base_url, acc, deadline, stats.blocked_actions,
            )
            stats.requests_by_principal[label] = made
            stats.total_requests += made
            stats.truncated = stats.truncated or truncated
            crawled.append(label)

        endpoints = self._build_endpoints(acc, evidence_prefix=f"discovery:{job_id}")
        stats.total_endpoints = len(endpoints)
        stats.duration_s = round(time.monotonic() - started, 3)

        return EndpointMap(
            job_id=job_id,
            target=base_url,
            base_url=base_url,
            principals=crawled,
            endpoints=endpoints,
            stats=stats,
        )

    # -- per-principal crawl ----------------------------------------------

    async def _crawl_principal(
        self,
        principal: str | None,
        base_url: str,
        acc: dict[tuple[str, str], _Acc],
        deadline: float,
        blocked_actions: list[dict[str, str]],
    ) -> tuple[int, bool]:
        label = principal or _ANONYMOUS
        base_host = urlparse(base_url).hostname
        visited: set[str] = set()
        state_variants: dict[str, set[str]] = {}
        queue: deque[tuple[str, int]] = deque([(base_url, 0)])
        made = 0
        truncated = False
        state_capped_count = 0
        consecutive_failures = 0

        while queue:
            if made >= self._config.max_requests:
                truncated = True
                break
            if time.monotonic() >= deadline:
                truncated = True
                break

            url, depth = queue.popleft()
            sig = _crawl_signature(url)
            if sig in visited:
                continue
            family = path_signature("GET", url)
            variants = state_variants.setdefault(family, set())
            state_limit = self._config.max_states_per_path
            if state_limit and sig not in variants and len(variants) >= state_limit:
                state_capped_count += 1
                continue
            variants.add(sig)
            visited.add(sig)

            # The seed is special: if it fails the whole crawl yields nothing, so
            # it gets a longer timeout (heavy homepages), retries, and redirect
            # following (apex 30x → real homepage). Ordinary pages get neither.
            is_seed = depth == 0 and url == base_url
            resp, attempted = await self._fetch(
                principal,
                url,
                timeout=self._config.request_timeout
                * (self._config.seed_timeout_multiplier if is_seed else 1.0),
                follow_redirects=is_seed,
                retries=self._config.seed_retries if is_seed else 0,
                blocked_actions=blocked_actions,
                request_budget=max(0, self._config.max_requests - made),
            )
            made += attempted
            if resp is None:
                self._record(acc, label, "GET", url, status=None)
                consecutive_failures += 1
                if is_seed:
                    waf_hint = await self._probe_waf_on_failure(url)
                    logger.warning(
                        "Discovery: seed request to %s failed after %d attempt(s)%s — "
                        "crawl is empty for principal '%s' (surface will rely on "
                        "katana/jsrecon if available)",
                        url, self._config.seed_retries + 1, waf_hint, label,
                    )
                elif consecutive_failures >= _BAN_ABORT_THRESHOLD:
                    logger.warning(
                        "Discovery: %d consecutive failures for '%s' on %s — "
                        "likely WAF ban, aborting crawl early",
                        consecutive_failures, label, base_url,
                    )
                    truncated = True
                    break
                continue
            consecutive_failures = 0
            self._record(acc, label, "GET", url, status=resp.status_code)

            if self._config.delay:
                await asyncio.sleep(self._config.delay)

            if depth >= self._config.max_depth:
                continue
            if not (200 <= resp.status_code < 300):
                continue
            if "html" not in resp.headers.get("content-type", "").lower():
                continue

            self._enqueue_children(resp.text, url, base_host, depth, visited, queue, acc, label)

        if state_capped_count:
            truncated = True
        return made, truncated

    async def _fetch(
        self,
        principal: str | None,
        url: str,
        *,
        timeout: float,
        follow_redirects: bool,
        retries: int,
        blocked_actions: list[dict[str, str]],
        request_budget: int,
    ) -> tuple[httpx.Response | None, int]:
        """GET ``url`` with bounded retries on transient errors.

        Returns the response (or None) and the actual number of attempts. Only the seed
        passes ``retries > 0`` — ordinary pages fail fast so a slow site doesn't
        blow the crawl budget.
        """
        attempts_made = 0
        allowed_attempts = min(retries + 1, max(0, request_budget))
        for attempt in range(allowed_attempts):
            attempts_made += 1
            try:
                return await self._roles.request_as(
                    principal, "GET", url, timeout=timeout,
                    follow_redirects=follow_redirects,
                ), attempts_made
            except httpx.HTTPError as exc:
                if attempts_made >= allowed_attempts:
                    logger.debug(
                        "Discovery: request error %s %s: %s",
                        principal or _ANONYMOUS, url, exc,
                    )
                    return None, attempts_made
                # Exponential backoff with full jitter — deterministic delays make
                # concurrent crawlers retry in lockstep and re-hammer a rate-limited
                # origin at the same instant (synchronized retry storm). Randomize
                # across [0, cap] so retries spread out. (Hardening lesson from the
                # hexstrike review: its backoff imported `random` and never used it.)
                await asyncio.sleep(random.uniform(0, min(2.0, 0.5 * (2**attempt))))
        return None, attempts_made

    @staticmethod
    async def _probe_waf_on_failure(url: str) -> str:
        """Quick WAF check after a seed failure — returns a hint string for logs."""
        try:
            from ..wafdetect import detect_waf
            fp = await detect_waf(url, timeout=5.0)
            if fp.present:
                return f" (WAF detected: {fp.vendor}, tarpit={fp.tarpit})"
        except Exception:
            logger.debug("suppressed exception", exc_info=True)
        return ""

    def _enqueue_children(
        self,
        html: str,
        page_url: str,
        base_host: str | None,
        depth: int,
        visited: set[str],
        queue: deque[tuple[str, int]],
        acc: dict[tuple[str, str], _Acc],
        label: str,
    ) -> None:
        """Pull links + forms out of a page and queue in-scope GET targets."""
        for link in extract_links(html, page_url):
            if same_host(link, base_host) and _crawl_signature(link) not in visited:
                queue.append((link, depth + 1))

        for form in extract_forms(html, page_url):
            if not same_host(form.url, base_host):
                continue
            if form.method == "GET":
                # Record the params now; the GET below will fill in real access.
                self._ensure_params(acc, "GET", form.url, query=form.names)
                if _crawl_signature(form.url) not in visited:
                    queue.append((form.url, depth + 1))
            else:
                # Map non-GET endpoints but never submit them.
                self._record_form(acc, label, form.method, form.url, form.names)

    # -- recording ---------------------------------------------------------

    def _acc_for(self, acc: dict, method: str, url: str) -> _Acc:
        key = (method.upper(), normalize_path(urlparse(url).path))
        entry = acc.get(key)
        if entry is None:
            entry = _Acc(method=key[0], path_template=key[1])
            acc[key] = entry
        return entry

    def _record(self, acc, label: str, method: str, url: str, status: int | None) -> None:
        """Record an actually-performed request and its access result."""
        entry = self._acc_for(acc, method, url)
        entry.add_example(url, self._config.max_examples)
        entry.query.update(parse_qs(urlparse(url).query).keys())
        result = AccessResult.ERROR if status is None else access_from_status(status)
        entry.set_access(label, RoleAccess(role=label, result=result, status_code=status))

    def _ensure_params(self, acc, method: str, url: str, query=(), body=()) -> None:
        """Register params for an endpoint without asserting an access result."""
        entry = self._acc_for(acc, method, url)
        entry.add_example(url, self._config.max_examples)
        entry.query.update(query)
        entry.body.update(body)

    def _record_form(self, acc, label: str, method: str, url: str, names: list[str]) -> None:
        """Map a non-GET form endpoint; access is UNKNOWN (we never submit it)."""
        entry = self._acc_for(acc, method, url)
        entry.add_example(url, self._config.max_examples)
        entry.query.update(parse_qs(urlparse(url).query).keys())
        entry.body.update(names)
        entry.set_access(
            label,
            RoleAccess(role=label, result=AccessResult.UNKNOWN, status_code=None),
            overwrite=False,
        )

    # -- assembly ----------------------------------------------------------

    @staticmethod
    def _build_endpoints(
        acc: dict[tuple[str, str], _Acc], evidence_prefix: str = "discovery",
    ) -> list[Endpoint]:
        endpoints: list[Endpoint] = []
        for (method, template), entry in sorted(acc.items()):
            params = [Param(name=n, location=ParamLocation.QUERY) for n in sorted(entry.query)]
            params += [Param(name=n, location=ParamLocation.BODY) for n in sorted(entry.body)]
            reachable = [
                role
                for role, ra in entry.access.items()
                if ra.result is AccessResult.ACCESSIBLE
            ]
            role_context = {
                role: access.model_dump(mode="json")
                for role, access in sorted(entry.access.items())
            }
            observed = any(access.status_code is not None for access in entry.access.values())
            observed_urls = entry.examples or [None]
            endpoints.append(
                Endpoint(
                    path_template=template,
                    method=method,
                    params=params,
                    examples=entry.examples,
                    access=entry.access,
                    reachable_by=sorted(reachable),
                    source="crawler",
                    observed=observed,
                    observations=[
                        EndpointObservation(
                            source="crawler",
                            route_type="observed" if observed else "unknown",
                            method=method,
                            original_url=url,
                            resolved_url=url,
                            evidence_ref=f"{evidence_prefix}:{method}:{template}:{url or ''}",
                            role_context=role_context,
                        )
                        for url in observed_urls
                    ],
                )
            )
        return endpoints
