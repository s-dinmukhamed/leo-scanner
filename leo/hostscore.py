"""Rank discovered hosts by how likely they hold an *unauthenticated* critical.

Lesson from every engagement (a reference target, a reference target, a reference target, a reference target): the
apex is the hardened, WAF-fronted face of the app and almost always scans clean.
The criticals live on the hosts nobody put behind the WAF — dev/staging mirrors
(``dev-wp.*``, ``test-01.*``), ``admin.*`` / ``api.*`` / ``internal.*`` subdomains,
and bare IPs running infra panels (Portainer, Grafana, Adminer). An apex-only deep
scan never crawls those, so this scores each discovered host and the deep
host-fanout spends its bounded, sequential budget on the juiciest hosts first.
"""

from __future__ import annotations
import logging

import ipaddress
import re

#: Leftmost-label markers for a non-prod / pre-prod mirror — the classic no-WAF twin.
_NONPROD = re.compile(
    r"^(dev\d*|develop|staging|stg|stage|test\d*|qa|uat|preprod|pre|sandbox|sbx|"
    r"demo|beta|old|new|tmp|temp|local)(?:[-.]|$)"
)

#: High-value service / role keywords anywhere in the host → weight.
_HIGHVALUE: tuple[tuple[str, int], ...] = (
    ("phpmyadmin", 6), ("adminer", 6), ("pgadmin", 6), ("portainer", 6),
    ("grafana", 5), ("kibana", 5), ("jenkins", 5), ("gitlab", 5), ("argocd", 5),
    ("vault", 5), ("rabbitmq", 5), ("kubernetes", 5), ("k8s", 5),
    ("admin", 5), ("internal", 5), ("intranet", 5),
    ("manage", 4), ("dashboard", 4), ("panel", 4), ("staff", 4),
    ("registry", 4), ("minio", 4), ("backoffice", 4),
    ("api", 3), ("backend", 3), ("lk", 3), ("git", 3), ("ci", 3), ("s3", 3),
    # Authenticated user-app hosts — where the business-logic objects (and thus
    # BOLA/IDOR/BFLA) live, distinct from the infra panels above. The apex is the
    # marketing site; the real app is on one of these (e.g. cabinet.example.com).
    ("cabinet", 4), ("kabinet", 4), ("account", 3), ("portal", 4), ("office", 3),
    ("crm", 4), ("lms", 4), ("billing", 4),
)

#: Boring edge/CDN/asset hosts — never worth a deep fan-out (force score 0).
_BORING = re.compile(r"^(cdn|static|assets?|img|images?|media|fonts?|css|js)\d*[-.]")


def score_host(host: str, *, apex: str = "") -> int:
    """Score a single host. Higher = more likely to hold an unauth critical.

    ``apex`` is the production apex hostname; a sibling host (not the apex / www)
    gets a small baseline bump because it is inherently more interesting than the
    hardened front. Bare IPs and non-prod / high-value labels dominate the score.
    """
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return 0
    if _BORING.match(host):
        return 0

    score = 0
    # Bare IP → almost always an unfronted box (raw app / infra panel, no WAF).
    try:
        ipaddress.ip_address(host)
        score += 6
    except ValueError:
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)

    if _NONPROD.match(host):
        score += 6
    for keyword, weight in _HIGHVALUE:
        if keyword in host:
            score += weight

    apex = (apex or "").strip().lower().rstrip(".")
    if apex and host != apex and host != f"www.{apex}":
        score += 1  # any sibling beats the apex, which is already deep-scanned
    return score


def rank_hosts(
    hosts: list[str], *, apex: str = "", limit: int | None = None
) -> list[str]:
    """Return hosts ordered by descending score, dropping zero-signal ones.

    Deduplicates, scores, sorts (stable on the input order for ties), drops hosts
    that score 0 (the apex itself, ``www``, pure CDN/asset hosts) and truncates to
    ``limit``. The truncation is the fan-out's primary guardrail: it caps how many
    hosts get a (bounded, sequential) deep pass.
    """
    unique = list(dict.fromkeys(h.strip().lower().rstrip(".") for h in hosts if h))
    scored = [(h, score_host(h, apex=apex)) for h in unique]
    ranked = [h for h, s in sorted(scored, key=lambda x: x[1], reverse=True) if s > 0]
    return ranked[:limit] if limit is not None else ranked
