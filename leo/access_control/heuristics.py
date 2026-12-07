"""Deterministic heuristics shared by the AI hook and the agent.

Pure functions: privileged-path detection, id-like parameter detection, and
extraction of dynamic identifier values from example URLs. No network, no models.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse, urlsplit, urlunsplit

from ..discovery.normalizer import normalize_segment

# Path keywords that imply an administrative / privileged surface.
PRIVILEGED_PATH_TOKENS = {
    "admin", "administrator", "manage", "management", "internal", "backend",
    "config", "configuration", "settings", "debug", "console", "actuator",
    "metrics", "sysadmin", "superuser", "root", "staff", "moderator", "system",
    "privileged", "owner",
    "analytics", "dashboard", "stats", "statistics", "insights", "reporting",
    "audit", "monitor", "monitoring", "telemetry",
}

# Query/body parameter names that typically reference an object id.
ID_LIKE_PARAMS = {
    "id", "ids", "uid", "user", "user_id", "userid", "account", "account_id",
    "order", "order_id", "oid", "pid", "cart", "cartid", "customer",
    "customer_id", "doc", "document", "file", "fileid", "invoice", "ticket",
    "uuid", "guid", "ref", "object", "objectid",
}


def is_privileged_path(path_template: str) -> bool:
    """True if any path segment looks administrative/privileged."""
    segments = path_template.strip("/").split("/")
    return any(seg.lower() in PRIVILEGED_PATH_TOKENS for seg in segments if seg)


# Broader set for BFLA (function-level authz): sensitive nouns + action verbs that name a
# privileged FUNCTION even when the path carries no "admin" keyword (/api/users/export,
# /api/payouts, /api/users/{id}/promote). Used only to SCOPE which endpoints to replay
# across roles — the decision is still made by the cross-role privilege-gradient oracle.
SENSITIVE_FUNCTION_TOKENS = PRIVILEGED_PATH_TOKENS | {
    "users", "user", "accounts", "account", "members", "customers", "export", "download",
    "report", "reports", "invoice", "invoices", "billing", "payment", "payments", "payout",
    "payouts", "refund", "refunds", "roles", "permissions", "grant", "revoke", "promote",
    "demote", "approve", "reject", "ban", "suspend", "impersonate", "broadcast", "notify",
    "apikey", "apikeys", "api-keys", "tokens", "audit", "logs", "backup", "import", "migrate",
}
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def is_sensitive_function(
    path_template: str, method: str = "GET", extra_tokens: set[str] | None = None,
) -> bool:
    """True if the endpoint names a privileged/sensitive FUNCTION worth a BFLA cross-role
    test — i.e. any path segment is a sensitive/privileged token. A bare state-changing
    method is NOT sufficient (that selected every POST/DELETE and drowned the sweep in
    self-service endpoints); the write must be on a sensitive path to qualify.

    ``extra_tokens`` — caller-supplied per-target function names (the static set is English
    and misses RU/CIS SaaS naming: ``vydacha``, ``nachislenie``, ``rassylka``, ``vyplata``),
    merged with the static set so BFLA scoping adapts to this app instead of going blind."""
    tokens = SENSITIVE_FUNCTION_TOKENS
    if extra_tokens:
        tokens = tokens | {t.lower() for t in extra_tokens}
    segments = [s.lower() for s in path_template.strip("/").split("/") if s]
    return any(s in tokens for s in segments)


def is_id_like(param_name: str) -> bool:
    """True if a parameter name references an object identifier."""
    name = param_name.lower()
    return name in ID_LIKE_PARAMS or name.endswith("id") or name.endswith("_id")


def dynamic_path_indices(path: str) -> list[int]:
    """Return indices of path segments that look like dynamic identifiers."""
    segments = path.split("/")
    return [i for i, seg in enumerate(segments) if seg and normalize_segment(seg) != seg]


def template_dynamic_indices(path_template: str) -> list[int]:
    """Return indices of ``{placeholder}`` segments in a normalized path template.

    Authoritative id-slot detection: the template already marks the dynamic segments
    (``/users/v1/{username}`` -> index 3), so this catches NON-numeric ids (usernames,
    slugs) that per-example dynamism detection misses — the exact VAmPI/Juice-Shop gap."""
    segments = path_template.split("/")
    return [i for i, seg in enumerate(segments) if seg.startswith("{") and seg.endswith("}")]


def path_id_values(example_url: str) -> list[str]:
    """Return the dynamic identifier values present in an example URL path."""
    segments = urlparse(example_url).path.split("/")
    return [segments[i] for i in dynamic_path_indices(urlparse(example_url).path)]


def substitute_path_segment(url: str, index: int, value: str) -> str:
    """Return ``url`` with path segment ``index`` replaced by ``value``."""
    parts = urlsplit(url)
    segments = parts.path.split("/")
    if 0 <= index < len(segments):
        segments[index] = value
    return urlunsplit(parts._replace(path="/".join(segments)))


def substitute_query_param(url: str, param: str, value: str) -> str:
    """Return ``url`` with query parameter ``param`` set to ``value``."""
    parts = urlsplit(url)
    pairs = [
        (k, v)
        for kv in parts.query.split("&")
        if kv
        for k, v in [kv.split("=", 1) if "=" in kv else (kv, "")]
    ]
    new_pairs = [(k, value if k == param else v) for k, v in pairs]
    if param not in [k for k, _ in pairs]:
        new_pairs.append((param, value))
    query = "&".join(f"{k}={v}" for k, v in new_pairs)
    return urlunsplit(parts._replace(query=query))


def numeric_neighbors(value: str) -> list[str]:
    """Return ``value-1`` and ``value+1`` for purely numeric ids (else empty)."""
    if not value.isdigit():
        return []
    n = int(value)
    return [str(v) for v in (n - 1, n + 1) if v >= 0]


def query_id_values(example_url: str) -> dict[str, list[str]]:
    """Return ``{param: [values]}`` for id-like query params in an example URL."""
    query = parse_qs(urlparse(example_url).query)
    return {p: v for p, v in query.items() if is_id_like(p)}
