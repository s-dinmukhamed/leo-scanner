"""Regexes for JS-bundle recon: routes, secrets, source maps.

High-precision by default — the prefixed secret patterns (AWS/Stripe/GitHub/…)
rarely false-positive. The broad ``name=value`` pattern is opt-in (``aggressive``)
because minified bundles are full of long alphanumeric strings.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from urllib.parse import urlparse

from ..models import Severity


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]
    severity: Severity
    #: True if this kind of value is usually public-by-design (note, don't alarm).
    public_by_design: bool = False
    aggressive: bool = False  # only run when aggressive mode is on


# Ordered, high-precision first.
SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.HIGH),
    SecretPattern("AWS (asia) Access Key", re.compile(r"\bASIA[0-9A-Z]{16}\b"), Severity.HIGH),
    SecretPattern("GitHub Token", re.compile(r"\bghp_[0-9A-Za-z]{36}\b"), Severity.HIGH),
    SecretPattern("GitHub Fine-grained PAT", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{60,}\b"), Severity.HIGH),
    SecretPattern("GitLab PAT", re.compile(r"\bglpat-[0-9A-Za-z_-]{20}\b"), Severity.HIGH),
    SecretPattern("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b"), Severity.HIGH),
    SecretPattern("Stripe Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"), Severity.CRITICAL),
    SecretPattern("Stripe Restricted Key", re.compile(r"\brk_live_[0-9a-zA-Z]{24,}\b"), Severity.HIGH),
    SecretPattern("Stripe Publishable Key", re.compile(r"\bpk_live_[0-9a-zA-Z]{24,}\b"), Severity.INFO, public_by_design=True),
    SecretPattern("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), Severity.MEDIUM, public_by_design=True),
    SecretPattern("Firebase Cloud Messaging Key", re.compile(r"\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{120,}\b"), Severity.HIGH),
    SecretPattern("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), Severity.CRITICAL),
    SecretPattern("Twilio Account SID", re.compile(r"\bAC[0-9a-fA-F]{32}\b"), Severity.MEDIUM),
    SecretPattern("SendGrid API Key", re.compile(r"\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b"), Severity.HIGH),
    SecretPattern("Supabase URL", re.compile(r"https://[a-z0-9]{20}\.supabase\.co"), Severity.INFO, public_by_design=True),
    SecretPattern("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b"), Severity.MEDIUM),
    # AI / LLM provider keys — the crown jewel on leo's AI-SaaS target class: a live
    # one is unmetered model access / an AI-proxy bypass (the purpleschool crit class).
    # sk-ant / sk-or-v1 / sk-proj come BEFORE the legacy sk-<48> so they win the name;
    # the legacy pattern is dash-free ({48} alnum) so it can't swallow them.
    SecretPattern("Anthropic API Key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), Severity.CRITICAL),
    SecretPattern("OpenRouter API Key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{20,}\b"), Severity.CRITICAL),
    SecretPattern("OpenAI Project Key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b"), Severity.CRITICAL),
    SecretPattern("OpenAI API Key", re.compile(r"\bsk-[A-Za-z0-9]{48}\b"), Severity.CRITICAL),
    SecretPattern("Hugging Face Token", re.compile(r"\bhf_[A-Za-z0-9]{34,}\b"), Severity.HIGH),
    # RU/KZ-market providers — leo's engagement book is RU/KZ-heavy and these went
    # uncovered (DaData was found by hand on sotka).
    SecretPattern("Telegram Bot Token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"), Severity.HIGH),
    SecretPattern("Yandex OAuth Token", re.compile(r"\by0_[A-Za-z0-9_-]{50,}\b"), Severity.HIGH),
    SecretPattern("Yandex Cloud API Key", re.compile(r"\bAQVN[A-Za-z0-9_-]{35,}\b"), Severity.HIGH),
    SecretPattern("VK Access Token", re.compile(r"\bvk1\.a\.[A-Za-z0-9_-]{50,}\b"), Severity.HIGH),
    # Bitrix24 inbound webhook — a self-contained URL that IS the credential: anyone
    # with it drives the whole REST API as that user (nextbot dumped 470 of these).
    SecretPattern(
        "Bitrix24 Webhook",
        re.compile(r"https://[a-z0-9][a-z0-9.-]*\.bitrix24\.[a-z]{2,3}/rest/\d+/[a-z0-9]+/?"),
        Severity.HIGH,
    ),
    # Mailgun private API key (legacy prefixed form) — send mail as the org + read logs.
    SecretPattern("Mailgun API Key", re.compile(r"\bkey-[0-9a-f]{32}\b"), Severity.HIGH),
    SecretPattern(
        "DaData API Key",
        re.compile(r"""(?i)dadata[_a-z0-9]*["']?\s*[:=]\s*["']([0-9a-f]{40})["']"""),
        Severity.HIGH,
    ),
    # Credentialed connection string (DB/broker URI with an inline password) — a live
    # one feeds secret_chain's DB-URI forge. Anchored to known schemes + user:pass@host.
    SecretPattern(
        "Connection String with Credentials",
        re.compile(r"""\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?)://[^:/@\s"']+:[^@/\s"']+@[^\s"']+"""),
        Severity.CRITICAL,
    ),
    # Opt-in (noisy on minified bundles):
    SecretPattern(
        "Generic secret assignment",
        re.compile(r"""(?i)(?:api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?token|password)["']?\s*[:=]\s*["']([0-9A-Za-z_\-]{16,64})["']"""),
        Severity.MEDIUM, aggressive=True,
    ),
]


# Route / endpoint extraction.
_API_ROUTE_RE = re.compile(r"""["'](/(?:api|rest|v1|v2|graphql|auth|admin|oauth)[A-Za-z0-9_/{}.:?=&-]*)["']""")
_PATH_LITERAL_RE = re.compile(r"""["'](/[a-zA-Z][a-zA-Z0-9_/{}.:-]{1,60})["']""")
_BASEURL_RE = re.compile(r"""baseURL\s*:\s*["']([^"']{1,200})["']""")
_SOURCEMAP_RE = re.compile(r"sourceMappingURL=([^\s'\"*]+\.map)")
_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)

_ASSET_SUFFIXES = (".js", ".css", ".png", ".svg", ".jpg", ".jpeg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp", ".gif")


def script_srcs(html: str) -> list[str]:
    """Return ``<script src=...>`` URLs from an HTML page."""
    return [m.group(1).strip() for m in _SCRIPT_SRC_RE.finditer(html)]


# A candidate self-doc endpoint / base URL must look like a URL or path — NOT a
# minified regex/code blob. `enumerate`/`swagger`/etc. also appear inside Prism.js
# language definitions and other library source, where the "URL" the loose regex
# captures is hundreds of chars of `/\b(?:...)\b/{}[]()|` garbage. Disallow every
# char that never appears in a real path/query but is ubiquitous in regex/code.
_ENDPOINT_SHAPE_RE = re.compile(r"^(?:https?://)?[A-Za-z0-9._~:/?#@%&=+-]{1,120}$")
# Hosts that are code/package repos, never an app's own API base.
_CODE_HOST_RE = re.compile(r"//(?:www\.)?(?:github|gitlab|bitbucket|npmjs|jsdelivr|unpkg)\.", re.I)


def _looks_like_endpoint(u: str) -> bool:
    """True if ``u`` is plausibly a real URL/path, not a captured code/regex blob."""
    return 5 <= len(u) <= 120 and bool(_ENDPOINT_SHAPE_RE.match(u))


def extract_base_url(js: str) -> str | None:
    m = _BASEURL_RE.search(js)
    if not m:
        return None
    url = m.group(1)
    # Reject non-API bases: a baseURL pointing at github/npm or a LICENSE/README
    # is a library metadata string that got concatenated near a `baseURL:` key,
    # not the app's API root (the core-js LICENSE FP).
    lo = url.lower().rstrip("/")
    if _CODE_HOST_RE.search(url) or lo.endswith(("license", "readme", ".md", ".txt", ".html")):
        return None
    return url


def extract_routes(js: str) -> set[str]:
    """Return route-like path literals (API-prefixed + plausible app routes)."""
    routes: set[str] = set()
    for m in _API_ROUTE_RE.finditer(js):
        routes.add(m.group(1))
    for m in _PATH_LITERAL_RE.finditer(js):
        path = m.group(1)
        if path.lower().endswith(_ASSET_SUFFIXES):
            continue
        if "//" in path:  # protocol-relative or doubled slashes => not a route
            continue
        routes.add(path)
    return routes


# Recovers the HTTP method from an API-client call site, e.g. ``axios.put("/v2/profile", …)``
# or ``.patch(`/v2/users/${id}`)``. The method name (``.get``/``.post``/``.put``/``.patch``/
# ``.delete``) is a property access on an external (axios/fetch-wrapper) object, so it
# survives JS minification even when the object/variable name is mangled — unlike the path
# literal alone, this tells a GET-only route apart from one that also has a write call, which
# a bare path-literal regex (``extract_routes``) cannot. Each quote style is matched with its
# own closing delimiter so a stray quote inside a neighbouring string can't make the match
# span past the call's actual argument.
_METHOD_CALL_RE = re.compile(
    r"""\.(get|post|put|patch|delete)\s*\(\s*(?:"(/[^"]{1,120})"|'(/[^']{1,120})'|`((?:\$\{[^}]+\})?/[^`]{1,120})`)""",
    re.IGNORECASE,
)


def extract_method_routes(js: str) -> dict[str, set[str]]:
    """Return ``{path_literal: {HTTP methods observed calling it}}``.

    Complements :func:`extract_routes` (bare path literals, method-blind) with
    call-site method attribution — this is what lets an update endpoint like
    ``PUT /v2/profile`` be told apart from a read-only ``GET /v2/profile`` from
    static JS analysis alone (no authenticated crawl / form submission needed).
    """
    out: dict[str, set[str]] = {}
    for m in _METHOD_CALL_RE.finditer(js):
        method = m.group(1).upper()
        path = m.group(2) or m.group(3) or m.group(4)
        if not path:
            continue
        if "${" in path:
            # Strip the leading ${var} (base-URL reference), templatize the rest.
            path = re.sub(r"^\$\{[^}]+\}", "", path)
            path = re.sub(r"\$\{(\w+)\}", lambda m2: "{" + m2.group(1) + "}", path)
            path = re.sub(r"\$\{[^}]+\}", "{param}", path)
        if not path or not path.startswith("/"):
            continue
        out.setdefault(path, set()).add(method)
    return out


# ---------------------------------------------------------------------------
# Template-literal route extraction (SPA bundlers: Vite/esbuild/Rollup/modern
# webpack preserve backtick template literals — `${he}/user/profile` — instead
# of the quoted-string literals ``extract_routes`` matches. Without this pass,
# a target whose entire API client is built on template literals (very common
# in Vite output) yields ZERO routes and every downstream authz/BOLA/injection
# scanner runs against an empty endpoint map.
# ---------------------------------------------------------------------------

# Every variable name referenced inside a `${...}` interpolation anywhere in
# the bundle. Only variables in this set are worth resolving — this scope
# filter keeps the variable-map builder below from tracking the thousands of
# irrelevant assignments minified code contains.
_TMPL_VAR_REF_RE = re.compile(r"\$\{([\w.]+)\}")

# A resolved variable value is only kept if it looks like a URL/API path —
# this is the false-positive gate for the whole variable map.
_URL_PREFIX_RE = re.compile(r"^(?:https?://|/(?:api|rest|v[12]|graphql|auth|admin|oauth))")


def _is_url_like(value: str) -> bool:
    return bool(_URL_PREFIX_RE.match(value))


# Step 1: functions that return a URL string literal.
#   function kX(){return"https://app.example.com/api-v2"}
_FUNC_RETURN_URL_RE = re.compile(
    r"""function\s+(\w+)\s*\([^)]*\)\s*\{[^}]*?return\s*["']([^"'\s]{5,200})["']"""
)
#   kX=()=>"https://..."  or  kX=e=>"https://..."
_ARROW_RETURN_URL_RE = re.compile(
    r"""(\w+)\s*=\s*(?:\([^)]*\)|[\w])\s*=>\s*["']([^"'\s]{5,200})["']"""
)

# Step 2: direct string assignments — requires var/let/const so object
# properties ({apiUrl: "..."}) aren't mistaken for variable assignments.
_VAR_STRING_ASSIGN_RE = re.compile(
    r"""(?:var|let|const)\s+(\w+)\s*=\s*["']([^"'\s]{5,200})["']"""
)

# Step 3: function-call assignment — he = kX()
_FUNC_CALL_ASSIGN_RE = re.compile(r"(?:var|let|const\s+)?(\w+)\s*=\s*(\w+)\s*\(\s*\)")

# Step 4: chain alias — lt = he;  (lookahead excludes function calls, which
# have a "(" right after the name and would otherwise be mismatched as aliases)
_VAR_ALIAS_RE = re.compile(r"(?:var|let|const\s+)?(\w+)\s*=\s*(\w+)\s*(?=[,;\n\r})\s])")

# Step 5: object property assignment — const r = {apiUrl: "https://..."}
_VAR_OBJ_START_RE = re.compile(r"(?:var|let|const)\s+(\w+)\s*=\s*\{")
_PROP_URL_RE = re.compile(r"""(\w+)\s*:\s*["']([^"'\s]{5,200})["']""")

# Step 6: template-literal variable assignment — apiV2 = `${baseApi}/v2`
_VAR_TMPL_ASSIGN_RE = re.compile(r"(?:var|let|const\s+)?(\w+)\s*=\s*`([^`]{3,200})`")

# Webpack ES5-target output converts template literals to concatenation:
#   n+"/api/users/"+t.id
# The (?<!\w) lookbehind stops the short var-name group from matching inside
# a longer identifier (e.g. "veryLongName" matching just "Name").
_CONCAT_PATH_RE = re.compile(
    r"""(?<!\w)\w{1,4}\s*\+\s*["'](/[a-zA-Z][a-zA-Z0-9_/{}.:-]{2,60})["']"""
)

_BACKTICK_TMPL_RE = re.compile(r"`([^`]{3,500})`")
_INTERP_RE = re.compile(r"\$\{([\w.]+)\}")


def _extract_obj_body(js: str, start: int) -> str | None:
    """Extract a balanced-brace object body starting at ``js[start] == '{'``.

    Depth-capped at 2 (one level of nesting) so a pathological/deeply nested
    object doesn't blow up the scan; returns ``None`` if unbalanced or too deep.
    """
    if start >= len(js) or js[start] != "{":
        return None
    depth, i = 1, start + 1
    limit = min(start + 3000, len(js))
    while i < limit and depth > 0:
        ch = js[i]
        if ch == "{":
            depth += 1
            if depth > 2:
                return None
        elif ch == "}":
            depth -= 1
        i += 1
    return js[start + 1 : i - 1] if depth == 0 else None


def _build_url_var_map(js: str) -> dict[str, str]:
    """Pass 1: resolve variables referenced in template literals to URLs/paths.

    Handles the indirection modern bundlers introduce for the API base URL —
    ``he = kX()`` where ``kX`` is a function returning the literal URL, plus
    alias chains (``lt = he``) and nested object properties. Only variables
    actually used inside a ``${...}`` interpolation are tracked (Step 0 scope
    filter), which keeps this cheap and low-noise on multi-MB minified bundles.
    """
    tmpl_vars = set(_TMPL_VAR_REF_RE.findall(js))
    for v in list(tmpl_vars):
        if "." in v:
            tmpl_vars.add(v.split(".")[0])
    if not tmpl_vars:
        return {}

    url_vars: dict[str, str] = {}
    func_returns: dict[str, str] = {}

    for m in _FUNC_RETURN_URL_RE.finditer(js):
        func_returns[m.group(1)] = m.group(2)
    for m in _ARROW_RETURN_URL_RE.finditer(js):
        func_returns[m.group(1)] = m.group(2)

    for m in _VAR_STRING_ASSIGN_RE.finditer(js):
        name, val = m.group(1), m.group(2)
        if name in tmpl_vars and _is_url_like(val):
            url_vars[name] = val

    for m in _FUNC_CALL_ASSIGN_RE.finditer(js):
        var_name, func_name = m.group(1), m.group(2)
        if var_name in tmpl_vars and var_name not in url_vars and func_name in func_returns:
            val = func_returns[func_name]
            if _is_url_like(val):
                url_vars[var_name] = val

    for _ in range(3):  # alias chains up to 3 hops deep
        for m in _VAR_ALIAS_RE.finditer(js):
            dst, src = m.group(1), m.group(2)
            if dst in tmpl_vars and dst not in url_vars and src in url_vars:
                url_vars[dst] = url_vars[src]

    for m in _VAR_OBJ_START_RE.finditer(js):
        obj_name = m.group(1)
        if obj_name not in tmpl_vars:
            continue
        body = _extract_obj_body(js, m.end() - 1)
        if not body:
            continue
        for pm in _PROP_URL_RE.finditer(body):
            prop, val = pm.group(1), pm.group(2)
            dotted = f"{obj_name}.{prop}"
            if dotted in tmpl_vars and _is_url_like(val):
                url_vars[dotted] = val

    for _ in range(3):  # nested template-literal base URLs, iterative resolution
        for m in _VAR_TMPL_ASSIGN_RE.finditer(js):
            name = m.group(1)
            if name not in tmpl_vars or name in url_vars:
                continue
            content = m.group(2)
            refs = _INTERP_RE.findall(content)
            if refs and all(r in url_vars for r in refs):
                resolved = _INTERP_RE.sub(lambda rm: url_vars[rm.group(1)], content)
                if _is_url_like(resolved):
                    url_vars[name] = resolved

    return {k: v for k, v in url_vars.items() if k in tmpl_vars}


def _resolve_template(content: str, url_vars: dict[str, str]) -> str | None:
    """Resolve a template-literal content string to an API path.

    Known URL variables are substituted with their resolved value; unknown
    short (<=2 char) variables — the typical shape of a minified per-call
    parameter — become ``{param}``; unknown longer names keep their own name
    as ``{name}`` (still useful as a path-template placeholder downstream).
    """
    if "${" not in content or "/" not in content:
        return None

    def _replace(m: re.Match) -> str:
        var_ref = m.group(1)
        if var_ref in url_vars:
            return url_vars[var_ref]
        if len(var_ref) <= 2:
            return "{param}"
        return "{" + var_ref + "}"

    resolved = _INTERP_RE.sub(_replace, content)
    if resolved.startswith(("https://", "http://")):
        path = urlparse(resolved).path
        return path if path and path != "/" else None
    if resolved.startswith("/"):
        return resolved
    return None


def extract_template_routes(
    js: str, url_var_map: dict[str, str] | None = None
) -> tuple[set[str], dict[str, str]]:
    """Extract API paths from backtick template literals + webpack concatenation.

    Complements :func:`extract_routes` (quoted-string literals only) — this is
    what recovers the endpoint map on Vite/esbuild/Rollup/modern-webpack SPA
    bundles, whose API clients are built almost entirely on template literals.
    Returns ``(routes, url_var_map)`` so the caller (analyzer.py) can reuse the
    resolved variable map for method attribution without rebuilding it.
    """
    if url_var_map is None:
        url_var_map = _build_url_var_map(js)

    routes: set[str] = set()
    for m in _BACKTICK_TMPL_RE.finditer(js):
        path = _resolve_template(m.group(1), url_var_map)
        if not path or len(path) < 3:
            continue
        if path.lower().endswith(_ASSET_SUFFIXES):
            continue
        if "//" in path:
            continue
        routes.add(path)

    for m in _CONCAT_PATH_RE.finditer(js):
        path = m.group(1)
        if path.lower().endswith(_ASSET_SUFFIXES):
            continue
        if "//" in path:
            continue
        routes.add(path)

    return routes, url_var_map


_METHOD_CALL_TMPL_RE = re.compile(
    r"""\.(get|post|put|patch|delete)\s*\(\s*`([^`]{1,200})`""",
    re.IGNORECASE,
)


def extract_template_method_routes(js: str, url_vars: dict[str, str]) -> dict[str, set[str]]:
    """HTTP method attribution for template-literal API-client call sites.

    Complements :func:`extract_method_routes`, which only recognizes backtick
    call arguments starting with a bare ``/`` — this catches a call like
    ``.post(templateLiteral)`` where the path is behind a resolved base-URL var.
    """
    out: dict[str, set[str]] = {}
    for m in _METHOD_CALL_TMPL_RE.finditer(js):
        method = m.group(1).upper()
        path = _resolve_template(m.group(2), url_vars)
        if path and len(path) >= 3 and not path.lower().endswith(_ASSET_SUFFIXES):
            out.setdefault(path, set()).add(method)
    return out


# Enhanced base-URL discovery — fallback for when ``extract_base_url`` (which
# only looks for an explicit ``baseURL: "..."`` config key) finds nothing.
_BASE_URL_EXTENDED = [
    re.compile(
        r"""(?:baseURL|apiBase|API_URL|API_BASE_URL|apiPrefix|API_PREFIX"""
        r"""|base_url|api_url|serverUrl|backendUrl)"""
        r"""\s*[:=]\s*["']([^"']{5,200})["']""",
        re.I,
    ),
    re.compile(
        r"""(?:return|=>)\s*["']"""
        r"""(https?://[^"']{5,150}/(?:api|rest|v[0-9]|graphql|backend)[^"']*)"""
        r"""["']"""
    ),
    re.compile(
        r"""["']"""
        r"""(https?://[^"']+?/(?:api|rest|v[0-9])[a-zA-Z0-9_./-]{0,50})"""
        r"""["']"""
    ),
]


def extract_base_urls(js: str) -> list[str]:
    """Find candidate API base URLs, ordered by specificity (config key first)."""
    urls: list[str] = []
    seen: set[str] = set()
    for pattern in _BASE_URL_EXTENDED:
        for m in pattern.finditer(js):
            url = m.group(1).rstrip("/")
            if url not in seen and len(url) > 8:
                seen.add(url)
                urls.append(url)
    return urls


#: Fields of the ``firebase.initializeApp({...})`` options object. AIza apiKeys are
#: public-by-design (so they're only masked on the SecretHit path) — but the firebase
#: exploit stage needs the FULL apiKey + projectId + databaseURL to build its unauth
#: RTDB/Firestore/Identity URLs, so this recovers them verbatim from the bundle.
_FIREBASE_FIELD_RE = re.compile(
    r"""["']?(apiKey|authDomain|databaseURL|projectId|storageBucket|appId|messagingSenderId)"""
    r"""["']?\s*[:=]\s*["']([^"']{3,300})["']"""
)


def extract_firebase_config(js: str) -> dict[str, str]:
    """Recover the Firebase web config object from a bundle.

    Returns ``{}`` unless a ``projectId`` is found — projectId gates every exploit URL
    (RTDB host, Firestore path), so a config without it is useless to the stage. Full
    apiKey is kept (public-by-design key needed to sign Firestore / Identity calls).
    """
    cfg: dict[str, str] = {}
    for m in _FIREBASE_FIELD_RE.finditer(js):
        cfg.setdefault(m.group(1), m.group(2))
    return cfg if cfg.get("projectId") else {}


def extract_source_maps(js: str) -> set[str]:
    return {m.group(1) for m in _SOURCEMAP_RE.finditer(js)}


# Lazy-loaded JS chunks are referenced ONLY from inside the entry bundle (webpack
# runtime / Next `_buildManifest` / Vite dynamic import), never in the initial
# HTML <script src>. A <script src>-only pass therefore never reads them — the
# documented "rich SPA returns 0 routes" blindness (a reference target). These prefixes/suffix
# are anchored (no nested quantifier) so the match is low-FP and ReDoS-safe.
_CHUNK_PATH_RE = re.compile(
    r"""["'](/?(?:_next/static/|static/(?:js|chunks)/|assets/)[\w./~-]{1,200}\.js)["']""",
    re.I,
)
_CHUNK_NAME_RE = re.compile(
    r"""["']([\w./~-]{1,200}\.chunk\.js)["']""",
    re.I,
)


def extract_chunk_refs(js: str) -> set[str]:
    """Lazy-load JS chunk paths referenced from inside a bundle (webpack/Next/Vite).

    Same-host resolution + the caller's per-run bundle cap bound the fan-out; this
    only recovers the *references*, it does not fetch.
    """
    out: set[str] = set()
    for rx in (_CHUNK_PATH_RE, _CHUNK_NAME_RE):
        for m in rx.finditer(js):
            ref = m.group(1).strip()
            if ref.endswith(".js") and len(ref) <= 300:
                out.add(ref)
    return out


def mask_secret(value: str) -> str:
    """Mask a secret so the full value is never stored/echoed."""
    value = value.replace("\n", "")
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}…{value[-4:]} (len {len(value)})"


def extract_subdomains(js: str, apex: str) -> set[str]:
    """Return ``*.apex`` subdomain literals found in a JS bundle.

    Looks for both quoted URL strings (``"https://foo.apex"``) and bare hostname
    literals (``foo.apex``).  Asset extensions and the apex itself are filtered out.
    """
    safe = re.escape(apex.lstrip("*.").lower())
    found: set[str] = set()
    # quoted URLs: "https://foo.apex/..." or 'http://foo.apex'
    url_re = re.compile(
        rf"""["']https?://([a-z0-9](?:[a-z0-9\-]{{0,61}}[a-z0-9])?\.{safe})[/"']""",
        re.I,
    )
    for m in url_re.finditer(js):
        found.add(m.group(1).lower())
    # bare literals: foo.apex (not preceded by . to avoid matching apex itself)
    bare_re = re.compile(
        rf"""(?<![.\w])([a-z0-9](?:[a-z0-9\-]{{0,61}}[a-z0-9])?\.{safe})(?![.\w])""",
        re.I,
    )
    _asset_ext = (".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff", ".woff2", ".map")
    for m in bare_re.finditer(js):
        h = m.group(1).lower()
        if not any(h.endswith(e) for e in _asset_ext):
            found.add(h)
    found.discard(apex.lower().lstrip("*."))
    return found


#: Synthetic pattern for entropy hits so they flow through the same SecretHit +
#: validation + finding machinery as the regex patterns.
_ENTROPY_PATTERN = SecretPattern(
    "High-entropy secret (credential context)", re.compile(r"$^"), Severity.HIGH,
)

#: A value assigned to a secret-suggesting key. The KEY NAME is the low-FP gate:
#: a high-entropy blob only alarms when it's bound to something that names itself
#: a credential — that's what separates a real leaked key from minified noise.
_SECRET_KEY_CONTEXT_RE = re.compile(
    r"""(?ix)
    \b(
        (?:api|access|secret|auth|private|client|app|refresh|session|
           encryption|signing|master|root|admin|jwt|db|database|smtp|aws|azure|gcp)
        [_-]?
        (?:key|secret|token|password|passwd|pwd|credential|cred|pass)
      | password | passwd | secret | token | credential | apikey | api_key
    )
    ["']?\s*[:=]\s*
    ["']([^"'\s]{16,120})["']
    """,
)

#: Values that merely LOOK secret but are placeholders / obvious non-secrets.
_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:your|my|the|example|sample|test|demo|changeme|placeholder|xxx+|"
    r"none|null|undefined|redacted|dummy|fake|todo|\.{3}|<|\$\{)"
)


def _shannon_entropy(s: str) -> float:
    """Shannon entropy in bits/char (0 = one repeated char, ~6 = random base64)."""
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _looks_high_entropy(value: str) -> bool:
    """True if ``value`` is plausibly a real secret: high entropy, mixed classes,
    not a placeholder / not a single-class low-entropy string (a slug, a path)."""
    if _PLACEHOLDER_RE.match(value):
        return False
    if len(set(value)) < 8:  # e.g. "aaaaaaaaaaaaaaaa" — not a secret
        return False
    ent = _shannon_entropy(value)
    # Base64/hex secrets sit ~4.0-6.0 bits/char; English text / slugs sit ~3-3.5.
    # Require both a solid entropy floor AND at least two character classes so a
    # long lowercase route ("verylongdescriptivename") never trips it.
    classes = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return ent >= 3.8 and classes >= 2


def find_entropy_secrets(js: str):
    """Yield ``(pattern, value)`` for high-entropy values bound to a secret-named
    key — catches custom / internal / AD credentials the prefixed regexes miss."""
    seen: set[str] = set()
    for m in _SECRET_KEY_CONTEXT_RE.finditer(js):
        value = m.group(2)
        if value in seen:
            continue
        if _looks_high_entropy(value):
            seen.add(value)
            yield _ENTROPY_PATTERN, value


# ---------------------------------------------------------------------------
# API-client reverse engineering
# ---------------------------------------------------------------------------
# These patterns recover the FULL API contract from SPA bundles — not just
# route paths, but the argument schema, content-type, and auth mechanism for
# each method.  This is what turns jsrecon from a URL grep into a source-code
# reader: the operator gets back exactly what each endpoint expects, so
# probe_as can replay calls with the correct format on the first try.

# Detects static class methods that call a request/fetch helper with an
# endpoint path.  Covers patterns like:
#   static login(t) { ... o.request("/ws/.../Login/init", e) }
#   static async getUser({id}) { return this.post("/api/users", {id}) }
#   userService.get("/v2/profile", params)
_STATIC_METHOD_HEAD_RE = re.compile(
    r"""static\s+(?:async\s+)?(\w+)\s*\(([^)]*)\)\s*\{""",
)


def _extract_static_methods(js: str):
    """Yield (name, params, body) for each static method, handling nested braces."""
    for m in _STATIC_METHOD_HEAD_RE.finditer(js):
        name, params = m.group(1), m.group(2).strip()
        start = m.end()
        depth, i = 1, start
        limit = min(start + 2000, len(js))
        while i < limit and depth > 0:
            ch = js[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        if depth == 0:
            yield name, params, js[start : i - 1]

# Extracts the endpoint path from inside a method body.
_REQUEST_CALL_RE = re.compile(
    r"""\.(?:request|fetch|post|get|put|patch|delete|send)\s*\(\s*["'`]([^"'`]{5,200})["'`]"""
)

# Extracts argument object construction: `const e = {field1: val, field2: val}`
# or `{field1, field2, field3}` (shorthand).
_ARG_OBJECT_RE = re.compile(
    r"""(?:const|let|var)\s+\w+\s*=\s*\{([^}]{3,500})\}"""
)
_SHORTHAND_FIELDS_RE = re.compile(r"\b([a-z_][a-z_0-9]*)\b", re.I)
_FIELD_ASSIGNMENT_RE = re.compile(r"""(\w+)\s*:\s*(?:(\w+(?:\.\w+)*)|["']([^"']+)["'])""")

# Detects FormData usage → content_type = "multipart"
_FORMDATA_RE = re.compile(r"new\s+FormData|\.append\s*\(")
_URLSEARCHPARAMS_RE = re.compile(r"new\s+URLSearchParams")

# Detects auth header injection
_AUTH_HEADER_RE = re.compile(
    r"""(?:headers?\s*\.?\s*(?:append|set)\s*\(\s*["']([A-Za-z-]+)["']|["'](Authorization|X-Token|Aofl-Token|X-Api-Key|X-Auth-Token)["'])""",
    re.I,
)

# Self-documenting API endpoints — call these FIRST
_SELF_DOC_RE = re.compile(
    r"""["']((?:https?://[^"']*)?/?[^"']*?(?:enumerate|swagger|openapi|__schema|_discover|_catalog|api-docs)[^"']*)["']""",
    re.I,
)
# Also catches patterns like: resourceEnumeratePath: "Resource/Enumerate/init"
# or apiRootUrl + "/Resource/Enumerate/init"
_SELF_DOC_PATH_RE = re.compile(
    r"""["']([A-Za-z/]*(?:Enumerate|Swagger|OpenAPI|Discovery|ApiDocs|api-docs)[A-Za-z/]*/?\w*)["']""",
)
_GRAPHQL_INTROSPECTION_RE = re.compile(
    r"""["']((?:https?://[^"']*)?/[^"']*?graphql[^"']*)["']""",
    re.I,
)


def extract_api_methods(js: str, location: str = "") -> list[dict]:
    """Reverse-engineer API client methods from a JS bundle.

    Returns a list of dicts matching the ApiMethod schema: name, endpoint,
    arguments (field names + example values), content_type, auth_mechanism.
    """
    # Detect global content-type (FormData at module level = all methods use multipart)
    global_multipart = bool(_FORMDATA_RE.search(js[:5000]))
    global_auth = None
    auth_m = _AUTH_HEADER_RE.search(js[:10000])
    if auth_m:
        header_name = auth_m.group(1) or auth_m.group(2)
        global_auth = f"header:{header_name}"

    methods: list[dict] = []
    seen_endpoints: set[str] = set()

    for method_name, params, body in _extract_static_methods(js):

        # Find the endpoint this method calls
        ep_match = _REQUEST_CALL_RE.search(body)
        if not ep_match:
            continue
        endpoint = ep_match.group(1)
        if endpoint in seen_endpoints:
            continue
        seen_endpoints.add(endpoint)

        # Determine HTTP method from the call
        http_method = "POST"
        call_method_m = re.search(r"\.(get|post|put|patch|delete)\s*\(", body, re.I)
        if call_method_m:
            http_method = call_method_m.group(1).upper()

        # Extract argument fields
        arguments: dict = {}
        # Try object construction pattern
        for obj_m in _ARG_OBJECT_RE.finditer(body):
            obj_content = obj_m.group(1)
            for field_m in _FIELD_ASSIGNMENT_RE.finditer(obj_content):
                field_name = field_m.group(1)
                field_val = field_m.group(2) or field_m.group(3) or ""
                arguments[field_name] = field_val
            if not arguments:
                # Shorthand: {field1, field2}
                for sh_m in _SHORTHAND_FIELDS_RE.finditer(obj_content):
                    field = sh_m.group(1)
                    if field not in ("const", "let", "var", "return", "await", "true", "false", "null", "undefined"):
                        arguments[field] = ""

        # Destructured params: ({field1, field2}) → these ARE the arguments
        if params.startswith("{") and params.endswith("}"):
            for sh_m in _SHORTHAND_FIELDS_RE.finditer(params):
                field = sh_m.group(1)
                if field not in ("const", "let", "var", "return", "await"):
                    arguments.setdefault(field, "")

        # Content type detection
        content_type = "json"
        if _FORMDATA_RE.search(body):
            content_type = "multipart"
        elif _URLSEARCHPARAMS_RE.search(body):
            content_type = "form"
        elif global_multipart:
            content_type = "multipart"

        # Auth mechanism detection
        auth_mech = global_auth
        local_auth = _AUTH_HEADER_RE.search(body)
        if local_auth:
            header_name = local_auth.group(1) or local_auth.group(2)
            auth_mech = f"header:{header_name}"

        methods.append({
            "name": method_name,
            "endpoint": endpoint,
            "http_method": http_method,
            "arguments": arguments,
            "content_type": content_type,
            "auth_mechanism": auth_mech,
            "location": location,
        })

    return methods


def extract_self_doc_endpoints(js: str, base_url: str = "", location: str = "") -> list[dict]:
    """Find self-documenting / service-catalog endpoints in JS bundles."""
    endpoints: list[dict] = []
    seen: set[str] = set()

    for regex in (_SELF_DOC_RE, _SELF_DOC_PATH_RE):
        for m in regex.finditer(js):
            url = m.group(1)
            if url in seen or not _looks_like_endpoint(url):
                continue
            seen.add(url)
            doc_type = "enumerate"
            lower = url.lower()
            if "swagger" in lower:
                doc_type = "swagger"
            elif "openapi" in lower:
                doc_type = "openapi"
            elif "api-docs" in lower:
                doc_type = "openapi"
            endpoints.append({"url": url, "type": doc_type, "location": location})

    for m in _GRAPHQL_INTROSPECTION_RE.finditer(js):
        url = m.group(1)
        if url not in seen and _looks_like_endpoint(url):
            seen.add(url)
            endpoints.append({"url": url, "type": "graphql_introspection", "location": location})

    return endpoints


# ---------------------------------------------------------------------------
# Feature flag extraction
# ---------------------------------------------------------------------------
# Detects client-side feature flags that gate server-side functionality.
# The value matters: a DISABLE-defaulted flag likely has server-side enforcement —
# flipping it via query/body param is the privilege-escalation test.

_FF_SDK_CALL_RE = re.compile(
    r"""(?:isEnabled|variation|getValue|isActive|isOn|isFeatureEnabled|hasFeature)\s*\(\s*["']([^"']{3,60})["']""",
    re.I,
)

# ENABLE_X: true/false  or  FF_X: true/false  in any object literal
_FF_CONFIG_KEY_RE = re.compile(
    r"""["']?((?:ENABLE|DISABLE|FF|FLAG|FEATURE|BETA)_[A-Z][A-Z0-9_]{2,40})["']?\s*:\s*(true|false)""",
    re.I,
)

# featureFlags.adminPanel or featureToggles["admin_panel"]
_FF_PROP_ACCESS_RE = re.compile(
    r"""(?:featureFlags?|featureToggles?|featureSwitches?)\s*[.[\s]*["']?([a-zA-Z_][a-zA-Z0-9_]{2,40})["']?""",
    re.I,
)

_FF_SDK_NAMES: dict[str, re.Pattern[str]] = {
    "launchdarkly": re.compile(r"launchdarkly|LDClient|LaunchDarkly", re.I),
    "flagsmith": re.compile(r"flagsmith", re.I),
    "growthbook": re.compile(r"growthbook|GrowthBook", re.I),
    "unleash": re.compile(r"unleash|UnleashClient", re.I),
    "posthog": re.compile(r"posthog", re.I),
    "optimizely": re.compile(r"optimizely", re.I),
}

_FF_PROP_SKIP = frozenset({"length", "keys", "values", "entries", "get", "set", "has", "forEach", "map"})


def extract_feature_flags(js: str, location: str = "") -> list[dict]:
    """Extract feature flags from a JS bundle.

    Returns dicts with: name, value (bool|None), sdk (str|None), location, context.
    SDK calls (LaunchDarkly / Flagsmith / etc.) are lowest-FP and always included.
    ENABLE_X / FF_X config keys and featureFlags.X property accesses are medium-FP.
    """
    seen: set[str] = set()
    results: list[dict] = []

    # Detect feature flag SDK (first 20KB is enough for the import statement)
    sdk: str | None = None
    for sdk_name, sdk_re in _FF_SDK_NAMES.items():
        if sdk_re.search(js[:20_000]):
            sdk = sdk_name
            break

    def _ctx(m: re.Match, pre: int = 40, post: int = 40) -> str:
        return js[max(0, m.start() - pre) : min(len(js), m.end() + post)]

    # 1. SDK calls — lowest FP
    for m in _FF_SDK_CALL_RE.finditer(js):
        name = m.group(1).strip()
        if name in seen or len(name) < 3:
            continue
        seen.add(name)
        results.append({"name": name, "value": None, "sdk": sdk, "location": location, "context": _ctx(m)})

    # 2. ENABLE_X / FF_X config keys with explicit boolean value
    for m in _FF_CONFIG_KEY_RE.finditer(js):
        name = m.group(1).upper()
        value = m.group(2).lower() == "true"
        if name in seen:
            continue
        seen.add(name)
        results.append({"name": name, "value": value, "sdk": None, "location": location, "context": _ctx(m)})

    # 3. featureFlags.X property accesses
    for m in _FF_PROP_ACCESS_RE.finditer(js):
        name = m.group(1)
        if name in seen or name.lower() in _FF_PROP_SKIP:
            continue
        seen.add(name)
        results.append({"name": name, "value": None, "sdk": sdk, "location": location, "context": _ctx(m)})

    return results


# ---------------------------------------------------------------------------
# Hidden parameter extraction
# ---------------------------------------------------------------------------
# Security-sensitive params with falsy defaults in API request payloads.
# If a dev wrote `debug: false` or `is_admin: false` in a request object,
# the server READS that field — flipping it is the mass-assign / privilege-
# escalation test. These params never appear in the UI and are invisible to
# path fuzzers.

_SENSITIVE_PARAMS = frozenset({
    "debug", "admin_override", "admin", "bypass", "internal", "test_mode",
    "test", "role", "is_admin", "is_superuser", "is_staff", "sudo",
    "elevated", "skip_auth", "skip_validation", "force", "override",
    "impersonate", "super", "root", "privilege", "is_premium", "is_pro",
    "paid", "subscription_level", "plan", "tier", "is_verified",
    "email_verified", "phone_verified", "active", "is_active",
})

_HIDDEN_PARAM_RE = re.compile(
    r"""["']?(\w{3,30})["']?\s*:\s*(false|null|0|undefined|["'][^"']{0,30}["'])""",
)


def extract_hidden_params(js: str, location: str = "") -> list[dict]:
    """Extract security-sensitive params with falsy defaults from request payloads.

    Returns dicts with: name, default_value, location, context.
    Only params whose names are in the curated ``_SENSITIVE_PARAMS`` set are returned,
    keeping FP rate low on minified bundles where every object literal is noise.
    """
    seen: set[str] = set()
    results: list[dict] = []

    for m in _HIDDEN_PARAM_RE.finditer(js):
        name = m.group(1).lower()
        if name not in _SENSITIVE_PARAMS or name in seen:
            continue
        seen.add(name)
        ctx_start = max(0, m.start() - 80)
        ctx_end = min(len(js), m.end() + 80)
        results.append({
            "name": name,
            "default_value": m.group(2),
            "location": location,
            "context": js[ctx_start:ctx_end],
        })

    return results


def find_secrets(js: str, aggressive: bool = False):
    """Yield ``(pattern, matched_value)`` for every secret pattern hit.

    Always includes the credential-context entropy pass (low-FP: gated on a
    secret-named key), on top of the prefixed regexes. The broad no-context
    ``name=value`` regex remains opt-in via ``aggressive``.
    """
    seen: set[tuple[str, str]] = set()
    for pattern in SECRET_PATTERNS:
        if pattern.aggressive and not aggressive:
            continue
        for m in pattern.regex.finditer(js):
            value = m.group(1) if m.groups() else m.group(0)
            key = (pattern.name, value)
            if key in seen:
                continue
            seen.add(key)
            yield pattern, value
    # Entropy pass last so an exact prefixed match (AWS/Stripe/…) wins first.
    for pattern, value in find_entropy_secrets(js):
        key = (pattern.name, value)
        if key in seen or any(v == value for _, v in seen):
            continue
        seen.add(key)
        yield pattern, value
