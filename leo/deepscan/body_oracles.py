"""Vertical-agnostic response-body oracles — universal CRIT signals in HTTP responses.

Motivation
----------
The single ``status_code`` a stage checks is not the finding — the BODY is. This module
implements universal, content-shape oracles that promote a boring 2xx to a CRIT without
any per-target checklist:

- :func:`magnitude_oracle` — a low-role JWT that gets an admin-analytics 200 whose body
  contains an int ``> 10K`` in a total/count/aggregate-shaped key is a BFLA mass-data
  leak by itself (a reference target P0-02: ``totalEnrollments: 102900``). No per-endpoint whitelist
  needed; the payload IS the proof.

- :func:`signature_oracle` — a body carrying HLS manifest / PEM key material / a
  provider-shaped API token / an XML document in an unexpected place is CRIT class
  regardless of what endpoint returned it. Signatures are stable across all products
  (``#EXTM3U`` = HLS everywhere; ``AKIA...`` = AWS access-key ID everywhere).

- :func:`scale_pagination_oracle` — an authed 200 on any paginated collection endpoint
  whose ``.total`` / ``.count`` / ``.pagination.total`` exceeds a threshold is a
  scale-leak CRIT (a reference target P0-08: ``/audit/events?limit=1`` → ``total: 12189471``). No
  per-record inspection required.

- :func:`byte_proof_oracle` — a 307/302 to a storage/CDN host that HEAD-follows to a
  body of ``> 500KB`` with a media Content-Type is unauth-media-bytes CRIT (a reference target P0-09).
  Redirects are HIGH-reachability by default; byte proof upgrades them.

- :func:`cors_wildcard_creds_oracle` — ``ACAO: *`` + ``ACAC: true`` on any response is
  CRIT: browsers refuse the combination for a reason, and a server that sends it is
  cross-origin readable while carrying the caller's credentials.

- :func:`echo_identity_oracle` — a POST response body that echoes the caller's forged
  identity header (``X-User-Id: X`` → response ``"ownerId": "X"``) proves proxy-header
  identity trust — a CRIT regardless of vertical.

None of these are per-target regex lists. They are content-shape / semantic patterns
that hold across every HTTP API on Earth. Layer 2 (per-vertical answer_key / diagnosis /
card_pan) lives elsewhere; this module is Layer 1 only.
"""

from __future__ import annotations
import logging

import json
import re
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

# ----------------------------------------------------------------------------
# Magnitude oracle — int > threshold in a mass-scale-shaped key
# ----------------------------------------------------------------------------

#: JSON keys that indicate an admin/analytics/mass-scale field. Case-insensitive substring
#: match on the key name; the value must be an int > threshold. Universal — every
#: analytics API on Earth uses one of these prefixes for counts.
_MAGNITUDE_KEY_PATTERNS = (
    re.compile(r"^total[A-Z_]", re.I),          # totalEnrollments, total_users, totalRevenue
    re.compile(r"^count[A-Z_]?", re.I),         # count, countActive, count_records
    re.compile(r"^by[A-Z]", re.I),              # byCountry, byRegion (a map with big vals)
    re.compile(r"^aggregate[A-Z_]?", re.I),
    re.compile(r"^(all|full|entire)_?count", re.I),
    re.compile(r"num_?(users|records|rows|items|events|orders)", re.I),
    re.compile(r"^(users|records|rows|items|events|orders)_?count", re.I),
    re.compile(r"^n[A-Z]", re.I),               # nUsers, nEvents
)

#: Default magnitude threshold — an int > 10K in a scale key is already a mass-data leak
#: signal on any target (a reference target had 102K enrollments; 10K is the conservative gate).
DEFAULT_MAGNITUDE_THRESHOLD = 10_000


@dataclass
class MagnitudeHit:
    """One evidence-carrying magnitude match: the key path, its int value, and the parent path."""
    key: str
    value: int
    path: str          # dotted json path e.g. ``data.byCountry.KZ``


def magnitude_oracle(
    body: str, *, threshold: int = DEFAULT_MAGNITUDE_THRESHOLD, max_hits: int = 20,
) -> list[MagnitudeHit]:
    """Find scale-shaped keys whose int value exceeds ``threshold`` in a JSON body.

    Empty on parse failure — an oracle failure must never abort the calling stage.
    Walks nested dicts/lists; a ``byCountry`` dict whose child values are all int > 10K
    yields one hit per child so the evidence points at the concrete magnitude.
    """
    if not body or len(body) < 8:
        return []
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return []
    hits: list[MagnitudeHit] = []

    def _walk(obj: Any, path: str) -> None:
        if len(hits) >= max_hits:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                if not isinstance(k, str):
                    continue
                child_path = f"{path}.{k}" if path else k
                if isinstance(v, int) and v > threshold and _key_matches(k):
                    hits.append(MagnitudeHit(key=k, value=v, path=child_path))
                elif isinstance(v, dict) and _key_matches(k):
                    # A ``byCountry: {KZ: 89123, RU: 2100}`` shape: children are int values.
                    for ck, cv in v.items():
                        if isinstance(cv, int) and cv > threshold:
                            hits.append(MagnitudeHit(
                                key=f"{k}.{ck}", value=cv,
                                path=f"{child_path}.{ck}",
                            ))
                        if len(hits) >= max_hits:
                            return
                if isinstance(v, (dict, list)):
                    _walk(v, child_path)
        elif isinstance(obj, list):
            for i, item in enumerate(obj[:32]):    # cap wide arrays
                _walk(item, f"{path}[{i}]")

    _walk(data, "")
    return hits


def _key_matches(key: str) -> bool:
    return any(p.search(key) for p in _MAGNITUDE_KEY_PATTERNS)


# ----------------------------------------------------------------------------
# Scale-pagination oracle — .total / .count / .pagination.total in a list response
# ----------------------------------------------------------------------------

#: Common ``.total`` / ``.count`` / ``.pagination.total`` locations in list-response envelopes.
_SCALE_KEY_PATHS = (
    ("total",), ("count",),
    ("meta", "total"), ("meta", "count"), ("meta", "total_count"),
    ("pagination", "total"), ("pagination", "total_count"),
    ("data", "total"), ("data", "count"), ("data", "total_count"),
    ("result", "total"), ("result", "count"),
    ("hits", "total"),                       # ES-style hits.total (int or {value:N})
    ("hits", "total", "value"),
    ("page", "totalElements"),               # Spring/Java pagination
    ("page", "total_elements"),
)

#: Default scale threshold — an authed 200 with .total > 100K is CRIT scale-leak (a reference target
#: audit had 12.2M events, 184K users; 100K is conservative but decisive).
DEFAULT_SCALE_THRESHOLD = 100_000


@dataclass
class ScaleHit:
    """One evidence-carrying scale match: the total field found + its int value."""
    path: str
    value: int


def scale_pagination_oracle(
    body: str, *, threshold: int = DEFAULT_SCALE_THRESHOLD,
) -> Optional[ScaleHit]:
    """Extract ``.total`` / ``.count`` from a paginated response; hit if > ``threshold``.

    Returns the largest ``.total``-like int the body carries, IF it exceeds the threshold.
    Empty on parse failure. Universal to any REST/GraphQL list endpoint that returns a
    total-count for pagination — which is essentially all of them.
    """
    if not body:
        return None
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        return None
    if not isinstance(data, dict):
        return None
    best: Optional[ScaleHit] = None
    for path in _SCALE_KEY_PATHS:
        val = _get_path(data, path)
        if isinstance(val, int) and val > threshold:
            if best is None or val > best.value:
                best = ScaleHit(path=".".join(path), value=val)
    return best


def _get_path(obj: Any, path: tuple[str, ...]) -> Any:
    cur = obj
    for k in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
        if cur is None:
            return None
    return cur


# ----------------------------------------------------------------------------
# Signature oracle — universal privileged-content markers
# ----------------------------------------------------------------------------

#: Fingerprinted privileged-content signatures. ``(name, regex, category, severity)``. Each
#: is universal to its category — a body carrying it is a CRIT class regardless of what
#: endpoint returned it or what vertical the target is in.
_SIGNATURES: tuple[tuple[str, re.Pattern[str], str, str], ...] = (
    # ---- media manifests: unauth 200 = paid-content leak ---------------------
    ("hls_manifest", re.compile(r"^#EXTM3U", re.M), "media-manifest", "crit"),
    ("dash_manifest", re.compile(r"<MPD\s[^>]*xmlns", re.I), "media-manifest", "crit"),
    # ---- key material: never should be in a response body --------------------
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----"), "secret", "crit"),
    ("openssh_private_key", re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"), "secret", "crit"),
    ("pem_certificate", re.compile(r"-----BEGIN CERTIFICATE-----"), "info-disclosure", "high"),
    ("pgp_private_block", re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----"), "secret", "crit"),
    # ---- provider tokens: universal shapes -----------------------------------
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA|AGPA|AIDA|AROA|AIPA)[0-9A-Z]{16}\b"), "secret", "crit"),
    ("aws_secret_key", re.compile(r"aws(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]", re.I), "secret", "crit"),
    ("stripe_live", re.compile(r"\b(sk|rk)_live_[0-9a-zA-Z]{24,64}\b"), "secret", "crit"),
    ("stripe_test", re.compile(r"\b(sk|rk)_test_[0-9a-zA-Z]{24,64}\b"), "secret", "high"),
    ("stripe_publishable", re.compile(r"\bpk_(live|test)_[0-9a-zA-Z]{24,64}\b"), "info-disclosure", "info"),
    ("slack_bot", re.compile(r"\bxox[abpors]-[0-9]+-[0-9]+-[0-9]+-[0-9a-fA-F]+\b"), "secret", "crit"),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[a-zA-Z0-9]{24,}"), "secret", "crit"),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,80}\b"), "secret", "crit"),
    ("sendgrid_api", re.compile(r"\bSG\.[A-Za-z0-9_\-]{20,50}\.[A-Za-z0-9_\-]{30,80}\b"), "secret", "crit"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "secret", "high"),
    ("google_oauth", re.compile(r"[0-9]+-[0-9a-zA-Z_]{32}\.apps\.googleusercontent\.com"), "info-disclosure", "info"),
    ("mailgun_api", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b"), "secret", "high"),
    ("twilio_sid", re.compile(r"\bAC[a-f0-9]{32}\b"), "info-disclosure", "info"),
    ("firebase_secret", re.compile(r"\bAAAA[A-Za-z0-9_\-]{7}:APA91b[A-Za-z0-9_\-]{130,180}\b"), "secret", "high"),
    ("jwt_bearer", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "info-disclosure", "info"),
    # ---- config / SOAP / SQL leak in unexpected places -----------------------
    ("xml_prolog", re.compile(r"<\?xml\s+version\s*=\s*['\"]1\.0"), "unexpected-format", "info"),
    ("sql_error", re.compile(r"(SQL syntax|ORA-\d{5}|PSQLException|SQLSTATE\[|mysql_fetch|pq: |sqlite3\.OperationalError)"), "info-disclosure", "high"),
    ("stack_trace_py", re.compile(r'File "[^"]+\.py", line \d+, in ', re.M), "info-disclosure", "high"),
    ("stack_trace_java", re.compile(r"at [a-z0-9_.$]+\.[A-Za-z0-9_]+\([A-Za-z0-9_]+\.java:\d+\)"), "info-disclosure", "high"),
    ("stack_trace_node", re.compile(r"at [a-zA-Z0-9_.]+ \([^)]+\.js:\d+:\d+\)"), "info-disclosure", "high"),
    ("internal_ip", re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b"), "info-disclosure", "med"),
    ("linux_path_root", re.compile(r"\B/(etc|root|home|var/www|opt)/[a-zA-Z0-9_./-]+"), "info-disclosure", "med"),
)


@dataclass
class SignatureHit:
    name: str
    category: str
    severity: str
    excerpt: str    # first 80 chars of the matched fragment (PII-safe on the whole)


def signature_oracle(body: str, *, max_hits: int = 24) -> list[SignatureHit]:
    """Match universal privileged-content signatures in ``body``. Bounded per response.

    Returns one hit per DISTINCT signature name (dedup); if a body contains three PEM
    private keys we still report one hit (with an example excerpt), keeping the caller's
    finding count sane.
    """
    if not body:
        return []
    text = body[:524288]           # cap scan window at 512KB — real crits fit
    hits: list[SignatureHit] = []
    seen: set[str] = set()
    for name, pattern, category, severity in _SIGNATURES:
        if name in seen or len(hits) >= max_hits:
            continue
        m = pattern.search(text)
        if not m:
            continue
        seen.add(name)
        span = m.group(0)
        hits.append(SignatureHit(
            name=name, category=category, severity=severity,
            excerpt=span[:80],
        ))
    return hits


# ----------------------------------------------------------------------------
# Byte-proof oracle — 302/307 to storage → HEAD-follow → size + MIME
# ----------------------------------------------------------------------------

#: Hosts that indicate object storage / CDN. A redirect to one of these is highly likely
#: to hand out real bytes (video/pdf/image), which is the byte-proof gate.
CDN_HOST_RE = re.compile(
    r"(^|\.)("
    r"amazonaws\.com|s3\.[a-z0-9-]+\.amazonaws\.com|"
    r"pscloud\.io|blob\.core\.windows\.net|storage\.googleapis\.com|"
    r"cdn\.|cloudfront\.net|akamaihd\.net|fastly\.net|"
    r"cdninstagram\.com|edgesuite\.net|edgecastcdn\.net|"
    r"digitaloceanspaces\.com|linodeobjects\.com|backblazeb2\.com|"
    r"object\.|storage\.|media\.|videos\.|cdn[0-9]*\."
    r")",
    re.I,
)

MEDIA_MIME_RE = re.compile(
    r"^(video/|audio/|application/(pdf|octet-stream|zip|gzip|x-tar|x-7z-compressed))",
    re.I,
)

#: A body Content-Length > this + a media MIME on a redirected-to storage host = CRIT
#: unauth-media-bytes (a reference target P0-09 was a 3.3MB MP4).
DEFAULT_BYTE_PROOF_MIN = 500_000


def is_storage_redirect(location: str) -> bool:
    """True if ``location`` (a Location header value) points at a CDN/storage host."""
    if not location:
        return False
    try:
        p = urlparse(location if "://" in location else f"http://x/{location}")
    except Exception:
        return False
    host = (p.hostname or "").lower()
    return bool(host and CDN_HOST_RE.search(host))


def is_byte_proof(content_length: Optional[int], content_type: str, *,
                  min_bytes: int = DEFAULT_BYTE_PROOF_MIN) -> bool:
    """A HEAD-follow response is byte-proof when it carries a big media payload."""
    if not content_length or content_length < min_bytes:
        return False
    return bool(content_type and MEDIA_MIME_RE.match(content_type))


# ----------------------------------------------------------------------------
# CORS wildcard + credentials — universal misconfig
# ----------------------------------------------------------------------------

def cors_wildcard_creds_oracle(headers: dict[str, str] | list[tuple[str, str]]) -> bool:
    """``Access-Control-Allow-Origin: *`` + ``Access-Control-Allow-Credentials: true``.

    Browsers refuse the combination; a server that sends both is either broken or
    misunderstands CORS, but either way it's a real primitive for cross-origin
    credential-carrying reads once a browser bug or a reflection is found. CRIT by itself.
    """
    if not headers:
        return False
    if isinstance(headers, dict):
        pairs = [(k, v) for k, v in headers.items()]
    else:
        pairs = list(headers)
    acao = None
    acac = None
    for k, v in pairs:
        kl = str(k).lower()
        if kl == "access-control-allow-origin":
            acao = str(v).strip()
        elif kl == "access-control-allow-credentials":
            acac = str(v).strip().lower()
    return acao == "*" and acac == "true"


# ----------------------------------------------------------------------------
# Identity-echo oracle — POST response echoes a caller-forged identity value
# ----------------------------------------------------------------------------

#: JSON keys the server writes when it assigns ownership to a submitted object. A response
#: echoing the caller's ``X-User-Id`` value as any of these = proxy-trust CRIT.
_OWNERSHIP_KEY_RE = re.compile(
    r'"(owner|ownerId|owner_id|user_?id|userId|createdBy|created_by|'
    r'uploaded_?by|uploadedBy|author|authorId|added_?by|added_by)"\s*:\s*'
    r'"?(?P<val>[^",}\s]+)"?',
    re.I,
)


def echo_identity_oracle(body: str, forged_value: str) -> Optional[str]:
    """Return the ownership key name if ``forged_value`` is echoed back as an owner field.

    Universal to any POST endpoint that assigns ownership from something on the request
    (header/JWT/body). A ``X-User-Id: 1`` request whose response says ``"ownerId": "1"``
    proves proxy-header identity trust regardless of what the endpoint does.
    """
    if not body or not forged_value:
        return None
    fv = str(forged_value).strip()
    if not fv:
        return None
    for m in _OWNERSHIP_KEY_RE.finditer(body[:65536]):
        if m.group("val") == fv:
            key_end = m.group(0).find('"', 1)
            key = m.group(0)[1:key_end] if key_end > 0 else "owner"
            return key
    return None


# ----------------------------------------------------------------------------
# Sensitive field-name oracle — CRIT-class keys in response JSON
# ----------------------------------------------------------------------------

_SENSITIVE_KEY_RE = re.compile(
    r'"('
    r"correctAnswer|correct_answer|answer[Kk]ey|answerKey|"
    r"is[_-]?[Aa]dmin|isAdmin|is_superuser|is_staff|role|"
    r"service[_-]?role|serviceRole|"
    r"api[_-]?key|apiKey|api_secret|"
    r"secret[_-]?key|secretKey|"
    r"private[_-]?key|privateKey|"
    r"access[_-]?token|accessToken|refresh[_-]?token|refreshToken|"
    r"password|passwd|password_hash|passwordHash|"
    r"ssn|social_security|socialSecurity|"
    r"credit[_-]?card|creditCard|card_number|cardNumber|"
    r"cvv|cvc|"
    r"bank[_-]?account|bankAccount|routing_number|routingNumber|iban|"
    r"webhook[_-]?secret|webhookSecret|signing_secret|signingSecret"
    r')"',
    re.I,
)

#: Keys that are sensitive ONLY when the value is non-trivial (not "user", "false", etc.)
_ROLE_ESCALATION_KEYS = {"is_admin", "isadmin", "is_superuser", "is_staff", "role"}


@dataclass
class SensitiveFieldHit:
    key: str
    value: str
    path: str
    severity: str
    category: str


def sensitive_field_oracle(
    body: str, *, url: str = "", max_hits: int = 8,
    extra_keys: "list[str] | None" = None,
) -> list[SensitiveFieldHit]:
    """Scan JSON response for field NAMES that indicate sensitive data exposure.

    Unlike signature_oracle (which matches VALUES like ``AKIA...``), this matches
    KEY NAMES — ``correctAnswer``, ``is_admin``, ``api_key``, ``password``, etc.
    The presence of such keys in an API response to a low-privilege or unauthenticated
    caller is a CRIT signal regardless of the value.

    ``extra_keys`` — vertical-specific key names supplied via ``set_target_model``
    (fast-p0 Phase 1.9 arsenal, e.g. ``correctAnswer`` for LMS / ``diagnosis`` for
    medical / ``card_pan`` for fintech). These are matched with the same key-name
    contract as the built-ins and emit a CRIT ``pii-disclosure`` hit — the ONE regex
    that turns a boring 200 into a CRIT when the vertical is named.

    Returns a list of hits (deduplicated by key name).
    """
    if not body or len(body) < 5:
        return []
    hits: list[SensitiveFieldHit] = []
    seen_keys: set[str] = set()
    # Extra vertical keys — plain word-boundary literal match on key names in JSON.
    if extra_keys:
        body_slice = body[:131072]
        for raw in extra_keys:
            key = (raw or "").strip()
            if not key:
                continue
            key_lower = key.lower()
            if key_lower in seen_keys:
                continue
            # JSON field name: "<key>" followed by a colon (allow whitespace).
            pat = re.compile(r'"(' + re.escape(key) + r')"\s*:', re.I)
            m = pat.search(body_slice)
            if not m:
                continue
            after = body_slice[m.end():m.end() + 200]
            val_match = re.match(r'\s*"?([^",}\]\s]{1,100})', after)
            value = val_match.group(1) if val_match else ""
            seen_keys.add(key_lower)
            hits.append(SensitiveFieldHit(
                key=m.group(1), value=value, path="$", severity="critical",
                category="pii-disclosure",
            ))
            if len(hits) >= max_hits:
                return hits
    for m in _SENSITIVE_KEY_RE.finditer(body[:131072]):
        key = m.group(1)
        key_lower = key.lower()
        if key_lower in seen_keys:
            continue

        # Extract the value after the key for context
        after = body[m.end():m.end() + 200]
        val_match = re.match(r'\s*:\s*"?([^",}\]\s]{1,100})', after)
        value = val_match.group(1) if val_match else ""

        # Role/admin keys are only interesting if the value suggests escalation
        if key_lower in _ROLE_ESCALATION_KEYS:
            if value.lower() in ("", "false", "0", "null", "none", "user", "viewer", "guest"):
                continue

        seen_keys.add(key_lower)

        # Classify severity
        if key_lower in ("password", "passwd", "password_hash", "passwordhash",
                         "ssn", "social_security", "socialsecurity",
                         "credit_card", "creditcard", "card_number", "cardnumber",
                         "cvv", "cvc", "private_key", "privatekey"):
            severity = "critical"
            category = "pii-disclosure"
        elif key_lower in ("api_key", "apikey", "api_secret", "secret_key", "secretkey",
                           "access_token", "accesstoken", "refresh_token", "refreshtoken",
                           "service_role", "servicerole",
                           "webhook_secret", "webhooksecret", "signing_secret", "signingsecret"):
            severity = "critical"
            category = "secret-disclosure"
        elif key_lower in ("correctanswer", "correct_answer", "answerkey", "answer_key"):
            severity = "critical"
            category = "info-disclosure"
        else:
            severity = "high"
            category = "info-disclosure"

        hits.append(SensitiveFieldHit(
            key=key, value=value[:60], path=url, severity=severity, category=category,
        ))
        if len(hits) >= max_hits:
            break
    return hits
