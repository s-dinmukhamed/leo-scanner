"""Deep-scan module-level constants (regexes, caps, sentinels, payload templates).

Carved out of ``orchestrator.py`` (C2). Pure data + one pure builder
(``_graphql_introspection_typeref``) — no runtime state, no imports from the package.
``orchestrator`` and the stage modules pull these via ``from .constants import *``
(hence the explicit ``__all__`` — ``import *`` skips underscore names otherwise).
"""
from __future__ import annotations

import json
import re
import secrets

__all__ = [
    '_MAX_SURFACE_URLS',
    '_MAX_SQLMAP_URLS',
    '_PARAMMINE_MAX_URLS',
    '_PARAMMINE_MAX_PER_URL',
    '_PARAMMINE_BUDGET_S',
    '_LIVENESS_UA',
    '_BAN_MARKERS',
    '_OAST_GATED_STAGES',
    '_PROFILE_PROBE_PATHS',
    '_ID_CLAIMS',
    '_ID_KEYS',
    '_PATH_ID_RE',
    '_OBJECT_PATH_HINTS',
    '_OBJECT_PARAM_HINTS',
    '_MAX_SEEDED_OBJECT_URLS',
    '_MASSASSIGN_MARKERS',
    '_PROFILE_HINTS',
    '_RESET_HINTS',
    '_REGISTER_SEGMENTS',
    '_REGISTER_PRIV_FIELDS',
    '_CRED_PATTERNS',
    '_BULK_CRED_RE',
    '_BULK_CRED_MIN',
    '_PII_FIELD_RE',
    '_PII_NATIONAL_ID_RE',
    '_BULK_PII_MIN',
    '_PII_MASS_SCALE',
    '_SENTRY_DSN_RE',
    '_CONFIG_API_PATHS',
    '_WRITE_METHODS',
    '_WRITE_SENTINEL',
    '_MAX_UNAUTH_WRITE_ENDPOINTS',
    '_UPLOAD_METHODS',
    '_UPLOAD_HINT_RE',
    '_UPLOAD_FIELD_FALLBACKS',
    '_MAX_UPLOAD_ENDPOINTS',
    '_MAX_UPLOAD_FIELDS',
    '_MAX_UPLOAD_ATTEMPTS',
    '_MAX_UPLOAD_CONFIRM_URLS',
    '_AUTH_ONBOARDING_SEGMENTS',
    '_BYPASS_PATH_SUFFIXES',
    '_BYPASS_HEADERS',
    '_IDENTITY_SPOOF_HEADERS',
    '_MAX_BYPASS_ENDPOINTS',
    '_METHOD_OVERRIDE_HEADERS',
    '_EXPOSURE_FANOUT_MAX_HOSTS',
    '_ORIGIN_MARKER_MIN',
    '_NUMERIC_ID_RE',
    '_UUID_PATH_RE',
    '_ACTION_BOLA_MAX',
    '_DEV_LABEL_RE',
    '_SUBRESOURCES',
    '_WEBHOOK_PROVIDERS',
    '_WEBHOOK_HINTS',
    '_WEBHOOK_PAYLOADS',
    '_WEBHOOK_PAYLOAD_DEFAULT',
    '_WEBHOOK_SIG_HEADERS',
    '_WEBHOOK_SIG_HEADER_DEFAULT',
    '_ID_FIELDS',
    '_ID_QUERY_PARAM_RE',
    '_ADMIN_SWEEP_MAX',
    '_ADMIN_SWEEP_LOGIN_RE',
    '_ADMIN_SWEEP_DASH_RE',
    '_ADMIN_SWEEP_JSON_KEYS',
    '_SPA_SHELL_RE',
    '_CREDENTIAL_MINT_PATH_HINTS',
    '_ID_BODY_FIELD_NAMES',
    '_CREDENTIAL_ARTIFACT_RE',
    '_SECURITY_HEADERS_REQUIRED',
    '_SECURITY_HEADERS_BAD_VALUES',
    '_ERROR_STACK_TRACE_PATTERNS',
    '_ERROR_TRIGGER_PATHS',
    '_S3_BUCKET_RE',
    '_S3_LIST_ORACLE',
    '_S3_ERROR_ORACLE',
    '_S3_KEY_RE',
    '_BUCKET_FILE_EXTS',
    '_BUCKET_FILE_HINTS',
    '_BUCKET_MAX_FILES',
    '_BUCKET_MAX_RECURSE',
    '_BUCKET_FILE_SCAN_BYTES',
    '_SSTI_PAYLOADS',
    '_SSTI_MAX_ENDPOINTS',
    '_LOGIN_SEGMENTS',
    '_LOGIN_PAGE_PATHS',
    '_CAPTCHA_BLOCK_MARKERS',
    '_CAPTCHA_FIELD_NAMES',
    '_LOGIN_GATE_MAX_ENDPOINTS',
    '_HPP_MAX_ENDPOINTS',
    '_HPP_DIFFERENTIAL_THRESHOLD',
    '_PASSWORD_FIELD_VALUE_RE',
    '_HASH_LIKE_VALUE_RE',
    '_STATIC_ASSET_PATH_RE',
    '_SOURCEMAP_API_PATH_RE',
    '_SOURCEMAP_EXTENSIONS',
    '_SOURCEMAP_ORACLE',
    '_VITE_DEV_PATHS',
    '_VITE_SOURCE_EXTS',
    '_VITE_SOURCE_RE',
    '_INLINE_MAP_RE',
    '_HOST_INJECTION_PROBE',
    '_HOST_INJECTION_VARIANTS',
    '_MAX_HOST_INJECTION_URLS',
    '_NGINX_ALIAS_SEGMENTS',
    '_NGINX_TRAVERSAL_PAYLOADS',
    '_NGINX_ORACLE_PATTERN',
    '_GRAPHQL_ENDPOINTS',
    '_GRAPHQL_INTROSPECTION_QUERY',
    '_GRAPHQL_SIMPLE_QUERY',
    '_graphql_introspection_typeref',
    '_GRAPHQL_TYPEREF',
    '_GRAPHQL_FULL_INTROSPECTION',
    '_REDIRECT_PARAMS',
    '_REDIRECT_PROBE',
    '_MAX_REDIRECT_PROBE_URLS',
    '_CRLF_MARKER',
    '_CRLF_PAYLOADS',
    '_MAX_CRLF_PROBE_URLS',
    '_PRIVILEGED_ROLE_WORDS',
    '_REGISTER_BASE_PREFIXES',
    '_URL_IN_TEXT_RE',
    '_ENUM_FIELD_NAMES',
    '_INVALID_ENUM_VALUE',
    '_ORM_ERROR_RE',
    '_STATE_CHANGE_VERBS',
    '_RESET_IDENTIFIER_FIELDS',
    '_RESET_NEW_PASSWORD_FIELDS',
    '_OTP_RESPONSE_KEYS',
    '_OTP_VALUE_PAT',
    '_NOT_OTP',
    '_ID_PARAM_PAT',
    '_GENERIC_ID_PAT',
]


#: Cap on how many discovered URLs we feed a surface scanner (keeps a run bounded).
_MAX_SURFACE_URLS = 500
#: sqlmap is slow (per-param boolean/time/union confirmation), so we feed it a much
#: tighter slice of the parameterized surface than the template scanners.
_MAX_SQLMAP_URLS = 25
#: Hidden-parameter mining bounds for the deep pass (surface multiplier for the
#: injection/SSRF detectors). Kept tight so the read-only GET probes stay bounded.
_PARAMMINE_MAX_URLS = 15        # distinct base paths to mine
_PARAMMINE_MAX_PER_URL = 12     # discovered params kept per path
_PARAMMINE_BUDGET_S = 240       # shared wall-clock budget across all mines
#: User-Agent for the cheap liveness probe. Must NOT leak the scanner's identity —
#: a "vulnscan"/"leo" token in the UA is a free WAF fingerprint that gets the
#: probe (and then the whole scan) IP-banned before any host is captured.
_LIVENESS_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
)
#: Connection-level failure markers that signal the scanner IP got blocked (not a
#: DNS typo — those are caught by _validate_role_dns — and not a 4xx/5xx, which means
#: the host answered). Their appearance across multiple internal-client stages after
#: the target was reachable at crawl time is the fingerprint of a mid-scan WAF IP ban.
_BAN_MARKERS: tuple[str, ...] = (
    "unreachable", "connection attempts failed", "all connection attempts",
    "connection refused", "connection reset", "timed out", "connect timeout",
)
#: Takeover detectors that CONFIRM only via an out-of-band (OAST) callback and skip
#: entirely without a collector — kept explicit so the verdict can name exactly which
#: crits went untested rather than a vague "OAST off".
_OAST_GATED_STAGES: tuple[str, ...] = ("stored_xss_crossrole", "reset_poison", "log4shell")
#: Auto-detected "who am I" endpoints, probed with each role's session.
_PROFILE_PROBE_PATHS: tuple[str, ...] = (
    "/me", "/api/me", "/api/v1/me", "/rest/user/whoami", "/profile", "/account",
    "/api/account", "/api/user", "/api/users/me", "/user", "/whoami",
)
#: JWT claims that name the caller's object id (path-substitutable). Email is handled
#: separately as a canary marker, not a path id.
_ID_CLAIMS: frozenset[str] = frozenset(
    {"sub", "id", "user_id", "userid", "username", "uid", "uuid", "name"}
)
#: JSON keys whose value is the caller's object id.
_ID_KEYS: frozenset[str] = frozenset(
    {"id", "_id", "uuid", "guid", "username", "user_id", "userid", "pk", "objectid"}
)
#: A value is safe to substitute into a path if it looks like an id/slug/uuid
#: (no '@' — emails are canary markers, not path ids — no slashes/spaces).
_PATH_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-~]{0,63}$")
#: Only substitute into templates that plausibly address a user/owned object.
_OBJECT_PATH_HINTS: tuple[str, ...] = (
    "user", "account", "profile", "me", "basket", "cart", "order", "file",
    "customer", "member", "wallet", "address", "card", "ticket", "document",
)
_OBJECT_PARAM_HINTS: tuple[str, ...] = ("id", "user", "name", "uuid", "guid", "pk", "slug")
_MAX_SEEDED_OBJECT_URLS = 60
#: Privilege markers a self-service update endpoint must never accept from the client.
#: The first four are vertical privesc (become admin/staff); the ownership fields close
#: the Object-Rebinding BOLA class (arxiv 2605.25865, 2.4%) — a request that mutates its
#: own owner_id/tenant_id reassigns the object to (or reads it from) another tenant.
_MASSASSIGN_MARKERS: tuple[str, ...] = (
    "isAdmin", "is_admin", "role", "is_staff",
    "owner_id", "ownerId", "user_id", "userId", "account_id", "accountId",
    "company_id", "companyId", "tenant_id", "tenantId",
    "organization_id", "organizationId", "org_id", "orgId",
    "verified", "is_verified", "email_verified",
    "is_active", "subscription_tier", "plan",
    "credits", "balance", "discount",
)
#: Path fragments that identify a "self profile / account" endpoint (mass-assign target).
_PROFILE_HINTS: tuple[str, ...] = ("profile", "account", "/me", "settings", "/user")
#: Path fragments that identify a password-reset request endpoint (reset-poison target).
_RESET_HINTS: tuple[str, ...] = ("reset", "forgot", "recover")
#: Path SEGMENTS that identify a PUBLIC self-registration endpoint (register-privesc).
#: Exact-segment (not substring) so "/cash-register" / "/registered-users" don't match.
_REGISTER_SEGMENTS: frozenset[str] = frozenset({
    "register", "registration", "signup", "sign-up", "sign_up",
    "createaccount", "create-account", "create_account",
})
#: Privileged (field, value) pairs a public signup must never let the client set.
#: Reflecting any of these into the created account = mass-assignment privilege
#: escalation (open registration → admin — sotka, 99ballov, VAmPI BUG-4).
_REGISTER_PRIV_FIELDS: tuple[tuple[str, object], ...] = (
    ("admin", True), ("is_admin", True), ("isAdmin", True), ("is_staff", True),
    ("is_superuser", True), ("role", "admin"), ("roles", ["admin"]),
    ("account_type", "admin"), ("user_type", "admin"),
    ("verified", True), ("email_verified", True), ("is_active", True),
    ("subscription", "premium"), ("plan", "enterprise"),
)
# Patterns that identify credential material in an HTTP response body.
# Tokens (returned-via-IDOR class) first, then infrastructure secrets — the latter
# are the "leaked a DB connection string / .env" criticals ("база подключился").
_CRED_PATTERNS: tuple[re.Pattern, ...] = (
    re.compile(r'"type"\s*:\s*"silent_token"'),                                # VK silent_token
    re.compile(r'"silent_token"\s*:\s*"[A-Za-z0-9_\-]{30,}"'),               # VK token value
    re.compile(r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}'),  # JWT
    re.compile(r'"(?:access_token|refresh_token|api_key|secret_key)"\s*:\s*"[A-Za-z0-9_\-]{20,}"', re.I),
    re.compile(r'vk1\.[A-Za-z0-9_\-]{50,}'),                                  # VK long-form token
    re.compile(r'"token"\s*:\s*"[A-Za-z0-9_\-]{40,}"'),                       # generic long token
    # --- infrastructure / datastore credentials (leaked connection material) ---
    # DB/broker connection URI *with embedded credentials* (user:pass@host) — high signal.
    re.compile(r'(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://'
               r'[^\s:@/"\']+:[^\s:@/"\']+@[^\s/"\']+'),
    re.compile(r'AKIA[0-9A-Z]{16}'),                                          # AWS access key id
    re.compile(r'(?i)aws_secret_access_key\s*[=:]\s*["\']?[A-Za-z0-9/+]{40}'),  # AWS secret
    re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----'),  # private key
    re.compile(r'(?i)(?:DB_PASSWORD|DATABASE_URL|DB_CONNECTION|MYSQL_ROOT_PASSWORD|'
               r'POSTGRES_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|REDIS_PASSWORD)\s*[=:]\s*\S+'),
    re.compile(r'AIza[0-9A-Za-z_\-]{35}'),                                    # Google API key
    re.compile(r'sk_live_[0-9A-Za-z]{24,}'),                                  # Stripe secret key
    re.compile(r'xox[baprs]-[0-9A-Za-z\-]{10,}'),                             # Slack token
    re.compile(r'gh[pousr]_[0-9A-Za-z]{36,}'),                               # GitHub token
    # --- additional high-value secrets ---
    re.compile(r'firebase[^\n]{0,80}AIza[0-9A-Za-z_\-]{35}', re.I),          # Firebase API key
    re.compile(r'(?i)firebase_secret\s*[=:]\s*["\']?[A-Za-z0-9_\-]{20,}'),   # Firebase admin secret
    re.compile(r'AC[a-z0-9]{32}'),                                             # Twilio account SID
    re.compile(r'SK[a-z0-9]{32}'),                                             # Twilio auth token
    re.compile(r'key-[0-9a-zA-Z]{32}'),                                        # Mailgun API key
    re.compile(r'(?i)sendgrid[^\n]{0,80}SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}'),  # SendGrid
    re.compile(r'SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}'),               # SendGrid key
    re.compile(r'rk_live_[0-9A-Za-z]{24,}'),                                  # Stripe restricted key
    re.compile(r'(?i)secret[_\-]?key\s*[=:]\s*["\'][A-Za-z0-9_\-]{20,}["\']'),  # generic secret key
    re.compile(r'(?i)api[_\-]?secret\s*[=:]\s*["\'][A-Za-z0-9_\-]{20,}["\']'),  # generic API secret
    re.compile(r'ya29\.[0-9A-Za-z_\-]{20,}'),                                 # GCP OAuth2 token
    re.compile(r'1//[0-9A-Za-z_\-]{20,}'),                                    # GCP refresh token
    re.compile(r'(?i)private_key\s*:\s*"-----BEGIN'),                          # GCP service account
    # --- game-server admin credentials (RCON / ownerid) ---
    re.compile(r'ownerid\s+\S+', re.I),                                       # RCON ownerid password
    re.compile(r'rcon[_\s]?pass(?:word)?\s*[:=\s]\s*\S+', re.I),             # rcon_password / rconpass
    # Generic plaintext password hint in HTML/text (rustresort-class leak).
    re.compile(r'(?<!["\w])password["\s]*[:=]["\s]*["\']?\S{8,}', re.I),     # password: "hunter2"
)
# Bulk credential dump: a response carrying MANY records each with a password/hash
# field is a user-table dump (VAmPI /users/v1/_debug), not a single token echo. The
# single-token _CRED_PATTERNS above miss it; this counts password fields instead.
_BULK_CRED_RE: re.Pattern = re.compile(
    r'"(?:password|passwd|pwd|pass_?hash|password_?hash|hashed_password)"\s*:\s*"[^"]{3,}"',
    re.I,
)
#: ≥2 password fields in one response = a dump, not a single-account echo.
_BULK_CRED_MIN = 2
# Bulk PII dump: an unauthenticated response carrying MANY records each with personal
# data — but NO password/token field, so _BULK_CRED_RE and _CRED_PATTERNS both miss it.
# This is the a reference target /api-public/teachers/ (49 teachers: birthday, Skype, internal
# comments) and /api-public/invite/history/ (103k records: names, gender) class: a
# privacy breach with zero credential material. Count occurrences of SENSITIVE PII field
# KEYS across the body — a multi-record array trips the threshold, a single self-profile
# (/api/me → ~3 keys) stays under it, so legit "here's your own data" endpoints don't FP.
_PII_FIELD_RE: re.Pattern = re.compile(
    r'"(?:'
    r'e-?mail|phone|mobile|tel|'
    r'birth_?date|birthday|date_?of_?birth|dob|'
    r'passport|snils|inn|iin|tax_?id|ssn|'
    r'address|home_?address|postal_?code|zip_?code|'
    r'skype|telegram|whatsapp|'
    r'first_?name|last_?name|middle_?name|patronymic|full_?name|surname|'
    r'salary|passport_?number|card_?number|birth_?place|'
    # --- Phase 1.3: relation-prefixed PII (parent/guardian/emergency-contact class).
    # Curated relation words (not a blanket prefix wildcard — 'tel'/'dob' above are
    # short enough that a generic prefix would false-positive on unrelated words like
    # "hotel"/"cordob..."). Directly closes the neurokids.kz NKZ-01 class: an unrelated
    # caller's response carrying a CHILD's guardian contact info under a compound key
    # like "parentPhone"/"parentName" that the exact-match alternatives above miss.
    r'parent_?(?:phone|email|name)|guardian_?(?:phone|email|name)|'
    r'emergency_?(?:phone|email|contact)|next_?of_?kin_?(?:phone|email|name)|'
    r'mother_?(?:phone|email|name)|father_?(?:phone|email|name)|'
    r'spouse_?(?:phone|email|name)|contact_?(?:phone|email)'
    r')"\s*:\s*"?[^",}\]]',
    re.I,
)
# National-ID / financial keys — their presence alone escalates the leak to CRITICAL
# (direct identity/financial exposure, not merely contact PII).
_PII_NATIONAL_ID_RE: re.Pattern = re.compile(
    r'"(?:passport|passport_?number|snils|inn|iin|tax_?id|ssn|card_?number|salary)"\s*:',
    re.I,
)
#: ≥15 sensitive-PII key hits in one response = a multi-record dump. A single-user
#: self-profile carries only a handful, so it stays below this and never FPs.
_BULK_PII_MIN = 15
#: mass-scale leak (hundreds of records in one page) → CRITICAL regardless of field type.
_PII_MASS_SCALE = 200
# Sentry DSN — ``https://<publicKey>[:<secretKey>]@<...sentry...>/<projectId>``. Shipping
# it lets an attacker forge/inject events into the org's Sentry (log spoofing, phishing
# links in issue titles, quota exhaustion). Requiring "sentry" in the host keeps this
# zero-FP vs. a generic ``user:pass@host`` DB URI. a reference target C4 (DSN in system-config).
_SENTRY_DSN_RE: re.Pattern = re.compile(
    r'https?://[a-z0-9]{12,}(?::[a-z0-9]+)?@[a-z0-9.\-]*sentry[a-z0-9.\-]*(?::\d+)?/\d+',
    re.I,
)
# Curated JSON config/system endpoints probed IN ADDITION to the crawled surface, so a
# secret shipped in an API config body is caught even when discovery never linked the
# path (a reference target C4 /api/v1/system/system-config, C6 /api/v1/system/config).
_CONFIG_API_PATHS: tuple[str, ...] = (
    "/api/v1/system/config", "/api/v1/system/system-config",
    "/api/system/config", "/api/config", "/api/v1/config", "/api/v2/config",
    "/api/settings", "/api/v1/settings", "/api/public/config",
    "/api/frontend/config", "/config.json", "/config",
    "/api/v1/system/info", "/api/internal/config",
    "/_debug/vars", "/debug/vars",              # Go expvar
    "/api/v1/metadata", "/api/__debug__",
    "/.well-known/openid-configuration",        # OIDC discovery
    "/api/v2/app/info",
)
# HTTP methods that constitute a write operation (no-auth check is worth firing).
_WRITE_METHODS: frozenset[str] = frozenset(("PATCH", "PUT", "POST", "DELETE"))
# Sentinel payload for unauth write probes — non-destructive, identifiable.
_WRITE_SENTINEL = json.dumps({"__vulnscan__": "probe_unauth_write"}).encode()
# Max write endpoints probed per run (keeps the scan bounded).
_MAX_UNAUTH_WRITE_ENDPOINTS = 60
# --- insecure file upload (ACTIVE — uploads benign, marker-only PoC files) ----
# HTTP verbs that carry a body an upload can ride on.
_UPLOAD_METHODS: frozenset[str] = frozenset(("POST", "PUT"))
# Path / param tokens that mark an endpoint as a probable file-upload sink. Used
# both to select candidate endpoints and to guess the multipart field name.
_UPLOAD_HINT_RE = re.compile(
    r"upload|avatar|photo|image|img|attach|attachment|media|documents?|"
    r"files?|import|logo|picture|gallery|banner|cover|thumb(?:nail)?|"
    r"profile[-_]?pic",
    re.I,
)
# Multipart field names to try when the endpoint's own params give no hint.
_UPLOAD_FIELD_FALLBACKS: tuple[str, ...] = ("file", "upload", "image")
# Bounds — the product of these caps total upload attempts per run.
_MAX_UPLOAD_ENDPOINTS = 12
_MAX_UPLOAD_FIELDS = 2          # field names attempted per endpoint
_MAX_UPLOAD_ATTEMPTS = 80       # hard ceiling on POSTs across the whole stage
_MAX_UPLOAD_CONFIRM_URLS = 5    # candidate stored-file URLs fetched back per upload
# Endpoints that are *supposed* to accept an unauthenticated write — flagging them
# as "unauthenticated POST accepted" is a false positive (login/register/setup MUST
# take anonymous input; public intake forms too). A 200 here is by design, not BOLA.
# (CALIBRATION FP-2: DVWA /login.php + /setup.php were 2 fake CRITICALs.)
#
# Matched per SEGMENT with an exact compare (not substring): "/api/authors" must not
# match "auth", "/contacts" must not match "contact", "/api/tokens" must not match
# "token" — those are real write endpoints unauth_write MUST still test.
_AUTH_ONBOARDING_SEGMENTS: frozenset[str] = frozenset({
    "login", "signin", "sign-in", "log-in", "logout", "signout", "sign-out",
    "register", "registration", "signup", "sign-up", "sign_up", "setup",
    "install", "installer", "onboard", "onboarding",
    "auth", "authenticate", "authentication", "oauth", "oauth2", "oidc",
    "token", "session", "sso", "saml",
    "password", "passwd", "forgot", "reset", "verify", "activate",
    "subscribe", "newsletter", "contact", "feedback",
})
# Path-mutation suffixes that commonly defeat a proxy/WAF ACL on a 401/403 route.
_BYPASS_PATH_SUFFIXES: tuple[str, ...] = (
    "/", "/.", "//", "/./", ";/", "%2e/", "..;/", "%20", "%09",
    ".json", ".html", ".php", "?", "/?",
    "%2f", "..%2f", "/..;/", "%23", "#",   # more normalization tricks
    "/.", "/;", "/.;",                      # semicolon path parameter tricks
    "/%2e%2e/",                             # double-encoded traversal
    "/..%252f",                             # double URL-encoded slash
    "/%ef%bc%8f",                           # Unicode fullwidth solidus
)
# Header tricks that make a front proxy trust the request as internal/rewritten.
# "__PATH__" is replaced with the request path at send time.
_BYPASS_HEADERS: tuple[dict, ...] = (
    {"X-Original-URL": "__PATH__"},
    {"X-Rewrite-URL": "__PATH__"},
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Forwarded-Host": "127.0.0.1"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
    {"X-Originating-IP": "127.0.0.1"},
    {"X-Remote-IP": "127.0.0.1"},
    {"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Host": "localhost"},
    {"X-Real-IP": "127.0.0.1"},
    {"True-Client-IP": "127.0.0.1"},
    {"Forwarded": "for=127.0.0.1"},
    {"X-Forwarded-Proto": "https", "X-Forwarded-For": "127.0.0.1"},
    {"X-ProxyUser-Ip": "127.0.0.1"},           # Google Cloud internal
    {"X-Forwarded-Port": "443"},                # port confusion
    {"CF-Connecting-IP": "127.0.0.1"},          # Cloudflare spoof
    {"Fastly-Client-IP": "127.0.0.1"},          # Fastly spoof
)
# Identity-trust headers — a front proxy / app that trusts these as the caller's identity
# (WITHOUT verifying a JWT) is a proxy-trust auth bypass (a reference target P0-01). Consumed by
# ``_stage_header_identity_spoof``, which substitutes a REAL victim id at send time — never
# a literal placeholder, and never via the IP-spoof 403 path above.
_IDENTITY_SPOOF_HEADERS: tuple[str, ...] = (
    "X-User-Id", "X-User-ID", "X-UserId", "X-Auth-User", "X-Authenticated-User",
    "X-Forwarded-User", "X-Remote-User", "X-Consumer-Custom-Id",
)
# Max endpoints (that denied anonymous access) we attempt to bypass per run.
_MAX_BYPASS_ENDPOINTS = 25
# HTTP method override headers / params — some frameworks honour these to
# tunnel non-GET verbs from clients that can only do GET/POST.
_METHOD_OVERRIDE_HEADERS: tuple[dict, ...] = (
    {"X-HTTP-Method-Override": "GET"},
    {"X-Method-Override": "GET"},
    {"_method": "GET"},          # sent as query param (see authz_bypass logic)
)
#: Cap on how many discovered hosts the HTTP exposure engine fans out to.
_EXPOSURE_FANOUT_MAX_HOSTS = 15
#: shared distinctive tokens needed to call a direct-IP hit "the same app" as the apex.
_ORIGIN_MARKER_MIN = 2
_NUMERIC_ID_RE = re.compile(r"/(\d{1,12})(?:/|$|\?)")
# Action-BOLA: a UUID appearing as a path segment (an object id keyed by uuid, not int).
_UUID_PATH_RE = re.compile(
    r"/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$|\?)", re.I
)
# Action-BOLA sweep bound: iterate at most this many write endpoints (per-endpoint probes
# are the cost; the value is in covering the shape of the write surface, not exhausting it).
_ACTION_BOLA_MAX = 30
_DEV_LABEL_RE = re.compile(
    r"^(dev\d*|staging|stg|stage|test\d*|qa|uat|preprod|sandbox|sbx)(?:[-.]|$)"
)
# Sub-routes that frequently hang off an object id and get forgotten in authz.
_SUBRESOURCES: tuple[str, ...] = (
    "payment", "order", "checkout", "discount", "status", "items",
    "address", "shipping", "invoice", "receipt", "refund", "history",
)
# Payment / notification providers whose postback handlers often skip auth.
_WEBHOOK_PROVIDERS: tuple[str, ...] = (
    "tinkoff", "tinkov", "yookassa", "yoomoney", "sberbank", "sber",
    "cloudpayments", "robokassa", "dolyame", "stripe", "paypal",
    "tbroker", "poscredit", "prodamus", "paykeeper",
)
_WEBHOOK_HINTS: tuple[str, ...] = ("postback", "webhook", "callback", "notify", "ipn")
# Minimal structured payloads per provider (non-destructive: amount=0, id="test-0").
_WEBHOOK_PAYLOADS: dict[str, dict] = {
    "tinkoff": {"TerminalKey": "TEST", "Amount": 0, "OrderId": "test-0", "Status": "CONFIRMED"},
    "tinkov": {"TerminalKey": "TEST", "Amount": 0, "OrderId": "test-0", "Status": "CONFIRMED"},
    "yookassa": {"type": "notification", "event": "payment.succeeded",
                 "object": {"id": "00000000-0000-0000-0000-000000000000",
                            "amount": {"value": "0.00", "currency": "RUB"}}},
    "yoomoney": {"notification_type": "p2p-incoming", "operation_id": "test-0", "amount": "0.00"},
    "sberbank": {"mdOrder": "00000000-0000-0000-0000-000000000000",
                 "orderNumber": "test-0", "status": 1},
    "sber": {"mdOrder": "00000000-0000-0000-0000-000000000000",
             "orderNumber": "test-0", "status": 1},
    "cloudpayments": {"Id": 0, "Amount": 0, "Currency": "RUB", "Status": "Completed"},
    "robokassa": {"InvId": 0, "OutSum": "0.00", "ResultCode": 0},
    "dolyame": {"order_id": "test-0", "status": "completed", "amount": 0},
    "tbroker": {"application_id": "test-0", "status": "approved", "amount": 0},
    "poscredit": {"order_id": "test-0", "status": "approved", "amount": 0},
    "prodamus": {"order_id": "test-0", "status": "success", "payment_amount": "0.00"},
    "paykeeper": {"id": "test-0", "status": "success", "pay_amount": "0.00"},
    "stripe": {"type": "payment_intent.succeeded",
               "data": {"object": {"id": "pi_test_0", "amount": 0}}},
    "paypal": {"event_type": "PAYMENT.CAPTURE.COMPLETED",
               "resource": {"id": "TESTCAP0", "amount": {"total": "0.00"}}},
}
_WEBHOOK_PAYLOAD_DEFAULT: dict = {"event": "payment.completed", "order_id": "test-0", "amount": 0}
# Signature header name per provider (fallback: X-Signature).
_WEBHOOK_SIG_HEADERS: dict[str, str] = {
    "tinkoff": "X-Tinkoff-Signature",
    "tinkov": "X-Tinkoff-Signature",
    "yookassa": "X-Yandex-Checkout-Signature",
    "stripe": "Stripe-Signature",
    "paypal": "PAYPAL-TRANSMISSION-SIG",
    "cloudpayments": "Content-HMAC",
}
_WEBHOOK_SIG_HEADER_DEFAULT: str = "X-Signature"
# JSON fields whose integer value reveals object scale on a creation response.
_ID_FIELDS: tuple[str, ...] = (
    "id", "number", "order_id", "orderId", "cart_id", "cartId", "pk",
)
# --- Phase 1.2: IDOR via a QUERY-STRING id parameter (distinct from path ids) ----
_ID_QUERY_PARAM_RE = re.compile(
    r"^(?:id|(?:user|student|account|owner|customer|client|member|profile|target|patient|"
    r"donate|donation|order|item|product|post|message|entity|resource)_?id)$",
    re.I,
)
# --- Admin differential sweep ----------------------------------------------
# Probe every privileged-path endpoint under multiple identities (anonymous +
# a low-privilege provisioned/real role) and diff. The oracle is CONTENT-AWARE:
# a 200 alone is not enough (an SPA catch-all or a login page both return 200) —
# we require rendered admin-UI markers (or an admin-shaped JSON body) AND reject
# login pages / catch-all shells. Two decisive outcomes:
#   - anonymous reaches admin content  -> unauth admin panel/API (CRITICAL)
#   - low-priv reaches it, anon cannot  -> BFLA vertical privesc  (CRITICAL)
_ADMIN_SWEEP_MAX = 25
# Login-prompt markers → the panel is GATED (not open); reject.
_ADMIN_SWEEP_LOGIN_RE = re.compile(
    r'<input[^>]+type=["\']password["\']|name=["\'](?:password|passwd|pwd)["\']', re.I
)
# Rendered admin-UI markers → real privileged content (EN + RU).
_ADMIN_SWEEP_DASH_RE = re.compile(
    r'\b(log\s*out|sign\s*out|logout|dashboard|admin\s*panel|control\s*panel|'
    r'manage\s*users|user\s*management|add\s*new|create\s*user|delete\s*user|'
    r'администрир|панель\s*управлен|выйти|пользовател|управлен)\b', re.I
)
# Admin-shaped JSON keys → a privileged API response (need >=2 to fire).
_ADMIN_SWEEP_JSON_KEYS = (
    '"is_admin"', '"isadmin"', '"is_staff"', '"is_superuser"', '"role"', '"roles"',
    '"permissions"', '"users"', '"user_list"', '"all_users"', '"admin"',
)
# Client-rendered SPA shell markers — an HTML admin-marker match on such a body is chrome,
# not data (nav/i18n vocab ships to every route; a React login gate is invisible to the
# server-side password regex). A real unauth admin panel still fires via the JSON branch.
_SPA_SHELL_RE = re.compile(
    r'__NEXT_DATA__|id=["\']__next["\']|/_next/|data-reactroot|__NUXT__|'
    r'window\.__remixContext|ng-version=|data-server-rendered',
    re.I,
)
# --- Phase 1.4: credential-minting IDOR ------------------------------------
# A POST endpoint that takes {userId: ...} and MINTS an access artifact (auth
# token / deep-link / OTP) for that id — not merely returning that user's data —
# is sharper than an ordinary IDOR: getting it wrong doesn't leak a record, it
# hands out a working credential for someone else's account (neurokids.kz NKZ-05:
# POST /api/telegram/link {"userId": <victim>} -> {"deepLink": ".../start=<token>"}).
_CREDENTIAL_MINT_PATH_HINTS: tuple[str, ...] = (
    "telegram/link", "telegram/token", "telegram/deep-link", "telegram/deeplink",
    "telegram/bind", "telegram/connect", "auth/impersonate", "auth/magic-link",
    "auth/magiclink", "sso/token", "sso/exchange", "otp/send", "otp/generate",
    "link/generate", "invite/link", "auth/link", "session/create",
    "auth/token", "api/auth/register", "api/signup",
    "oauth/token", "api/v1/auth/token",
    "auth/social", "sso/callback",
)
_ID_BODY_FIELD_NAMES: tuple[str, ...] = (
    "userId", "user_id", "targetId", "target_id", "targetUserId", "target_user_id",
    "accountId", "account_id", "memberId", "member_id",
)
_CREDENTIAL_ARTIFACT_RE = re.compile(
    r'"(?:deepLink|deep_link|token|accessToken|access_token|otp|code|link|magicLink)"'
    r'\s*:\s*"[^"]{8,}"'
    r'|https?://t\.me/\S+\?start=',
    re.I,
)
_SECURITY_HEADERS_REQUIRED = {
    "Strict-Transport-Security": "HSTS missing — downgrade/MITM risk",
    "X-Content-Type-Options": "X-Content-Type-Options missing — MIME-sniffing risk",
    "X-Frame-Options": "X-Frame-Options missing — clickjacking risk",
    "Content-Security-Policy": "CSP missing — XSS escalation risk",
}
_SECURITY_HEADERS_BAD_VALUES = {
    # Header: (bad_substring, explanation)
    "Strict-Transport-Security": ("max-age=0", "HSTS disabled (max-age=0)"),
    "X-Frame-Options": ("ALLOWALL", "X-Frame-Options=ALLOWALL defeats clickjacking protection"),
}
_ERROR_STACK_TRACE_PATTERNS = (
    re.compile(r"Traceback \(most recent call last\)", re.I),       # Python
    re.compile(r"in\s+\S+\.(?:php|py|rb|java|go):\d+", re.I),     # file:line
    re.compile(r"at\s+\w[\w\.]+\([\w\.]+:\d+\)", re.I),             # Java/JS stack
    re.compile(r"#\d+\s+\S+\(\S+\.php:\d+\)", re.I),               # PHP trace
    re.compile(r"Exception\s+in\s+thread\s+", re.I),                # Java
    re.compile(r"RuntimeException|NullPointerException|NameError:", re.I),  # misc
    re.compile(r"Laravel\s+\|.*Exception", re.I),                   # Laravel Ignition
    re.compile(r"Symfony\s+Exception", re.I),                       # Symfony Whoops
    re.compile(r"Whoa!\s+There\s+was\s+an\s+error", re.I),         # Whoops
    re.compile(r"DEBUG = True", re.I),                              # Django debug mode
    re.compile(r"<title>500\s+Internal\s+Server\s+Error", re.I),    # Generic 500
)
_ERROR_TRIGGER_PATHS = (
    "/", "/api/", "/api/v1/", "/api/v1/null", "/api/undefined",
    "/%00", "/./", "/<>", "/' OR 1=1 --",
)
_S3_BUCKET_RE = re.compile(
    r"""
    (?:
        ([\w\-\.]+)\.s3(?:[.\-][\w\-]+)?\.amazonaws\.com |  # bucket.s3.region.amazonaws.com
        s3(?:[.\-][\w\-]+)?\.amazonaws\.com/([\w\-\.]+)  |  # s3.amazonaws.com/bucket
        ([\w\-\.]+)\.storage\.googleapis\.com             |  # GCS
        ([\w\-\.]+)\.blob\.core\.windows\.net             |  # Azure blob
        ([\w\-\.]+)\.r2\.cloudflarestorage\.com           |  # Cloudflare R2
        ([\w\-\.]+)\.digitaloceanspaces\.com              |  # DO Spaces
        ([\w\-\.]+)\.storage\.yandexcloud\.net            |  # Yandex Object Storage (vhost)
        storage\.yandexcloud\.net/([\w\-\.]+)             |  # Yandex (path-style)
        ([\w\-\.]+)\.website\.yandexcloud\.net            |  # Yandex static website
        ([\w\-\.]+)\.selstorage\.ru                       |  # Selectel storage
        ([\w\-\.]+)\.selcdn\.ru                           |  # Selectel CDN
        ([\w\-\.]+)\.hb\.bizmrg\.com                      |  # VK Cloud (Mail.ru) Hotbox
        ([\w\-\.]+)\.hb\.ru-msk\.vkcs\.cloud             |  # VK Cloud
        ([\w\-\.]+)\.object\.pscloud\.io                  |  # PS Cloud (MinIO-compatible)
        ([\w\-\.]+)\.obs\.[\w\-]+\.myhuaweicloud\.com     |  # Huawei OBS
        ([\w\-\.]+)\.oss-[\w\-]+\.aliyuncs\.com           |  # Alibaba OSS
        ([\w\-\.]+)\.cos\.[\w\-]+\.myqcloud\.com             # Tencent COS
    )
    """,
    re.VERBOSE | re.I,
)
# When we find a bucket reference, check if list access is open.
_S3_LIST_ORACLE = re.compile(
    r"<(?:ListBucketResult|EnumerationResults|Blobs)[^>]*>", re.I
)
_S3_ERROR_ORACLE = re.compile(
    r"<(?:Error|AccessDenied|NoSuchBucket)[^>]*>", re.I
)
# Object keys inside an open S3/GCS listing (S3 ``<Key>``, GCS ``<Name>``, Azure ``<Name>``).
_S3_KEY_RE = re.compile(r"<(?:Key|Name)>([^<]+)</(?:Key|Name)>", re.I)
# Files worth fetching from an OPEN bucket to secret-scan (extension or name signal).
_BUCKET_FILE_EXTS: tuple[str, ...] = (
    ".php", ".env", ".json", ".yml", ".yaml", ".xml", ".config", ".conf", ".ini",
    ".sql", ".txt", ".bak", ".backup", ".log", ".sh", ".py", ".rb", ".properties",
    ".pem", ".key", ".csv", ".cfg", ".js", ".ts", ".tfstate",
)
_BUCKET_FILE_HINTS: tuple[str, ...] = (
    "cred", "secret", "config", "backup", "dump", "password", "passwd", "env",
    "setting", "credential", "aws", "token", "key", "crm", "git", "database", "db",
)
_BUCKET_MAX_FILES = 15          # interesting files to fetch per open bucket
_BUCKET_MAX_RECURSE = 3         # open buckets to recurse into
_BUCKET_FILE_SCAN_BYTES = 250_000  # cap the bytes secret-scanned per file
_SSTI_PAYLOADS: tuple[tuple[str, str, str], ...] = (
    # (payload, expected_result, engine_hint)
    # Use 139*977=135803 — a 6-digit product that won't appear coincidentally in HTML
    # (the old 7*7=49 caused FPs on pages containing "49" in dropdowns, tables, etc.)
    ("{{139*977}}", "135803", "Jinja2/Twig/Nunjucks"),
    ("${139*977}", "135803", "Spring EL/Freemarker/EL"),
    ("<%= 139*977 %>", "135803", "ERB/JSP EL"),
    ("#{139*977}", "135803", "Ruby ERB"),
    ("{{7*'xqzpt'}}", "xqzptxqzptxqzptxqzptxqzptxqzptxqzpt", "Jinja2 (confirmed, not Twig)"),
    ("{139*977}", "135803", "Pebble"),
    ("*{139*977}", "135803", "Thymeleaf Spring EL"),
)
_SSTI_MAX_ENDPOINTS = 20
# --- login CAPTCHA UI-gate bypass (ACTIVE, Piece 2) --------------------------
# Piece 1 (the provisioner) proves the signup captcha is a UI-only gate. This stage
# covers the OTHER gate the same widget usually fronts — login — where the payoff is
# credential stuffing / password brute-force rather than mass account creation.
#
# Oracle (HIGH, differential): a login PAGE embeds a captcha widget, yet the login API
# processes a submission that carries NO captcha token — the server reached credential
# validation (returned an auth-shaped 200/400/401/422) instead of a captcha wall
# (403/429 + a captcha marker). Bogus creds are used, so nothing is ever authenticated;
# we only prove the token is not enforced server-side. That is reachable surface, not a
# working login, so it caps at HIGH — a CRIT would need an observed authenticated
# session (a known account), which this anonymous stage cannot produce.
_LOGIN_SEGMENTS: frozenset[str] = frozenset({
    "login", "signin", "sign-in", "log-in", "authenticate", "session", "sessions",
})
# Login-page URLs to fetch when looking for the widget that fronts the login flow.
_LOGIN_PAGE_PATHS: tuple[str, ...] = ("/login", "/signin", "/sign-in", "/account/login")
# Response markers that mean "captcha wall" — the gate is enforced, NOT bypassed.
_CAPTCHA_BLOCK_MARKERS: tuple[str, ...] = (
    "captcha", "recaptcha", "g-recaptcha", "turnstile", "hcaptcha",
    "verify you are human", "are you a robot", "challenge",
)
# Captcha field names a real login form submits — the stage OMITS all of these.
_CAPTCHA_FIELD_NAMES: tuple[str, ...] = (
    "g-recaptcha-response", "h-captcha-response", "cf-turnstile-response",
    "captcha", "captcha_token", "recaptcha", "recaptchaToken", "smart-token",
)
_LOGIN_GATE_MAX_ENDPOINTS = 10
_HPP_MAX_ENDPOINTS = 25
_HPP_DIFFERENTIAL_THRESHOLD = 0.5  # body-similarity ratio below which we flag
# --- plaintext password in an API response (Phase 1.1) ---------------------
# A password-shaped field carrying a value that is NOT hash-formatted is a
# finding on a SINGLE occurrence — unlike the bulk-dump oracle above, scale
# doesn't matter: one plaintext password returned via an API is never legitimate.
_PASSWORD_FIELD_VALUE_RE = re.compile(
    r'"(?:password|passwd|pwd|pass_?hash|password_?hash|hashed_password|'
    r'password_?string)"\s*:\s*"([^"]{1,200})"',
    re.I,
)
#: Common hash-value shapes we must NOT flag (bcrypt/argon2/md5-crypt/sha-crypt/hex digest).
_HASH_LIKE_VALUE_RE = re.compile(
    r'^\$2[aby]\$|^\$argon2|^\$1\$|^\$5\$|^\$6\$|^[a-f0-9]{32}$|^[a-f0-9]{64}$|^[a-f0-9]{128}$',
    re.I,
)
# Static build artifacts (JS/CSS/maps/fonts/images) whose bodies are public by design.
_STATIC_ASSET_PATH_RE = re.compile(
    r'\.(?:js|mjs|cjs|jsx|ts|tsx|css|map|woff2?|ttf|otf|eot|svg|png|jpe?g|gif|webp|'
    r'ico|wasm|mp4|webm)(?:\?|$)',
    re.I,
)
# Patterns that look like API paths inside a source map's "sources" array.
_SOURCEMAP_API_PATH_RE = re.compile(
    r'(?:fetch|axios|request|api)\s*\(\s*[`"\'](/[a-zA-Z0-9/_\-{}]+)[`"\']|'
    r'["\']path["\'\s]*:\s*["\']([/][a-zA-Z0-9/_\-{}:]+)["\']|'
    r'"((?:/api|/v\d|/graphql|/admin|/rest|/internal)[a-zA-Z0-9/_\-{}:.?=&]+)"',
    re.I,
)
_SOURCEMAP_EXTENSIONS = (".js", ".ts", ".css", ".jsx", ".tsx", ".mjs")
_SOURCEMAP_ORACLE = re.compile(
    r'"(?:sources|sourcesContent|sourceRoot|mappings)"\s*:', re.I
)
# Vite/webpack dev server left running in prod: it serves raw .tsx/.vue SOURCE directly
# (with inline base64 source maps), so the ".map sibling" probe above misses it entirely.
_VITE_DEV_PATHS: tuple[str, ...] = (
    "/@vite/client", "/src/main.tsx", "/src/main.ts", "/src/main.jsx",
    "/src/index.tsx", "/src/App.vue",
)
_VITE_SOURCE_EXTS: tuple[str, ...] = (".tsx", ".jsx", ".vue", ".ts")
# Markers that a 200 body is raw ES-module / SFC source, not a bundled/minified artifact.
_VITE_SOURCE_RE = re.compile(
    r"(?:\bimport\s|\bexport\s|from\s+['\"][^'\"]+['\"]|<template[>\s]|/@vite/|"
    r"createApp\(|defineComponent)"
)
_INLINE_MAP_RE = re.compile(
    r"sourceMappingURL=data:application/json;(?:charset=[\w\-]+;)?base64,", re.I
)
_HOST_INJECTION_PROBE = "host-injection-probe.leo.invalid"
_HOST_INJECTION_VARIANTS = (
    # Direct Host header override.
    {"Host": _HOST_INJECTION_PROBE},
    # Proxy/routing headers that some back-ends trust for canonical host.
    {"X-Forwarded-Host": _HOST_INJECTION_PROBE},
    {"X-Host": _HOST_INJECTION_PROBE},
    {"X-Forwarded-Server": _HOST_INJECTION_PROBE},
    # Line-folded double-header (some parsers take the second value).
    {"Host": "app.test", "X-Forwarded-Host": _HOST_INJECTION_PROBE},
)
_MAX_HOST_INJECTION_URLS = 3   # test only apex + top-2 paths (avoid flooding)
# Nginx off-by-slash: path segments that begin a potential alias block.
# We probe /<segment>../../../etc/passwd  — if served, Nginx alias is misconfigured.
_NGINX_ALIAS_SEGMENTS = (
    "static", "assets", "media", "files", "uploads", "images", "css", "js",
    "public", "resources", "storage", "content", "dist", "build", "www",
)
_NGINX_TRAVERSAL_PAYLOADS = ("../etc/passwd", "..%2fetc%2fpasswd", "..%252fetc%252fpasswd")
_NGINX_ORACLE_PATTERN = re.compile(r"root:\w*:[0-9]", re.I)
_GRAPHQL_ENDPOINTS = (
    "/graphql", "/graphiql", "/api/graphql", "/v1/graphql", "/v2/graphql",
    "/gql", "/graphql/console", "/playground", "/api/v1/graphql",
)
_GRAPHQL_INTROSPECTION_QUERY = '{"query":"{__schema{queryType{name}}}"}'
_GRAPHQL_SIMPLE_QUERY = '{"query":"{__typename}"}'
def _graphql_introspection_typeref(depth: int = 7) -> str:
    """Nested ``ofType`` chain for an introspection TypeRef.

    schema_ingest.graphql walks ``ofType`` to unwrap NON_NULL/LIST wrappers, so a
    flat ``type{name kind}`` renders every ``[User]``/``ID!`` as ``?``. Seven levels
    covers realistic ``NON_NULL[LIST[NON_NULL[Named]]]`` wrapping.
    """
    node = "kind name"
    for _ in range(depth):
        node = "kind name ofType{" + node + "}"
    return node
# The old query requested neither field ``args`` nor nested ``ofType`` — so
# schema_ingest recovered ZERO producer→consumer links and the downstream
# cross-principal GraphQL BOLA stage silently skipped on every target that
# wasn't manually ``ingest_schema``'d. Pull args + inputFields with fully-nested
# type refs so the auto-BOLA stage actually gets a linked schema.
_GRAPHQL_TYPEREF = _graphql_introspection_typeref()
_GRAPHQL_FULL_INTROSPECTION = (
    '{"query":"{'
    '__schema{'
    'queryType{name} mutationType{name} '
    'types{name kind '
    'fields{name args{name type{' + _GRAPHQL_TYPEREF + '}} '
    'type{' + _GRAPHQL_TYPEREF + '}} '
    'inputFields{name type{' + _GRAPHQL_TYPEREF + '}}'
    '}'
    '}'
    '}"}'
)
# Redirect parameter names that frequently carry a URL the server 302s/301s to.
_REDIRECT_PARAMS = (
    "redirect", "url", "next", "return", "return_to", "returnTo",
    "redirect_to", "redirectTo", "redirect_url", "redirectUrl",
    "goto", "go", "target", "destination", "dest", "continue",
    "callback", "callbackUrl", "callback_url",
    "from", "from_url", "forward", "forwarded",
    "location", "ref", "referrer",
    "return_url", "success_url", "rurl", "r",
    "RelayState",                               # SAML relay
)
_REDIRECT_PROBE = "https://vulnscan-redirect-test.invalid/"
_MAX_REDIRECT_PROBE_URLS = 30
_CRLF_MARKER = "X-Injected-By-VulnScan"
_CRLF_PAYLOADS = (
    # URL-encoded CRLF variants — different implementations decode different ones.
    "%0d%0a",
    "%0D%0A",
    "%0d%0a%20",     # with leading space so header is syntactically valid
    "%E5%98%8D%E5%98%8A",   # overlong UTF-8 for \r\n
    "%0d%0a%09",     # CR LF TAB (also splits headers in some servers)
)
_MAX_CRLF_PROBE_URLS = 20
# --- Phase 1.5: dedicated privileged-role registration paths ---------------
# example.com: /api/v1/knowledge/register/administrator was a SEPARATE,
# undiscovered (unlinked from any UI) endpoint that creates an admin account
# directly — not a mass-assignment field smuggled into the normal /register.
# _detect_register_url only finds what the crawler already discovered; this
# probes a curated set of role-suffixed candidates directly, the same
# generated-path convention already used for _CONFIG_API_PATHS/webhook_audit.
_PRIVILEGED_ROLE_WORDS: tuple[str, ...] = (
    "administrator", "admin", "staff", "moderator", "teacher", "manager", "superuser",
)
_REGISTER_BASE_PREFIXES: tuple[str, ...] = (
    "/api/v1/register", "/api/register", "/api/v1/auth/register", "/api/auth/register",
    "/auth/register", "/register", "/api/v1/signup", "/api/signup", "/signup",
)
# --- Phase 2.2: upload Content-Type trust -> stored XSS on the origin ------
# neurokids.kz NKZ-02: /api/upload served files back with the CLIENT-supplied
# Content-Type — uploading a .html file with type=text/html turned it into a
# fully executable page on the platform's own origin (no sandbox domain).
_URL_IN_TEXT_RE = re.compile(r'["\'](/[\w./?%&=+-]{3,300}|https?://[\w./?%&=+-]{3,300})["\']')
# --- Phase 1.7: ORM/schema error disclosure via an invalid enum value ------
_ENUM_FIELD_NAMES: tuple[str, ...] = ("type", "status", "role", "category", "kind", "state")
# Per-process randomized enum-probe marker — see idor_bola for rationale.
_INVALID_ENUM_VALUE = f"__invalid_enum_probe_{secrets.token_hex(4)}__"
_ORM_ERROR_RE = re.compile(
    r'PrismaClientValidationError|PrismaClientKnownRequestError|'
    r'Invalid `prisma\.\w+\.\w+\(\)`|'
    r'SequelizeValidationError|SequelizeDatabaseError|'
    r'org\.hibernate\.|javax\.persistence\.|'
    r'django\.db\.utils\.|django\.core\.exceptions\.ValidationError|'
    r'ActiveRecord::\w+(?:Error|Invalid)|'
    r'sqlalchemy\.exc\.\w+Error|'
    r'at Object\.<anonymous>[^\n]{0,120}node_modules|'
    r'/node_modules/[\w@./-]+\.js:\d+',
    re.I,
)
# --- Phase 2.3: a state-changing action also fires via plain GET -----------
# If a write-declared action (delete/approve/confirm/...) also responds to a
# bare GET, it can be triggered by a plain link or <img src> — CSRF without a
# form, no JS, no user interaction beyond opening a URL (the same low-friction
# class as NKZ-05's Telegram deep-link click).
_STATE_CHANGE_VERBS: tuple[str, ...] = (
    "delete", "remove", "update", "approve", "reject", "confirm", "cancel",
    "activate", "deactivate", "ban", "unban", "archive", "restore", "publish",
    "unpublish", "close", "resolve",
)
# --- Phase 2.1: password reset accepted with NO token verification ---------
# neurokids.kz: POST /api/auth/forgot-password {"login": ..., "newPassword": ...}
# overwrote the password IMMEDIATELY — no code/token round-trip at all. Distinct
# from reset_poison (which needs the token to be built from a poisoned Host
# header and delivered via OAST): here there is no token step to poison, the
# endpoint just trusts the request outright. SAFETY: only ever tested against a
# 'prov_'-prefixed role — an account leo itself created via the public
# signup — never a real operator-configured identity, so changing its password
# has zero real-world consequence.
_RESET_IDENTIFIER_FIELDS: tuple[str, ...] = ("login", "email", "username")
_RESET_NEW_PASSWORD_FIELDS: tuple[str, ...] = ("newPassword", "new_password", "password")
# ---------------------------------------------------------------------------
# OTP / secret-code-in-response disclosure detector
# ---------------------------------------------------------------------------
_OTP_RESPONSE_KEYS = re.compile(
    r'\b(code|otp|pin|secret|token|verification_code|confirm_code|sms_code|'
    r'email_code|auth_code|access_code|reset_code|activation_code|'
    r'invite_code|referral_code)\b',
    re.IGNORECASE,
)
_OTP_VALUE_PAT = re.compile(r'^[A-Za-z0-9]{4,16}$')
_NOT_OTP = re.compile(
    r'^(true|false|null|undefined|ok|error|success|fail|done|'
    r'application/json|text/html|utf-8)$', re.IGNORECASE
)
# ---------------------------------------------------------------------------
# Aggressive BOLA parameter sweep — test ALL body/query params that look like
# object IDs with IDs from other accounts or sequential neighbors
# ---------------------------------------------------------------------------
_ID_PARAM_PAT = re.compile(
    r'\b(?:profile_id|user_id|account_id|order_id|post_id|item_id|'
    r'resource_id|object_id|entity_id|doc_id|message_id|chat_id|'
    r'payment_id|invoice_id|ticket_id|review_id|comment_id|'
    r'listing_id|product_id|booking_id)\b',
    re.IGNORECASE,
)
_GENERIC_ID_PAT = re.compile(r'\b(id|_id)\b', re.IGNORECASE)
