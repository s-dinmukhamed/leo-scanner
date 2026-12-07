"""Verification rules: per-finding-type safe re-checks.

Each rule decides whether it ``applies`` to a candidate finding and, if so,
performs a read-only verification returning an :class:`Outcome`. Rules are tried
in order; the first that applies wins. Add a rule by appending one to
:data:`DEFAULT_RULES`.

Every probe is a GET; rules never submit data or repeat a write. They inspect only
status codes, response length, header *presence*, and body *similarity* — never
the content itself.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Awaitable, Callable, Optional

from ..models import OracleType, Severity
from ..readback import classify_readback
from .models import VerificationStatus, VerifyConfig


@dataclass
class Probe:
    """Transient result of one GET re-check. Body is used then discarded."""

    status: int
    length: int
    body: str
    headers: dict[str, str] = field(default_factory=dict)

    @property
    def is_2xx(self) -> bool:
        return 200 <= self.status < 300


@dataclass
class Candidate:
    """A source finding normalized for verification."""

    source: str           # nuclei | ffuf | access_control | bola | jwtaudit | …
    finding_id: str
    title: str
    kind: str             # scanner category or access-control type
    severity: Severity
    url: Optional[str]
    method: str = "GET"
    tags: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)
    oracle_type: OracleType = OracleType.CONTRACT


@dataclass
class Outcome:
    """A rule's verdict for a candidate."""

    status: VerificationStatus
    confidence: float
    explanation: str
    checks: list[str] = field(default_factory=list)


@dataclass
class VerifyContext:
    """What a rule needs to perform safe checks."""

    config: VerifyConfig
    #: ``probe(principal_or_None, url) -> Probe | None`` (None on error/out-of-scope).
    probe: Callable[[Optional[str], str], Awaitable[Optional[Probe]]]
    #: Active mode: rules MAY re-issue the finding's own (state-changing) method to
    #: prove exploitation, not just a read-only GET. Off = the historical GET-only
    #: verifier. Turned on for staging/aggressive runs (operator opt-in).
    active: bool = False
    #: ``active_probe(principal, method, url, json=, content=, headers=) -> Probe|None``
    #: — a single non-GET, in-scope, possibly state-changing re-check. Only wired when
    #: ``active`` is on. ``None`` in read-only mode.
    active_probe: Optional[Callable[..., Awaitable[Optional[Probe]]]] = None

    @staticmethod
    def similarity(a: str, b: str) -> float:
        return SequenceMatcher(None, a, b).quick_ratio()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_C = VerificationStatus.CONFIRMED
_P = VerificationStatus.POTENTIAL
_F = VerificationStatus.FALSE_POSITIVE

_SENSITIVE_TOKENS = (".git", ".env", "backup", ".sql", ".bak", "phpinfo", "admin")
_EXPOSURE_TAGS = {"exposure", "exposed", "disclosure", "misconfig", "tech"}


def guess_missing_header(title: str) -> Optional[str]:
    """Map a 'missing security header' finding title to the header name."""
    t = title.lower()
    if "content-security-policy" in t or "csp" in t:
        return "content-security-policy"
    if "strict-transport" in t or "hsts" in t:
        return "strict-transport-security"
    if "x-frame" in t or "clickjack" in t:
        return "x-frame-options"
    if "x-content-type" in t:
        return "x-content-type-options"
    if "referrer-policy" in t:
        return "referrer-policy"
    if "permissions-policy" in t:
        return "permissions-policy"
    return None


def _principal_arg(name: Optional[str]) -> Optional[str]:
    """Map an access-control principal label to the probe's principal argument."""
    return None if name in (None, "anonymous") else name


def _observer_for(c: "Candidate", accused: Optional[str]) -> Optional[str]:
    """An involved principal that is NOT the accused attacker — the independent vantage
    used to cross-confirm a write. ``None`` when only the attacker is known (no second
    identity to observe the effect with)."""
    for p in c.extra.get("involved_principals") or []:
        if p and p != "anonymous" and p != accused:
            return p
    return None


def _write_markers(body: object) -> list[str]:
    """Distinctive values WE submitted in the write body, to look for in an independent
    read-back. A value we wrote reappearing in another identity's view of the object is
    proof the write persisted and is cross-user-visible — not a queue-ack or an
    accept-and-ignore 200. Short/common values are dropped (``markers_in`` min-length)."""
    out: list[str] = []
    if isinstance(body, dict):
        for v in body.values():
            if isinstance(v, (str, int)) and len(str(v)) >= 6:
                out.append(str(v))
    elif isinstance(body, str) and len(body) >= 6:
        out.append(body)
    return out


def _bogus_sibling(url: str) -> str:
    """A same-directory non-existent URL, to detect an SPA catch-all that 200s anything."""
    from urllib.parse import urlparse, urlunparse
    import uuid

    p = urlparse(url or "")
    base_path = p.path.rsplit("/", 1)[0] if "/" in p.path else ""
    return urlunparse(p._replace(path=f"{base_path}/zz-{uuid.uuid4().hex[:12]}-noexist", query=""))


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


class VerificationRule(ABC):
    """Base class for a verification rule."""

    name: str = "rule"

    @abstractmethod
    def applies(self, c: Candidate) -> bool:
        """Return ``True`` if this rule should verify ``c``."""

    @abstractmethod
    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        """Perform the safe re-check and return a verdict."""


class OastRule(VerificationRule):
    """OAST findings: confirmed only with a real out-of-band callback.

    The proof is a unique per-request token that reached our self-hosted collector,
    emitted by the vulnerable server itself — unforgeable, so no re-probe is needed
    or wanted (re-firing a blind payload could be an active action). A blind
    template that matched but produced **no** callback stays ``potential``.
    """

    name = "oast-callback"

    def applies(self, c: Candidate) -> bool:
        return c.oracle_type is OracleType.OAST

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        cid = c.extra.get("oast_correlation_id")
        if cid:
            return Outcome(
                _C, 0.99,
                f"OAST oracle: out-of-band callback received (correlation id {cid}). "
                "The vulnerable server reached our self-hosted collector — unforgeable proof.",
                [f"oob-callback:{cid}"],
            )
        return Outcome(
            _P, 0.5,
            "Blind template matched but no out-of-band callback was correlated; "
            "cannot confirm without an OAST interaction — left as potential.",
            ["no-oob-callback"],
        )


class ServiceExposureRule(VerificationRule):
    """Confirm an unauthenticated network service from its captured probe verdict.

    The engine already content-verified the service and distinguished EXPOSED from
    PROTECTED (auth-required → never emitted). Re-probing a raw TCP datastore isn't
    possible through the HTTP-only verifier, so — like the OAST/JWT oracles — the
    detection-time probe IS the proof. A possible-honeypot verdict stays ``potential``.
    """

    name = "service-exposure"

    def applies(self, c: Candidate) -> bool:
        return c.source == "service_exposure"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        verdict = c.extra.get("verdict")
        indicator = c.extra.get("indicator") or {}
        if "honeypot" in c.tags or verdict == "honeypot":
            return Outcome(
                _P, 0.5,
                "Service answered but the banner looks unrealistic; possible honeypot — "
                "left as potential for manual review.",
                [f"indicator={indicator}"],
            )
        if verdict == "exposed":
            return Outcome(
                _C, 0.95,
                "CONTENT oracle: the service answered with data and required no "
                f"authentication (indicator {indicator}). Unauthenticated exposure confirmed.",
                [f"indicator={indicator}"],
            )
        return Outcome(
            _P, 0.4,
            "Service exposure could not be re-confirmed from the captured verdict.",
            [],
        )


class SsrfMetadataRule(VerificationRule):
    """SSRF→metadata: the reflected metadata/credential markers are the proof.

    The engine only emits a finding when the response reflected cloud metadata or
    credential markers (or an OAST callback fired). Re-issuing the SSRF is an active
    action we avoid, so — like the content/OAST oracles elsewhere — the detection-time
    evidence confirms it. Credential markers ⇒ critical.
    """

    name = "ssrf-metadata"

    def applies(self, c: Candidate) -> bool:
        return c.source == "ssrf_metadata"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if c.oracle_type is OracleType.OAST:
            cid = c.extra.get("oast_correlation_id")
            if cid:
                return Outcome(_C, 0.97,
                               f"OAST oracle: blind SSRF callback received ({cid}).",
                               [f"oob-callback:{cid}"])
            return Outcome(_P, 0.5, "Blind SSRF suspected but no callback correlated.", [])
        markers = c.extra.get("content_markers") or []
        if any(m in ("AccessKeyId", "SecretAccessKey", "access_token") for m in markers):
            return Outcome(_C, 0.98,
                           f"CONTENT oracle: cloud CREDENTIALS reflected via SSRF (markers {markers}).",
                           [f"markers={markers}"])
        if markers:
            return Outcome(_C, 0.9,
                           f"CONTENT oracle: cloud metadata reflected via SSRF (markers {markers}).",
                           [f"markers={markers}"])
        return Outcome(_P, 0.4, "SSRF suspected but no decisive marker captured.", [])


class GraphqlRule(VerificationRule):
    """GraphQL findings proved by a deterministic yes/no (BINARY).

    Introspection (``__schema`` returned types) and query batching (an array request
    answered with an array) are both captured at detection time — the response shape
    is the proof, so no re-probe is needed.
    """

    name = "graphql"

    def applies(self, c: Candidate) -> bool:
        return c.source == "graphql"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if c.extra.get("introspection") is True or "introspection" in c.tags:
            return Outcome(_C, 0.95,
                           "BINARY oracle: GraphQL introspection is enabled (__schema returned types).",
                           ["introspection=on"])
        if "batching" in c.tags:
            return Outcome(_C, 0.9,
                           "BINARY oracle: GraphQL query batching is accepted (array → array).",
                           ["batching=on"])
        return Outcome(_P, 0.4, "GraphQL issue not deterministically confirmed.", [])


class MassAssignRule(VerificationRule):
    """Mass-assignment privesc proved by a control-vs-test differential.

    The provisioner registered a normal control account and a test account that
    smuggled an admin field, then re-read both profiles. If the test account's
    admin marker is set while the control's is not, the escalation is real — a
    deterministic differential, like the JWT MATH oracle, so no re-probe is needed.
    The same applies to mass-assignment on update endpoints (source ``massassign``).
    """

    name = "mass-assign-differential"

    def applies(self, c: Candidate) -> bool:
        return c.source in ("provisioner", "massassign") and "mass-assignment" in c.tags

    _META_KEYS = {"role", "phase", "repeats", "confidence"}

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        diff = c.extra.get("differential") or {}
        control = diff.get("control") or {}
        test = diff.get("test") or {}
        # The escalation marker is any non-metadata key that flipped false→true.
        marker = next(
            (k for k in test
             if k not in self._META_KEYS and bool(test.get(k)) and not bool(control.get(k))),
            None,
        )
        if marker is not None:
            return Outcome(
                _C, 0.95,
                f"DIFFERENTIAL oracle: a smuggled field set the test object's '{marker}' "
                "while the control's stayed false — self-service privilege escalation confirmed.",
                [f"control={control}", f"test={test}"],
            )
        return Outcome(
            _P, 0.5,
            "Mass-assignment attempted but escalation not demonstrated by the "
            "control/test differential; left as potential.",
            [],
        )


class JwtAuditRule(VerificationRule):
    """JWT audit findings proved by offline MATH oracle — auto-confirmed.

    The scanner already cracked the HMAC secret or detected alg=none — both are
    deterministic offline operations with zero false-positive rate. No re-probe
    is needed; the proof artefact is in the finding itself.
    """

    name = "jwtaudit-math"

    def applies(self, c: Candidate) -> bool:
        return c.source == "jwtaudit"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        return Outcome(
            _C, 0.99,
            "MATH oracle: JWT vulnerability proved by offline cryptographic computation "
            "(secret cracked / alg=none / missing exp). Deterministic — zero FP.",
            ["offline-math-verification"],
        )


class TlsAuditRule(VerificationRule):
    """TLS audit findings proved by the handshake itself — a deterministic BINARY oracle.

    The engine captured the facts at detection time (a deprecated protocol completed a
    handshake, the server accepted a weak cipher, or the certificate failed validation).
    Re-deriving these through the HTTP-only verifier isn't possible, and re-handshaking
    adds nothing — like the OAST/service-exposure oracles, the detection-time evidence
    IS the proof, so the finding is confirmed.
    """

    name = "tls-audit"

    def applies(self, c: Candidate) -> bool:
        return c.source == "tlsaudit"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        return Outcome(
            _C, 0.95,
            "BINARY oracle: transport-security weakness proved deterministically by the TLS "
            "handshake / certificate captured at detection (deprecated protocol negotiated, "
            "weak cipher accepted, or invalid certificate). Re-verifiable — confirmed.",
            ["tls-handshake-evidence"],
        )


class OauthAuditRule(VerificationRule):
    """OAuth audit findings.

    The account-takeover proof is behavioural and decisive: the authorization endpoint
    *honored* an unregistered, attacker-controlled ``redirect_uri`` (the response was
    redirected to our marker host). That observation is the proof — re-probing the same
    GET adds nothing — so a ``oauth-confirmed``-tagged finding is confirmed. Metadata
    indicators and deferred-validation reflections are advisory and stay ``potential``.
    """

    name = "oauth-audit"

    def applies(self, c: Candidate) -> bool:
        return c.source == "oauthaudit"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if "oauth-confirmed" in c.tags:
            return Outcome(
                _C, 0.93,
                "BINARY oracle: the authorization endpoint honored an unregistered, "
                "attacker-controlled redirect_uri — the OAuth code/token would be delivered to "
                "the attacker (account takeover). Deterministic from the redirect target.",
                ["redirect_uri-honored"],
            )
        return Outcome(
            _P, 0.5,
            "OAuth misconfiguration indicator (metadata / deferred redirect validation); not "
            "decisively confirmable read-only — left as potential for manual review.",
            [],
        )


class SubdomainTakeoverRule(VerificationRule):
    """Subdomain-takeover findings.

    The engine only emits when the proof is decisive: the service served its
    unclaimed-resource fingerprint, or the CNAME target NXDOMAINs on a claimable
    service. That observation IS the proof — the confirming GET already hit the
    third-party service — so a ``takeover-confirmed``-tagged finding is confirmed
    with no re-probe (the same low-FP discipline as the OAST / service-exposure oracles).
    """

    name = "subdomain-takeover"

    def applies(self, c: Candidate) -> bool:
        return c.source == "subtakeover"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if "takeover-confirmed" in c.tags:
            verdict = c.extra.get("verdict", "vulnerable")
            return Outcome(
                _C, 0.95,
                "CONTENT oracle: the delegated third-party service is claimable "
                f"(verdict={verdict}) — an attacker can serve content from this trusted "
                "subdomain. Deterministic from the service's unclaimed-resource response.",
                [f"verdict={verdict}"],
            )
        return Outcome(
            _P, 0.5,
            "Dangling-delegation indicator without a decisive claimable fingerprint; "
            "left as potential for manual review.",
            [],
        )


class CorsRule(VerificationRule):
    """CORS misconfiguration findings.

    The decisive case — the server reflected an attacker-controlled (or ``null``)
    Origin together with ``Allow-Credentials: true`` — is proven by the response
    headers already captured at detection time; re-issuing the same benign GET adds
    nothing. So a ``cors-confirmed``-tagged finding is confirmed. Wildcard/no-creds
    reflections are advisory and stay ``potential``.
    """

    name = "cors"

    def applies(self, c: Candidate) -> bool:
        return c.source == "cors"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if "cors-confirmed" in c.tags:
            verdict = c.extra.get("verdict", "reflected_origin_with_credentials")
            return Outcome(
                _C, 0.93,
                "BINARY oracle: the server reflected an attacker-controlled Origin with "
                f"Allow-Credentials: true (verdict={verdict}) — any site can read the victim's "
                "authenticated responses. Deterministic from the captured CORS headers.",
                [f"verdict={verdict}"],
            )
        return Outcome(
            _P, 0.5,
            "Permissive CORS posture (wildcard / no-credentials reflection); not decisively "
            "credential-readable — left as potential for manual review.",
            [],
        )


class WebInjectRule(VerificationRule):
    """SSTI / LFI injection findings.

    Both classes carry a deterministic oracle proven at detection time: SSTI returned
    the computed product of a random multiplication (template evaluated, MATH oracle);
    LFI returned a system file's signature content (CONTENT oracle). Re-issuing the
    same payload adds nothing, so a ``webinject-confirmed``-tagged finding is confirmed.
    """

    name = "webinject"

    def applies(self, c: Candidate) -> bool:
        return c.source == "webinject"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if "webinject-confirmed" in c.tags:
            kind = "SSTI (template evaluated)" if "ssti" in c.tags else "LFI (file read)"
            return Outcome(
                _C, 0.96,
                f"Deterministic oracle: {kind} — the response carried the decisive "
                "computed/file-signature evidence that a normal value can never produce.",
                ["oracle-hit"],
            )
        return Outcome(_P, 0.5, "Injection indicator without a decisive oracle hit.", [])


class GraphqlBolaRule(VerificationRule):
    """GraphQL BOLA replay findings.

    The proof is differential and behavioural: a value captured from principal A
    (and excluded from B's own data) was successfully read back by principal B. When
    A's canary appears in B's response that is *decisive* cross-user access — re-probing
    adds nothing, so a ``canary-confirmed``-tagged finding is confirmed. Without a
    canary, a successful cross-principal read is strong but advisory → ``potential``.
    """

    name = "graphql-bola"

    def applies(self, c: Candidate) -> bool:
        return c.source == "graphql_bola"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if "canary-confirmed" in c.tags:
            return Outcome(
                _C, 0.95,
                "DIFFERENTIAL oracle: principal B's GraphQL response contained principal A's "
                "canary marker — provable cross-user object access (broken object authorization). "
                "Decisive from the captured response; no re-probe needed.",
                ["canary-in-cross-principal-response"],
            )
        return Outcome(
            _P, 0.6,
            "Cross-principal GraphQL read of another principal's object id (excluded from B's "
            "own data) succeeded; strong but not canary-confirmed — left as potential.",
            [],
        )


class BolaRule(VerificationRule):
    """BOLA findings proved by differential ownership oracle.

    The scanner confirmed ``others > 0`` (records belonging to other users visible
    to the caller). Verification re-probes to confirm the endpoint is still reachable.
    A 401/403 on anonymous is expected for BOLA (endpoint is auth-gated, but the caller's
    session leaks cross-boundary data).
    """

    name = "bola-differential"

    def applies(self, c: Candidate) -> bool:
        return c.source == "bola"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        probe = await ctx.probe(None, c.url or "")
        status_str = str(probe.status) if probe else "error"
        checks = [f"GET {c.url} as anonymous -> {status_str}"]
        if probe is None:
            return Outcome(
                _P, 0.6,
                "BOLA endpoint unreachable on re-probe; leaving as potential.",
                checks,
            )
        if probe.is_2xx:
            return Outcome(
                _C, 0.97,
                "DIFFERENTIAL oracle: endpoint publicly exposes other users' records "
                "(anonymous access confirmed; ownership diff proved by scanner).",
                checks,
            )
        if probe.status in (401, 403):
            return Outcome(
                _C, 0.92,
                "DIFFERENTIAL oracle: endpoint is auth-gated (expected for BOLA) and "
                "scanner confirmed other users' records visible to the authenticated caller.",
                checks,
            )
        return Outcome(
            _P, 0.5,
            f"Re-probe returned HTTP {probe.status}; endpoint may have changed — review manually.",
            checks,
        )


class AdminSweepRule(VerificationRule):
    """Refuter for the admin differential sweep: re-probe as the offending identity
    and demote to FALSE_POSITIVE unless real admin content still reproduces (not a
    login page, not an SPA catch-all)."""

    name = "admin-sweep-reprobe"

    def applies(self, c: Candidate) -> bool:
        return c.source == "admin_diff_sweep"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        from ..admin_recon import _ADMIN_DASH_RE, _ADMIN_LOGIN_RE

        identity = c.extra.get("identity")  # None = anonymous
        who = identity or "anonymous"
        url = c.url or ""
        probe = await ctx.probe(_principal_arg(identity), url)
        checks = [f"GET {url} as {who} -> {probe.status if probe else 'error'}"]
        if probe is None:
            return Outcome(_P, 0.4, "Re-probe failed or out of scope; left as potential.", checks)
        if not probe.is_2xx:
            return Outcome(_F, 0.8, f"Not reproducible: {who} got HTTP {probe.status} on re-check.", checks)
        if _ADMIN_LOGIN_RE.search(probe.body[:4000]):
            return Outcome(_F, 0.85, "Endpoint returns a login page — gated, not open admin.", checks)
        # SPA catch-all guard: a bogus sibling that also 200s with the same shell.
        bogus = await ctx.probe(_principal_arg(identity), _bogus_sibling(url))
        if bogus is not None and bogus.is_2xx:
            ratio = ctx.similarity(probe.body[:600], bogus.body[:600])
            checks.append(f"bogus sibling -> {bogus.status}, similarity {ratio:.2f}")
            if ratio > 0.9:
                return Outcome(_F, 0.8, "SPA catch-all: admin path body equals a bogus sibling.", checks)
        if _ADMIN_DASH_RE.search(probe.body):
            return Outcome(
                _C, 0.9,
                f"Admin-UI content reproduced for {who}; not a login page, not catch-all.",
                checks,
            )
        return Outcome(_P, 0.5, f"{who} got 2xx non-login content but no explicit admin-UI markers; review.", checks)


#: Every source that reaches the verifier as an access-control-family finding. The
#: main agent files ``access_control``; the correlator converts them to Findings with
#: ``scanner="access-control"`` (HYPHEN); the L4/L5 agents file ``bfla`` /
#: ``canary_create_bola``. All four must hit this rule — matching only the underscore
#: form silently dropped BFLA, canary-create and every converted IDOR into the
#: catch-all, where the gate capped their CRIT to HIGH.
_AC_SOURCES = {"access_control", "access-control", "bfla", "canary_create_bola",
               "unauth_write", "param_bola_sweep"}
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
#: Writes the active verifier will AUTO-re-issue to prove exploitation. DELETE is
#: deliberately excluded from the auto path — an elite operator proves delete-BOLA on a
#: self-created canary object, not by destroying a real client record (that ends the
#: engagement). A DELETE write-authz finding stays potential for deliberate manual proof.
_ACTIVE_WRITE_METHODS = {"POST", "PUT", "PATCH"}


class AccessControlRule(VerificationRule):
    """Re-check an access-control-family finding (IDOR / BFLA / vertical / owner-field-less
    create-BOLA) and confirm it reproduces.

    A victim canary is decisive and needs no re-probe. In ACTIVE mode the finding's own
    (possibly state-changing) method is re-issued as the accused principal — a real
    exploitation re-check, so a write/delete BOLA is proven by reproducing the write,
    not settled with a read-only GET (which an auth-gated write endpoint rightly rejects)."""

    name = "access-control-reprobe"

    def applies(self, c: Candidate) -> bool:
        return c.source in _AC_SOURCES

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        # Decisive: a victim canary in the accessor's response is unforgeable proof of
        # cross-user data access — the detection-time match IS the proof, no re-probe.
        if c.extra.get("canary_confirmed"):
            marker = c.extra.get("canary_marker") or "victim marker"
            return Outcome(
                _C, 0.98,
                "DIFFERENTIAL oracle: the accessing principal's response contained the "
                f"victim's unique canary ({marker}) — decisive proof of cross-user data "
                "access (IDOR/BFLA). Unforgeable; zero false positive.",
                [f"canary-match:{marker}"],
            )

        checks: list[str] = []
        principal = c.extra.get("accessing_principal")
        method = (c.method or "GET").upper()

        # ACTIVE mode: re-issue the finding's OWN method (incl. writes) as the accused
        # principal — prove the privileged function / write actually reproduces, rather
        # than settling for a read-only GET. This is the "not read-only" re-check.
        if ctx.active and ctx.active_probe is not None and method in _ACTIVE_WRITE_METHODS:
            body = c.extra.get("request_body")
            aprobe = await ctx.active_probe(
                _principal_arg(principal), method, c.url or "",
                json=body if isinstance(body, (dict, list)) else None,
                content=body if isinstance(body, str) else None,
            )
            checks.append(f"ACTIVE {method} {c.url} as {principal} -> "
                          f"{aprobe.status if aprobe else 'error'}")
            if aprobe is not None and aprobe.status in (200, 201, 202, 204):
                # A 2xx is ACKNOWLEDGEMENT, not execution: a queue-ack, an
                # accept-and-ignore of an unknown field, or a silent RLS drop all 200.
                # Confirm the effect from an INDEPENDENT identity before CRITical
                # (proof-by-write) — the exact false-CRIT class this gate closes.
                observer = _observer_for(c, principal)
                if observer is None:
                    return Outcome(
                        _P, 0.6,
                        f"{principal or 'the low-priv principal'} re-issued the privileged "
                        f"{method} on '{c.url}' and it was ACCEPTED (HTTP {aprobe.status}), but "
                        "no second identity is configured to cross-confirm the effect. A 2xx is "
                        "acknowledgement, not execution — import a 2nd role session for a "
                        "CONFIRMED critical. Left potential.",
                        checks,
                    )
                obs = await ctx.probe(_principal_arg(observer), c.url or "")
                checks.append(f"cross-identity read-back as {observer} -> "
                              f"{obs.status if obs else 'error'}")
                markers = _write_markers(body) or None
                if obs is not None and classify_readback(method, obs.status, obs.body or "", markers):
                    return Outcome(
                        _C, 0.95,
                        f"ACTIVE oracle: {principal or 'the low-priv principal'} re-issued the "
                        f"privileged {method} on '{c.url}' (HTTP {aprobe.status}) AND an "
                        f"independent identity ({observer}) observed the effect on read-back — "
                        "broken function/object-level authorization proven by exploitation with "
                        "cross-identity confirmation.",
                        checks,
                    )
                return Outcome(
                    _P, 0.6,
                    f"{principal or 'the low-priv principal'} write was ACCEPTED "
                    f"(HTTP {aprobe.status}) but an independent read-back as {observer} did not "
                    "confirm the effect persisted (possible queue-ack / accept-and-ignore / "
                    "unreflected write). Manual review before treating as data manipulation.",
                    checks,
                )
            # Active write refused → fall through to the read-only reachability check.

        probe = await ctx.probe(_principal_arg(principal), c.url or "")
        checks.append(f"GET {c.url} as {principal} -> {probe.status if probe else 'error'}")

        if probe is None:
            return Outcome(_P, 0.4, "Re-check request failed or out of scope; left as potential.", checks)
        if not probe.is_2xx:
            # A GET cannot refute a WRITE-authz finding — an auth-gated write endpoint
            # legitimately rejects GET/405s. Never FP it on a GET: trust the detection
            # differential if the scanner confirmed it, else keep it potential and ask
            # for active mode. Only read-method (IDOR-GET) findings FP on a non-2xx GET.
            if method in _WRITE_METHODS:
                # A GET cannot exercise a write, so it can't REFUTE one — but a detection-time
                # scanner claim alone is not proof either (the 200-ok false-CRIT class). Only a
                # victim canary (handled decisively above) or an active re-issue + cross-identity
                # read-back earns CONFIRMED; otherwise stay potential and ask for active mode.
                return Outcome(
                    _P, 0.6,
                    f"{method} authorization finding; a GET cannot exercise the write "
                    f"(HTTP {probe.status}). Re-run verify with active=true and a 2nd role "
                    "session to reproduce and cross-confirm it.",
                    checks,
                )
            return Outcome(
                _F, 0.75,
                f"Access not reproducible: {principal} got HTTP {probe.status} on re-check.",
                checks,
            )

        if c.kind == "idor":
            return await self._verify_idor(c, ctx, probe, checks)

        # Vertical / BFLA: a less-privileged principal reproduced access to a privileged path.
        return Outcome(
            _C, 0.85,
            f"Vertical/function access reproduced: {principal} received HTTP {probe.status} on '{c.url}'.",
            checks,
        )

    async def _verify_idor(self, c, ctx, accessor_probe, checks) -> Outcome:
        # 1) The object must NOT be public (anonymous denied).
        anon = await ctx.probe(None, c.url)
        checks.append(f"GET {c.url} as anonymous -> {anon.status if anon else 'error'}")
        if anon is not None and anon.is_2xx:
            return Outcome(_F, 0.8, "Object is publicly accessible to anonymous; not an IDOR.", checks)

        # 2) Two non-anonymous peers must still read the same object identically.
        involved = [p for p in (c.extra.get("involved_principals") or []) if p != "anonymous"]
        if len(involved) >= 2:
            p1 = await ctx.probe(_principal_arg(involved[0]), c.url)
            p2 = await ctx.probe(_principal_arg(involved[1]), c.url)
            checks.append(f"peers {involved[0]}/{involved[1]} -> "
                          f"{p1.status if p1 else 'err'}/{p2.status if p2 else 'err'}")
            if p1 and p2 and p1.is_2xx and p2.is_2xx:
                ratio = ctx.similarity(p1.body, p2.body)
                checks.append(f"body similarity {ratio:.2f}")
                if ratio >= ctx.config.similarity_threshold:
                    return Outcome(
                        _C, round(min(0.95, 0.6 + ratio / 3), 3),
                        "Two peers read the same protected object with near-identical "
                        "responses; anonymous denied. IDOR reproduced.",
                        checks,
                    )
                return Outcome(_P, 0.5, "Peers reached the object but responses differ; manual review.", checks)
        return Outcome(_C, 0.8, "Protected object reachable by accessor; anonymous denied.", checks)


class FfufRule(VerificationRule):
    """Re-fetch a discovered resource and confirm it still exists."""

    name = "ffuf-recheck"

    def applies(self, c: Candidate) -> bool:
        return c.source == "ffuf"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        probe = await ctx.probe(None, c.url or "")
        checks = [f"GET {c.url} -> {probe.status if probe else 'error'}"]
        if probe is None:
            return Outcome(_P, 0.3, "Resource not reachable on re-check (network error/out of scope).", checks)
        if probe.is_2xx:
            if any(tok in (c.url or "").lower() for tok in _SENSITIVE_TOKENS):
                return Outcome(_C, 0.9, f"Sensitive resource present (HTTP {probe.status}).", checks)
            return Outcome(_C, 0.7, f"Discovered resource still present (HTTP {probe.status}).", checks)
        if probe.status in (401, 403):
            return Outcome(_P, 0.5, f"Resource exists but is access-controlled (HTTP {probe.status}).", checks)
        if probe.status == 404:
            return Outcome(_F, 0.8, "Resource no longer present (HTTP 404) on re-check.", checks)
        return Outcome(_P, 0.4, f"Ambiguous status {probe.status} on re-check.", checks)


class ExposureRule(VerificationRule):
    """Re-fetch an exposed resource and re-confirm it by content match."""

    name = "exposure-recheck"

    def applies(self, c: Candidate) -> bool:
        return c.source == "exposure"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        from ..exposure.signatures import SIGNATURES

        probe = await ctx.probe(None, c.url or "")
        checks = [f"GET {c.url} -> {probe.status if probe else 'error'}"]
        if probe is None:
            return Outcome(_P, 0.4, "Could not re-fetch the resource; left as potential.", checks)
        sig = next((s for s in SIGNATURES if s.id == (c.extra or {}).get("sig_id")), None)
        if sig is not None and sig.content is not None:
            if sig.content.search(probe.body):
                return Outcome(_C, 0.95, f"Exposure reproduced: '{sig.name}' confirmed by content match.", checks)
            return Outcome(_F, 0.7, "Content signature no longer matches on re-check.", checks)
        # No content oracle (e.g. backup file): confirmed if still reachable.
        if probe.is_2xx:
            return Outcome(_C, 0.85, "Exposed resource still reachable on re-check.", checks)
        return Outcome(_F, 0.7, "Resource no longer reachable on re-check.", checks)


class NucleiHeaderRule(VerificationRule):
    """Confirm a 'missing security header' finding by inspecting live headers."""

    name = "nuclei-missing-header"

    def applies(self, c: Candidate) -> bool:
        return c.source == "nuclei" and guess_missing_header(c.title) is not None

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        header = guess_missing_header(c.title)
        probe = await ctx.probe(None, c.url or "")
        checks = [f"GET {c.url}; inspect '{header}' header"]
        if probe is None:
            return Outcome(_P, 0.3, "Could not re-fetch endpoint to inspect headers.", checks)
        present = header in probe.headers
        checks.append(f"header present: {present}")
        if present:
            return Outcome(_F, 0.8, f"Header '{header}' is now present; finding not reproduced.", checks)
        return Outcome(_C, 0.85, f"Header '{header}' is still missing on the live response.", checks)


class NucleiExposureRule(VerificationRule):
    """Confirm an exposure/disclosure finding by re-fetching the matched URL."""

    name = "nuclei-exposure"

    def applies(self, c: Candidate) -> bool:
        return c.source == "nuclei" and (
            c.severity in (Severity.INFO, Severity.LOW)
            or bool(_EXPOSURE_TAGS & set(c.tags))
        )

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        probe = await ctx.probe(None, c.url or "")
        checks = [f"GET {c.url} -> {probe.status if probe else 'error'}"]
        if probe is None:
            return Outcome(_F, 0.6, "Matched resource no longer reachable on re-check.", checks)
        if probe.is_2xx:
            return Outcome(_C, 0.75, f"Exposure reproduced: resource reachable (HTTP {probe.status}).", checks)
        if probe.status == 404:
            return Outcome(_F, 0.7, "Matched resource returns 404 on re-check.", checks)
        return Outcome(_P, 0.5, f"Resource returned HTTP {probe.status}; manual review.", checks)


class NucleiFallbackRule(VerificationRule):
    """Remaining Nuclei findings (e.g. CVEs) — not safely auto-verifiable.

    We refuse to re-exploit, so these stay ``potential``: high-signal but needing
    manual / patch-level confirmation. We still re-fetch to note reachability.
    """

    name = "nuclei-fallback"

    def applies(self, c: Candidate) -> bool:
        return c.source == "nuclei"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        probe = await ctx.probe(None, c.url or "")
        reach = "reachable" if (probe and probe.is_2xx) else (
            "unreachable" if probe is None else f"HTTP {probe.status}"
        )
        checks = [f"GET {c.url} -> {reach}"]
        return Outcome(
            _P, 0.5,
            f"Nuclei template match for '{c.title}'. Not safely re-verifiable without "
            f"exploitation — left as potential for manual review (target {reach}).",
            checks,
        )


class SecretValidationRule(VerificationRule):
    """Live-validated JS-bundle secrets.

    The proof is issuer-vouched and decisive: the secret's own provider echoed back a
    valid identity for it (read-only ``GET /account`` / ``/user`` / ``auth.test``), so a
    ``secret-confirmed``-tagged finding is an active, exploitable credential — re-probing
    adds nothing. A ``secret-dead`` tag means the provider rejected the key (rotated /
    invalid); it stays a low-priority potential rather than a false positive (the leak
    itself is still a process failure). Only applies to validated secrets — unvalidated
    matches fall through to the catch-all unchanged.
    """

    name = "jsrecon-secret"

    def applies(self, c: Candidate) -> bool:
        return c.source == "jsrecon" and bool({"secret-confirmed", "secret-dead"} & set(c.tags))

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if "secret-confirmed" in c.tags:
            return Outcome(
                _C, 0.97,
                "CONTENT oracle: the secret's own provider echoed a valid identity for it — "
                "the leaked credential is live (issuer-vouched). Decisive; no re-probe.",
                ["provider-identity-echoed"],
            )
        return Outcome(
            _P, 0.35,
            "The provider rejected this key (rotated/invalid) — not a live credential, but the "
            "leak is still a hygiene failure. Kept as low-priority potential.",
            ["provider-rejected"],
        )


class SecretChainRule(VerificationRule):
    """Secret-chain forge-and-use: confirmed by detection-time BINARY oracle.

    The stage forged a JWT/OAuth credential using the leaked key and received a real
    HTTP 200 from an authed endpoint — a deterministic yes/no with zero false-positive
    rate (the issuing server itself vouched via its response). No re-probe needed or
    safe (re-sending forged tokens is an active action).
    """

    name = "secret-chain"

    def applies(self, c: Candidate) -> bool:
        return c.source == "secret_chain"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if c.extra.get("chain_confirmed") is True and c.oracle_type is OracleType.BINARY:
            method = c.extra.get("method", "?")
            ep = c.extra.get("endpoint", "?")
            stype = c.extra.get("secret_type", "?")
            return Outcome(
                _C, 0.97,
                f"BINARY oracle: {stype} forged via {method} — real HTTP 200 received "
                f"at {ep}. The server accepted the credential forged from the leaked JS "
                "secret, confirming authentication bypass.",
                [f"method={method}", f"endpoint={ep}", "chain_confirmed=true"],
            )
        return Outcome(
            _P, 0.4,
            "Secret-chain finding present but chain_confirmed flag missing — "
            "left as potential for manual review.",
            [],
        )


class WebhookAuditRule(VerificationRule):
    """Webhook-signature-bypass: confirmed by detection-time DIFFERENTIAL oracle.

    The stage already proved the bypass at detection time by sending both a
    deliberately-invalid signature header and a request with no signature at all,
    then confirming the server returned the same 2xx/422 for both — a decisive
    differential (server cannot distinguish valid from invalid/absent signature).
    No re-probe needed and no re-probe is safe (re-POSTing a structured payload
    to a live payment endpoint). POTENTIAL findings (oracle did not converge) stay
    potential.
    """

    name = "webhook-signature-bypass"

    def applies(self, c: Candidate) -> bool:
        return c.source == "webhook_audit"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if "signature-bypass" in c.tags and c.oracle_type is OracleType.DIFFERENTIAL:
            sig_hdr = c.extra.get("sig_header", "X-Signature")
            st = c.extra.get("bad_sig_status") or c.extra.get("status", "?")
            return Outcome(
                _C, 0.93,
                f"DIFFERENTIAL oracle: server returned HTTP {st} for both a bad "
                f"'{sig_hdr}' header and for a request with no signature — it cannot "
                "distinguish valid from invalid/absent HMAC. Forgeable-postback confirmed.",
                [f"sig_header={sig_hdr}", f"status={st}",
                 "bad_sig_processed=true", "no_sig_processed=true"],
            )
        return Outcome(
            _P, 0.45,
            "Webhook handler reached business logic without a decisive differential — "
            "left as potential for manual review.",
            [],
        )


class AttackerBrainRule(VerificationRule):
    """Attacker-brain hypothesis findings — verified by disconfirmation probe.

    The primary oracle proves the endpoint was reachable and returned the expected
    shape. The disconfirm_probe (run at detection time) tests whether the finding
    has real economic impact. If the disconfirm oracle fired (protection IS in
    place), the finding is a false positive. Without a disconfirm probe the finding
    stays potential — economic impact was not verified.
    """

    name = "attacker-brain-disconfirm"

    def applies(self, c: Candidate) -> bool:
        return c.source == "attacker_brain"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        disconfirm_kills = c.extra.get("disconfirm_kills")
        disconfirm_ran = c.extra.get("disconfirm_ran", False)
        disconfirm_description = c.extra.get("disconfirm_description", "")

        if disconfirm_kills is True:
            detail = f" ({disconfirm_description})" if disconfirm_description else ""
            return Outcome(
                _F, 0.85,
                f"Disconfirmation probe fired — protection IS in place.{detail} "
                "Primary oracle matched but economic impact is absent; false positive.",
                ["disconfirm-killed"],
            )
        if disconfirm_ran and disconfirm_kills is False:
            return Outcome(
                _C, 0.88,
                "Attacker-brain hypothesis confirmed: primary oracle matched AND "
                "disconfirmation probe did not refute (gate absent, impact real).",
                ["primary-oracle-hit", "disconfirm-did-not-kill"],
            )
        # No disconfirm probe generated: primary oracle passed but impact unverified.
        return Outcome(
            _P, 0.5,
            "Attacker-brain hypothesis: primary oracle matched (endpoint accessible) "
            "but no disconfirmation probe was run — economic impact unverified. "
            "Manual confirmation required.",
            ["primary-oracle-hit", "no-disconfirm"],
        )


class DatastoreLootRule(VerificationRule):
    """Exposed-datastore loot: the data we already READ is the proof.

    ``loot_datastore`` connects to an unauthenticated Redis/Mongo/PostgreSQL/Elasticsearch
    over raw TCP and reads real keys/collections/tables — it emits only when it actually
    looted (``finding_status=CONFIRMED``, CONTENT oracle). The HTTP-only verifier cannot
    re-issue a raw-TCP datastore read, and re-reading adds nothing, so — exactly like the
    service-exposure / OAST oracles — the detection-time loot IS the proof. A honeypot-ish
    banner stays potential for manual review."""

    name = "datastore-loot"

    def applies(self, c: Candidate) -> bool:
        return c.source == "datastore_loot"

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if "honeypot" in c.tags:
            return Outcome(
                _P, 0.5,
                "Datastore answered but the banner looks unrealistic; possible honeypot — "
                "verify one real record before reporting.",
                [],
            )
        return Outcome(
            _C, 0.97,
            "CONTENT oracle: an unauthenticated datastore was READ at detection — real "
            "keys/records were dumped. The loot is the proof; a raw-TCP datastore cannot "
            "be (and need not be) re-read through the HTTP verifier.",
            ["datastore-looted"],
        )


class DefaultRule(VerificationRule):
    """Catch-all. Anything unrecognized stays potential — UNLESS the source scanner
    already proved it with a decisive (non-CONTRACT) oracle and marked it confirmed.

    That backstop stops the gate from silently capping a scanner-confirmed CRIT to HIGH
    just because nobody wrote a dedicated re-check rule for a new stage (the failure mode
    that dropped datastore-loot / BFLA / canary-create when they shipped without rules).
    CONTRACT findings are excluded — schema-only proof still needs a human, per the
    FP→0 backbone in :meth:`Verifier._verify_one`."""

    name = "default"

    def applies(self, c: Candidate) -> bool:
        return True

    async def verify(self, c: Candidate, ctx: VerifyContext) -> Outcome:
        if c.extra.get("source_confirmed") and c.oracle_type is not OracleType.CONTRACT:
            # A source-confirmed WRITE finding with NO independent observation (victim canary
            # or cross-identity read-back) is the 200-ok-acknowledgement false-CRIT class: a
            # queue-ack / accept-and-ignore / silent RLS-drop all return 2xx. Do NOT rubber-
            # stamp it here — leave it POTENTIAL (→ the gate caps CRITICAL to HIGH) so only a
            # dedicated rule that cross-confirms (AccessControlRule) can earn CONFIRMED.
            method = (c.method or "GET").upper()
            has_independent = bool(
                c.extra.get("canary_confirmed") or c.extra.get("readback_confirmed"))
            if method in _WRITE_METHODS and not has_independent:
                return Outcome(
                    _P, 0.5,
                    f"Source-confirmed {method} finding with no independent read-back / victim "
                    "canary — a 2xx is acknowledgement, not execution. Left potential (capped to "
                    "HIGH); re-run verify with active=true and a 2nd role session to cross-confirm.",
                    ["write-unconfirmed-no-independent-observation"],
                )
            return Outcome(
                _C, 0.8,
                f"No dedicated re-check rule, but the source scanner confirmed this via a "
                f"decisive {c.oracle_type.value} oracle at detection — trusting the "
                "detection-time proof rather than capping it.",
                ["source-confirmed-decisive"],
            )
        return Outcome(_P, 0.3, "No automated verification rule available; left as potential.", [])


#: Rule order matters — first match wins.
DEFAULT_RULES: list[VerificationRule] = [
    OastRule(),
    ServiceExposureRule(),
    DatastoreLootRule(),
    SsrfMetadataRule(),
    GraphqlRule(),
    MassAssignRule(),
    JwtAuditRule(),
    TlsAuditRule(),
    OauthAuditRule(),
    SubdomainTakeoverRule(),
    CorsRule(),
    WebInjectRule(),
    GraphqlBolaRule(),
    BolaRule(),
    AdminSweepRule(),
    AccessControlRule(),
    SecretChainRule(),
    WebhookAuditRule(),
    ExposureRule(),
    FfufRule(),
    NucleiHeaderRule(),
    NucleiExposureRule(),
    NucleiFallbackRule(),
    SecretValidationRule(),
    AttackerBrainRule(),
    DefaultRule(),
]
