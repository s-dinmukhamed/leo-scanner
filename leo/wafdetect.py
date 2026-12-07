"""Lightweight WAF / anti-DDoS fingerprinting.

Why this exists: every hardened target we test sits behind a WAF (Qrator,
ServicePipe, NGENIX, Cloudflare, DDoS-Guard, ...). Firing Nuclei's full ~6000
template corpus at such a host just tarpits — the WAF rate-limits/challenges the
flood and Nuclei spends its whole timeout for ~zero findings. Detecting the WAF
up front lets the deep pass switch Nuclei into a **targeted** mode (a handful of
high-value tags at a low rate) and lean on the WAF-immune detectors instead
(subdomain takeover, JS-secret validation, cross-host) that call *around* the WAF.

Detection is deterministic: it matches known vendor signatures in response
headers, cookies and (for block pages) the body. One cheap root GET plus one
benign "suspicious-looking" probe to elicit a block page. Read-only.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

import httpx

logger = logging.getLogger("leo.wafdetect")

# Realistic browser User-Agent strings to rotate through when a WAF is present —
# tools like httpx/nuclei default to bot-like UAs that some WAFs block on sight.
REALISTIC_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
]


def random_realistic_ua() -> str:
    """Return a realistic browser UA string (rotated, not random -- deterministic per call index)."""
    import hashlib
    import time

    idx = int(hashlib.md5(str(time.monotonic_ns()).encode()).hexdigest(), 16) % len(REALISTIC_UAS)
    return REALISTIC_UAS[idx]

# High-value Nuclei tags to run when a WAF is present: exposures + misconfig +
# default logins + takeovers + known CVEs. These hit on *content/state*, not on a
# payload flood, so they survive a rate-limiting WAF far better than the full corpus.
WAF_NUCLEI_TAGS = "exposure,exposures,misconfig,misconfiguration,default-login,cve,takeover"
#: Requests/second cap for Nuclei behind a WAF (vs. the default 150) — stay under
#: the challenge/rate-limit threshold so probes actually land.
WAF_NUCLEI_RATE_LIMIT = 20


@dataclass(frozen=True)
class WafSig:
    vendor: str
    #: substrings (lowercased) to look for in a header *value*, keyed below
    header_markers: tuple[str, ...] = ()
    #: response header *names* (lowercased) whose mere presence is decisive
    header_names: tuple[str, ...] = ()
    #: Set-Cookie name substrings (lowercased)
    cookie_markers: tuple[str, ...] = ()
    #: block-page body substrings (lowercased)
    body_markers: tuple[str, ...] = ()
    #: True for vendors that tarpit/challenge floods (the ones we must avoid flooding)
    tarpit: bool = True


# Curated, deterministic vendor signatures. Order matters only for the first match.
WAF_SIGNATURES: tuple[WafSig, ...] = (
    WafSig("Cloudflare", header_names=("cf-ray",), header_markers=("cloudflare",),
           cookie_markers=("__cf_bm", "cf_clearance", "__cfduid")),
    WafSig("Qrator", header_markers=("qrator",), cookie_markers=("qrator",),
           body_markers=("qrator",)),
    WafSig("ServicePipe", header_markers=("servicepipe",),
           header_names=("x-sp-waf", "x-servicepipe"), cookie_markers=("sp_",)),
    WafSig("NGENIX", header_markers=("ngenix",), header_names=("x-ngenix-cache",)),
    WafSig("DDoS-Guard", header_markers=("ddos-guard",), cookie_markers=("__ddg",),
           body_markers=("ddos-guard",)),
    WafSig("Imperva/Incapsula", header_names=("x-iinfo", "x-cdn"),
           cookie_markers=("incap_ses", "visid_incap", "nlbi_"),
           body_markers=("incapsula incident",)),
    WafSig("Akamai", header_names=("x-akamai-transformed",),
           cookie_markers=("ak_bmsc", "akamai", "bm_sz"),
           body_markers=("akamaighost", "reference #")),
    WafSig("AWS WAF", header_names=("x-amzn-requestid", "x-amz-cf-id"),
           cookie_markers=("aws-waf-token",)),
    WafSig("F5 BIG-IP ASM", header_names=("x-waf-event-info",),
           cookie_markers=("ts", "bigipserver"),
           body_markers=("the requested url was rejected",)),
    WafSig("Wallarm", header_markers=("wallarm",), header_names=("x-wallarm-blocked",)),
    WafSig("Variti", header_markers=("variti",), cookie_markers=("variti",)),
    WafSig("Yandex (SmartCaptcha)", header_markers=("yandex",),
           body_markers=("smartcaptcha", "checkbox-captcha")),
)


#: Actionable evasion strategy inferred from a challenge/block response — the deep pass
#: reacts to it instead of retrying blindly into the same wall:
#:   "js_challenge" — interactive JS/anti-bot wall  → drive a headless browser
#:   "captcha"      — human-solve wall              → headless / out-of-band, never brute
#:   "rate_limit"   — throttled (429 / anti-flood)  → back off + slow the request rate
#:   "ip_block"     — this egress IP is blocked      → rotate proxy / spoof client-IP header
CHALLENGE_STRATEGIES = ("js_challenge", "captcha", "rate_limit", "ip_block")


@dataclass
class WafFingerprint:
    """Result of a WAF probe."""

    present: bool = False
    vendor: str | None = None
    tarpit: bool = False
    #: how to react to the observed challenge (one of CHALLENGE_STRATEGIES, or "" if none)
    strategy: str = ""
    evidence: list[str] = field(default_factory=list)
    status_codes: list[int] = field(default_factory=list)

    def nuclei_options(self, active: bool, automatic: bool = False) -> dict:
        """Return the Nuclei options to use given this fingerprint.

        Behind a tarpitting WAF: targeted tags + a low rate limit and **no**
        ``-dast`` flood (active value-fuzzing every URL is exactly what the WAF
        eats). With ``active``: the ``-dast`` value-fuzz flood (explicit opt-in).
        Otherwise (passive, no tarpit): ``-as`` tech-based template selection when
        ``automatic`` — runs only stack-matching templates instead of all ~6000.
        """
        if self.present and self.tarpit:
            return {"tags": WAF_NUCLEI_TAGS, "rate_limit": WAF_NUCLEI_RATE_LIMIT}
        if active:
            return {"dast": True}
        return {"automatic": True} if automatic else {}

    def default_headers(self) -> dict[str, str]:
        """Headers to use on all probes when this WAF is present."""
        if self.present:
            return {"User-Agent": random_realistic_ua()}
        return {}


def _match(headers: httpx.Headers, set_cookies: list[str], body: str) -> WafSig | None:
    """Return the first vendor signature that matches the response, if any."""
    header_items = [(k.lower(), v.lower()) for k, v in headers.items()]
    header_names = {k for k, _ in header_items}
    cookie_blob = " ".join(set_cookies).lower()
    body_l = (body or "")[:4000].lower()
    for sig in WAF_SIGNATURES:
        if any(name in header_names for name in sig.header_names):
            return sig
        if any(m in v for m in sig.header_markers for _, v in header_items):
            return sig
        if any(m in cookie_blob for m in sig.cookie_markers):
            return sig
        if any(m in body_l for m in sig.body_markers):
            return sig
    return None


def classify_challenge(resp: httpx.Response) -> str:
    """Infer the evasion strategy a block/challenge response calls for ("" if none).

    Read-only over a single response. Interactive walls (JS/captcha) are ranked before
    throttle/IP-block so a Cloudflare "Just a moment…" 403 is treated as ``js_challenge``
    (needs a browser), not as a bare ``ip_block`` (which would wrongly suggest a proxy hop).
    """
    headers = {k.lower(): v.lower() for k, v in resp.headers.items()}
    set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
    cookies = " ".join(set_cookies).lower()
    try:
        body = (resp.text or "")[:8000].lower()
    except Exception:  # binary / undecodable body
        body = ""
    status = resp.status_code

    # 1) Interactive JS / anti-bot walls — only a real browser clears these.
    if headers.get("cf-mitigated") == "challenge" or "challenge-platform" in body \
            or "just a moment" in body or "cf_chl" in cookies:
        return "js_challenge"
    if "_incapsula_resource" in body or "incapsula incident" in body:
        return "js_challenge"
    if "_abck" in cookies and (status in (403, 429) or "please enable" in body):
        return "js_challenge"
    # 2) Human-solve captcha.
    if any(m in body for m in ("smartcaptcha", "checkbox-captcha", "g-recaptcha", "h-captcha")):
        return "captcha"
    # 3) Throughput throttle — Kasada replies a bare 429; generic anti-flood sets Retry-After.
    if status == 429 or "retry-after" in headers or any(k.startswith("x-kpsdk") for k in headers):
        return "rate_limit"
    # 4) This egress IP is blocked outright — a different source IP is the move.
    if status in (403, 406):
        return "ip_block"
    return ""


def response_waf(resp: httpx.Response) -> WafSig | None:
    """Public: return the WAF vendor signature matched in a single response, or None.

    Used to decide whether a direct-to-origin hit is genuinely un-fronted (no WAF markers)
    vs. the same WAF edge answering on that IP too.
    """
    return _inspect(resp)


# CAPTCHA *widget* markers in a normal (200) page — distinct from classify_challenge(),
# which only recognises captcha inside a block/challenge response. A signup/login page
# that embeds one of these expects a human to solve a challenge before the form submits;
# if the provisioner then creates an account via the JSON API *without* solving it, the
# widget is a UI-only gate (a bypass). Ordered most- to least-specific so the returned
# provider name is the tightest match. Markers are lowercased substrings.
_CAPTCHA_WIDGET_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    # Cloudflare Turnstile — the gap classify_challenge() never matched.
    ("turnstile", ("cf-turnstile", "turnstile.min.js", "challenges.cloudflare.com/turnstile",
                   "data-sitekey")),
    ("recaptcha", ("g-recaptcha", "grecaptcha", "www.google.com/recaptcha",
                   "recaptcha/api.js", "data-sitekey")),
    ("hcaptcha", ("h-captcha", "hcaptcha.com/1/api.js", "js.hcaptcha.com")),
    ("smartcaptcha", ("smartcaptcha", "checkbox-captcha", "smart-captcha")),
)
# ``data-sitekey`` alone is ambiguous (both reCAPTCHA and Turnstile use it); it only
# confirms a provider when that provider's own script/class marker is also present.
_AMBIGUOUS_MARKERS: frozenset[str] = frozenset({"data-sitekey"})


def detect_captcha_widget(html: str) -> str:
    """Return the CAPTCHA provider a page embeds as a form gate, or "" if none.

    Read-only over a page's HTML. Providers: ``"turnstile"`` / ``"recaptcha"`` /
    ``"hcaptcha"`` / ``"smartcaptcha"``. Only a provider-specific marker confirms a
    match; the shared ``data-sitekey`` attribute is never decisive on its own.
    """
    if not html:
        return ""
    body = html.lower()
    for provider, markers in _CAPTCHA_WIDGET_MARKERS:
        if any(m in body for m in markers if m not in _AMBIGUOUS_MARKERS):
            return provider
    return ""


def _inspect(resp: httpx.Response) -> WafSig | None:
    set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
    try:
        body = resp.text
    except Exception:  # binary / undecodable body
        body = ""
    return _match(resp.headers, set_cookies, body)


async def detect_waf(
    target: str,
    *,
    client: httpx.AsyncClient | None = None,
    timeout: float = 8.0,
) -> WafFingerprint:
    """Probe ``target`` for a known WAF/anti-DDoS vendor (read-only, ≤2 requests).

    Never raises: any network/parse failure returns a ``present=False`` fingerprint
    so the caller falls back to normal behaviour.
    """
    owns_client = client is None
    client = client or httpx.AsyncClient(timeout=timeout, follow_redirects=False)
    fp = WafFingerprint()
    try:
        # 1) Plain root GET — header/cookie-based vendors reveal themselves here.
        probes = [target]
        # 2) A benign but "suspicious-looking" query to elicit a block page from
        #    vendors that only set markers on a challenge (read-only GET).
        sep = "&" if "?" in target else "?"
        probes.append(f"{target}{sep}wvs=1%27%20OR%20%271%27%3D%271")
        for url in probes:
            try:
                resp = await client.get(url)
            except Exception:
                logger.debug("suppressed exception", exc_info=True)
                continue
            fp.status_codes.append(resp.status_code)
            # Capture the reaction strategy from the first challenging response — useful
            # even once a vendor is known (tells the deep pass headless vs. backoff vs. hop).
            if not fp.strategy:
                fp.strategy = classify_challenge(resp)
            sig = _inspect(resp)
            if sig is not None:
                fp.present = True
                fp.vendor = sig.vendor
                fp.tarpit = sig.tarpit
                fp.evidence.append(f"{sig.vendor} matched on {url}")
                break
            # A bare 403/406/429 on the suspicious probe (but a 200 root) is a
            # generic WAF block even without a vendor signature.
            if url != target and resp.status_code in (403, 406, 429, 999):
                fp.present = True
                fp.vendor = "generic"
                fp.tarpit = True
                fp.evidence.append(f"generic block (HTTP {resp.status_code}) on probe")
                break
    finally:
        if owns_client:
            await client.aclose()
    if fp.present:
        logger.info("WAF detected on %s: %s (tarpit=%s)", target, fp.vendor, fp.tarpit)
    return fp
