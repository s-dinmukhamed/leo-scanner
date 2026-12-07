"""Live validation of leaked secrets — turn a matched string into a confirmed key.

A regex hit on ``sk_live_…`` is only a *candidate*: minified bundles are full of
look-alike strings, and many leaked keys are already rotated. This module makes a
single **read-only identity call** to the secret's own provider; when the provider
echoes back an account/identity, the leak is *confirmed live* — the strongest
possible oracle for a credential, because the issuer itself vouches for it.

SECURITY / SCOPE:
* Every request goes to the THIRD-PARTY PROVIDER, never the scan target — so a
  target WAF is irrelevant and the target learns nothing about the probe.
* Only non-mutating identity endpoints are used (``GET /v1/account`` / ``GET /user`` /
  ``auth.test`` / ``GET /v3/scopes``). No writes, no resource listing, no data pull.
* The raw secret is held only for the duration of the call; callers get back a
  *masked* identity string at most — the full secret is never returned or stored.
* Validation is OFF by default (the analyzer gates it behind ``validate_secrets``):
  it is active egress that transmits the secret to its issuer.

Providers without a single-token read-only identity echo (AWS — needs the paired
secret + SigV4; Twilio — needs the auth token; bare Google API keys; JWTs — only
the issuing server can vouch) are reported as *unsupported*: the finding keeps its
original severity rather than being demoted on an inconclusive check.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

import httpx

logger = logging.getLogger("leo.jsrecon.secret_validation")


@dataclass
class ValidationResult:
    """Outcome of a live-validation attempt for one secret."""

    supported: bool            # is there a read-only validator for this secret type?
    live: Optional[bool] = None      # True=confirmed live, False=rejected, None=inconclusive
    identity: Optional[str] = None   # masked identity the provider echoed back (the proof)


_UNSUPPORTED = ValidationResult(supported=False)


def _mask_identity(value: str) -> str:
    """Mask a provider-echoed identity (account id / login / email) for storage."""
    value = str(value).strip().replace("\n", "")
    if not value:
        return ""
    if "@" in value:  # email
        user, _, domain = value.partition("@")
        return f"{user[:2]}***@***{domain[-3:]}"
    if len(value) <= 6:
        return f"{value[:2]}***"
    return f"{value[:4]}…{value[-2:]}"


async def _validate_stripe(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """Stripe secret/restricted key → GET /v1/account (read-only)."""
    r = await client.get(
        "https://api.stripe.com/v1/account",
        headers={"Authorization": f"Bearer {value}"},
    )
    if r.status_code == 200:
        body = r.json()
        ident = body.get("email") or body.get("id") or "stripe-account"
        return ValidationResult(supported=True, live=True, identity=_mask_identity(ident))
    if r.status_code in (401, 403):
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


async def _validate_github(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """GitHub token / fine-grained PAT → GET /user (read-only)."""
    r = await client.get(
        "https://api.github.com/user",
        headers={"Authorization": f"Bearer {value}", "Accept": "application/vnd.github+json"},
    )
    if r.status_code == 200:
        login = r.json().get("login") or "github-user"
        return ValidationResult(supported=True, live=True, identity=_mask_identity(login))
    if r.status_code in (401, 403):
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


async def _validate_gitlab(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """GitLab PAT → GET /api/v4/user (read-only)."""
    r = await client.get(
        "https://gitlab.com/api/v4/user", headers={"PRIVATE-TOKEN": value},
    )
    if r.status_code == 200:
        uname = r.json().get("username") or "gitlab-user"
        return ValidationResult(supported=True, live=True, identity=_mask_identity(uname))
    if r.status_code in (401, 403):
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


async def _validate_slack(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """Slack token → POST auth.test (read-only identity check)."""
    r = await client.post(
        "https://slack.com/api/auth.test",
        headers={"Authorization": f"Bearer {value}"},
    )
    if r.status_code == 200:
        body = r.json()
        if body.get("ok") is True:
            ident = body.get("user") or body.get("team") or "slack-identity"
            return ValidationResult(supported=True, live=True, identity=_mask_identity(ident))
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


async def _validate_sendgrid(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """SendGrid API key → GET /v3/scopes (read-only)."""
    r = await client.get(
        "https://api.sendgrid.com/v3/scopes",
        headers={"Authorization": f"Bearer {value}"},
    )
    if r.status_code == 200:
        scopes = r.json().get("scopes", []) if r.headers.get("content-type", "").startswith("application/json") else []
        return ValidationResult(supported=True, live=True, identity=_mask_identity(f"scopes:{len(scopes)}"))
    if r.status_code in (401, 403):
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


async def _validate_openai(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """OpenAI key → GET /v1/models (read-only). A live one is unmetered model access."""
    r = await client.get(
        "https://api.openai.com/v1/models", headers={"Authorization": f"Bearer {value}"},
    )
    if r.status_code == 200:
        return ValidationResult(supported=True, live=True, identity=_mask_identity("openai-models"))
    if r.status_code in (401, 403):
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


async def _validate_anthropic(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """Anthropic key → GET /v1/models (read-only)."""
    r = await client.get(
        "https://api.anthropic.com/v1/models",
        headers={"x-api-key": value, "anthropic-version": "2023-06-01"},
    )
    if r.status_code == 200:
        return ValidationResult(supported=True, live=True, identity=_mask_identity("anthropic-models"))
    if r.status_code in (401, 403):
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


async def _validate_openrouter(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """OpenRouter key → GET /api/v1/key (read-only key info)."""
    r = await client.get(
        "https://openrouter.ai/api/v1/key", headers={"Authorization": f"Bearer {value}"},
    )
    if r.status_code == 200:
        try:
            label = (r.json().get("data") or {}).get("label")
        except Exception:
            label = None
        return ValidationResult(supported=True, live=True, identity=_mask_identity(label or "openrouter-key"))
    if r.status_code in (401, 403):
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


async def _validate_huggingface(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """Hugging Face token → GET /api/whoami-v2 (read-only identity)."""
    r = await client.get(
        "https://huggingface.co/api/whoami-v2", headers={"Authorization": f"Bearer {value}"},
    )
    if r.status_code == 200:
        try:
            name = r.json().get("name")
        except Exception:
            name = None
        return ValidationResult(supported=True, live=True, identity=_mask_identity(name or "hf-user"))
    if r.status_code in (401, 403):
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


async def _validate_telegram(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """Telegram bot token → GET /bot<token>/getMe (read-only). A live token = full control
    of the bot (read chats via getUpdates, send/impersonate via sendMessage)."""
    r = await client.get(f"https://api.telegram.org/bot{value}/getMe")
    if r.status_code == 200:
        try:
            data = r.json()
        except Exception:
            data = {}
        if data.get("ok"):
            uname = (data.get("result") or {}).get("username")
            return ValidationResult(supported=True, live=True,
                                    identity=_mask_identity(uname or "telegram-bot"))
        return ValidationResult(supported=True, live=False)
    if r.status_code in (401, 404):
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


async def _validate_mailgun(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """Mailgun private API key → GET /v3/domains (read-only, HTTP basic ``api:key``).
    A live one lists the org's sending domains — full mail send + log read. Tries the
    US region then EU (EU keys 401 on the US host), so a region mismatch never demotes
    a real key to 'dead'."""
    inconclusive = False
    for base in ("https://api.mailgun.net", "https://api.eu.mailgun.net"):
        r = await client.get(f"{base}/v3/domains", auth=("api", value))
        if r.status_code == 200:
            try:
                items = r.json().get("items", [])
            except Exception:
                items = []
            ident = (items[0].get("name") if items and isinstance(items[0], dict)
                     else f"domains:{len(items)}")
            return ValidationResult(supported=True, live=True, identity=_mask_identity(str(ident)))
        if r.status_code in (401, 403):
            continue  # try the other region before concluding the key is dead
        inconclusive = True
    return ValidationResult(supported=True, live=None if inconclusive else False)


async def _validate_bitrix_webhook(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """Bitrix24 inbound webhook URL → GET ``<url>/profile.json`` (read-only). The URL is
    the whole credential; a live one echoes the owning user and unlocks the full CRM REST
    API. Bitrix returns HTTP 200 even for a revoked hook (body carries ``error``), so the
    verdict keys off a ``result`` payload, not the status code."""
    url = value.rstrip("/") + "/profile.json"
    r = await client.get(url)
    if r.status_code == 200:
        try:
            body = r.json()
        except Exception:
            body = {}
        if isinstance(body, dict) and body.get("result"):
            res = body["result"] if isinstance(body["result"], dict) else {}
            ident = res.get("EMAIL") or res.get("NAME") or f"user#{res.get('ID', '?')}"
            return ValidationResult(supported=True, live=True, identity=_mask_identity(str(ident)))
        if isinstance(body, dict) and body.get("error"):
            return ValidationResult(supported=True, live=False)   # revoked/invalid hook
        return ValidationResult(supported=True, live=None)
    if r.status_code in (401, 403, 404):
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


async def _validate_fcm(client: httpx.AsyncClient, value: str) -> ValidationResult:
    """Firebase Cloud Messaging legacy server key → POST /fcm/send with ``dry_run:true``
    and a bogus token. ``dry_run`` validates the KEY without delivering anything (no
    message is ever sent); a valid key returns 200, an invalid one 401. A live key can
    push notifications to every app user."""
    r = await client.post(
        "https://fcm.googleapis.com/fcm/send",
        headers={"Authorization": f"key={value}", "Content-Type": "application/json"},
        json={"dry_run": True, "registration_ids": ["validation-noop"]},
    )
    if r.status_code == 200:
        return ValidationResult(supported=True, live=True, identity=_mask_identity("fcm-server-key"))
    if r.status_code == 401:
        return ValidationResult(supported=True, live=False)
    return ValidationResult(supported=True, live=None)


#: SecretPattern.name -> read-only validator. Names match patterns.SECRET_PATTERNS.
_VALIDATORS: dict[str, Callable[[httpx.AsyncClient, str], Awaitable[ValidationResult]]] = {
    "Telegram Bot Token": _validate_telegram,
    "Stripe Secret Key": _validate_stripe,
    "Stripe Restricted Key": _validate_stripe,
    "GitHub Token": _validate_github,
    "GitHub Fine-grained PAT": _validate_github,
    "GitLab PAT": _validate_gitlab,
    "Slack Token": _validate_slack,
    "SendGrid API Key": _validate_sendgrid,
    "OpenAI API Key": _validate_openai,
    "OpenAI Project Key": _validate_openai,
    "Anthropic API Key": _validate_anthropic,
    "OpenRouter API Key": _validate_openrouter,
    "Hugging Face Token": _validate_huggingface,
    "Mailgun API Key": _validate_mailgun,
    "Bitrix24 Webhook": _validate_bitrix_webhook,
    "Firebase Cloud Messaging Key": _validate_fcm,
}


def is_validatable(secret_type: str) -> bool:
    """True if a read-only live-validator exists for this secret type."""
    return secret_type in _VALIDATORS


async def validate_secret(
    client: httpx.AsyncClient, secret_type: str, value: str
) -> ValidationResult:
    """Make one read-only identity call for ``value``; never raises.

    Returns an unsupported result for secret types without a single-token echo, and
    an inconclusive (``live=None``) result on any network/parse error — so a flaky
    provider or rate-limit never demotes a real finding or aborts the scan.
    """
    validator = _VALIDATORS.get(secret_type)
    if validator is None:
        return _UNSUPPORTED
    try:
        return await validator(client, value)
    except Exception as exc:  # defensive: provider error must not abort recon
        logger.debug("secret validation for %s failed: %s", secret_type, exc)
        return ValidationResult(supported=True, live=None)
