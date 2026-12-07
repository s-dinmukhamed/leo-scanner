"""The ownership oracle: does a response's data belong to the caller?

Pure functions — no network — so the detection logic is fully unit-testable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..canary import extract_object_id
from ..jwtaudit import decode_jwt

# Claims in a JWT that identify the caller.
_IDENTITY_CLAIMS = {
    "sub", "id", "userid", "user_id", "email", "mail", "username", "login",
    "preferred_username", "iin", "phone", "phonenumber", "uid",
}

# Record fields that identify a record's owner.
OWNER_FIELDS = {
    "email", "mail", "e_mail", "useremail", "user_email", "userid", "user_id",
    "ownerid", "owner_id", "studentid", "student_id", "createdby", "created_by",
    "authorid", "author_id", "accountid", "account_id", "customerid", "customer_id",
    "iin", "username", "login", "phone", "phonenumber", "phone_number",
    "parentemail", "parent_email", "parentphonenumber",
}

# Field names that mark a response as sensitive (raise severity).
_SENSITIVE_FIELDS = {
    "mail", "email", "iin", "phone", "phonenumber", "balance", "amount", "price",
    "sum", "card", "cardnumber", "salary", "passport", "ssn", "password", "token",
    "paymentid", "paymenthistory", "invoice",
}


_WRAPPER_KEYS = {"data", "user", "payload", "claims", "account", "profile", "result"}


def _flat_claims(payload: dict) -> dict:
    """Flatten one level of common wrapper keys so nested JWTs are searchable.

    Many frameworks (Express/Passport, FastAPI, NestJS) nest identity fields
    under ``{"data": {"id": …, "email": …}}`` — the top-level loop misses them.
    """
    merged: dict = {}
    for key, value in payload.items():
        if isinstance(value, dict) and key.lower() in _WRAPPER_KEYS:
            merged.update(value)
        else:
            merged[key] = value
    return merged


def extract_identity(token: str | None, extra: list[str] | None = None) -> set[str]:
    """Return the caller's identity values (lowercased) from a JWT + extras."""
    ids: set[str] = set()
    if token:
        decoded = decode_jwt(token)
        if decoded:
            for key, value in _flat_claims(decoded["payload"]).items():
                if key.lower() in _IDENTITY_CLAIMS and isinstance(value, (str, int)):
                    ids.add(str(value).strip().lower())
    for value in extra or []:
        if value:
            ids.add(str(value).strip().lower())
    return {v for v in ids if v}


def records_of(body: Any) -> tuple[list[dict], int | None]:
    """Normalize a JSON body into ``(records, total_elements)``.

    Handles a bare list, a Spring-style ``{"content": [...], "totalElements": N}``
    page, and a single object.
    """
    if isinstance(body, list):
        return [r for r in body if isinstance(r, dict)], None
    if isinstance(body, dict):
        content = body.get("content")
        if isinstance(content, list):
            total = body.get("totalElements")
            return [r for r in content if isinstance(r, dict)], total if isinstance(total, int) else None
        # A "data"/"items"/"results" wrapper is common too.
        for key in ("data", "items", "results", "list"):
            if isinstance(body.get(key), list):
                return [r for r in body[key] if isinstance(r, dict)], None
        return [body], None
    return [], None


def _owner_values(record: dict, owner_fields: set[str]) -> set[str]:
    out: set[str] = set()
    for key, value in record.items():
        if key.lower() in owner_fields and isinstance(value, (str, int)):
            out.add(str(value).strip().lower())
    return out


def _learn_owner_fields(records: list[dict], identity: set[str], base: set[str]) -> set[str]:
    """Per-target owner-field inference — the de-hardcode that lets BOLA adapt.

    The static ``OWNER_FIELDS`` set only names English/Russian conventions and misses
    per-target naming (``ownedById``, ``belongsTo``, ``renter``, ``sellerAccountKey``).
    But ANY field whose value equals one of the caller's own identity values IS an owner
    field for THIS target, whatever its name — so learn it dynamically. This fires
    whenever the caller's own record appears in the response (list endpoints almost
    always include it), lighting up the DARK BOLA class the hardcoded set goes blind on.

    Only reasonably-identifying values are trusted (len >= 4) so a short/common value
    like ``"1"`` or a status flag can't teach a bogus owner field.
    """
    learned = set(base)
    if not identity:
        return learned
    for record in records:
        for key, value in record.items():
            if not isinstance(value, (str, int)):
                continue
            v = str(value).strip().lower()
            if len(v) >= 4 and v in identity:
                learned.add(key.lower())
    return learned


@dataclass
class OwnershipResult:
    records: int = 0
    mine: int = 0
    others: int = 0
    no_owner_field: int = 0
    total_elements: int | None = None
    owner_fields: set[str] = field(default_factory=set)
    sensitive_fields: set[str] = field(default_factory=set)
    other_samples: list[str] = field(default_factory=list)  # MASKED

    @property
    def leaks(self) -> bool:
        # At least two records that demonstrably belong to someone else.
        return self.others >= 2 or (self.others >= 1 and self.total_elements and self.total_elements > 1)


def analyze_ownership(
    records: list[dict],
    total_elements: int | None,
    identity: set[str],
    limit: int = 25,
    extra_owner_fields: set[str] | None = None,
) -> OwnershipResult:
    """Decide whether ``records`` belong to the caller (``identity``).

    ``extra_owner_fields`` — caller-supplied owner-field names for THIS target (Claude
    reads the app's JSON/JS and passes e.g. ``ownedById``); merged with the static set
    and the per-target fields learned from records carrying the caller's own identity.
    """
    sample = records[:limit]
    owner_fields = OWNER_FIELDS | {f.lower() for f in (extra_owner_fields or set())}
    owner_fields = _learn_owner_fields(sample, identity, owner_fields)
    res = OwnershipResult(total_elements=total_elements)
    for record in sample:
        res.records += 1
        res.sensitive_fields |= {k for k in record if k.lower() in _SENSITIVE_FIELDS}
        ovals = _owner_values(record, owner_fields)
        if not ovals:
            res.no_owner_field += 1
            continue
        res.owner_fields |= {k for k in record if k.lower() in owner_fields}
        if ovals & identity:
            res.mine += 1
        else:
            res.others += 1
            for v in list(ovals)[:1]:
                if len(res.other_samples) < 5:
                    res.other_samples.append(_mask(v))
    return res


@dataclass
class IdEchoResult:
    """Result of the AuthProbe id-echo leak predicate on a fetched item object."""

    echoed: bool                 # response echoed the requested id (valid object, id matches)
    response_id: str | None
    requested_id: str
    is_foreign: bool             # requested id is NOT one of the caller's own identity values


def id_echo_check(requested_id: str, identity: set[str], body: Any) -> IdEchoResult:
    """AuthProbe leak predicate — recovers the dark class the ownership oracle skips.

    A leak is confirmed only when ``ok ∧ valid-object ∧ id(response)==requested_id``:
    the item endpoint returned a real object (not an error page) whose own identifier
    equals the id we requested. That id-echo is the differential — it rules out endpoints
    that 200-return a placeholder/empty/own-scoped object for a foreign id.

    ``is_foreign`` guards the false case where the requested id happens to BE the caller's
    own identity (``/users/{sub}``) — echoing your own id back is not a leak. The caller
    combines ``echoed and is_foreign`` to flag. Pure — no network.
    """
    records, _ = records_of(body)
    resp_id = extract_object_id(records[0]) if records else None
    req = str(requested_id).strip()
    echoed = resp_id is not None and str(resp_id).strip() == req
    ident = {str(v).strip().lower() for v in identity}
    is_foreign = req.lower() not in ident
    return IdEchoResult(
        echoed=echoed, response_id=resp_id, requested_id=req, is_foreign=is_foreign,
    )


def _mask(value: str) -> str:
    if "@" in value:
        user, _, dom = value.partition("@")
        return f"{user[:1]}***@{dom}"
    if value.isdigit():
        return f"{value[:2]}***{value[-1:]}" if len(value) > 4 else "***"
    return f"{value[:1]}***"
