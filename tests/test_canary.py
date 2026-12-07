"""Unit tests for leo.canary — the BOLA/id-echo canary and PII oracles (all pure)."""
from __future__ import annotations

from leo.canary import (
    CANARY_PREFIX,
    MIN_MARKER_LEN,
    extract_object_id,
    extract_pii_tokens,
    flag_in_evidence,
    make_canary,
    markers_in,
    mask_marker,
)


def test_make_canary_unique_and_prefixed():
    a, b = make_canary(), make_canary()
    assert a.startswith(CANARY_PREFIX) and b.startswith(CANARY_PREFIX)
    assert a != b


def test_extract_object_id_from_envelope_and_id_keys():
    assert extract_object_id({"data": {"id": 42}}) == "42"
    assert extract_object_id({"uuid": "abc-123"}) == "abc-123"
    assert extract_object_id({"nothing": 1}) is None


def test_extract_object_id_from_location_header():
    assert extract_object_id({}, headers={"Location": "/api/orders/987/"}) == "987"


def test_markers_in_respects_min_length_and_case():
    canary = "vulnscan-canary-deadbeef00"
    assert markers_in([canary], f"page {canary.upper()} end") == [canary]
    assert markers_in(["abc"], "xx abc xx") == []           # below MIN_MARKER_LEN
    assert len("abc") < MIN_MARKER_LEN
    assert markers_in([canary], "no match here") == []


def test_extract_pii_tokens_conservative():
    body = "contact a.b+x@mail.co and id 123456789012, phone 5551234"
    toks = extract_pii_tokens(body)
    assert "a.b+x@mail.co" in toks     # email
    assert "123456789012" in toks      # 12-digit national id
    assert "5551234" not in toks       # short number NOT treated as PII


def test_mask_marker_hides_middle():
    assert mask_marker("short") == "***"
    masked = mask_marker("vulnscan-canary-deadbeef")
    assert masked.startswith("vulnsc") and masked.endswith("eef")
    assert "canary" not in masked


def test_flag_in_evidence_matches_raw_and_masked():
    flag = "vulnscan-canary-deadbeef00"
    assert flag_in_evidence(flag, f"leaked: {flag} in body")
    assert flag_in_evidence(flag, f"evidence {mask_marker(flag)}")  # masked form counts
    assert not flag_in_evidence(flag, "endpoint returned 200, no data")
