"""Unit tests for leo.scope_guard — the authorization/scope gate.

This is safety-critical: it decides whether a scan of a host is allowed, so the
tests exercise the token check, the allowlist (exact / wildcard / CIDR), the
owner (unrestricted) mode, and the token-before-host ordering that keeps a
missing token from leaking whether a host is in scope.
"""
from __future__ import annotations

import json

import pytest

from leo.config import Settings
from leo.scope_guard import AllowEntry, ScopeError, ScopeGuard

# --- AllowEntry.matches (pure) --------------------------------------------


def test_allowentry_exact_and_case_insensitive():
    assert AllowEntry("Example.com").matches("example.com")
    assert not AllowEntry("example.com").matches("evil.com")


def test_allowentry_wildcard():
    e = AllowEntry("*.example.com")
    assert e.matches("api.example.com")
    assert e.matches("a.b.example.com")
    assert not e.matches("example.com")  # bare apex is not a subdomain match


def test_allowentry_cidr():
    e = AllowEntry("10.0.0.0/8")
    assert e.matches("10.1.2.3")
    assert not e.matches("11.0.0.1")
    assert not e.matches("not-an-ip")


# --- _extract_host (pure) --------------------------------------------------


@pytest.mark.parametrize("raw,expected", [
    ("https://h.com:8443/p?q=1", "h.com"),
    ("h.com:80", "h.com"),
    ("H.COM", "h.com"),
    ("http://1.2.3.4/x", "1.2.3.4"),
])
def test_extract_host(raw, expected):
    assert ScopeGuard._extract_host(raw) == expected


# --- ScopeGuard.validate ---------------------------------------------------


def _guard(tmp_path, *, tokens="secret", unrestricted=False):
    allow = tmp_path / "allowed_targets.yaml"
    allow.write_text(
        "targets:\n"
        "  - '*.example.com'\n"
        "  - host: api.test\n"
        "    asset_value: 0.9\n"
        "  - '10.0.0.0/8'\n"
    )
    settings = Settings(
        allowed_targets_file=allow,
        audit_log=tmp_path / "audit.log",
        scope_tokens=tokens,
        allowed_targets_env="",
        scope_unrestricted=unrestricted,
    )
    return ScopeGuard(settings), settings


def test_validate_grants_in_scope_with_valid_token(tmp_path):
    guard, _ = _guard(tmp_path)
    pt = guard.validate("https://app.example.com", "secret")
    assert pt.host == "app.example.com"
    assert pt.matched_pattern == "*.example.com"


def test_validate_rejects_invalid_token(tmp_path):
    guard, _ = _guard(tmp_path)
    with pytest.raises(ScopeError) as ei:
        guard.validate("https://app.example.com", "wrong")
    assert "scope_token" in str(ei.value).lower()


def test_validate_rejects_host_not_in_allowlist(tmp_path):
    guard, _ = _guard(tmp_path)
    with pytest.raises(ScopeError):
        guard.validate("https://evil.com", "secret")


def test_validate_returns_configured_asset_value(tmp_path):
    guard, _ = _guard(tmp_path)
    assert guard.validate("https://api.test", "secret").asset_value == 0.9


def test_validate_matches_cidr_entry(tmp_path):
    guard, _ = _guard(tmp_path)
    assert guard.validate("http://10.9.8.7", "secret").matched_pattern == "10.0.0.0/8"


def test_token_checked_before_host_scope(tmp_path):
    # A wrong token on an OUT-of-scope host must fail on the token, never reveal
    # that the host is out of scope.
    guard, _ = _guard(tmp_path)
    with pytest.raises(ScopeError) as ei:
        guard.validate("https://evil.com", "wrong")
    assert "scope_token" in str(ei.value).lower()


def test_unrestricted_owner_mode_without_tokens_grants_any_host(tmp_path):
    guard, _ = _guard(tmp_path, tokens="", unrestricted=True)
    pt = guard.validate("https://anything-at-all.com", "")
    assert pt.host == "anything-at-all.com"
    assert pt.matched_pattern == ""  # off-allowlist, granted by owner mode


def test_validate_writes_audit_line(tmp_path):
    guard, settings = _guard(tmp_path)
    guard.validate("https://app.example.com", "secret")
    lines = settings.audit_log.read_text().strip().splitlines()
    assert lines, "audit log is empty"
    rec = json.loads(lines[-1])
    assert rec["decision"] == "granted"
    assert rec["host"] == "app.example.com"


def test_rejected_request_is_also_audited(tmp_path):
    guard, settings = _guard(tmp_path)
    with pytest.raises(ScopeError):
        guard.validate("https://evil.com", "secret")
    rec = json.loads(settings.audit_log.read_text().strip().splitlines()[-1])
    assert rec["decision"] == "rejected"
