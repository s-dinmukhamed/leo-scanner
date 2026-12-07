"""Unit tests for leo.evasion pure helpers — IP spoofing, ban detection, header build."""
from __future__ import annotations

import ipaddress

from leo.evasion import (
    _is_ban_response,
    _random_public_ip,
    _SPOOF_IP_HEADERS,
    get_headers,
    random_ua,
    spoof_ip_headers,
)


def test_random_public_ip_avoids_private_and_reserved():
    for _ in range(200):
        ip = ipaddress.ip_address(_random_public_ip())
        assert ip.version == 4
        assert not ip.is_private
        assert not ip.is_loopback
        assert not ip.is_link_local
        assert not ip.is_reserved


def test_spoof_ip_headers_single_ip_across_family():
    headers = spoof_ip_headers("203.0.113.7")
    assert set(headers) == set(_SPOOF_IP_HEADERS)
    assert set(headers.values()) == {"203.0.113.7"}
    assert "X-Forwarded-For" in headers


def test_is_ban_response():
    assert _is_ban_response(429)                                   # always a ban
    assert _is_ban_response(403, "Attention Required! Cloudflare")  # WAF body
    assert _is_ban_response(503, "please complete the captcha")
    assert not _is_ban_response(403, "Forbidden: you lack the role")  # real authz, not a ban
    assert not _is_ban_response(200, "ok")


def test_random_ua_is_nonempty_string():
    assert isinstance(random_ua(), str) and random_ua()


def test_get_headers_explicit_wins_when_evasion_inactive():
    # With evasion off (module default), get_headers returns exactly the extras.
    assert get_headers(Accept="*/*") == {"Accept": "*/*"}
