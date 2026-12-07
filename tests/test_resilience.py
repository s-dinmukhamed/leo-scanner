"""Unit tests for leo.resilience — error/response classification, backoff, ban sentinel."""
from __future__ import annotations

from leo.resilience import (
    BanSentinel,
    BanState,
    ErrorClass,
    backoff_delay,
    classify_error,
    classify_response,
)


def test_classify_error_by_exception_type():
    assert classify_error("x", TimeoutError()) is ErrorClass.TIMEOUT
    assert classify_error("x", ConnectionError()) is ErrorClass.NETWORK


def test_classify_error_by_message():
    assert classify_error("Rate limit exceeded") is ErrorClass.RATE_LIMITED
    assert classify_error("connection refused") is ErrorClass.NETWORK
    assert classify_error("401 Unauthorized") is ErrorClass.AUTH_FAILED
    assert classify_error("NXDOMAIN") is ErrorClass.TARGET_DOWN
    assert classify_error("totally benign text") is ErrorClass.UNKNOWN


def test_classify_response_plain_403_is_not_a_ban():
    # Critical: a plain application 403 is real authz, not a WAF block.
    assert classify_response(403, "Forbidden") is None
    assert classify_response(200, "ok") is None


def test_classify_response_detects_ban_signals():
    assert classify_response(429) is ErrorClass.RATE_LIMITED
    assert classify_response(403, "checking your browser - cloudflare") is ErrorClass.WAF_BLOCK
    assert classify_response(503, "DDoS-Guard") is ErrorClass.WAF_BLOCK


def test_backoff_delay_ladder_and_cap():
    assert backoff_delay(0) == 0.0
    assert backoff_delay(1) == 2.0
    assert backoff_delay(3) == 8.0
    assert backoff_delay(100) == 60.0  # capped
    seq = [backoff_delay(i) for i in range(1, 8)]
    assert seq == sorted(seq)  # non-decreasing


def test_ban_sentinel_consecutive_blocks_banned():
    s = BanSentinel()
    assert s.verdict() is BanState.OK  # empty
    for _ in range(4):
        s.observe(ErrorClass.WAF_BLOCK)
    assert s.verdict() is BanState.BANNED
    assert s.should_reroute()
    assert s.recommend_delay() == 15.0


def test_ban_sentinel_timeout_blind_after_success():
    s = BanSentinel()
    s.observe(None)  # a success first
    for _ in range(5):
        s.observe(ErrorClass.TIMEOUT)
    assert s.verdict() is BanState.BANNED  # silent IP ban


def test_ban_sentinel_healthy_stays_ok():
    s = BanSentinel()
    for _ in range(12):
        s.observe(None)
    assert s.verdict() is BanState.OK
    assert not s.should_reroute()
