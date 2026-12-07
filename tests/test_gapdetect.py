"""Unit tests for leo.gapdetect pure oracles — cache, smuggling verdict, and the
request-smuggling probe battery whose ordering is a documented SAFETY invariant.
"""
from __future__ import annotations

from leo.gapdetect import (
    _build_probe_battery,
    _clte_body_probe,
    _evaluate_probes,
    _tecl_body_probe,
    is_cacheable,
    smuggling_verdict,
)


# --- is_cacheable ----------------------------------------------------------


def test_is_cacheable_public_vs_private():
    assert is_cacheable({"cache-control": "public, max-age=60"})
    assert is_cacheable({"cache-control": "s-maxage=30"})
    assert not is_cacheable({"cache-control": "no-store"})
    assert not is_cacheable({"cache-control": "private, max-age=60"})  # private wins


def test_is_cacheable_via_cache_markers():
    assert is_cacheable({"age": "12"})
    assert is_cacheable({"x-cache": "HIT"})
    assert is_cacheable({"cf-cache-status": "MISS"})
    assert not is_cacheable({})


# --- smuggling_verdict (timing oracle) -------------------------------------


def test_smuggling_verdict_requires_fast_baseline():
    # No fast baseline → never flag, even on a timeout.
    assert smuggling_verdict(None, None, True) is False
    assert smuggling_verdict(6.0, None, True) is False  # baseline already slow


def test_smuggling_verdict_flags_hang_on_fast_baseline():
    assert smuggling_verdict(0.2, None, True) is True          # probe timed out
    assert smuggling_verdict(0.2, 6.0, False) is True          # probe >= threshold slower
    assert smuggling_verdict(0.2, 1.0, False) is False         # small delta → not a desync


# --- _evaluate_probes: reproduction gate -----------------------------------


def test_evaluate_probes_requires_both_measurements_to_hang():
    # Only the probe whose BOTH measurements read as a hang qualifies.
    results = [
        ("CL.TE", 0.1, False, 0.1, False),   # fast both times → no
        ("TE.CL", 0.1, True, 0.1, False),    # hangs once only → no (not reproduced)
        ("CL.TE/dup", 0.1, True, 0.1, True),  # hangs both times → yes
    ]
    assert _evaluate_probes(0.1, results) == "CL.TE/dup"


def test_evaluate_probes_none_when_nothing_reproduces():
    assert _evaluate_probes(0.1, [("CL.TE", 0.1, True, 0.1, False)]) is None


# --- probe battery SAFETY ordering -----------------------------------------


def test_probe_battery_puts_all_clte_before_any_tecl():
    """SAFETY invariant: every CL.TE probe must precede every TE.CL probe, so a
    confirmed CL.TE stops the run before any (more disruptive) TE.CL probe is sent.
    """
    names = [name for name, _ in _build_probe_battery()]
    clte_idx = [i for i, n in enumerate(names) if n.startswith("CL.TE")]
    tecl_idx = [i for i, n in enumerate(names) if n.startswith("TE.CL")]
    assert clte_idx and tecl_idx
    assert max(clte_idx) < min(tecl_idx)


def test_probe_builders_emit_conflicting_framing():
    for probe in (_clte_body_probe("h.com", "Transfer-Encoding: chunked"),
                  _tecl_body_probe("h.com", "Transfer-Encoding: chunked")):
        assert b"Transfer-Encoding" in probe
        assert b"Content-Length" in probe
        assert probe.startswith(b"POST / HTTP/1.1")
        assert b"Host: h.com" in probe
