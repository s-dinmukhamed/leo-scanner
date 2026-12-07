"""Unit tests for leo.models — severity coercion/ordering and finding fingerprints."""
from __future__ import annotations

from leo.models import (
    Finding,
    OracleType,
    Severity,
    _normalize_endpoint,
    _slug,
)


def test_severity_from_str_aliases():
    assert Severity.from_str("critical") is Severity.CRITICAL
    assert Severity.from_str("Moderate") is Severity.MEDIUM
    assert Severity.from_str("informational") is Severity.INFO
    assert Severity.from_str("none") is Severity.INFO
    assert Severity.from_str("") is Severity.UNKNOWN
    assert Severity.from_str(None) is Severity.UNKNOWN
    assert Severity.from_str("gibberish") is Severity.UNKNOWN


def test_severity_rank_is_strictly_ordered():
    order = [Severity.UNKNOWN, Severity.INFO, Severity.LOW,
             Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    ranks = [s.rank for s in order]
    assert ranks == sorted(ranks)
    assert len(set(ranks)) == len(ranks)  # all distinct


def test_severity_baseline_cvss_monotonic_with_rank():
    assert Severity.CRITICAL.baseline_cvss > Severity.HIGH.baseline_cvss
    assert Severity.HIGH.baseline_cvss > Severity.MEDIUM.baseline_cvss
    assert Severity.INFO.baseline_cvss == 0.0


def test_slug_and_normalize_endpoint():
    assert _slug("  Hello World! ") == "hello-world"
    assert _normalize_endpoint("https://h.com/a/") == "h.com/a"
    assert _normalize_endpoint("http://h.com/a") == "h.com/a"  # scheme-agnostic
    assert _normalize_endpoint(None) == ""


def _finding(**kw) -> Finding:
    base = dict(scanner="s", category="c", target="https://h.com", name="SQL injection")
    base.update(kw)
    return Finding(**base)


def test_effective_cvss_falls_back_to_severity_baseline():
    f = _finding(severity=Severity.HIGH)
    assert f.effective_cvss == Severity.HIGH.baseline_cvss
    f2 = _finding(severity=Severity.HIGH, cvss=4.2)
    assert f2.effective_cvss == 4.2


def test_dedup_key_collapses_same_issue_across_scanners():
    a = _finding(scanner="nuclei", host="h.com", endpoint="https://h.com/x/")
    b = _finding(scanner="zap", host="h.com", endpoint="http://h.com/x")
    assert a.dedup_key() == b.dedup_key()  # same host+endpoint+name identity


def test_dedup_key_separates_different_issues():
    a = _finding(host="h.com", endpoint="https://h.com/x", name="SQL injection")
    b = _finding(host="h.com", endpoint="https://h.com/x", name="XSS reflected")
    assert a.dedup_key() != b.dedup_key()


def test_dedup_key_prefers_template_id_when_present():
    a = _finding(host="h.com", endpoint="https://h.com/x", name="pretty title",
                 raw={"template-id": "cve-2021-1234"})
    b = _finding(host="h.com", endpoint="https://h.com/x", name="totally different title",
                 raw={"template-id": "cve-2021-1234"})
    assert a.dedup_key() == b.dedup_key()  # identity keyed on template-id, not name


def test_finding_defaults_are_candidate_contract():
    f = _finding()
    assert f.oracle_type is OracleType.CONTRACT
    assert f.severity is Severity.UNKNOWN
