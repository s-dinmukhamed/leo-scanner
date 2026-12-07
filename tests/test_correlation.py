"""Unit tests for leo.correlation pure logic — finding predicates, severity gating,
and the false-positive preflight that protects the headline CRIT/HIGH count.
"""
from __future__ import annotations

from leo.correlation import (
    effective_severity,
    fp_preflight,
    has_known_cve,
    is_access_control,
    is_high_impact,
    is_idor_ac,
    is_info_leak,
    is_recon,
    is_vertical_ac,
)
from leo.models import Finding, FindingStatus, OracleType, Severity


def _f(**kw) -> Finding:
    base = dict(scanner="s", category="c", target="https://h.com", name="x")
    base.update(kw)
    return Finding(**base)


# --- predicates ------------------------------------------------------------


def test_is_recon_only_low_severity_recon_tag():
    assert is_recon(_f(severity=Severity.INFO, tags=["recon"]))
    assert not is_recon(_f(severity=Severity.HIGH, tags=["recon"]))   # HIGH recon kept
    assert not is_recon(_f(severity=Severity.INFO, tags=["dast"]))


def test_is_info_leak_and_high_impact_by_tag():
    assert is_info_leak(_f(tags=["exposure"]))
    assert is_info_leak(_f(name="Server version banner disclosed"))
    assert is_high_impact(_f(tags=["sqli"]))
    assert is_high_impact(_f(name="SSRF to metadata", tags=[]))
    assert not is_high_impact(_f(name="cosmetic issue"))


def test_has_known_cve():
    assert has_known_cve(_f(cve_ids=["CVE-2021-1"]))
    assert has_known_cve(_f(cvss=8.1))
    assert not has_known_cve(_f(severity=Severity.LOW))


def test_access_control_predicates():
    v = _f(category="access-control", tags=["vertical"])
    h = _f(category="access-control", tags=["idor"])
    assert is_access_control(v) and is_vertical_ac(v) and not is_idor_ac(v)
    assert is_idor_ac(h) and not is_vertical_ac(h)


# --- effective_severity ----------------------------------------------------


def test_effective_severity_contract_capped_to_low():
    f = _f(severity=Severity.CRITICAL, oracle_type=OracleType.CONTRACT)
    assert effective_severity(f, None) is Severity.LOW


def test_effective_severity_confirmed_kept():
    f = _f(severity=Severity.CRITICAL, oracle_type=OracleType.DIFFERENTIAL)
    assert effective_severity(f, "confirmed") is Severity.CRITICAL


def test_effective_severity_unverified_real_oracle_trusts_scanner():
    f = _f(severity=Severity.HIGH, oracle_type=OracleType.BINARY)
    assert effective_severity(f, None) is Severity.HIGH  # no demotion without cause


# --- fp_preflight ----------------------------------------------------------


def test_fp_preflight_ignores_sub_high():
    assert fp_preflight(_f(severity=Severity.MEDIUM)) is None


def test_fp_preflight_flags_unproven_high():
    f = _f(severity=Severity.HIGH, oracle_type=OracleType.BINARY,
           finding_status=FindingStatus.CANDIDATE)
    assert fp_preflight(f) is not None


def test_fp_preflight_flags_contract_crit():
    f = _f(severity=Severity.CRITICAL, oracle_type=OracleType.CONTRACT)
    assert "contract-only" in fp_preflight(f)


def test_fp_preflight_flags_ack_only_write():
    f = _f(severity=Severity.CRITICAL, oracle_type=OracleType.CONTENT,
           finding_status=FindingStatus.CONFIRMED, raw={"method": "POST"})
    assert "proof-by-write" in fp_preflight(f)


def test_fp_preflight_clears_proven_write():
    f = _f(severity=Severity.CRITICAL, oracle_type=OracleType.DIFFERENTIAL,
           finding_status=FindingStatus.CONFIRMED, raw={"method": "POST"})
    assert fp_preflight(f) is None
