"""Render findings as SARIF 2.1.0 for CI systems (GitHub code scanning, etc.)."""

from __future__ import annotations

from ..models import CorrelatedFinding, Severity

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
    Severity.UNKNOWN: "none",
}


def _rule_id(finding: CorrelatedFinding) -> str:
    """A stable rule id grouping similar findings."""
    if "broken-access-control" in finding.tags:
        return "broken-access-control"
    return finding.sources[0] if finding.sources else "finding"


def to_sarif(target: str, findings: list[CorrelatedFinding]) -> dict:
    """Convert correlated findings into a SARIF 2.1.0 log."""
    rules: dict[str, dict] = {}
    results: list[dict] = []

    for f in findings:
        rule_id = _rule_id(f)
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": rule_id.replace("-", " ").title()},
            },
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL.get(f.severity, "note"),
                "message": {"text": f"{f.name} ({f.status})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.endpoint or target}
                        }
                    }
                ],
                "partialFingerprints": {"vulnscanFingerprint": f.fingerprint},
                "properties": {
                    "severity": f.severity.value,
                    "status": f.status,
                    "oracle_type": f.oracle_type.value,
                    "priority": f.priority_score,
                    "sources": f.sources,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "leo",
                        "informationUri": "https://github.com/your-org/leo",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
