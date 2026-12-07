"""Tests for the critical-exposure engine (``leo.exposure``).

Every test drives the checker through an injected ``httpx.MockTransport`` so no
real network or proxy is involved — responses are scripted per request path.
``pytest.ini_options`` sets ``asyncio_mode = "auto"``, so ``async def test_*``
functions run directly without a decorator.
"""
from __future__ import annotations

import httpx
import pytest

from leo.exposure import (
    EXPOSURE_SCANNER,
    SIGNATURES,
    ExposureChecker,
    ExposureConfig,
    ExposureResult,
)
from leo.models import OracleType, Severity

ENV_BODY = "APP_KEY=base64:abc\nDB_PASSWORD=s3cr3t\nAWS_SECRET_ACCESS_KEY=AKIAZZ\n"
CATCHALL = "<html>catch-all 200 SPA</html>"


def make_checker(
    routes: dict[str, tuple[int, str]] | None = None,
    *,
    default: tuple[int, str] = (404, "not found"),
    captured: list[str] | None = None,
    raise_exc: type[Exception] | None = None,
    config: ExposureConfig | None = None,
) -> ExposureChecker:
    """Build an ExposureChecker whose HTTP is served by a scripted MockTransport.

    ``routes`` maps an exact URL path to ``(status, body)``; anything else (the
    random soft-404 baseline probe included) gets ``default``.
    """
    routes = routes or {}

    def handler(request: httpx.Request) -> httpx.Response:
        if raise_exc is not None:
            raise raise_exc("injected transport error", request=request)
        if captured is not None:
            captured.append(str(request.url))
        status, body = routes.get(request.url.path, default)
        return httpx.Response(status, text=body)

    cfg = config or ExposureConfig(request_timeout=5.0, total_timeout=30, concurrency=8)
    return ExposureChecker(cfg, transport=httpx.MockTransport(handler))


def _by_sig(result: ExposureResult) -> dict[str, object]:
    return {f.raw.get("sig_id"): f for f in result.findings}


# --- detection -------------------------------------------------------------

async def test_env_file_confirmed_by_content_oracle():
    checker = make_checker({"/.env": (200, ENV_BODY)})
    result = await checker.run("job", "http://victim.test", timeout=30)

    findings = _by_sig(result)
    assert "env-file" in findings
    f = findings["env-file"]
    assert f.severity is Severity.CRITICAL
    assert f.oracle_type is OracleType.CONTENT
    assert f.evidence.content_markers == ["env-file"]
    assert f.endpoint == "http://victim.test/.env"
    assert f.scanner == EXPOSURE_SCANNER
    assert f.category == "exposure"
    assert f.target == "http://victim.test"


async def test_reachability_signature_without_content_oracle():
    # svn-entries has content=None → confirmed by a distinct 2xx alone (BINARY).
    checker = make_checker({"/.svn/entries": (200, "12\n\ndir\n")})
    result = await checker.run("job", "http://victim.test")

    findings = _by_sig(result)
    assert "svn-entries" in findings
    f = findings["svn-entries"]
    assert f.oracle_type is OracleType.BINARY
    assert f.severity is Severity.HIGH
    assert f.evidence.content_markers == []


async def test_multiple_paths_yield_single_finding_per_signature():
    # env-file lists several paths; two exposed must still collapse to one finding.
    checker = make_checker({"/.env": (200, ENV_BODY), "/.env.local": (200, ENV_BODY)})
    result = await checker.run("job", "http://victim.test")

    env_findings = [f for f in result.findings if f.raw.get("sig_id") == "env-file"]
    assert len(env_findings) == 1


# --- false-positive guards -------------------------------------------------

async def test_soft_404_catchall_produces_no_false_positives():
    # Every path (baseline included) returns the same 200 body: nothing is a
    # genuine exposure, so content-less signatures must not fire.
    checker = make_checker(default=(200, CATCHALL))
    result = await checker.run("job", "http://victim.test")
    assert result.findings == []


async def test_non_2xx_is_not_an_exposure():
    # A protected .env (403) must not be flagged even though the body carries secrets.
    checker = make_checker({"/.env": (403, ENV_BODY)})
    result = await checker.run("job", "http://victim.test")
    assert "env-file" not in _by_sig(result)


async def test_reachable_but_content_oracle_mismatch_not_confirmed():
    # 200 and distinct from baseline, but the body is not a real .env → no finding.
    checker = make_checker({"/.env": (200, "just a normal page, no secrets here")})
    result = await checker.run("job", "http://victim.test")
    assert "env-file" not in _by_sig(result)


async def test_empty_2xx_body_is_not_confirmed():
    checker = make_checker({"/.svn/entries": (200, "   ")})
    result = await checker.run("job", "http://victim.test")
    assert "svn-entries" not in _by_sig(result)


# --- bounds & robustness ---------------------------------------------------

async def test_request_budget_is_capped():
    cfg = ExposureConfig(max_requests=5, request_timeout=5.0, total_timeout=30)
    checker = make_checker(config=cfg)
    result = await checker.run("job", "http://victim.test")
    assert result.stats["requests"] <= 5


async def test_transport_error_returns_graceful_empty_result():
    checker = make_checker(raise_exc=httpx.ConnectError)
    result = await checker.run("job", "http://victim.test")
    assert isinstance(result, ExposureResult)
    assert result.findings == []
    assert "requests" in result.stats and "signatures" in result.stats


async def test_result_stats_shape():
    checker = make_checker({"/.env": (200, ENV_BODY)})
    result = await checker.run("job", "http://victim.test")
    assert result.stats["signatures"] == len(SIGNATURES)
    assert result.stats["confirmed"] == sum(
        1 for f in result.findings if f.oracle_type is not OracleType.CONTRACT
    )
    assert result.target == "http://victim.test"


async def test_scheme_defaults_to_https_and_host_is_set():
    captured: list[str] = []
    checker = make_checker({"/.env": (200, ENV_BODY)}, captured=captured)
    result = await checker.run("job", "victim.test")  # no scheme

    assert captured, "no requests were issued"
    assert all(u.startswith("https://victim.test") for u in captured)
    assert _by_sig(result)["env-file"].host == "victim.test"


# --- signature-catalogue contract (guards the verification coupling) -------

def test_signature_contract_is_stable():
    ids = [s.id for s in SIGNATURES]
    assert len(ids) == len(set(ids)), "signature ids must be unique"
    for s in SIGNATURES:
        assert s.id and s.name and s.paths
        assert isinstance(s.severity, Severity)
        # verification/rules.py::ExposureRule relies on s.content being either
        # None or a compiled regex exposing .search(...)
        assert s.content is None or hasattr(s.content, "search")


@pytest.mark.parametrize("sig_id", ["env-file", "aws-credentials", "wp-config-backup", "db-dump"])
def test_critical_signatures_present(sig_id):
    sig = next((s for s in SIGNATURES if s.id == sig_id), None)
    assert sig is not None
    assert sig.severity is Severity.CRITICAL
