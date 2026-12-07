"""Typed values exchanged by the internal deep-scan phases."""

from __future__ import annotations

from dataclasses import dataclass
from logging import Logger
from typing import Any, Awaitable, Callable, TYPE_CHECKING, TypeAlias

from ...discovery.models import Endpoint, EndpointMap
from ...models import Finding, ScannerResult, ScannerStatus
from ...wafdetect import WafFingerprint

if TYPE_CHECKING:
    from ...auth import RoleManager
    from ...job_manager import JobManager
    from ...models import ScanJob

StageMetadata: TypeAlias = dict[str, Any]
StageTable: TypeAlias = dict[str, StageMetadata]
ProgressCallback: TypeAlias = Callable[[dict[str, Any]], None]
SeverityCounter: TypeAlias = Callable[[list[object]], dict[str, int]]
PersistFindings: TypeAlias = Callable[[str, str, list[Finding], str], None]


@dataclass(frozen=True)
class IdentityBindings:
    """Late-bound collaborators that legacy callers can still replace for tests."""

    logger: Logger
    validate_role_dns: Callable[[RoleManager, list[str]], Awaitable[tuple[list[str], dict[str, str]]]]
    validate_role_login: Callable[..., Awaitable[tuple[list[str], dict[str, str]]]]
    auto_provision: Callable[..., Awaitable[dict[str, Any]]]
    stage_secret_chain: Callable[..., Awaitable[tuple[list[Finding], StageMetadata]]]
    authed_recrawl: Callable[..., Awaitable[StageMetadata]]
    behind_login_untested_finding: Callable[..., Finding | None]
    behind_login_no_session_finding: Callable[..., Finding | None]
    replace_results: Callable[[ScanJob, str, ScannerResult], None]
    scanner_result: type[ScannerResult]
    scanner_status: type[ScannerStatus]
    combined_endpoint_map: Callable[[JobManager, str, ScanJob], EndpointMap | None]


@dataclass(frozen=True)
class IdentityResult:
    target_roles: list[str]
    broken_roles: dict[str, str]
    provision_summary: dict[str, Any] | None
    minted_roles: set[str]
    endpoint_map: EndpointMap


@dataclass(frozen=True)
class SurfaceResult:
    endpoint_map: EndpointMap
    all_urls: list[str]
    param_urls: list[str]
    mined_ssrf_candidates: list[tuple[str, str]]
    waf_fp: WafFingerprint
    surface_flood: Callable[[], Awaitable[None]]
    merge_endpoints: Callable[[list[Endpoint]], int]
    role_own_ids: dict[str, list[str]]


@dataclass(frozen=True)
class ExecutionResult:
    early_ban_warning: str | None
    persist: PersistFindings
