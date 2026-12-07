"""Log4Shell (CVE-2021-44228) probe — reconstruction stub.

The real scanner (``docs/MISSING_MODULES.md``) injected JNDI payloads
(``${jndi:ldap://OAST/...}``) across headers/params and confirmed blind RCE via
an OAST callback. This stub preserves the public surface
(:class:`Log4ShellConfig`, :class:`Log4ShellScanner`) so the injection tool and
advanced stage import and run, but it fires no payloads and returns no findings.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from ._recon_stub import StubResult, stub_warn


@dataclass
class Log4ShellConfig:
    """Config for the Log4Shell probe (defaults are a no-op in the stub)."""

    max_endpoints: int = 100
    timeout: float = 10.0


class Log4ShellScanner:
    """Stub scanner: fires nothing, finds nothing. See module docstring."""

    def __init__(self, role_manager: Any = None, oast_client: Any = None,
                 config: Log4ShellConfig | None = None) -> None:
        self.role_manager = role_manager
        self.oast_client = oast_client
        self.config = config or Log4ShellConfig()

    async def run(self, job_id: str, target: str, endpoints: Iterable[str]) -> StubResult:
        stub_warn("log4shell", "JNDI injection probe disabled")
        return StubResult("log4shell")
