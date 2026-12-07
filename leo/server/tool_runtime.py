"""Hard per-tool wall-clock timeout for MCP tool calls.

Any tool that does not return within `timeout_seconds` is cancelled.
The caller gets a structured error response instead of hanging until the
MCP client's own (much larger) deadline fires.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ContentBlock

_DEFAULT_TIMEOUT = 60.0  # seconds before a tool call is cancelled


def _timeout_response(name: str, timeout: float) -> dict[str, Any]:
    return {
        "ok": False,
        "reason": "tool_timeout",
        "message": (
            f"Tool {name!r} did not return within {timeout:g}s and was cancelled. "
            "The underlying scanner process has been stopped. "
            "If this was a background scan, check get_scan_status with the job_id. "
            "Do not retry the same call in this response — report the timeout to the user."
        ),
        "stop_required": True,
    }


class GuardedFastMCP(FastMCP):
    """FastMCP that imposes a hard wall-clock timeout on every tool call."""

    def __init__(
        self,
        *args: Any,
        tool_timeout: float = _DEFAULT_TIMEOUT,
        # Accept but ignore legacy guard kwargs so callers don't need updating
        tool_guard: Any = None,
        **kwargs: Any,
    ) -> None:
        self.tool_timeout = max(1.0, float(tool_timeout))
        super().__init__(*args, **kwargs)

    async def call_tool(
        self, name: str, arguments: dict[str, Any]
    ) -> Sequence[ContentBlock] | dict[str, Any]:
        try:
            return await asyncio.wait_for(
                super().call_tool(name, arguments),
                timeout=self.tool_timeout,
            )
        except TimeoutError:
            return _timeout_response(name, self.tool_timeout)


# Keep ToolRuntimeGuard name alive for any direct imports elsewhere
class ToolRuntimeGuard:
    """Stub — replaced by GuardedFastMCP timeout. Kept for import compatibility."""

    def __init__(self, **_: Any) -> None:
        pass
