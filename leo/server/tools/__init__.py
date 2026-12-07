"""MCP tool groups.

Each module here defines a cohesive set of ``@mcp.tool()`` functions (and, for ``ui``,
``@mcp.custom_route`` handlers). They import the shared ``mcp`` instance, singletons and
helpers from the parent package (``from ..state import *`` / ``..helpers`` / ``..scan_runner``)
and register on ``mcp`` at import time. ``server/__init__`` imports every module here so all
tools are registered on the served ``mcp`` instance.
"""
