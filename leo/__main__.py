"""Entry point: ``python -m leo`` → CLI by default.

MCP server modes:
    python -m leo --serve          # v1 (legacy, all tools)
    python -m leo --serve --v2     # v2 (28 curated tools)
    python -m leo --serve --http   # v1 over HTTP
    python -m leo --serve --v2 --http [--host 127.0.0.1] [--port 8000]
"""

from __future__ import annotations

import sys


def serve_main() -> int:
    """Run the MCP server entrypoint used by the ``leo-mcp`` console script."""
    _run_server()
    return 0


def serve_v2_main() -> int:
    """Console script entrypoint for leo-mcp-v2."""
    sys.argv.append("--v2")
    _run_server()
    return 0


def main() -> None:
    if "--serve" in sys.argv:
        sys.argv.remove("--serve")
        _run_server()
    else:
        from .cli import main as cli_main
        cli_main()


def _run_server() -> None:
    import argparse

    parser = argparse.ArgumentParser(prog="leo", description="Leo MCP server")
    parser.add_argument("--v2", action="store_true", help="Run v2 server (28 curated tools)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--http", action="store_true")
    mode.add_argument("--sse", action="store_true")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    if args.v2:
        from .server_v2 import run
    else:
        from .server import run

    if args.http:
        run(transport="streamable-http", host=args.host, port=args.port)
    elif args.sse:
        run(transport="sse", host=args.host, port=args.port)
    else:
        run()


if __name__ == "__main__":
    main()
