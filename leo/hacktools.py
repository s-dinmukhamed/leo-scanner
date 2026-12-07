"""Manual HTTP request tooling (raw-request replay / fuzz).

Partially reconstructed from call sites (``docs/MISSING_MODULES.md``).
:class:`HttpRequest` and :func:`parse_raw_request` are real (a raw HTTP request is
cheap to model and parse); :func:`replay` performs one real send; :func:`fuzz` is
a stub (the payload-mutation engine was lost) and returns no results.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx

from ._recon_stub import stub_warn

#: Minimal built-in fuzz payloads (the real, larger set was lost).
BUILTIN_PAYLOADS: list[str] = [
    "'", '"', "`", "<script>alert(1)</script>", "../../../../etc/passwd",
    "${7*7}", "{{7*7}}", "|id", ";id", "' OR '1'='1", "\x00",
]


@dataclass
class HttpRequest:
    """A parsed HTTP request."""

    method: str = "GET"
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""


def parse_raw_request(raw: str, *, scheme: str = "https") -> HttpRequest:
    """Parse a raw HTTP/1.1 request block (as copied from Burp) into :class:`HttpRequest`."""
    text = (raw or "").replace("\r\n", "\n").strip("\n")
    if not text:
        return HttpRequest()
    head, _, body = text.partition("\n\n")
    lines = head.split("\n")
    method, path, _ = (lines[0].split(" ") + ["", ""])[:3]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
    host = headers.get("Host", "")
    url = path if path.startswith("http") else f"{scheme}://{host}{path}"
    return HttpRequest(method=method or "GET", url=url, headers=headers, body=body)


async def replay(request: HttpRequest, *, timeout: float = 15.0, **kwargs: Any) -> httpx.Response:
    """Send ``request`` once and return the response."""
    async with httpx.AsyncClient(verify=False, follow_redirects=False) as client:
        return await client.request(
            request.method or "GET", request.url,
            headers=request.headers or None,
            content=(request.body or None),
            timeout=timeout, **kwargs,
        )


async def fuzz(*args: Any, **kwargs: Any) -> list[Any]:
    """Payload-mutation fuzzer. Stub: no results."""
    stub_warn("hacktools", "fuzz engine disabled")
    return []
