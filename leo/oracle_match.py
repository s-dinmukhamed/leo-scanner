"""Pure oracle-matching for hypothesis probes.

Decides whether an HTTP response satisfies a named oracle (status / body / JSON
key). Network-free and deterministic, so hypothesis confirmation is testable in
isolation. Extracted from the former attacker-brain module when the LLM hunt loop
was removed; the oracle vocabulary it defines is what the deterministic
hunt/probe path (``server/tools/hunt.py``) uses to confirm or refute a bet.
"""

from __future__ import annotations

import httpx


def _oracle_matches(resp: httpx.Response, oracle: str) -> bool:
    """True when ``resp`` satisfies ``oracle``. Unknown oracle → treat 200 as success."""
    if oracle == "status_not_401_403":
        return resp.status_code not in (401, 403)
    if oracle == "status_200":
        return resp.status_code == 200
    if oracle == "status_402":
        return resp.status_code == 402
    if oracle == "status_403":
        return resp.status_code == 403
    if oracle == "status_4xx":
        return 400 <= resp.status_code < 500
    if oracle.startswith("body_contains:"):
        pattern = oracle[len("body_contains:"):]
        return bool(pattern and pattern.lower() in resp.text.lower())
    if oracle.startswith("json_has_key:"):
        key = oracle[len("json_has_key:"):]
        try:
            data = resp.json()
            return isinstance(data, dict) and key in data
        except Exception:
            return False
    return resp.status_code == 200
