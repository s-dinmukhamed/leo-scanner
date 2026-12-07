"""arjun adapter — active hidden HTTP-parameter discovery.

arjun: https://github.com/s0md3v/Arjun

Where gau/paramspider mine *archived* parameters, arjun actively probes a live
endpoint to discover parameters the app reads but never documents or links —
hidden GET/POST/JSON params behind mass-assignment, debug switches, and IDOR
selectors (``?admin=``, ``?debug=``, ``?user_id=``). It diffs responses against a
big parameter wordlist to confirm which names the server actually reacts to.

Active (sends probes) and needs a concrete URL as its target, so
``active_only=True`` and ``blanket_runnable=False``: it runs from its own stage /
tool against discovered endpoints, never in the domain-level blanket set (which
would feed it a bare domain and FAIL). Confirmed params are emitted as a
structured ``endpoints_detail`` finding so ``surface`` folds them in for the
mass-assign / IDOR stages.
"""

from __future__ import annotations
import logging

import json
from pathlib import Path
from urllib.parse import urlparse

from ..discovery.normalizer import normalize_path
from ..models import Finding, OracleType, Severity
from .base import BaseScanner, extract_auth


class ArjunScanner(BaseScanner):
    """Actively discover hidden HTTP parameters on a URL via arjun."""

    name = "arjun"
    category = "discovery"
    binary = "arjun"
    install_hint = "Install with: pipx install arjun (or pip install arjun)."
    default_timeout = 600
    active_only = True        # sends probe traffic — authorized/active targets only
    blanket_runnable = False  # needs a concrete URL target, not a domain

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Probe ``target`` for hidden parameters, JSON written to ``output_path``.

        Optional ``options``:
          * ``methods``: comma-separated methods to test (default ``GET,POST,JSON``)
          * ``threads``: concurrency (default 10)
          * ``rate``: requests/second cap (default 200 — polite)
          * ``wordlist``: custom parameter wordlist
          * ``stable``: add ``--stable`` for noisy/rate-limited targets
          * ``auth_headers`` / ``auth_cookies``: probe as an authenticated role
        """
        cmd = [
            self.binary,
            "-u", target,
            "-oJ", str(output_path),
            "-m", str(options.get("methods", "GET,POST,JSON")),
            "-t", str(options.get("threads", 10)),
            "--rate-limit", str(options.get("rate", 200)),
        ]
        if options.get("wordlist"):
            cmd += ["-w", str(options["wordlist"])]
        if options.get("stable"):
            cmd.append("--stable")

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            cmd += ["--headers", f"{name}: {value}"]
        if cookies:
            cmd += ["--headers", "Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items())]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse arjun JSON — one structured finding per URL with its found params."""
        raw = (raw or "").strip()
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
            return []

        # arjun -oJ shape varies by version: a dict keyed by URL whose value holds
        # a ``params`` list (and often ``method``), or a bare list of params for a
        # single URL. Tolerate both.
        detail: list[dict] = []
        host = urlparse(target).hostname or ""

        def _emit(url: str, method: str, params: list[str]) -> None:
            params = sorted({str(p) for p in params if p})
            if not params:
                return
            parsed = urlparse(url)
            detail.append({
                "method": (method or "GET").upper(),
                "template": normalize_path(parsed.path),
                "example": url,
                "params": params,
            })

        if isinstance(data, dict):
            # Either {url: {params, method}} or a single {params: [...], method}.
            if "params" in data and isinstance(data.get("params"), list):
                _emit(target, str(data.get("method") or "GET"), data["params"])
            else:
                for url, info in data.items():
                    if isinstance(info, dict):
                        _emit(url, str(info.get("method") or "GET"), info.get("params") or [])
                    elif isinstance(info, list):
                        _emit(url, "GET", info)
        elif isinstance(data, list):
            _emit(target, "GET", data)

        if not detail:
            return []
        names = sorted({p for d in detail for p in d["params"]})
        return [Finding(
            scanner=self.name, category=self.category,
            target=target, host=host, endpoint=target,
            name=f"Hidden parameter(s) discovered (arjun): {', '.join(names[:15])}",
            description=(
                f"arjun confirmed {len(names)} hidden parameter(s) the server reads on "
                f"{target} but never documents: {', '.join(names)}. Hidden params are a "
                "prime mass-assignment / IDOR / debug-switch surface."
            ),
            severity=Severity.INFO,
            tags=["recon", "arjun", "parameters", "hidden", "injection-candidate"],
            remediation=(
                "Audit each undocumented parameter for authorization and mass-assignment "
                "(reject unexpected fields server-side; whitelist writable attributes)."
            ),
            raw={"template-id": "arjun-hidden-params", "endpoints_detail": detail, "params": names},
            oracle_type=OracleType.CONTRACT,
        )]
