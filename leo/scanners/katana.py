"""katana adapter — JS-aware / headless crawler (ProjectDiscovery).

katana: https://github.com/projectdiscovery/katana

Why this exists: a path-fuzzer (ffuf) is blind against a SPA — every URL returns
the same shell, so it finds nothing real (or, against a catch-all, floods you with
false positives). The real attack surface of a modern app — client-side routes,
XHR/fetch endpoints, forms, parameters — lives in the JavaScript at runtime.
katana crawls the JS (and optionally renders the DOM headlessly), recovering that
surface so the access-control / injection stages have real endpoints to test.

Unlike ffuf this is a *crawler*: it follows real links/JS/XHR, so it is not fooled
by catch-all routing — the endpoints it reports actually exist.
"""

from __future__ import annotations
import logging

import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from ..discovery.normalizer import normalize_path
from ..models import Finding, OracleType, Severity
from .base import SCANNER_TMPDIR, BaseScanner, extract_auth


class KatanaScanner(BaseScanner):
    """Crawl a target with katana (JS + XHR + forms) and map its real surface."""

    name = "katana"
    category = "discovery"
    binary = "katana"
    install_hint = (
        "Install with: go install github.com/projectdiscovery/katana/cmd/katana@latest "
        "(or `brew install katana`)."
    )
    # Recon crawler: the ``-ct`` crawl-duration cap makes katana stop crawling at
    # ~2 min, so the wall timeout only needs headroom for startup + flush. Kept low
    # so a tarpitted/WAF-held connection is abandoned in minutes, not a quarter hour.
    default_timeout = 240

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Build a JS-aware katana crawl writing lean JSONL to ``output_path``.

        Optional ``options``:
          * ``depth``: crawl depth (default 3)
          * ``crawl_duration``: hard cap on total crawl time, e.g. ``"2m"`` — set
            below the scan timeout so katana exits and writes full output
          * ``rate`` / ``concurrency``: politeness knobs
          * ``headless``: render the DOM in headless Chromium (deeper SPA coverage)
          * ``known_files``: also crawl robots.txt / sitemap.xml
          * ``field_scope``: katana scope (``fqdn`` default — stay on the host)
          * ``auth_headers`` / ``auth_cookies``: crawl authenticated as a role.
          * ``dom_wait_time``: seconds to wait after page load before moving on
            (``-dwt``) — headless-only. Used by ``stored_xss_crossrole`` to give a
            DOM-based XSS payload (``<img onerror>``/``<svg onload>``) time to fire
            before katana closes the page; irrelevant to the static (non-headless)
            crawl, so only emitted when ``headless`` is also set.
        """
        headless = bool(options.get("headless"))
        # A headless navigation renders the DOM in a real browser, which routinely
        # takes far longer than a plain HTTP GET. The lean 10s per-request cap that
        # is right for the static crawl aborts every headless page → katana captures
        # nothing (empirically 0-1 endpoints). Give headless a roomier default.
        req_timeout = options.get("req_timeout", 30 if headless else 10)
        cmd = [
            self.binary,
            "-u", target,
            "-jsonl",
            "-omit-raw", "-omit-body",   # keep output lean (no bodies)
            "-jc",                       # parse/crawl endpoints in JavaScript
            "-xhr",                      # extract XHR request url+method
            "-fx",                       # extract forms/inputs
            "-td",                       # technology detection
            "-silent", "-no-color",
            "-d", str(options.get("depth", 3)),
            "-c", str(options.get("concurrency", 10)),
            "-rl", str(options.get("rate", 100)),
            "-timeout", str(req_timeout),
            "-ct", str(options.get("crawl_duration", "2m")),
            "-fs", str(options.get("field_scope", "fqdn")),
            "-o", str(output_path),
        ]
        if headless:
            cmd.append("-headless")
            if options.get("dom_wait_time"):
                cmd += ["-dwt", str(options["dom_wait_time"])]
            if SCANNER_TMPDIR.is_dir():
                # go-rod's browser profile otherwise resolves under $HOME/.cache,
                # which ProtectHome=read-only makes unwritable — point it at an
                # explicit dir leo controls instead of relying on $HOME.
                chrome_data_dir = SCANNER_TMPDIR / "katana-chrome"
                try:
                    chrome_data_dir.mkdir(parents=True, exist_ok=True)
                    cmd += ["-cdd", str(chrome_data_dir)]
                except OSError:
                    logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
        if options.get("known_files"):
            cmd += ["-kf", "all"]

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            cmd += ["-H", f"{name}: {value}"]
        if cookies:
            cmd += ["-H", "Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items())]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse katana JSONL into a surface map + injection-candidate findings."""
        base_host = urlparse(target).hostname
        # (method, path_template) -> aggregated endpoint info
        endpoints: dict[tuple[str, str], dict] = {}

        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                logging.getLogger(__name__).debug("suppressed exception", exc_info=True)
                continue
            # katana emits one JSON *object* per line, but a stray scalar/array
            # (or a record with a null/non-object ``request``) must never abort the
            # whole crawl — skip it and keep the endpoints we did recover.
            if not isinstance(record, dict):
                continue
            req = record.get("request")
            if not isinstance(req, dict):
                continue
            url = req.get("endpoint")
            if not isinstance(url, str) or not url:
                continue
            parsed = urlparse(url)
            if base_host and parsed.hostname != base_host:
                continue  # stay in scope even if katana surfaced an off-host ref

            method = (req.get("method") or "GET").upper()
            template = normalize_path(parsed.path)
            key = (method, template)
            resp = record.get("response")
            status = resp.get("status_code") if isinstance(resp, dict) else None
            tag = req.get("tag") or req.get("attribute") or ""
            # keep_blank_values: a SPA often calls /api/x?search=&category= — the
            # blank params are still real injection-testable parameters.
            params = set(parse_qs(parsed.query, keep_blank_values=True).keys())

            entry = endpoints.get(key)
            if entry is None:
                endpoints[key] = {
                    "method": method, "template": template, "example": url,
                    "status": status, "tag": tag, "params": set(params),
                }
            else:
                entry["params"].update(params)

        return self._to_findings(target, endpoints)

    # -- finding assembly --------------------------------------------------

    def _to_findings(self, target: str, endpoints: dict[tuple[str, str], dict]) -> list[Finding]:
        if not endpoints:
            return []
        host = urlparse(target).hostname or ""
        findings: list[Finding] = []

        listing = sorted(f"{e['method']} {e['template']}" for e in endpoints.values())
        # Structured detail so the access-control stage can test these endpoints.
        detail = sorted(
            (
                {
                    "method": e["method"], "template": e["template"],
                    "example": e["example"], "params": sorted(e["params"]),
                }
                for e in endpoints.values()
            ),
            key=lambda d: (d["method"], d["template"]),
        )
        findings.append(Finding(
            scanner=self.name, category=self.category, target=target, host=host,
            endpoint=target,
            name="Attack surface mapped (katana JS/DOM crawl)",
            description=(
                f"Crawled JavaScript, XHR and forms on {target} and recovered "
                f"{len(endpoints)} endpoint(s) a static crawler / path-fuzzer misses: "
                + ", ".join(listing[:40])
            ),
            severity=Severity.INFO,
            tags=["recon", "katana", "surface"],
            remediation="Ensure every reachable endpoint enforces authentication and per-object authorization.",
            raw={"template-id": "katana-surface", "endpoints": listing, "endpoints_detail": detail},
            oracle_type=OracleType.CONTRACT,
        ))

        # Injection candidates: non-GET endpoints (forms/XHR mutations) and any
        # endpoint that takes parameters — these are where the real bugs live.
        candidates = [
            e for e in endpoints.values()
            if e["method"] != "GET" or e["params"]
        ]
        for e in sorted(candidates, key=lambda x: (x["method"], x["template"]))[:30]:
            params = sorted(e["params"])
            findings.append(Finding(
                scanner=self.name, category=self.category, target=target, host=host,
                endpoint=e["example"],
                name=f"Discovered {e['method']} endpoint (katana): {e['template']}",
                description=(
                    f"{e['method']} {e['template']}"
                    + (f" with parameter(s): {', '.join(params)}" if params else "")
                    + f" (source: {e['tag'] or 'crawl'})."
                ),
                severity=Severity.INFO,
                tags=["recon", "katana", "injection-candidate", f"method-{e['method'].lower()}"],
                remediation="Test this endpoint for access control and injection under each role.",
                raw={"template-id": f"katana-ep-{e['method']}-{e['template']}", "params": params},
                oracle_type=OracleType.CONTRACT,
            ))
        return findings
