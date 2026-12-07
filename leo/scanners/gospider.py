"""gospider adapter — web spider / crawler (forms, robots, sitemap, JS links).

gospider: https://github.com/jaeles-project/gospider

Crawls a target collecting URLs from pages, robots.txt, sitemap.xml, and inline
JavaScript — a lighter-weight complement to katana for quick surface mapping. Its
output is a flat URL list which is normalised via the shared ``_harvest`` helpers
(same as gau/paramspider) into ``endpoints_detail`` so ``surface`` merges them
into the endpoint map.

Requires a target URL, so ``blanket_runnable`` is ``False`` — invoked from
dedicated stages or operator request.
"""

from __future__ import annotations

from pathlib import Path

from ..models import Finding, OracleType, Severity
from ._harvest import target_host, urls_to_endpoints_detail
from .base import BaseScanner, extract_auth


class GospiderScanner(BaseScanner):
    """Crawl and spider a target via gospider, mapping its reachable surface."""

    name = "gospider"
    category = "discovery"
    binary = "gospider"
    install_hint = (
        "Install with: go install github.com/jaeles-project/gospider@latest."
    )
    default_timeout = 600
    blanket_runnable = False

    def build_command(self, target: str, output_path: Path, **options) -> list[str]:
        """Spider ``target`` writing found URLs to ``output_path``.

        Optional ``options``:
          * ``depth``: crawl depth (default 3)
          * ``concurrency``: concurrent fetchers (default 10)
          * ``threads``: site-level threads (default 5)
          * ``include_subs``: include subdomains (default False)
          * ``delay``: seconds between requests (default 0)
          * ``auth_headers`` / ``auth_cookies``: crawl authenticated
        """
        cmd = [
            self.binary,
            "-s", target,
            "-o", str(output_path.parent),  # gospider writes to a dir
            "-c", str(options.get("concurrency", 10)),
            "-d", str(options.get("depth", 3)),
            "-t", str(options.get("threads", 5)),
            "--js",
            "--sitemap",
            "--robots",
            "-q",       # quiet mode — URLs only
        ]
        if options.get("include_subs"):
            cmd.append("--include-subs")
        delay = options.get("delay")
        if delay:
            cmd += ["--delay", str(delay)]

        headers, cookies = extract_auth(options)
        for name, value in headers.items():
            cmd += ["-H", f"{name}: {value}"]
        if cookies:
            cmd += ["--cookie", "; ".join(f"{k}={v}" for k, v in cookies.items())]
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        """Parse gospider output lines into a structured surface finding.

        gospider emits lines like::

            [url] - [source] - https://example.com/path?param=value
            [robots] - https://example.com/admin/
            [sitemap] - https://example.com/api/docs

        We extract the URL from each line (last whitespace-separated token that
        starts with ``http``) and fold through ``_harvest.urls_to_endpoints_detail``.
        """
        urls: list[str] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            # gospider prefixes lines with [tag] — extract the URL
            # The URL is typically the last http(s) token on the line.
            tokens = line.split()
            for token in reversed(tokens):
                if token.startswith("http://") or token.startswith("https://"):
                    urls.append(token)
                    break
            else:
                # Some quiet-mode lines are bare URLs
                if line.startswith("http://") or line.startswith("https://"):
                    urls.append(line)

        base = target_host(target)
        detail, stats = urls_to_endpoints_detail(urls, base)
        if not detail:
            return []
        listing = sorted(f"{d['method']} {d['template']}" for d in detail)
        note = (
            f"gospider crawled {stats['raw']} URL(s) for {base} "
            f"({stats['in_scope']} in-scope) -> {stats['unique']} unique endpoint(s)"
            + (f", capped to {stats['emitted']}" if stats["unique"] > stats["emitted"] else "")
            + ". Sources: pages, robots.txt, sitemap.xml, inline JS: "
            + ", ".join(listing[:40])
        )
        return [Finding(
            scanner=self.name, category=self.category,
            target=target, host=base, endpoint=target,
            name="Attack surface mapped (gospider crawl)",
            description=note,
            severity=Severity.INFO,
            tags=["recon", "gospider", "surface", "crawl"],
            remediation=(
                "Every crawled endpoint is live and reachable — confirm each enforces "
                "authentication and per-object authorization."
            ),
            raw={
                "template-id": "gospider-surface",
                "endpoints": listing,
                "endpoints_detail": detail,
                "stats": stats,
            },
            oracle_type=OracleType.CONTRACT,
        )]
