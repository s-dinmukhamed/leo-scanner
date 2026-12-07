# Leo

Autonomous command-line vulnerability scanner for **authorized** security testing.

Leo drives a full offensive pipeline — passive recon, surface mapping, DAST, and
deep authorization testing — from a single CLI, then emits confirmed findings and
a prioritized report. It runs entirely on your machine and makes **no external AI
/ model calls**: all correlation and decisioning is deterministic.

> **Authorized use only.** Leo sends active probes and payloads. Run it only
> against systems you own or have explicit, written permission to test. You are
> responsible for staying in scope and within the law.

## What it does

- **Recon & discovery** — subdomain enumeration, DNS, HTTP fingerprinting, crawl
  (`subfinder`, `amass`, `dnsx`, `httpx`, `katana`, `gau`, …) and parameter mining.
- **DAST & injection** — CVE/misconfig templates and injection classes via
  `nuclei`, `sqlmap`, `dalfox`, `commix`, `sstimap`, `crlfuzz`, ZAP, and more.
- **Deep authorization testing** — the part off-the-shelf scanners skip: BOLA/IDOR
  with a cross-identity **read-back oracle** (an independent identity re-reads the
  object to turn an accepted write into *proven* unauthorized access), plus CORS,
  CSRF, JWT, OAuth and mass-assignment checks.
- **Infra exposure** — open ports and exposed datastores (Redis / Mongo / ES / PG).
- **Verification & reporting** — findings are re-checked and a report is generated
  in Markdown / JSON / HTML.

Scanner engines are thin wrappers over well-known open-source tools; the value Leo
adds is the orchestration and the stateful, multi-identity authorization logic on
top of them.

## Requirements

- Python **3.11+**.
- The external scanner binaries you want to use (`subfinder`, `nuclei`, `sqlmap`,
  `ffuf`, `nmap`, `jwt_tool`, …) must be installed and on `PATH`. Leo shells out to
  each; a missing binary makes that one scanner skip, not the whole run.
- Optional: OWASP ZAP (Docker image) for the ZAP stages.

## Install

```bash
git clone https://github.com/s-dinmukhamed/leo-scanner.git
cd leo-scanner
pip install -e .
```

Optional extras:

```bash
pip install -e '.[dev]'      # test deps (pytest, pytest-asyncio, anyio)
pip install -e '.[browser]'  # headless crawl via Playwright
```

## Usage

Invoke as `leo <command>` (installed) or `python -m leo <command>`.

```bash
# Full scan: surface map + deep critical-detector chain
leo scan https://target.example.com

# Speed presets (override the deep/active defaults)
leo scan https://target.example.com --profile fast        # quick pass
leo scan https://target.example.com --profile deep        # everything

# Route active traffic through a proxy (recommended — avoids source-IP bans)
leo scan https://target.example.com --proxy socks5://127.0.0.1:1080

# Behind-login testing: import a browser session, then run authed detectors
leo import-session https://target.example.com --cookies cookies.json
leo bola            # runs against the latest job; use a 2nd role for write-class proof

# Targeted detectors (default to the latest job)
leo ssrf; leo jwt; leo cors; leo graphql; leo service-exposure

# Inspect and report
leo status
leo results
leo report --format markdown
```

`leo --help` lists all 36 subcommands.

### MCP server (optional)

Leo can also expose its tools over MCP for an external MCP client:

```bash
python -m leo --serve --v2         # curated tool set
python -m leo --serve --v2 --http  # over HTTP
```

The MCP layer is a generic frontend; it is not required to run Leo and involves no
specific AI provider.

## Architecture

```
leo/
  scanners/        OSS tool wrappers (subfinder, nuclei, sqlmap, ffuf, nmap, ...)
  deepscan/        orchestrated deep-scan pipeline (run_deep_scan) + stages
  access_control/  BOLA/IDOR + BFLA engine (DeterministicAI, cross-identity)
  readback.py      cross-identity read-back oracle (write-class proof)
  bola/ jwtaudit/ cors/ csrf/ ssrf_metadata/ oauthaudit/ graphql_scan/ ...
  verification/    re-check findings before they count
  reporting.py     Markdown / JSON / HTML report
  server/ server_v2/   optional MCP frontends
  cli.py           command-line entry point
```

The deterministic orchestrator (`leo/deepscan/orchestrator.py`) chains the stages
end to end with no model in the loop.

## Status

This tree is a working reconstruction of the engine. Core recon, injection/DAST,
and the BOLA/read-back path are implemented; several advanced stages (escalation
chaining, datastore looting, user-enum, rate-limit, etc.) are currently graceful
stubs that import and skip cleanly — see
[`docs/MISSING_MODULES.md`](docs/MISSING_MODULES.md) for exactly what is real vs
stubbed. Stubs log a one-time warning and never fabricate results.

## License

MIT.
