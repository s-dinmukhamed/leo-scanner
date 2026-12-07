# Missing engine modules (lost in tibex→leo rebrand)

_Generated 2026-12-05. 32 internal `leo.*` modules are imported but absent from the repo._

> **STATUS 2026-12-07 — RECONSTRUCTED (minimal slice).** All 32 modules below now
> exist again, plus two further gaps the original audit missed:
> - **~21 deep-scan stage symbols** the orchestrator snapshots via
>   `orchestration/bindings.py` (recon fan-out stages, WordPress/CMS probes, LLM
>   red-team stage, `CmdInjectScanner`) — reconstructed in
>   `leo/deepscan/stages/_reconstructed.py`.
> - **36 `cmd_*` CLI handlers** that `cli.py` failed to import into its namespace —
>   re-wired in `cli.py`.
>
> Confirmed green: whole-package byte-compile, every submodule imports,
> `python -m leo --help` (36 subcommands), server_v2 boot (29 tools), `pytest`
> (108 passed).
>
> **Not all logic is back.** Recon/BOLA primitives are implemented for real
> (`js_config_recon`, `admin_recon`, `subdomain_recon`, `readback`,
> `identity_faker`, `hacktools` parse/replay, `dorking_recon._urls_to_hosts`,
> `webui.security.Redactor`). The rest are **honest graceful stubs**: they import,
> log a one-time `leo.<mod> is a reconstruction stub` warning (see
> `leo/_recon_stub.py`), and return empty/skip instead of fabricating results.
> A stubbed feature does **not** scan — replace it with real logic to restore it.

Not in git history, origin, or the on-disk `tibex_v2` copies. Same class as the already-restored `leo.exposure`.
`module-level` = breaks import of the importing file immediately (blocks server/deepscan startup); `lazy` = fails only when that feature runs.

| Module | Import type | Sites | First reference |
|---|---|---|---|
| `leo.admin_recon` | module-level | 5 | `leo/deepscan/helpers.py:33` |
| `leo.adversarial` | lazy | 1 | `leo/ultrascan.py:443` |
| `leo.apk_recon` | lazy | 2 | `leo/server/tools/standalone.py:1333` |
| `leo.asn_vhost_hunter` | lazy | 1 | `leo/server/tools/standalone.py:1183` |
| `leo.codescan` | lazy | 1 | `leo/cli_analysis.py:112` |
| `leo.codescan.models` | lazy | 1 | `leo/config.py:322` |
| `leo.coverage_map.loader` | lazy | 1 | `leo/ultrascan.py:259` |
| `leo.cve_intel` | lazy | 3 | `leo/server/tools/standalone.py:1499` |
| `leo.datastore_loot` | lazy | 2 | `leo/server/tools/infra.py:274` |
| `leo.deserial` | lazy | 1 | `leo/deepscan/stages/advanced.py:96` |
| `leo.dorking_recon` | lazy | 1 | `leo/server/tools/standalone.py:1256` |
| `leo.escalation` | module-level | 1 | `leo/deepscan/stages/escalation_stage.py:28` |
| `leo.escalation.ladders` | module-level | 1 | `leo/deepscan/stages/escalation_stage.py:29` |
| `leo.formcreds` | module-level | 1 | `leo/deepscan/stages/auth_flow.py:18` |
| `leo.hacktools` | lazy | 3 | `leo/server/tools/manual.py:55` |
| `leo.identity_faker` | lazy | 3 | `leo/deepscan/stages/auth_flow.py:328` |
| `leo.js_config_recon` | module-level | 2 | `leo/deepscan/helpers.py:32` |
| `leo.log4shell` | module-level | 2 | `leo/server/tools/injection.py:12` |
| `leo.mailsink` | lazy | 1 | `leo/deepscan/orchestration/identities.py:86` |
| `leo.mailsink.models` | lazy | 1 | `leo/config.py:519` |
| `leo.projects` | lazy | 2 | `leo/cli_misc.py:9` |
| `leo.provisioner` | lazy | 1 | `leo/deepscan/helpers.py:505` |
| `leo.ratelimit` | lazy | 3 | `leo/cli_detectors.py:581` |
| `leo.ratelimit.engine` | lazy | 2 | `leo/cli_detectors.py:582` |
| `leo.readback` | module-level | 5 | `leo/bola/agent.py:15` |
| `leo.recon_loop` | lazy | 2 | `leo/server/tools/standalone.py:1420` |
| `leo.recursive_subdomain` | lazy | 1 | `leo/server/tools/standalone.py:1039` |
| `leo.reset_poison` | module-level | 1 | `leo/deepscan/stages/auth_flow.py:21` |
| `leo.subdomain_recon` | module-level | 9 | `leo/server/tools/standalone.py:1422` |
| `leo.userenum` | lazy | 3 | `leo/cli_detectors.py:688` |
| `leo.webui.security` | module-level | 1 | `leo/server/tools/product.py:9` |
| `leo.wordlist_builder` | lazy | 1 | `leo/server/tools/standalone.py:1117` |

## Full site list

### `leo.admin_recon` (module-level)
- `leo/deepscan/helpers.py:33`
- `leo/verification/rules.py:604`
- `leo/server/tools/infra.py:712`
- `leo/server/tools/recon.py:447`
- `leo/deepscan/stages/write_upload.py:19`

### `leo.adversarial` (lazy)
- `leo/ultrascan.py:443`

### `leo.apk_recon` (lazy)
- `leo/server/tools/standalone.py:1333`
- `leo/server/tools/standalone.py:1360`

### `leo.asn_vhost_hunter` (lazy)
- `leo/server/tools/standalone.py:1183`

### `leo.codescan` (lazy)
- `leo/cli_analysis.py:112`

### `leo.codescan.models` (lazy)
- `leo/config.py:322`

### `leo.coverage_map.loader` (lazy)
- `leo/ultrascan.py:259`

### `leo.cve_intel` (lazy)
- `leo/server/tools/standalone.py:1499`
- `leo/server/tools/standalone.py:1593`
- `leo/server/tools/standalone.py:1628`

### `leo.datastore_loot` (lazy)
- `leo/server/tools/infra.py:274`
- `leo/deepscan/stages/service_exposure.py:64`

### `leo.deserial` (lazy)
- `leo/deepscan/stages/advanced.py:96`

### `leo.dorking_recon` (lazy)
- `leo/server/tools/standalone.py:1256`

### `leo.escalation` (module-level)
- `leo/deepscan/stages/escalation_stage.py:28`

### `leo.escalation.ladders` (module-level)
- `leo/deepscan/stages/escalation_stage.py:29`

### `leo.formcreds` (module-level)
- `leo/deepscan/stages/auth_flow.py:18`

### `leo.hacktools` (lazy)
- `leo/server/tools/manual.py:55`
- `leo/server/tools/manual.py:119`
- `leo/server/tools/zap_proxy.py:243`

### `leo.identity_faker` (lazy)
- `leo/deepscan/stages/auth_flow.py:328`
- `leo/deepscan/stages/auth_flow.py:382`
- `leo/deepscan/stages/headers_misc.py:214`

### `leo.js_config_recon` (module-level)
- `leo/deepscan/helpers.py:32`
- `leo/deepscan/stages/credential_pii.py:17`

### `leo.log4shell` (module-level)
- `leo/server/tools/injection.py:12`
- `leo/deepscan/stages/advanced.py:14`

### `leo.mailsink` (lazy)
- `leo/deepscan/orchestration/identities.py:86`

### `leo.mailsink.models` (lazy)
- `leo/config.py:519`

### `leo.projects` (lazy)
- `leo/cli_misc.py:9`
- `leo/pipeline/cli.py:61`

### `leo.provisioner` (lazy)
- `leo/deepscan/helpers.py:505`

### `leo.ratelimit` (lazy)
- `leo/cli_detectors.py:581`
- `leo/server/tools/infra.py:89`
- `leo/deepscan/stages/auth_flow.py:428`

### `leo.ratelimit.engine` (lazy)
- `leo/cli_detectors.py:582`
- `leo/server/tools/infra.py:90`

### `leo.readback` (module-level)
- `leo/bola/agent.py:15`
- `leo/verification/rules.py:21`
- `leo/access_control/bfla.py:240`
- `leo/deepscan/stages/auth_flow.py:20`
- `leo/deepscan/stages/idor_bola.py:33`

### `leo.recon_loop` (lazy)
- `leo/server/tools/standalone.py:1420`
- `leo/server/tools/standalone.py:1430`

### `leo.recursive_subdomain` (lazy)
- `leo/server/tools/standalone.py:1039`

### `leo.reset_poison` (module-level)
- `leo/deepscan/stages/auth_flow.py:21`

### `leo.subdomain_recon` (module-level)
- `leo/server/tools/standalone.py:1422`
- `leo/server/tools/standalone.py:1046`
- `leo/server/tools/standalone.py:1128`
- `leo/server/tools/scan.py:655`
- `leo/server/tools/recon.py:132`
- `leo/deepscan/stages/auth_flow.py:22`
- `leo/deepscan/stages/escalation_stage.py:31`
- `leo/deepscan/stages/advanced.py:230`
- `leo/deepscan/stages/service_exposure.py:26`

### `leo.userenum` (lazy)
- `leo/cli_detectors.py:688`
- `leo/server/tools/infra.py:143`
- `leo/deepscan/stages/auth_flow.py:441`

### `leo.webui.security` (module-level)
- `leo/server/tools/product.py:9`

### `leo.wordlist_builder` (lazy)
- `leo/server/tools/standalone.py:1117`

