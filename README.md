# CMDB Checker — Unified ServiceNow CMDB Auditor

A **100% Python standard library** tool (zero external dependencies) unifying three ServiceNow CMDB audits into a single shared collection pass:

1. **Relations & Lifecycle (`relations`)**: `Retired` status consistency (`operational_status = 6`), `cmdb_rel_ci` relationship compliance, structural relationship whitelists (`STR-*`), mandatory-parent checks, Load Balancer Service/Pool governance (including **chained Load Balancing** `lb_pool → lb_service → lb_pool`), automatic parent Business Service inference on orphan LB Services (`STR-LBS-NO-PARENT`), reference-field checks (`FLD-LB-*`, `LC-LB-REF-RET`), and support group assignability (`FLD-SG-NOT-ASSIGNABLE`) against `config/relations_model.json`.
2. **Application Duplicates (`duplicates`)**: contextual and semantic duplicate detection across/within classes (`Business Application`, `Business Service`, `Application Software`, `Configuration Item`), CSDM `BA ↔ BS` verification, and Master CI recommendation.
3. **Potentially Unused CIs (`unused`)**: detection of CIs with no active relationships and no open/recent tickets across 5 ServiceNow task channels, inactive island detection (`ISL-*`), and retirement priority scoring (0–100).

Results are cross-referenced in a **self-contained offline HTML5 dashboard** (`output/audit_cmdb.html`) with a **gzip+base64 compressed payload** (decompressed client-side via `DecompressionStream`), an **overall CMDB health score (0–100)**, a **Multi-Anomaly CIs** view, a **Support Group** consolidated view, **dark mode** (`color-scheme` + `light-dark()` + topbar toggle), **URL hash filter persistence**, **zero inline event handlers** (CSP-ready event delegation), native `<dialog>` modals, faceted multi-select filters with live counts, debounced pre-indexed search, lazy tab rendering, and an interactive local server mode (`--serve`) supporting guided single/bulk remediation and global Rollback.

## Project Structure

- `pyproject.toml` — Zero-dependency project metadata + `ruff` and `mypy` configuration.
- `cmdb_checker.py` — Unified CLI entry point.
- `cmdb_checker_pkg/`:
  - `servicenow_client.py` — OAuth 2.0 PKCE client + Table/Stats API + shared collector & unified JSON snapshot.
  - `relations_engine.py` — Lifecycle, structural, field, support group, and `cmdb_rel_ci` conformity audit engine (with chained-LB downstream Business Service inference).
  - `duplicates_engine.py` — Application duplicates & CSDM anomalies audit engine.
  - `unused_engine.py` — Potentially unused CIs & inactive islands audit engine.
  - `correlation_engine.py` — Cross-audit correlation, CI badges, Support Group rollup, and CMDB health score.
  - `remediation_engine.py` — Unified remediation engine (`dry-run` / `--allow-writes`), JSONL audit log, Rollback, and CSRF-protected local HTTP server.
  - `reports.py` — CSV exports (UTF-8 BOM, `;`) and unified Markdown executive summary.
  - `dashboard.py` — Single-file offline HTML dashboard assembler (gzip+base64 `DATA_GZ_B64` compression).
  - `assets/`:
    - `dashboard.html` — Semantic HTML5 shell (ARIA tablist, native `<dialog>` modals, Popover multi-selects, zero inline `on*=` handlers).
    - `dashboard.css` — Tokenized light/dark CSS stylesheet (`color-scheme`, `light-dark()`, `:focus-visible`, `prefers-reduced-motion`, CSS Anchor Positioning with fallback).
    - `dashboard.js` — Client-side engine (`DecompressionStream` bootstrap, delegated events, dark mode toggle, URL hash state sync, faceted counts, debounced pre-indexed search, lazy tab rendering, sorting, pickers, bulk remediation, live re-audit progress).
  - `cli.py` — CLI argument parser & orchestrator.
- `config/`:
  - `relations_model.json` — Modeled classes, `allowed_relations`, `child_constraints`, `support_group_check`, and `field_checks`.
  - `unused_ci_config.json` — End-user exclusions, protected subtrees, class families, and retirement scoring weights.
  - `synonyms_knowledge_base.example.json` / `curated_audit_groups.example.json` — Template files; copy to `synonyms_knowledge_base.json` / `curated_audit_groups.json` (git-ignored) to customize locally. When the local file is absent, the CLI falls back to `.example.json`. `description_stopwords` adds extra words (e.g. your company name) to ignore when comparing CI descriptions.
- `test_cmdb_checker.py` — Automated unit, integration, rule-coverage, and Node VM JS functional test suite (`unittest`).

## Audit Rules & Model Configuration (`config/relations_model.json`)

The schema defines 5 declarative sections:

- **`classes`**: logical class mappings (`business_app`, `business_service`, `server`, `cloud_resource`, `network_device`, `database`, `data_interface`, `lb_service`, `lb_pool`) with `table`, `include_subclasses`, and optional `extra_fields` (e.g. `["load_balancer"]`).
- **`allowed_relations`**: permitted `(parent_class, child_class, type)` triples in `cmdb_rel_ci`, including chained load balancing (`lb_pool → lb_service`, `Depends on::Used by`).
- **`child_constraints`**: parent/child class whitelists (an `lb_service` must only have `lb_pool` children and `business_service` / `lb_pool` parents; an `lb_pool` must only have `lb_service` / `server` / `cloud_resource` children and `lb_service` parents).
- **`support_group_check`**: validates that every non-empty `support_group` on an active modeled CI is an active `sys_user_group` with an allowed type (`itsm`) and at least one active member.
- **`field_checks`**: validates reference fields such as `load_balancer` on `lb_service` / `lb_pool` (target must be an active `network_device` with `device_type` in *Load balancer* / *Reverse proxy*, or an active `cloud_resource` with `u_azure_resource_type` in *microsoft.network/loadbalancers* / *microsoft.network/applicationgateways*), plus parent/child LB consistency.

### Rule Families

| Prefix | Scope | Examples |
| --- | --- | --- |
| `LC-*` | Lifecycle consistency (`Retired` / `operational_status = 6`) | `LC-BA-ALL-BS-RET`, `LC-BS-NO-BA`, `LC-BS-ALL-BA-RET`, `LC-BS-MIXED-BA-RET`, `LC-BS-ALL-SRV-RET`, `LC-INFRA-*-BS-RET`, `LC-INFRA-*-LBP-RET`, `LC-DB-*-SRV-RET`, `LC-DI-*-BA-RET`, `LC-LBS-*-BS-RET`, `LC-LBS-*-POOL-RET`, `LC-LBP-*-LBS-RET`, `LC-LBP-*-INFRA-RET`, `LC-LB-REF-RET` |
| `STR-*` | Structural whitelists & mandatory parents | `STR-INFRA-NO-PARENT`, `STR-DB-NO-HOST`, `STR-DI-NO-BA`, `STR-LBS-NO-PARENT`, `STR-LBP-NO-PARENT`, `STR-NO-CHILD`, `STR-INVALID-CHILD`, `STR-INVALID-PARENT` |
| `FLD-*` | Reference-field & support group governance | `FLD-LB-MISSING`, `FLD-LB-MISMATCH`, `FLD-LB-WRONG-CLASS`, `FLD-LB-WRONG-TYPE`, `FLD-SG-NOT-ASSIGNABLE` |
| `REL-*` | `cmdb_rel_ci` conformity | `REL-REVERSED-DIR`, `REL-WRONG-TYPE`, `REL-WRONG-TYPE-AND-DIR`, `REL-FORBIDDEN-PAIR`, `REL-DUPLICATE`, `REL-OUT-OF-SCOPE` |

### Automatic Parent Business Service Inference (`STR-LBS-NO-PARENT`)

For active orphan Load Balancer Services (`STR-LBS-NO-PARENT`), the auditor traces downstream across active CIs (with cycle protection):

```text
lb_service → lb_pool → [lb_service → lb_pool]* → server / cloud_resource → business_service
```

- Reversed `Server/CMP → Business Service` links are tolerated without double-counting; Retired CIs are excluded.
- Candidates are ranked by distinct backend resource count, then name similarity.
- A **strict majority** (or single candidate) is auto-selected in single remediation (1-click ready) with a warning listing any minority Business Services. Exact ties keep candidates pinned at the top of the selector while requiring manual choice (`needs_input`).
- In **Bulk remediation**, when all selected rows share the same suggested target CI, it is automatically pinned and pre-selected for the whole batch (with an option to override or revert to per-row suggestions).

## Usage

### 1. Full Live Audit on ServiceNow (OAuth 2.0 PKCE)

```powershell
$env:SNOW_FQDN = "<instance>.service-now.com"
$env:SNOW_CLIENT_ID = "MY_CLIENT_ID"
python cmdb_checker.py --source servicenow --out-dir output
```

Run only a subset of audit axes via `--checks`:

```powershell
python cmdb_checker.py --checks relations,unused --source servicenow --out-dir output
```

### 2. Offline Replay from Unified Snapshot

```powershell
python cmdb_checker.py --source snapshot --snapshot output/cmdb_snapshot.json --out-dir output
```

### 3. CSV Mode (Duplicates Only)

```powershell
python cmdb_checker.py --source csv --input input/cmdb_ci.csv --out-dir output
```

### 4. Interactive Remediation & Rollback (`--serve`)

By default, `--serve` starts in **simulation mode (`dry-run`)** on `http://127.0.0.1:8410`: no writes are sent to ServiceNow.

```powershell
# Safe simulation (dry-run)
python cmdb_checker.py --source servicenow --serve --out-dir output

# Live ServiceNow writes enabled (modal confirmation + JSONL log + global Rollback)
python cmdb_checker.py --source servicenow --serve --allow-writes --out-dir output
```

The **Re-audit** button in the top bar runs a background re-audit with a live progress `<dialog>` (step, estimated percentage, elapsed time, and streaming log); it resumes automatically if the page is reloaded mid-run.

**Bulk remediation:** in `--serve` mode, lifecycle, relationship, unused, and duplicate tables provide row checkboxes (plus page-level and duplicate-group selection). **Resolve selected** previews every selected row, exposes shared actions and parameters (including common suggested target CIs and assignable support groups), applies writes sequentially, and supports **Undo whole batch**.

## Complete CLI Reference

### Core Selection & Sources

| Flag | Default / Env | Description |
| --- | --- | --- |
| `--checks` | `all` | Audits to run: `all` or comma-separated subset of `relations,duplicates,unused`. |
| `--source` | `servicenow` | Data source: `servicenow`, `snapshot`, or `csv`. |
| `--snapshot` | `<out-dir>/cmdb_snapshot.json` | Path to unified JSON snapshot (read or write). |
| `--no-snapshot` | `false` | Do not save `cmdb_snapshot.json` after a ServiceNow run. |
| `--input` | — | Input CMDB CSV file (required with `--source csv`). |

### ServiceNow OAuth 2.0 PKCE & TLS

| Flag | Default / Env | Description |
| --- | --- | --- |
| `--snow-fqdn` | `SNOW_FQDN` | ServiceNow instance FQDN. |
| `--snow-client-id` | `SNOW_CLIENT_ID` | OAuth 2.0 Client ID. |
| `--snow-client-secret` | `SNOW_CLIENT_SECRET` | Optional OAuth 2.0 Client Secret. |
| `--snow-redirect-uri` | `http://localhost:8400/callback` / `SNOW_REDIRECT_URI` | OAuth 2.0 redirect URI. |
| `--snow-oauth-scope` | `SNOW_OAUTH_SCOPE` | Optional OAuth 2.0 scope. |
| `--token-cache` | `.snow_token.json` | OAuth 2.0 token cache file path. |
| `--no-token-cache` | `false` | Disable OAuth 2.0 token persistence. |
| `--ca-bundle` | `SNOW_CA_BUNDLE` | Corporate CA certificate bundle (`.pem`). |

### Configuration Files

| Flag | Default | Description |
| --- | --- | --- |
| `--relations-model` | `config/relations_model.json` | Path to the relations/lifecycle/field model JSON. |
| `--kb-file` | `config/synonyms_knowledge_base.json` (fallback `.example.json`) | Path to duplicate synonyms knowledge base. |
| `--audit-file` | `config/curated_audit_groups.json` (fallback `.example.json`) | Path to curated duplicate audit groups JSON. |
| `--unused-config` | `config/unused_ci_config.json` | Path to unused CI configuration JSON. |

### Relations & Lifecycle Options

| Flag | Default | Description |
| --- | --- | --- |
| `--rel-fetch-mode` | `auto` | `cmdb_rel_ci` fetch strategy: `auto`, `full`, or `chunked`. |
| `--no-informative-orphans` | `false` | Deprecated no-op (missing parents are now `STR-*` anomalies). |
| `--include-retired-relations` | `false` | Also evaluate relationships involving Retired CIs. |
| `--include-out-of-scope-relations` | `false` | Report out-of-schema relationships (`REL-OUT-OF-SCOPE`). |

### Duplicates Options

| Flag | Default | Description |
| --- | --- | --- |
| `--dup-mode` | `heuristic` | Duplicate detection mode: `heuristic`, `audit`, or `llm`. |
| `--include-retired` | `false` | Include Retired CIs in duplicate detection. |
| `--check-relations` | `true` | Check CSDM `BA ↔ BS` links (enabled by default). |
| `--no-check-relations` | `false` | Disable CSDM `cmdb_rel_ci` check. |
| `--llm-provider` | `openai` | LLM provider for `--dup-mode llm` (`openai` or `gemini`). |
| `--llm-model` | — | LLM model name override. |
| `--llm-base-url` | — | OpenAI-compatible API base URL override. |

### Unused CI Options

| Flag | Default | Description |
| --- | --- | --- |
| `--inactive-days` | config (`365`) | Ticket inactivity window in days. |
| `--grace-days` | config (`90`) | Post-creation grace period in days. |
| `--include-end-user` | `false` | Include End-User hardware classes in the unused CI audit. |
| `--classes` | — | Restrict unused audit to specific classes (comma-separated names or labels). |
| `--exclude-classes` | — | Additional classes to exclude from the unused audit. |
| `--extra-query` | — | Additional ServiceNow encoded query filter. |
| `--ticket-mode` | `auto` | Ticket collection strategy: `auto`, `stats`, or `table`. |
| `--no-historical-stats` | `false` | Disable historical ticket stats check. |
| `--lookup-last-ticket` | `false` | Look up the latest historical ticket number for candidates. |
| `--lookup-limit` | config (`500`) | Candidate cap for `--lookup-last-ticket`. |

### Performance, Output & Local Server

| Flag | Default | Description |
| --- | --- | --- |
| `--workers` | `4` | Parallel HTTP worker threads. |
| `--page-size` | `2000` | ServiceNow pagination batch size. |
| `--out-dir` | `output` | Output directory for generated reports. |
| `--quiet` | `false` | Suppress progress logs. |
| `--serve` | `false` | Start the local interactive remediation web server. |
| `--serve-port` | `8410` | Local HTTP server port. |
| `--allow-writes` | `false` | Enable live ServiceNow writes (requires `--serve`). |
| `--no-browser` | `false` | Do not open the browser automatically with `--serve`. |

## Generated Deliverables in `output/`

- `audit_cmdb.html` — Static interactive offline HTML dashboard (read-only, no CSRF token).
- `cmdb_audit_summary.md` — Executive Markdown summary (health score, correlations, 3 axes).
- `cmdb_snapshot.json` — Unified JSON snapshot for offline replay.
- `multi_anomaly_cis.csv` — CIs impacted across ≥ 2 axes simultaneously (when ≥ 2 checks are enabled).
- `lifecycle_anomalies.csv` / `relation_anomalies.csv` — Relations, Lifecycle, Field & Structure exports.
- `duplicate_cis.csv` — Duplicate groups and master score export.
- `unused_cis.csv` / `retirement_candidates.csv` — Unused CIs and retirement candidates exports.
- `remediation_audit_log.jsonl` — Timestamped log of simulations, live writes, and rollbacks (`--serve`).

## Automated Tests

```powershell
python -W error -m unittest -v test_cmdb_checker.py
```

The **9-test** suite validates mutualized collection, all **41** `relations_engine` rules, snapshot replay, CSV/HTML outputs, live remediation/rollback (including `PATCH load_balancer`, `PATCH support_group`, chained-LB parent BS inference, and background re-audit progress), zero inline event handlers, Python function-length hygiene (`< 300` lines), `node --check` syntax verification, Node VM functional tests (including gzip decompression and URL hash round-trips), and a **real headless Chrome CDP end-to-end test** (async bootstrap, tab switching, multi-select filtering, reload hash persistence, column sorting, dark mode toggle, and native `<dialog>` remediation preview).
