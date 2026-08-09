# shadowline — Design Spec

Date: 2026-08-09
Status: Approved for implementation

## 1. Summary

`shadowline` is an open-source Python CLI for continuous public-exposure monitoring of
industrial protocols (MQTT, Modbus-TCP, BACnet) using Shodan as the sole data source.
Unlike a point-in-time scan, it persists a baseline in SQLite and detects *drift* over
time: new hosts, new ports, new protocols, disappeared services, and reappeared services.

Full product scope, target audience, and out-of-scope items are defined in the original
spec provided by the user (`shadowline-spec.md`, sections 1-2). This document captures
the technical design decisions made during brainstorming, on top of that spec.

## 2. Stack (confirmed)

- Python 3.11+
- `shodan` (official API client)
- `typer` (CLI)
- `pyyaml` (config parsing)
- `sqlite3` (stdlib, no ORM)
- `jinja2` (HTML report template)
- `requests` — **added during design**, not in the original spec. Needed for the webhook
  POST. Already a transitive dependency of `shodan`, so it adds no real weight.
- `pytest` (tests), `ruff` (lint)
- Build backend: **hatchling** (chosen over setuptools/poetry — modern, minimal config,
  clean `src/` layout support, no extra dependency-management workflow beyond pip)

## 3. Key design decisions (resolved during brainstorming)

### 3.1 CIDR targets use `net:` search
`shodan.search(f"net:{cidr}")` is used to sweep CIDR ranges. This consumes Shodan search
credits and requires a paid-tier API key for anything beyond trivial ranges. This is
implemented for real (not stubbed) — the README must clearly document the credit
requirement so free-tier users aren't surprised by an `APIError`.

Per-target-type resolution in `scanner/shodan_client.py`:
- `ip` → `shodan.host(ip)` directly.
- `domain` → `shodan.dns.resolve()` to get IP(s), then `shodan.host(ip)`.
- `cidr` → `shodan.search(f"net:{cidr}")`, paginated.

A failure on one target (rate limit, insufficient credits, unindexed IP) is caught and
logged per-target — it must not abort the rest of the scan.

### 3.2 Host lifecycle includes reappearance
`hosts.status` has exactly two values: `active` / `disappeared`. There is no third
persisted status for "reappeared" — when a `disappeared` host is seen again, it is
reactivated to `active` and a `reappeared` finding is recorded. This extends the
`finding_type` enum from the original spec (section 6) from four to five values:

`new_host | new_port | new_protocol | disappeared | reappeared`

Rationale: a service flapping in and out of exposure is itself a signal worth
surfacing in OT/IoT security monitoring, not something to silently absorb.

### 3.3 Diff algorithm (`baseline/diff.py`)
Given the current scan's `(ip, port, protocol)` tuples and the existing `hosts` table:

1. Tuple not in `hosts`, IP not in `hosts` at all → `new_host`
2. Tuple not in `hosts`, but IP exists with a different port → `new_port`
3. Tuple exists with `status=disappeared` → reactivate to `active`, finding `reappeared`
4. Tuple exists with `status=active` → update `last_seen` only, no finding
5. `new_protocol` → special case of `new_port` where the new port's protocol differs
   from any protocol previously seen on that IP
6. Any `active` host row not present in the current scan → `status=disappeared`,
   finding `disappeared`

### 3.4 Git initialized at project start
`git init` + first commit of the skeleton folder structure happens before module
implementation begins, so every module lands as its own reviewable commit.

## 4. Module responsibilities

- **`scanner/shodan_client.py`** — `resolve_target()`, `query_host()`. All Shodan API
  interaction lives here; nothing else touches the `shodan` package directly.
- **`scanner/protocols.py`** — static port→protocol map (`mqtt`, `modbus`, `bacnet`) plus
  `generic_new_service` fallback for unmapped ports found in Shodan responses.
- **`baseline/db.py`** — SQLite connection, schema setup, pure per-table functions
  (`upsert_host`, `insert_finding`, `start_scan`, `finish_scan`). No ORM. DB path defaults
  to `~/.shadowline/baseline.db`, overridable via `config.yaml`.
- **`baseline/diff.py`** — pure function `compute_diff(scan_results, existing_hosts) ->
  list[Finding]`. No I/O — this is the most heavily tested module, per the original spec's
  emphasis on testing the diff logic.
- **`config.py`** — loads `targets.yaml` + `config.yaml` via `pyyaml` into plain
  dataclasses (no pydantic — unnecessary weight at this scale). `SHODAN_API_KEY` is read
  only from the environment; missing key raises a clear startup error, not a raw
  traceback from the `shodan` library.
- **`report/generator.py`** + **`templates/report.html.j2`** — one standalone HTML file
  per scan, all CSS inline, no external JS/CDN. Findings colored by type: amber for
  `new_host`/`new_port`/`new_protocol`, gray for `disappeared`, red for `reappeared`
  (flapping is the most suspicious signal). Also writes a matching `.json` with the same
  data. Output path: `reports/scan_<id>_<timestamp>.html` / `reports/scan_<id>.json`.
- **`notify/webhook.py`** — single POST via `requests`, JSON payload
  `{"scan_id", "started_at", "findings": [...], "report_url": null}`, 10s timeout, single
  attempt (no retry). Failure is logged, never raises — notification is best-effort and
  must not roll back an already-persisted baseline.
- **`cli.py`** — Typer app wiring the above:
  - `shadowline init` — copies example configs into cwd if not already present (never
    overwrites).
  - `shadowline scan [--dry-run]` — load config → per target: resolve → query → diff →
    (if not dry-run: persist + report + webhook if findings exist).
  - `shadowline report` — regenerates HTML/JSON for the latest `scan_id` without calling
    Shodan.
  - `shadowline history --host <ip>` — reads `hosts` + `findings` filtered by IP, prints
    as a table.

## 5. Testing strategy

- `tests/test_diff.py` — the priority target. Pure-function tests over
  `compute_diff()` covering all six rules in 3.3, using fixture data (no real Shodan
  calls, no real DB).
- `tests/test_config.py` — config loading/validation, including the missing-API-key
  error path.
- `tests/fixtures/sample_shodan_response.json` — canned Shodan API response shapes for
  `host()` and `search()`.
- Shodan API is never called in tests; `shodan_client.py` is exercised via mocks/fakes
  only where it's tested at all — the diff logic is the real coverage priority.

## 6. CI / packaging

- `pyproject.toml`, hatchling backend, entry point `shadowline = "shadowline.cli:app"`.
- `ruff` with default rules + `E,F,I` (import sorting).
- GitHub Actions: single job, Python 3.11/3.12 matrix, runs `pytest` then `ruff check`.

## 7. Out of scope (unchanged from original spec)

Censys/other data sources, direct Slack/Discord/email integrations, interactive web
dashboard, multi-user auth, Docker as an install requirement. See original spec sections
2 and 13 for the full v1 boundary and pre-publish checklist.
