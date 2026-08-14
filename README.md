# shadowline

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/jeisonvasquez563-gif/ShadowLine/actions/workflows/ci.yml/badge.svg)](https://github.com/jeisonvasquez563-gif/ShadowLine/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

**Continuous public-exposure monitoring for industrial protocols (MQTT, Modbus-TCP, BACnet) — detects what changed, not just what's exposed right now.**

## Índice / Table of contents

- [Quickstart](#quickstart)
- [Why this is different from a one-off Shodan search](#why-this-is-different-from-a-one-off-shodan-search)
- [Features](#features)
- [Targets](#targets)
- [Commands](#commands)
- [Configuration](#configuration)
- [How it works](#how-it-works)
- [Project structure](#project-structure)
- [Development](#development)
- [Adding a new protocol](#adding-a-new-protocol)
- [Roadmap / out of scope for v1](#roadmap--out-of-scope-for-v1)
- [Ethical use disclaimer](#️-ethical-use-disclaimer)
- [License](#license)

## Quickstart

```bash
pip install -e .
export SHODAN_API_KEY="your-key-here"
shadowline init
# edit targets.yaml with your own domains/IPs/CIDR ranges
shadowline scan
```

The first `shadowline scan` establishes your baseline. Every scan after that only reports
what *changed*: a new host indexed by Shodan, a port that opened, a protocol that appeared
where it wasn't before, or a service that vanished (or came back).

## Why this is different from a one-off Shodan search

A manual `shodan host <ip>` search gives you a snapshot. It tells you nothing about
whether that snapshot is new, expected, or a regression. `shadowline` keeps a persistent
baseline in SQLite and diffs every scan against it, so it can tell you specifically:

- `new_host` — an IP appeared that was never seen before
- `new_port` — a known IP now exposes a port it didn't before
- `new_protocol` — a known IP now exposes a *different industrial protocol* than before
- `disappeared` — a previously active host/port is no longer indexed
- `reappeared` — a host/port that disappeared is back — often the most suspicious signal,
  since flapping exposure can indicate misconfiguration or an attacker's own testing

## Features

- **Shodan-backed scanning** for `mqtt`, `modbus`, `bacnet`, and a `generic_new_service`
  catch-all for any other port Shodan reports on a target.
- **Persistent SQLite baseline** (`hosts`, `scans`, `findings` tables) — every scan is
  compared against everything ever seen, not just the last run.
- **Five drift signals**: `new_host`, `new_port`, `new_protocol`, `disappeared`,
  `reappeared` — see [How it works](#how-it-works) for the exact rules.
- **Standalone HTML report** per scan — all CSS inline, no external JS/CDN, safe to open
  offline or attach to an email. A matching machine-readable JSON is written alongside it.
- **Generic webhook notifications** — a single best-effort POST per scan with findings,
  wired into whatever chat/alerting tool you already use (Slack/Discord/PagerDuty/etc. via
  their own incoming-webhook feature).
- **No offensive functionality** — shadowline never connects to or probes the targets
  itself; it only queries Shodan's already-collected index.

## Targets

`targets.yaml` accepts three target types:

```yaml
targets:
  - type: domain
    value: example.com
  - type: ip
    value: 203.0.113.10
  - type: cidr
    value: 203.0.113.0/24
```

**Note on CIDR targets:** scanning a CIDR range uses Shodan's `net:` search filter, which
consumes search query credits. This requires a paid Shodan API plan for anything beyond
trivial ranges — free-tier keys will hit an API error. `domain` and `ip` targets use
Shodan's per-host lookup, which works on any plan.

## Commands

```bash
shadowline init                  # creates targets.yaml and config.yaml from templates
shadowline scan                  # runs a full scan against targets.yaml
shadowline scan --dry-run        # scans without saving to baseline or notifying
shadowline report                # regenerates the last HTML/JSON report without scanning
shadowline history --host <ip>   # shows the finding history for a specific host
```

## Configuration

Two YAML files, both created by `shadowline init` from bundled templates and **never
committed to git** (both are in `.gitignore`):

**`targets.yaml`** — what to scan, and where to send alerts:

```yaml
targets:
  - type: domain
    value: example.com
  - type: ip
    value: 203.0.113.10
  - type: cidr
    value: 203.0.113.0/24

notify:
  webhook_url: "https://hooks.example.com/your-webhook"

scan:
  protocols:
    - mqtt
    - modbus
    - bacnet
    - generic_new_service
```

**`config.yaml`** — local runtime settings (all optional, sensible defaults apply):

```yaml
db_path: "~/.shadowline/baseline.db"   # where the SQLite baseline lives
webhook_timeout: 10                     # seconds, single attempt, no retry
report_dir: "reports"                   # where HTML/JSON reports are written
```

The Shodan API key is **never** read from either file — it must be set as the
`SHODAN_API_KEY` environment variable. This keeps credentials out of any file that could
accidentally end up in version control.

## How it works

Every `shadowline scan` run:

1. Resolves each target in `targets.yaml` to one or more IPs (`ip` targets pass through
   directly, `domain` targets use Shodan's DNS resolution, `cidr` targets use Shodan's
   `net:` search filter — see the CIDR note above about search credits).
2. Queries each IP against Shodan and keeps only the ports matching your configured
   `scan.protocols`.
3. Compares the fresh results against every host ever seen in the SQLite baseline
   (regardless of current status) and computes drift:
   - a completely new IP → `new_host`
   - a known IP exposing a port/protocol it didn't before → `new_port` / `new_protocol`
   - a previously-seen host/port that's gone quiet → `disappeared`
   - a `disappeared` host/port showing up again → `reappeared` (often the most
     interesting signal — flapping exposure can mean misconfiguration or probing)
4. Persists the updated baseline, and — only if there's at least one finding — writes an
   HTML/JSON report and fires the configured webhook.

`shadowline scan --dry-run` runs steps 1-2 and prints what it found, without touching the
database or sending any notification — useful for testing `targets.yaml` before committing
it to a baseline.

## Project structure

```
src/shadowline/
├── cli.py                 # Typer entrypoint: init, scan, report, history
├── config.py               # targets.yaml / config.yaml loading, SHODAN_API_KEY
├── scanner/
│   ├── shodan_client.py    # all Shodan API interaction (ip/domain/cidr resolution)
│   └── protocols.py        # port ↔ protocol map (mqtt/modbus/bacnet/generic)
├── baseline/
│   ├── db.py                # SQLite schema, connection, CRUD, persist_scan
│   └── diff.py               # pure drift-detection engine (no I/O)
├── report/
│   ├── generator.py         # HTML/JSON report writer
│   └── templates/report.html.j2
└── notify/
    └── webhook.py            # best-effort webhook POST
```

See [docs/architecture.md](docs/architecture.md) for the full data-flow walkthrough, and
[docs/superpowers/specs/](docs/superpowers/specs/) / [docs/superpowers/plans/](docs/superpowers/plans/)
for the original design spec and implementation plan this project was built from.

## Development

```bash
git clone https://github.com/jeisonvasquez563-gif/ShadowLine.git
cd ShadowLine
pip install -e ".[dev]"
pytest              # run the test suite (75 tests)
ruff check .         # lint
```

CI (`.github/workflows/ci.yml`) runs both on every push and pull request, against Python
3.11 and 3.12.

## Adding a new protocol

See [docs/adding-a-protocol.md](docs/adding-a-protocol.md) — it's a small, well-isolated
change in `src/shadowline/scanner/protocols.py`. Contributions welcome, see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap / out of scope for v1

Deliberately left out of v1 to keep it a focused, installable-in-5-minutes CLI tool —
tracked as future issues, not silently missing:

- Additional data sources beyond Shodan (e.g. Censys)
- Native Slack/Discord/email integrations (the generic webhook already enables these
  indirectly via each platform's own incoming-webhook feature)
- Interactive web dashboard
- Multi-user authentication
- Docker packaging (not required — `pip install -e .` is the only supported install path)

## ⚠️ Ethical use disclaimer

**Only scan assets you own or have explicit authorization to monitor.** shadowline is a
defensive monitoring tool for your own infrastructure, not an offensive reconnaissance
tool against third parties. Scanning networks or hosts without authorization may violate
laws in your jurisdiction (e.g. the Computer Fraud and Abuse Act in the US) and Shodan's
own terms of service. You are responsible for how you use this tool.

## License

MIT — see [LICENSE](LICENSE).
