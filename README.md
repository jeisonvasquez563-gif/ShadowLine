# shadowline

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/OWNER/shadowline/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/shadowline/actions/workflows/ci.yml)

**Continuous public-exposure monitoring for industrial protocols (MQTT, Modbus-TCP, BACnet) — detects what changed, not just what's exposed right now.**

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

## Adding a new protocol

See [docs/adding-a-protocol.md](docs/adding-a-protocol.md) — it's a small, well-isolated
change in `src/shadowline/scanner/protocols.py`. Contributions welcome, see
[CONTRIBUTING.md](CONTRIBUTING.md).

## ⚠️ Ethical use disclaimer

**Only scan assets you own or have explicit authorization to monitor.** shadowline is a
defensive monitoring tool for your own infrastructure, not an offensive reconnaissance
tool against third parties. Scanning networks or hosts without authorization may violate
laws in your jurisdiction (e.g. the Computer Fraud and Abuse Act in the US) and Shodan's
own terms of service. You are responsible for how you use this tool.

## License

MIT — see [LICENSE](LICENSE).
