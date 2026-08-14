# shadowline architecture

## Module map

- `scanner/shodan_client.py` — all Shodan API interaction. Resolves targets
  (ip/domain/cidr) to IP addresses, then queries each host and filters results by
  configured protocols.
- `scanner/protocols.py` — the port-to-protocol map. The single source of truth for
  what "mqtt", "modbus", "bacnet" mean in terms of ports.
- `baseline/diff.py` — pure function, no I/O. Takes the current scan's results and the
  existing baseline, returns a list of findings. This is the module most heavily covered
  by tests, since it's the differentiator of the whole project.
- `baseline/db.py` — SQLite schema (`hosts`, `scans`, `findings`) and all persistence,
  including `persist_scan()` which bridges `diff.py`'s pure output into database writes.
- `report/generator.py` — renders a standalone HTML report (Jinja2, inline CSS, no
  external assets) plus a matching JSON file, from plain dicts (no dependency on
  `sqlite3.Row` or DB internals).
- `notify/webhook.py` — single best-effort POST to a configurable URL. Never raises;
  failures are logged, not propagated, so a broken webhook cannot prevent the baseline
  from being saved.
- `config.py` — loads `targets.yaml` and `config.yaml`, reads `SHODAN_API_KEY` from the
  environment only.
- `cli.py` — Typer entry point wiring the above into `init`, `scan`, `report`, `history`.

## Data flow for `shadowline scan`

1. `config.py` loads targets, protocols, and the Shodan API key.
2. For each target, `scanner/shodan_client.py` resolves it to one or more IPs, then
   queries each IP and returns `(ip, port, protocol, banner)` tuples filtered to the
   configured protocols.
3. `baseline/db.py` loads every known host (any status) from SQLite.
4. `baseline/diff.py` compares the fresh scan results against the known baseline and
   returns a list of findings.
5. `baseline/db.py`'s `persist_scan()` applies those findings: creates new host rows,
   reactivates reappeared ones, marks missing active hosts as disappeared, and updates
   `last_seen`/`banner` for hosts that are simply still there.
6. If there are any findings, `report/generator.py` writes an HTML+JSON report and
   `notify/webhook.py` fires a best-effort POST.
