# Contributing to shadowline

## Adding a new industrial protocol

Protocol definitions live entirely in `src/shadowline/scanner/protocols.py`:

```python
PROTOCOL_PORTS: dict[str, list[int]] = {
    "mqtt": [1883, 8883],
    "modbus": [502],
    "bacnet": [47808],
    # add your protocol here, e.g.:
    "dnp3": [20000],
}
```

That single dictionary entry is enough for the protocol to be:
- selectable in `targets.yaml` under `scan.protocols`
- recognized by `protocol_for_port()` when Shodan returns a matching port
- included in `new_protocol` drift detection automatically, since the diff engine
  (`baseline/diff.py`) works off protocol names generically

After adding an entry, add a test case to `tests/test_protocols.py` asserting
`protocol_for_port()` resolves your new port(s) correctly. See
[docs/adding-a-protocol.md](docs/adding-a-protocol.md) for the full walkthrough.

## Development setup

```bash
git clone <your-fork-url>
cd shadowline
pip install -e ".[dev]"
pytest
ruff check .
```

## Pull requests

- Keep changes scoped — one protocol, one bugfix, one feature per PR.
- Add or update tests for anything you change under `src/`.
- Run `pytest` and `ruff check .` locally before opening a PR; CI runs both on every push.
