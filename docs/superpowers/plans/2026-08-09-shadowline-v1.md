# shadowline v1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build shadowline v1 — a Python CLI that monitors public exposure of industrial protocols (MQTT, Modbus-TCP, BACnet) via Shodan, persists a SQLite baseline, and detects drift (new/reappeared/disappeared hosts and ports) with HTML/JSON reports and webhook notifications.

**Architecture:** A `src/shadowline` package with clearly separated modules: `scanner/` talks to Shodan and knows protocol port maps, `baseline/` owns the SQLite schema and the pure diff algorithm, `report/` renders standalone HTML+JSON, `notify/` fires a best-effort webhook, and `cli.py` (Typer) wires everything together. The diff algorithm is pure (no I/O) and is the most heavily tested piece, per the original spec's emphasis on testing the drift-detection logic.

**Tech Stack:** Python 3.11+, `shodan`, `typer`, `pyyaml`, `jinja2`, `requests`, stdlib `sqlite3` (no ORM), `pytest`, `ruff`, `hatchling` build backend.

## Global Constraints

- Python 3.11+ only.
- No ORM — raw `sqlite3` from stdlib.
- No web framework — this is a CLI tool.
- `SHODAN_API_KEY` is read only from the environment, never from any YAML file.
- `.gitignore` must exclude `config.yaml`, `*.db`, `.env`, `reports/`.
- HTML report has all CSS inline, no external JS/CDN dependencies.
- CIDR target scanning uses `shodan.search()` with a `net:` filter — real implementation, not stubbed, and documented as requiring Shodan search credits.
- `hosts.status` has exactly two values: `active` / `disappeared`. `reappeared` is a `finding_type`, never a host status.
- `finding_type` enum: `new_host | new_port | new_protocol | disappeared | reappeared`.
- Webhook: single POST attempt, 10s default timeout, failure is logged and never raises — must not block or roll back a persisted baseline.
- Every module under `src/shadowline/` needs a corresponding test file under `tests/`, except `cli.py` which is covered by the `--dry-run` integration test in Task 11.
- Design source of truth: `docs/superpowers/specs/2026-08-09-shadowline-design.md`.

---

### Task 1: Project skeleton and packaging config

**Files:**
- Create: `pyproject.toml`
- Create: `.gitignore`
- Create: `README.md` (placeholder header only — full content in Task 12)
- Create: `LICENSE`
- Create: `targets.example.yaml`
- Create: `config.example.yaml`
- Create: `src/shadowline/__init__.py`
- Create: `src/shadowline/data/targets.example.yaml`
- Create: `src/shadowline/data/config.example.yaml`
- Create: `src/shadowline/scanner/__init__.py`
- Create: `src/shadowline/baseline/__init__.py`
- Create: `src/shadowline/notify/__init__.py`
- Create: `src/shadowline/report/__init__.py`
- Create: `src/shadowline/report/templates/.gitkeep`
- Create: `tests/__init__.py`
- Create: `tests/fixtures/.gitkeep`

**Interfaces:**
- Produces: an installable package (`pip install -e .`) with entry point `shadowline`, importable as `shadowline.*`. All later tasks depend on this existing and `pip install -e ".[dev]"` succeeding.

- [ ] **Step 1: Create `pyproject.toml`**

```toml
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "shadowline"
version = "0.1.0"
description = "Continuous public-exposure monitoring for industrial protocols (MQTT, Modbus-TCP, BACnet) via Shodan"
readme = "README.md"
license = "MIT"
requires-python = ">=3.11"
dependencies = [
    "shodan>=1.31",
    "typer>=0.12",
    "pyyaml>=6.0",
    "jinja2>=3.1",
    "requests>=2.31",
]

[project.scripts]
shadowline = "shadowline.cli:app"

[project.optional-dependencies]
dev = ["pytest>=8.0", "ruff>=0.5"]

[tool.hatch.build.targets.wheel]
packages = ["src/shadowline"]

[tool.ruff]
line-length = 100

[tool.ruff.lint]
select = ["E", "F", "I"]
```

- [ ] **Step 2: Create `.gitignore`**

```
__pycache__/
*.pyc
.venv/
venv/
*.egg-info/
dist/
build/
config.yaml
*.db
.env
reports/
.pytest_cache/
.ruff_cache/
```

- [ ] **Step 3: Create `LICENSE`**

Use the standard MIT license text with copyright line `Copyright (c) 2026 shadowline contributors`.

- [ ] **Step 4: Create `README.md` placeholder**

```markdown
# shadowline

> Full README content is written in Task 12 of the implementation plan.
```

- [ ] **Step 5: Create the example config files (root copies, for repo browsing)**

`targets.example.yaml`:

```yaml
# targets.example.yaml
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

`config.example.yaml`:

```yaml
# config.example.yaml
db_path: "~/.shadowline/baseline.db"
webhook_timeout: 10
report_dir: "reports"
```

- [ ] **Step 6: Copy the same two files into the package as data files**

Create `src/shadowline/data/targets.example.yaml` and `src/shadowline/data/config.example.yaml` with byte-identical content to Step 5. These are what `shadowline init` reads at runtime via `importlib.resources`, so the command works after a real `pip install`, not just when run from a repo checkout.

- [ ] **Step 7: Create package `__init__.py` files**

`src/shadowline/__init__.py`:

```python
__version__ = "0.1.0"
```

`src/shadowline/scanner/__init__.py`, `src/shadowline/baseline/__init__.py`, `src/shadowline/notify/__init__.py`, `src/shadowline/report/__init__.py`, `tests/__init__.py` — all empty files.

- [ ] **Step 8: Create placeholder dirs**

Create `src/shadowline/report/templates/.gitkeep` and `tests/fixtures/.gitkeep` (empty files) so the directories exist in git before they have real content.

- [ ] **Step 9: Install the package in editable mode with dev dependencies**

Run: `pip install -e ".[dev]"`
Expected: Installs successfully, `shadowline` becomes an importable package (the CLI entry point will fail until `cli.py` exists in Task 10 — that's expected at this point).

- [ ] **Step 10: Commit**

```bash
git add pyproject.toml .gitignore README.md LICENSE targets.example.yaml config.example.yaml src tests
git commit -m "chore: scaffold project skeleton and packaging config"
```

---

### Task 2: Protocol port map

**Files:**
- Create: `src/shadowline/scanner/protocols.py`
- Test: `tests/test_protocols.py`

**Interfaces:**
- Produces: `PROTOCOL_PORTS: dict[str, list[int]]`, `protocol_for_port(port: int) -> str`, `ports_for_protocols(protocols: list[str]) -> set[int]`. Used by `shodan_client.py` (Task 7) and `cli.py` (Task 10).

- [ ] **Step 1: Write the failing tests**

`tests/test_protocols.py`:

```python
from shadowline.scanner.protocols import (
    PROTOCOL_PORTS,
    ports_for_protocols,
    protocol_for_port,
)


def test_protocol_for_known_ports():
    assert protocol_for_port(1883) == "mqtt"
    assert protocol_for_port(8883) == "mqtt"
    assert protocol_for_port(502) == "modbus"
    assert protocol_for_port(47808) == "bacnet"


def test_protocol_for_unknown_port_is_generic():
    assert protocol_for_port(9999) == "generic_new_service"


def test_ports_for_protocols_combines_selected():
    assert ports_for_protocols(["mqtt", "modbus"]) == {1883, 8883, 502}


def test_ports_for_protocols_ignores_generic_marker():
    assert ports_for_protocols(["bacnet", "generic_new_service"]) == {47808}


def test_protocol_ports_table_matches_spec():
    assert PROTOCOL_PORTS == {
        "mqtt": [1883, 8883],
        "modbus": [502],
        "bacnet": [47808],
    }
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_protocols.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'shadowline.scanner.protocols'`

- [ ] **Step 3: Implement `src/shadowline/scanner/protocols.py`**

```python
PROTOCOL_PORTS: dict[str, list[int]] = {
    "mqtt": [1883, 8883],
    "modbus": [502],
    "bacnet": [47808],
}

GENERIC_PROTOCOL = "generic_new_service"


def protocol_for_port(port: int) -> str:
    for protocol, ports in PROTOCOL_PORTS.items():
        if port in ports:
            return protocol
    return GENERIC_PROTOCOL


def ports_for_protocols(protocols: list[str]) -> set[int]:
    ports: set[int] = set()
    for protocol in protocols:
        if protocol == GENERIC_PROTOCOL:
            continue
        ports.update(PROTOCOL_PORTS.get(protocol, []))
    return ports
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_protocols.py -v`
Expected: PASS (5 passed)

- [ ] **Step 5: Commit**

```bash
git add src/shadowline/scanner/protocols.py tests/test_protocols.py
git commit -m "feat: add industrial protocol port map"
```

---

### Task 3: SQLite schema and connection setup

**Files:**
- Create: `src/shadowline/baseline/db.py`
- Test: `tests/test_db_schema.py`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `get_connection(db_path: str) -> sqlite3.Connection`, `init_schema(conn: sqlite3.Connection) -> None`. Used by every function added to `db.py` in Task 4, and by `cli.py` in Task 10.

- [ ] **Step 1: Write the failing test**

`tests/test_db_schema.py`:

```python
import sqlite3

from shadowline.baseline.db import get_connection, init_schema


def test_init_schema_creates_all_tables(tmp_path):
    db_path = tmp_path / "baseline.db"
    conn = get_connection(str(db_path))
    init_schema(conn)

    tables = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    assert {"hosts", "scans", "findings"}.issubset(tables)
    conn.close()


def test_init_schema_is_idempotent(tmp_path):
    db_path = tmp_path / "baseline.db"
    conn = get_connection(str(db_path))
    init_schema(conn)
    init_schema(conn)  # must not raise
    conn.close()


def test_get_connection_creates_parent_directory(tmp_path):
    nested_path = tmp_path / "nested" / "dir" / "baseline.db"
    conn = get_connection(str(nested_path))
    assert nested_path.parent.exists()
    conn.close()


def test_hosts_table_enforces_unique_ip_port(tmp_path):
    db_path = tmp_path / "baseline.db"
    conn = get_connection(str(db_path))
    init_schema(conn)
    conn.execute(
        "INSERT INTO hosts (ip, port, protocol, first_seen, last_seen, status) "
        "VALUES ('1.2.3.4', 1883, 'mqtt', 't', 't', 'active')"
    )
    conn.commit()
    try:
        conn.execute(
            "INSERT INTO hosts (ip, port, protocol, first_seen, last_seen, status) "
            "VALUES ('1.2.3.4', 1883, 'mqtt', 't', 't', 'active')"
        )
        conn.commit()
        raised = False
    except sqlite3.IntegrityError:
        raised = True
    assert raised
    conn.close()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_db_schema.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'shadowline.baseline.db'`

- [ ] **Step 3: Implement `src/shadowline/baseline/db.py` (schema portion only)**

```python
import sqlite3
from pathlib import Path


def get_connection(db_path: str) -> sqlite3.Connection:
    path = Path(db_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA foreign_keys = ON")
    conn.row_factory = sqlite3.Row
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            banner TEXT,
            status TEXT NOT NULL DEFAULT 'active',
            UNIQUE(ip, port)
        );

        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            targets_count INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL REFERENCES scans(id),
            host_id INTEGER NOT NULL REFERENCES hosts(id),
            finding_type TEXT NOT NULL,
            detail TEXT,
            created_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_db_schema.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Commit**

```bash
git add src/shadowline/baseline/db.py tests/test_db_schema.py
git commit -m "feat: add SQLite schema for hosts, scans, and findings"
```

---

### Task 4: Baseline CRUD functions

**Files:**
- Modify: `src/shadowline/baseline/db.py` (append functions below the schema code from Task 3)
- Test: `tests/test_db_crud.py`

**Interfaces:**
- Consumes: `get_connection`, `init_schema` from Task 3.
- Produces: `start_scan`, `finish_scan`, `get_host`, `get_all_hosts`, `get_active_hosts`, `create_host`, `reactivate_host`, `touch_host`, `mark_disappeared`, `insert_finding`, `get_latest_scan_id`, `get_findings_for_scan`, `get_host_history`. All consumed by `cli.py` (Tasks 10-11).

- [ ] **Step 1: Write the failing tests**

`tests/test_db_crud.py`:

```python
import pytest

from shadowline.baseline.db import (
    create_host,
    finish_scan,
    get_active_hosts,
    get_all_hosts,
    get_connection,
    get_findings_for_scan,
    get_host,
    get_host_history,
    get_latest_scan_id,
    init_schema,
    insert_finding,
    mark_disappeared,
    reactivate_host,
    start_scan,
    touch_host,
)


@pytest.fixture
def conn(tmp_path):
    connection = get_connection(str(tmp_path / "baseline.db"))
    init_schema(connection)
    yield connection
    connection.close()


def test_create_and_get_host(conn):
    host_id = create_host(conn, "1.2.3.4", 1883, "mqtt", "banner text", "2026-08-09T00:00:00")
    row = get_host(conn, "1.2.3.4", 1883)
    assert row["id"] == host_id
    assert row["status"] == "active"
    assert row["banner"] == "banner text"


def test_get_host_missing_returns_none(conn):
    assert get_host(conn, "9.9.9.9", 502) is None


def test_touch_host_updates_last_seen_and_banner(conn):
    host_id = create_host(conn, "1.2.3.4", 1883, "mqtt", "old", "2026-08-09T00:00:00")
    touch_host(conn, host_id, "new banner", "2026-08-10T00:00:00")
    row = get_host(conn, "1.2.3.4", 1883)
    assert row["last_seen"] == "2026-08-10T00:00:00"
    assert row["banner"] == "new banner"
    assert row["status"] == "active"


def test_mark_disappeared_then_reactivate(conn):
    host_id = create_host(conn, "1.2.3.4", 1883, "mqtt", "b", "2026-08-09T00:00:00")
    mark_disappeared(conn, host_id, "2026-08-10T00:00:00")
    assert get_host(conn, "1.2.3.4", 1883)["status"] == "disappeared"

    reactivate_host(conn, host_id, "b2", "2026-08-11T00:00:00")
    row = get_host(conn, "1.2.3.4", 1883)
    assert row["status"] == "active"
    assert row["last_seen"] == "2026-08-11T00:00:00"
    assert row["banner"] == "b2"


def test_get_all_hosts_returns_every_status(conn):
    h1 = create_host(conn, "1.1.1.1", 502, "modbus", "", "2026-08-09T00:00:00")
    mark_disappeared(conn, h1, "2026-08-10T00:00:00")
    create_host(conn, "2.2.2.2", 502, "modbus", "", "2026-08-09T00:00:00")
    all_hosts = get_all_hosts(conn)
    assert len(all_hosts) == 2


def test_get_active_hosts_excludes_disappeared(conn):
    h1 = create_host(conn, "1.1.1.1", 502, "modbus", "", "2026-08-09T00:00:00")
    mark_disappeared(conn, h1, "2026-08-10T00:00:00")
    create_host(conn, "2.2.2.2", 502, "modbus", "", "2026-08-09T00:00:00")
    active = get_active_hosts(conn)
    assert len(active) == 1
    assert active[0]["ip"] == "2.2.2.2"


def test_scan_lifecycle_and_findings(conn):
    scan_id = start_scan(conn, targets_count=3)
    host_id = create_host(conn, "1.1.1.1", 1883, "mqtt", "", "2026-08-09T00:00:00")
    insert_finding(conn, scan_id, host_id, "new_host", "first sighting", "2026-08-09T00:00:00")
    finish_scan(conn, scan_id)

    assert get_latest_scan_id(conn) == scan_id
    findings = get_findings_for_scan(conn, scan_id)
    assert len(findings) == 1
    assert findings[0]["finding_type"] == "new_host"


def test_get_latest_scan_id_with_no_scans_returns_none(conn):
    assert get_latest_scan_id(conn) is None


def test_get_host_history_returns_findings_for_ip(conn):
    scan_id = start_scan(conn, targets_count=1)
    host_id = create_host(conn, "5.5.5.5", 502, "modbus", "", "2026-08-09T00:00:00")
    insert_finding(conn, scan_id, host_id, "new_host", "first sighting", "2026-08-09T00:00:00")
    mark_disappeared(conn, host_id, "2026-08-10T00:00:00")
    insert_finding(conn, scan_id, host_id, "disappeared", "gone", "2026-08-10T00:00:00")

    history = get_host_history(conn, "5.5.5.5")
    assert len(history) == 2
    assert {row["finding_type"] for row in history} == {"new_host", "disappeared"}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_db_crud.py -v`
Expected: FAIL with `ImportError` for the not-yet-defined functions.

- [ ] **Step 3: Append CRUD functions to `src/shadowline/baseline/db.py`**

```python
def start_scan(conn: sqlite3.Connection, targets_count: int) -> int:
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    cursor = conn.execute(
        "INSERT INTO scans (started_at, targets_count) VALUES (?, ?)",
        (now, targets_count),
    )
    conn.commit()
    return cursor.lastrowid


def finish_scan(conn: sqlite3.Connection, scan_id: int) -> None:
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    conn.execute("UPDATE scans SET finished_at = ? WHERE id = ?", (now, scan_id))
    conn.commit()


def get_host(conn: sqlite3.Connection, ip: str, port: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM hosts WHERE ip = ? AND port = ?", (ip, port)
    ).fetchone()


def get_all_hosts(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM hosts").fetchall()


def get_active_hosts(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM hosts WHERE status = 'active'").fetchall()


def create_host(
    conn: sqlite3.Connection, ip: str, port: int, protocol: str, banner: str, now: str
) -> int:
    cursor = conn.execute(
        "INSERT INTO hosts (ip, port, protocol, first_seen, last_seen, banner, status) "
        "VALUES (?, ?, ?, ?, ?, ?, 'active')",
        (ip, port, protocol, now, now, banner),
    )
    conn.commit()
    return cursor.lastrowid


def reactivate_host(conn: sqlite3.Connection, host_id: int, banner: str, now: str) -> None:
    conn.execute(
        "UPDATE hosts SET status = 'active', last_seen = ?, banner = ? WHERE id = ?",
        (now, banner, host_id),
    )
    conn.commit()


def touch_host(conn: sqlite3.Connection, host_id: int, banner: str, now: str) -> None:
    conn.execute(
        "UPDATE hosts SET last_seen = ?, banner = ? WHERE id = ?",
        (now, banner, host_id),
    )
    conn.commit()


def mark_disappeared(conn: sqlite3.Connection, host_id: int, now: str) -> None:
    conn.execute(
        "UPDATE hosts SET status = 'disappeared', last_seen = ? WHERE id = ?",
        (now, host_id),
    )
    conn.commit()


def insert_finding(
    conn: sqlite3.Connection,
    scan_id: int,
    host_id: int,
    finding_type: str,
    detail: str,
    now: str,
) -> int:
    cursor = conn.execute(
        "INSERT INTO findings (scan_id, host_id, finding_type, detail, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (scan_id, host_id, finding_type, detail, now),
    )
    conn.commit()
    return cursor.lastrowid


def get_latest_scan_id(conn: sqlite3.Connection) -> int | None:
    row = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    return row["id"] if row else None


def get_findings_for_scan(conn: sqlite3.Connection, scan_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT f.*, h.ip, h.port, h.protocol FROM findings f "
        "JOIN hosts h ON h.id = f.host_id WHERE f.scan_id = ? ORDER BY f.id",
        (scan_id,),
    ).fetchall()


def get_host_history(conn: sqlite3.Connection, ip: str) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT f.*, h.ip, h.port, h.protocol FROM findings f "
        "JOIN hosts h ON h.id = f.host_id WHERE h.ip = ? ORDER BY f.created_at",
        (ip,),
    ).fetchall()
```

Add `from __future__ import annotations` at the very top of the file (above the `import sqlite3` line already present from Task 3) so the `sqlite3.Row | None` return type works on Python 3.11.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_db_crud.py -v`
Expected: PASS (9 passed)

- [ ] **Step 5: Commit**

```bash
git add src/shadowline/baseline/db.py tests/test_db_crud.py
git commit -m "feat: add baseline CRUD functions for hosts, scans, and findings"
```

---

### Task 5: Diff engine (drift detection) — the core of the project

**Files:**
- Create: `src/shadowline/baseline/diff.py`
- Test: `tests/test_diff.py`

**Interfaces:**
- Consumes: nothing (pure module, no I/O).
- Produces: `ScanResult`, `ExistingHost`, `Finding` dataclasses, and `compute_diff(scan_results: list[ScanResult], existing_hosts: list[ExistingHost]) -> list[Finding]`. Consumed by `cli.py` (Task 10) and `db.persist_scan` (Task 6).

- [ ] **Step 1: Write the failing tests**

`tests/test_diff.py`:

```python
from shadowline.baseline.diff import ExistingHost, Finding, ScanResult, compute_diff


def test_completely_new_host_produces_new_host_finding():
    scan_results = [ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt")]
    findings = compute_diff(scan_results, existing_hosts=[])
    assert findings == [
        Finding(ip="1.1.1.1", port=1883, finding_type="new_host", detail="mqtt")
    ]


def test_new_port_on_known_ip_same_protocol_family():
    scan_results = [
        ScanResult(ip="1.1.1.1", port=502, protocol="modbus"),
        ScanResult(ip="1.1.1.1", port=502, protocol="modbus"),  # duplicate ignored by set dedupe upstream
    ]
    existing = [ExistingHost(id=1, ip="1.1.1.1", port=1883, protocol="mqtt", status="active")]
    scan_results = [ScanResult(ip="1.1.1.1", port=502, protocol="modbus")]
    findings = compute_diff(scan_results, existing)
    assert findings == [
        Finding(ip="1.1.1.1", port=502, finding_type="new_protocol", detail="modbus")
    ]


def test_new_port_same_protocol_already_known_on_ip():
    scan_results = [ScanResult(ip="1.1.1.1", port=8883, protocol="mqtt")]
    existing = [ExistingHost(id=1, ip="1.1.1.1", port=1883, protocol="mqtt", status="active")]
    findings = compute_diff(scan_results, existing)
    assert findings == [
        Finding(ip="1.1.1.1", port=8883, finding_type="new_port", detail="mqtt")
    ]


def test_known_active_host_seen_again_produces_no_finding():
    scan_results = [ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt")]
    existing = [ExistingHost(id=1, ip="1.1.1.1", port=1883, protocol="mqtt", status="active")]
    findings = compute_diff(scan_results, existing)
    assert findings == []


def test_disappeared_host_reappearing_produces_reappeared_finding():
    scan_results = [ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt")]
    existing = [ExistingHost(id=1, ip="1.1.1.1", port=1883, protocol="mqtt", status="disappeared")]
    findings = compute_diff(scan_results, existing)
    assert findings == [
        Finding(ip="1.1.1.1", port=1883, finding_type="reappeared", detail="mqtt")
    ]


def test_active_host_missing_from_scan_produces_disappeared_finding():
    scan_results: list[ScanResult] = []
    existing = [ExistingHost(id=1, ip="1.1.1.1", port=1883, protocol="mqtt", status="active")]
    findings = compute_diff(scan_results, existing)
    assert findings == [
        Finding(ip="1.1.1.1", port=1883, finding_type="disappeared", detail="mqtt")
    ]


def test_already_disappeared_host_missing_from_scan_produces_no_finding():
    scan_results: list[ScanResult] = []
    existing = [ExistingHost(id=1, ip="1.1.1.1", port=1883, protocol="mqtt", status="disappeared")]
    findings = compute_diff(scan_results, existing)
    assert findings == []


def test_empty_scan_and_empty_baseline_produces_no_findings():
    assert compute_diff([], []) == []


def test_mixed_scenario_produces_all_relevant_findings():
    scan_results = [
        ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt"),  # still active, no finding
        ScanResult(ip="2.2.2.2", port=502, protocol="modbus"),  # reappeared
        ScanResult(ip="3.3.3.3", port=47808, protocol="bacnet"),  # brand new host
    ]
    existing = [
        ExistingHost(id=1, ip="1.1.1.1", port=1883, protocol="mqtt", status="active"),
        ExistingHost(id=2, ip="2.2.2.2", port=502, protocol="modbus", status="disappeared"),
        ExistingHost(id=3, ip="4.4.4.4", port=1883, protocol="mqtt", status="active"),  # will disappear
    ]
    findings = compute_diff(scan_results, existing)
    findings_by_type = {f.finding_type for f in findings}
    assert findings_by_type == {"reappeared", "new_host", "disappeared"}
    assert len(findings) == 3
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_diff.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'shadowline.baseline.diff'`

- [ ] **Step 3: Implement `src/shadowline/baseline/diff.py`**

```python
from dataclasses import dataclass


@dataclass(frozen=True)
class ScanResult:
    ip: str
    port: int
    protocol: str
    banner: str = ""


@dataclass(frozen=True)
class ExistingHost:
    id: int
    ip: str
    port: int
    protocol: str
    status: str  # "active" | "disappeared"


@dataclass(frozen=True)
class Finding:
    ip: str
    port: int
    finding_type: str  # new_host | new_port | new_protocol | disappeared | reappeared
    detail: str


def compute_diff(
    scan_results: list[ScanResult], existing_hosts: list[ExistingHost]
) -> list[Finding]:
    existing_by_key: dict[tuple[str, int], ExistingHost] = {
        (h.ip, h.port): h for h in existing_hosts
    }
    known_protocols_by_ip: dict[str, set[str]] = {}
    for host in existing_hosts:
        known_protocols_by_ip.setdefault(host.ip, set()).add(host.protocol)

    findings: list[Finding] = []
    seen_keys: set[tuple[str, int]] = set()

    for result in scan_results:
        key = (result.ip, result.port)
        seen_keys.add(key)
        existing = existing_by_key.get(key)

        if existing is None:
            if result.ip not in known_protocols_by_ip:
                findings.append(
                    Finding(result.ip, result.port, "new_host", result.protocol)
                )
            elif result.protocol not in known_protocols_by_ip[result.ip]:
                findings.append(
                    Finding(result.ip, result.port, "new_protocol", result.protocol)
                )
            else:
                findings.append(
                    Finding(result.ip, result.port, "new_port", result.protocol)
                )
        elif existing.status == "disappeared":
            findings.append(
                Finding(result.ip, result.port, "reappeared", result.protocol)
            )
        # existing.status == "active": already known and still present, no finding

    for host in existing_hosts:
        key = (host.ip, host.port)
        if host.status == "active" and key not in seen_keys:
            findings.append(Finding(host.ip, host.port, "disappeared", host.protocol))

    return findings
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_diff.py -v`
Expected: PASS (9 passed)

- [ ] **Step 5: Commit**

```bash
git add src/shadowline/baseline/diff.py tests/test_diff.py
git commit -m "feat: add pure drift-detection diff engine"
```

---

### Task 6: Persist a scan's findings (bridges diff output and DB)

**Files:**
- Modify: `src/shadowline/baseline/db.py` (append `persist_scan`)
- Test: `tests/test_db_persist_scan.py`

**Interfaces:**
- Consumes: `ScanResult`, `Finding` from `diff.py` (Task 5); `get_host`, `create_host`, `reactivate_host`, `touch_host`, `mark_disappeared`, `insert_finding` from `db.py` (Task 4).
- Produces: `persist_scan(conn, scan_id, scan_results, findings, now) -> None`. Consumed by `cli.py` (Task 10).

- [ ] **Step 1: Write the failing test**

`tests/test_db_persist_scan.py`:

```python
import pytest

from shadowline.baseline.db import (
    get_active_hosts,
    get_connection,
    get_findings_for_scan,
    get_host,
    init_schema,
    persist_scan,
    start_scan,
)
from shadowline.baseline.diff import ExistingHost, Finding, ScanResult, compute_diff


@pytest.fixture
def conn(tmp_path):
    connection = get_connection(str(tmp_path / "baseline.db"))
    init_schema(connection)
    yield connection
    connection.close()


def test_persist_scan_creates_new_host(conn):
    scan_id = start_scan(conn, targets_count=1)
    scan_results = [ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt", banner="b")]
    findings = compute_diff(scan_results, existing_hosts=[])

    persist_scan(conn, scan_id, scan_results, findings, now="2026-08-09T00:00:00")

    host = get_host(conn, "1.1.1.1", 1883)
    assert host is not None
    assert host["status"] == "active"
    stored_findings = get_findings_for_scan(conn, scan_id)
    assert len(stored_findings) == 1
    assert stored_findings[0]["finding_type"] == "new_host"


def test_persist_scan_marks_disappeared_and_stops_appearing_active(conn):
    scan_id_1 = start_scan(conn, targets_count=1)
    first_results = [ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt")]
    persist_scan(conn, scan_id_1, first_results, compute_diff(first_results, []), now="t1")

    existing = [
        ExistingHost(id=row["id"], ip=row["ip"], port=row["port"], protocol=row["protocol"], status=row["status"])
        for row in [get_host(conn, "1.1.1.1", 1883)]
    ]
    scan_id_2 = start_scan(conn, targets_count=1)
    second_results: list[ScanResult] = []
    findings = compute_diff(second_results, existing)
    persist_scan(conn, scan_id_2, second_results, findings, now="t2")

    assert get_host(conn, "1.1.1.1", 1883)["status"] == "disappeared"
    assert len(get_active_hosts(conn)) == 0


def test_persist_scan_reactivates_and_records_reappeared(conn):
    scan_id_1 = start_scan(conn, targets_count=1)
    persist_scan(
        conn, scan_id_1, [ScanResult(ip="1.1.1.1", port=502, protocol="modbus")],
        compute_diff([ScanResult(ip="1.1.1.1", port=502, protocol="modbus")], []),
        now="t1",
    )
    row = get_host(conn, "1.1.1.1", 502)
    existing = [ExistingHost(id=row["id"], ip=row["ip"], port=row["port"], protocol=row["protocol"], status=row["status"])]
    scan_id_2 = start_scan(conn, targets_count=1)
    persist_scan(conn, scan_id_2, [], compute_diff([], existing), now="t2")
    assert get_host(conn, "1.1.1.1", 502)["status"] == "disappeared"

    row = get_host(conn, "1.1.1.1", 502)
    existing = [ExistingHost(id=row["id"], ip=row["ip"], port=row["port"], protocol=row["protocol"], status=row["status"])]
    scan_id_3 = start_scan(conn, targets_count=1)
    third_results = [ScanResult(ip="1.1.1.1", port=502, protocol="modbus")]
    persist_scan(conn, scan_id_3, third_results, compute_diff(third_results, existing), now="t3")

    assert get_host(conn, "1.1.1.1", 502)["status"] == "active"
    findings = get_findings_for_scan(conn, scan_id_3)
    assert findings[0]["finding_type"] == "reappeared"


def test_persist_scan_touches_unchanged_active_host_without_finding(conn):
    scan_id_1 = start_scan(conn, targets_count=1)
    results = [ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt", banner="v1")]
    persist_scan(conn, scan_id_1, results, compute_diff(results, []), now="t1")

    row = get_host(conn, "1.1.1.1", 1883)
    existing = [ExistingHost(id=row["id"], ip=row["ip"], port=row["port"], protocol=row["protocol"], status=row["status"])]
    scan_id_2 = start_scan(conn, targets_count=1)
    results_2 = [ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt", banner="v2")]
    findings_2 = compute_diff(results_2, existing)
    persist_scan(conn, scan_id_2, results_2, findings_2, now="t2")

    assert findings_2 == []
    assert get_findings_for_scan(conn, scan_id_2) == []
    assert get_host(conn, "1.1.1.1", 1883)["banner"] == "v2"
    assert get_host(conn, "1.1.1.1", 1883)["last_seen"] == "t2"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_db_persist_scan.py -v`
Expected: FAIL with `ImportError: cannot import name 'persist_scan'`

- [ ] **Step 3: Append `persist_scan` to `src/shadowline/baseline/db.py`**

Add this import at the top of the file, alongside the existing imports: `from shadowline.baseline.diff import Finding, ScanResult` (this creates the intended dependency: `db.py` depends on the pure `diff.py`, never the reverse).

```python
def persist_scan(
    conn: sqlite3.Connection,
    scan_id: int,
    scan_results: list[ScanResult],
    findings: list[Finding],
    now: str,
) -> None:
    findings_by_key: dict[tuple[str, int], Finding] = {
        (f.ip, f.port): f for f in findings
    }

    for result in scan_results:
        key = (result.ip, result.port)
        finding = findings_by_key.get(key)
        existing = get_host(conn, result.ip, result.port)

        if finding is not None and finding.finding_type in (
            "new_host",
            "new_port",
            "new_protocol",
        ):
            host_id = create_host(conn, result.ip, result.port, result.protocol, result.banner, now)
        elif finding is not None and finding.finding_type == "reappeared":
            host_id = existing["id"]
            reactivate_host(conn, host_id, result.banner, now)
        else:
            host_id = existing["id"]
            touch_host(conn, host_id, result.banner, now)

        if finding is not None:
            insert_finding(conn, scan_id, host_id, finding.finding_type, finding.detail, now)

    for finding in findings:
        if finding.finding_type != "disappeared":
            continue
        existing = get_host(conn, finding.ip, finding.port)
        mark_disappeared(conn, existing["id"], now)
        insert_finding(conn, scan_id, existing["id"], finding.finding_type, finding.detail, now)
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_db_persist_scan.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Run the full test suite so far**

Run: `pytest tests/ -v`
Expected: All tests pass (protocols, db schema, db crud, diff, persist_scan).

- [ ] **Step 6: Commit**

```bash
git add src/shadowline/baseline/db.py tests/test_db_persist_scan.py
git commit -m "feat: persist diff findings into the SQLite baseline"
```

---

### Task 7: Config loading

**Files:**
- Create: `src/shadowline/config.py`
- Test: `tests/test_config.py`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `Target`, `TargetsConfig`, `AppConfig` dataclasses; `ConfigError`; `load_api_key() -> str`, `load_targets(path: str) -> TargetsConfig`, `load_app_config(path: str) -> AppConfig`. Consumed by `cli.py` (Task 10).

- [ ] **Step 1: Write the failing tests**

`tests/test_config.py`:

```python
import os

import pytest

from shadowline.config import (
    ConfigError,
    load_api_key,
    load_app_config,
    load_targets,
)


def test_load_api_key_reads_env_var(monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "test-key-123")
    assert load_api_key() == "test-key-123"


def test_load_api_key_missing_raises_clear_error(monkeypatch):
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    with pytest.raises(ConfigError, match="SHODAN_API_KEY"):
        load_api_key()


def test_load_targets_parses_full_file(tmp_path):
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text(
        """
targets:
  - type: domain
    value: example.com
  - type: ip
    value: 203.0.113.10
notify:
  webhook_url: "https://hooks.example.com/hook"
scan:
  protocols:
    - mqtt
    - modbus
"""
    )
    config = load_targets(str(targets_file))
    assert len(config.targets) == 2
    assert config.targets[0].type == "domain"
    assert config.targets[0].value == "example.com"
    assert config.webhook_url == "https://hooks.example.com/hook"
    assert config.protocols == ["mqtt", "modbus"]


def test_load_targets_missing_file_raises(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_targets(str(tmp_path / "missing.yaml"))


def test_load_targets_empty_targets_raises(tmp_path):
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text("targets: []\nscan:\n  protocols: [mqtt]\n")
    with pytest.raises(ConfigError, match="No targets"):
        load_targets(str(targets_file))


def test_load_targets_missing_protocols_raises(tmp_path):
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text("targets:\n  - type: ip\n    value: 1.2.3.4\n")
    with pytest.raises(ConfigError, match="scan.protocols"):
        load_targets(str(targets_file))


def test_load_app_config_defaults_when_file_missing(tmp_path):
    config = load_app_config(str(tmp_path / "missing_config.yaml"))
    assert config.db_path.endswith(".shadowline/baseline.db") or config.db_path.endswith(
        ".shadowline\\baseline.db"
    )
    assert config.webhook_timeout == 10


def test_load_app_config_reads_overrides(tmp_path):
    config_file = tmp_path / "config.yaml"
    config_file.write_text("db_path: \"/custom/path.db\"\nwebhook_timeout: 5\n")
    config = load_app_config(str(config_file))
    assert config.db_path == "/custom/path.db"
    assert config.webhook_timeout == 5
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_config.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'shadowline.config'`

- [ ] **Step 3: Implement `src/shadowline/config.py`**

```python
import os
from dataclasses import dataclass
from pathlib import Path

import yaml

DEFAULT_DB_PATH = str(Path.home() / ".shadowline" / "baseline.db")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Target:
    type: str
    value: str


@dataclass(frozen=True)
class TargetsConfig:
    targets: list[Target]
    webhook_url: str | None
    protocols: list[str]


@dataclass(frozen=True)
class AppConfig:
    db_path: str
    webhook_timeout: int = 10
    report_dir: str = "reports"


def load_api_key() -> str:
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        raise ConfigError(
            "SHODAN_API_KEY environment variable is not set. "
            "Get a key at https://account.shodan.io and export it before running shadowline."
        )
    return key


def load_targets(path: str) -> TargetsConfig:
    file_path = Path(path)
    if not file_path.exists():
        raise ConfigError(f"Targets file not found: {path}. Run 'shadowline init' first.")

    raw = yaml.safe_load(file_path.read_text()) or {}
    targets_raw = raw.get("targets") or []
    if not targets_raw:
        raise ConfigError(f"No targets defined in {path}")

    targets = [Target(type=t["type"], value=t["value"]) for t in targets_raw]
    webhook_url = (raw.get("notify") or {}).get("webhook_url")
    protocols = (raw.get("scan") or {}).get("protocols") or []
    if not protocols:
        raise ConfigError(f"No scan.protocols defined in {path}")

    return TargetsConfig(targets=targets, webhook_url=webhook_url, protocols=protocols)


def load_app_config(path: str) -> AppConfig:
    file_path = Path(path)
    if not file_path.exists():
        return AppConfig(db_path=DEFAULT_DB_PATH)

    raw = yaml.safe_load(file_path.read_text()) or {}
    return AppConfig(
        db_path=raw.get("db_path", DEFAULT_DB_PATH),
        webhook_timeout=raw.get("webhook_timeout", 10),
        report_dir=raw.get("report_dir", "reports"),
    )
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_config.py -v`
Expected: PASS (8 passed)

- [ ] **Step 5: Commit**

```bash
git add src/shadowline/config.py tests/test_config.py
git commit -m "feat: add targets.yaml and config.yaml loading"
```

---

### Task 8: Shodan client wrapper

**Files:**
- Create: `src/shadowline/scanner/shodan_client.py`
- Test: `tests/test_shodan_client.py`

**Interfaces:**
- Consumes: `protocol_for_port`, `ports_for_protocols`, `GENERIC_PROTOCOL` from `protocols.py` (Task 2).
- Produces: `ShodanClientError`, `ShodanClient` with `.resolve_target(target_type: str, value: str) -> list[str]` and `.query_host(ip: str, protocols: list[str]) -> list[dict]`. Consumed by `cli.py` (Task 10).

- [ ] **Step 1: Write the failing tests**

`tests/test_shodan_client.py`:

```python
import pytest
import shodan

from shadowline.scanner.shodan_client import ShodanClient, ShodanClientError


class FakeShodanApi:
    def __init__(self, dns_map=None, search_results=None, host_data=None, raise_on=None):
        self.dns_map = dns_map or {}
        self.search_results = search_results or []
        self.host_data = host_data or {}
        self.raise_on = raise_on or set()

        class _Dns:
            def __init__(self, outer):
                self._outer = outer

            def resolve(self, hostnames):
                if "dns" in self._outer.raise_on:
                    raise shodan.APIError("dns failure")
                return {h: self._outer.dns_map.get(h) for h in hostnames}

        self.dns = _Dns(self)

    def search_cursor(self, query):
        if "search" in self.raise_on:
            raise shodan.APIError("search failure")
        yield from self.search_results

    def host(self, ip):
        if "host" in self.raise_on:
            raise shodan.APIError("host failure")
        return self.host_data.get(ip, {"data": []})


def test_resolve_ip_target_returns_ip_directly():
    client = ShodanClient(client=FakeShodanApi())
    assert client.resolve_target("ip", "203.0.113.10") == ["203.0.113.10"]


def test_resolve_domain_target_uses_dns_resolve():
    fake = FakeShodanApi(dns_map={"example.com": "203.0.113.10"})
    client = ShodanClient(client=fake)
    assert client.resolve_target("domain", "example.com") == ["203.0.113.10"]


def test_resolve_domain_target_unresolved_returns_empty():
    fake = FakeShodanApi(dns_map={"example.com": None})
    client = ShodanClient(client=fake)
    assert client.resolve_target("domain", "example.com") == []


def test_resolve_domain_target_api_error_wrapped():
    fake = FakeShodanApi(raise_on={"dns"})
    client = ShodanClient(client=fake)
    with pytest.raises(ShodanClientError, match="DNS resolve failed"):
        client.resolve_target("domain", "example.com")


def test_resolve_cidr_target_uses_net_search():
    fake = FakeShodanApi(search_results=[{"ip_str": "203.0.113.10"}, {"ip_str": "203.0.113.11"}])
    client = ShodanClient(client=fake)
    assert client.resolve_target("cidr", "203.0.113.0/24") == [
        "203.0.113.10",
        "203.0.113.11",
    ]


def test_resolve_cidr_target_api_error_wrapped():
    fake = FakeShodanApi(raise_on={"search"})
    client = ShodanClient(client=fake)
    with pytest.raises(ShodanClientError, match="CIDR search failed"):
        client.resolve_target("cidr", "203.0.113.0/24")


def test_resolve_unknown_target_type_raises_value_error():
    client = ShodanClient(client=FakeShodanApi())
    with pytest.raises(ValueError, match="Unknown target type"):
        client.resolve_target("carrier-pigeon", "x")


def test_query_host_filters_by_configured_protocols():
    fake = FakeShodanApi(
        host_data={
            "203.0.113.10": {
                "data": [
                    {"port": 1883, "data": "mqtt banner"},
                    {"port": 502, "data": "modbus banner"},
                    {"port": 9999, "data": "unlisted"},
                ]
            }
        }
    )
    client = ShodanClient(client=fake)
    results = client.query_host("203.0.113.10", protocols=["mqtt"])
    assert results == [
        {"ip": "203.0.113.10", "port": 1883, "protocol": "mqtt", "banner": "mqtt banner"}
    ]


def test_query_host_includes_generic_when_selected():
    fake = FakeShodanApi(
        host_data={
            "203.0.113.10": {"data": [{"port": 9999, "data": "mystery service"}]}
        }
    )
    client = ShodanClient(client=fake)
    results = client.query_host("203.0.113.10", protocols=["mqtt", "generic_new_service"])
    assert results == [
        {
            "ip": "203.0.113.10",
            "port": 9999,
            "protocol": "generic_new_service",
            "banner": "mystery service",
        }
    ]


def test_query_host_excludes_generic_when_not_selected():
    fake = FakeShodanApi(
        host_data={"203.0.113.10": {"data": [{"port": 9999, "data": "mystery"}]}}
    )
    client = ShodanClient(client=fake)
    results = client.query_host("203.0.113.10", protocols=["mqtt"])
    assert results == []


def test_query_host_api_error_wrapped():
    fake = FakeShodanApi(raise_on={"host"})
    client = ShodanClient(client=fake)
    with pytest.raises(ShodanClientError, match="Host lookup failed"):
        client.query_host("203.0.113.10", protocols=["mqtt"])
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_shodan_client.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'shadowline.scanner.shodan_client'`

- [ ] **Step 3: Implement `src/shadowline/scanner/shodan_client.py`**

```python
import shodan

from shadowline.scanner.protocols import GENERIC_PROTOCOL, ports_for_protocols, protocol_for_port


class ShodanClientError(Exception):
    pass


class ShodanClient:
    def __init__(self, api_key: str | None = None, client=None):
        self._api = client if client is not None else shodan.Shodan(api_key)

    def resolve_target(self, target_type: str, value: str) -> list[str]:
        if target_type == "ip":
            return [value]

        if target_type == "domain":
            try:
                resolved = self._api.dns.resolve([value])
            except shodan.APIError as exc:
                raise ShodanClientError(f"DNS resolve failed for {value}: {exc}") from exc
            ip = resolved.get(value)
            return [ip] if ip else []

        if target_type == "cidr":
            try:
                return [result["ip_str"] for result in self._api.search_cursor(f"net:{value}")]
            except shodan.APIError as exc:
                raise ShodanClientError(f"CIDR search failed for {value}: {exc}") from exc

        raise ValueError(f"Unknown target type: {target_type}")

    def query_host(self, ip: str, protocols: list[str]) -> list[dict]:
        try:
            host = self._api.host(ip)
        except shodan.APIError as exc:
            raise ShodanClientError(f"Host lookup failed for {ip}: {exc}") from exc

        allowed_ports = ports_for_protocols(protocols)
        include_generic = GENERIC_PROTOCOL in protocols

        results = []
        for item in host.get("data", []):
            port = item.get("port")
            if port is None:
                continue
            protocol = protocol_for_port(port)
            if protocol == GENERIC_PROTOCOL:
                if not include_generic:
                    continue
            elif port not in allowed_ports:
                continue
            results.append(
                {
                    "ip": ip,
                    "port": port,
                    "protocol": protocol,
                    "banner": item.get("data", "") or "",
                }
            )
        return results
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_shodan_client.py -v`
Expected: PASS (11 passed)

- [ ] **Step 5: Commit**

```bash
git add src/shadowline/scanner/shodan_client.py tests/test_shodan_client.py
git commit -m "feat: add Shodan client wrapper for ip/domain/cidr targets"
```

---

### Task 9: HTML/JSON report generator

**Files:**
- Create: `src/shadowline/report/generator.py`
- Create: `src/shadowline/report/templates/report.html.j2`
- Test: `tests/test_report_generator.py`

**Interfaces:**
- Consumes: nothing structurally new — takes plain dicts/lists so it has no dependency on `db.py` row types.
- Produces: `render_report(scan_id, started_at, findings, active_hosts) -> str`, `write_report(output_dir, scan_id, started_at, findings, active_hosts) -> tuple[str, str]`. Consumed by `cli.py` (Tasks 10-11).

- [ ] **Step 1: Write the failing tests**

`tests/test_report_generator.py`:

```python
import json

from shadowline.report.generator import render_report, write_report

SAMPLE_FINDINGS = [
    {"finding_type": "new_host", "ip": "1.1.1.1", "port": 1883, "protocol": "mqtt", "detail": "mqtt"},
    {"finding_type": "reappeared", "ip": "2.2.2.2", "port": 502, "protocol": "modbus", "detail": "modbus"},
]
SAMPLE_ACTIVE_HOSTS = [
    {"ip": "1.1.1.1", "port": 1883, "protocol": "mqtt", "last_seen": "2026-08-09T00:00:00"},
]


def test_render_report_includes_findings_and_hosts():
    html = render_report(1, "2026-08-09T00:00:00", SAMPLE_FINDINGS, SAMPLE_ACTIVE_HOSTS)
    assert "1.1.1.1" in html
    assert "new_host" in html
    assert "reappeared" in html
    assert "<script" not in html
    assert "cdn." not in html


def test_write_report_creates_html_and_json(tmp_path):
    html_path, json_path = write_report(
        str(tmp_path), 1, "2026-08-09T00:00:00", SAMPLE_FINDINGS, SAMPLE_ACTIVE_HOSTS
    )
    assert html_path.endswith(".html")
    assert json_path.endswith("scan_1.json")

    html_content = open(html_path, encoding="utf-8").read()
    assert "1.1.1.1" in html_content

    json_content = json.loads(open(json_path, encoding="utf-8").read())
    assert json_content["scan_id"] == 1
    assert len(json_content["findings"]) == 2
    assert len(json_content["active_hosts"]) == 1
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_report_generator.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'shadowline.report.generator'`

- [ ] **Step 3: Create `src/shadowline/report/templates/report.html.j2`** (delete the `.gitkeep` from Task 1 in this same step)

```jinja2
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>shadowline report — scan #{{ scan_id }}</title>
<style>
  body { font-family: -apple-system, Segoe UI, Arial, sans-serif; margin: 2rem; background: #0f1115; color: #e6e6e6; }
  h1 { font-size: 1.4rem; }
  table { border-collapse: collapse; width: 100%; margin-bottom: 2rem; }
  th, td { text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid #2a2d34; }
  th { color: #9aa0aa; font-weight: 600; }
  .finding-new_host, .finding-new_port, .finding-new_protocol { color: #e0a800; }
  .finding-disappeared { color: #888; }
  .finding-reappeared { color: #e05252; font-weight: 700; }
  .meta { color: #9aa0aa; margin-bottom: 1.5rem; }
</style>
</head>
<body>
<h1>shadowline — scan #{{ scan_id }}</h1>
<p class="meta">Started: {{ started_at }} &middot; Generated: {{ generated_at }}</p>

<h2>Findings ({{ findings | length }})</h2>
<table>
  <thead>
    <tr><th>Type</th><th>IP</th><th>Port</th><th>Protocol</th></tr>
  </thead>
  <tbody>
    {% for finding in findings %}
    <tr class="finding-{{ finding.finding_type }}">
      <td>{{ finding.finding_type }}</td>
      <td>{{ finding.ip }}</td>
      <td>{{ finding.port }}</td>
      <td>{{ finding.protocol }}</td>
    </tr>
    {% else %}
    <tr><td colspan="4">No findings in this scan.</td></tr>
    {% endfor %}
  </tbody>
</table>

<h2>Currently active hosts ({{ active_hosts | length }})</h2>
<table>
  <thead>
    <tr><th>IP</th><th>Port</th><th>Protocol</th><th>Last seen</th></tr>
  </thead>
  <tbody>
    {% for host in active_hosts %}
    <tr>
      <td>{{ host.ip }}</td>
      <td>{{ host.port }}</td>
      <td>{{ host.protocol }}</td>
      <td>{{ host.last_seen }}</td>
    </tr>
    {% else %}
    <tr><td colspan="4">No active hosts.</td></tr>
    {% endfor %}
  </tbody>
</table>
</body>
</html>
```

- [ ] **Step 4: Implement `src/shadowline/report/generator.py`**

```python
import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

TEMPLATE_DIR = Path(__file__).parent / "templates"


def render_report(
    scan_id: int, started_at: str, findings: list[dict], active_hosts: list[dict]
) -> str:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html"]),
    )
    template = env.get_template("report.html.j2")
    return template.render(
        scan_id=scan_id,
        started_at=started_at,
        findings=findings,
        active_hosts=active_hosts,
        generated_at=datetime.now(timezone.utc).isoformat(),
    )


def write_report(
    output_dir: str,
    scan_id: int,
    started_at: str,
    findings: list[dict],
    active_hosts: list[dict],
) -> tuple[str, str]:
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    safe_timestamp = started_at.replace(":", "").replace("-", "")
    html_path = out_dir / f"scan_{scan_id}_{safe_timestamp}.html"
    json_path = out_dir / f"scan_{scan_id}.json"

    html_path.write_text(
        render_report(scan_id, started_at, findings, active_hosts), encoding="utf-8"
    )
    json_path.write_text(
        json.dumps(
            {
                "scan_id": scan_id,
                "started_at": started_at,
                "findings": findings,
                "active_hosts": active_hosts,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return str(html_path), str(json_path)
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `pytest tests/test_report_generator.py -v`
Expected: PASS (2 passed)

- [ ] **Step 6: Commit**

```bash
git rm src/shadowline/report/templates/.gitkeep
git add src/shadowline/report/generator.py src/shadowline/report/templates/report.html.j2 tests/test_report_generator.py
git commit -m "feat: add standalone HTML/JSON report generator"
```

---

### Task 10: Webhook notifier

**Files:**
- Create: `src/shadowline/notify/webhook.py`
- Test: `tests/test_webhook.py`

**Interfaces:**
- Consumes: nothing from earlier tasks (plain dicts in, bool out).
- Produces: `send_webhook(url: str | None, scan_id: int, started_at: str, findings: list[dict], timeout: int = 10) -> bool`. Consumed by `cli.py` (Task 11).

- [ ] **Step 1: Write the failing tests**

`tests/test_webhook.py`:

```python
import requests

from shadowline.notify.webhook import send_webhook


class FakeResponse:
    def raise_for_status(self):
        pass


def test_send_webhook_returns_false_when_url_is_none():
    assert send_webhook(None, 1, "t", []) is False


def test_send_webhook_posts_expected_payload(monkeypatch):
    captured = {}

    def fake_post(url, json, timeout):
        captured["url"] = url
        captured["json"] = json
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr(requests, "post", fake_post)

    result = send_webhook(
        "https://hooks.example.com/hook",
        scan_id=42,
        started_at="2026-08-09T00:00:00",
        findings=[{"finding_type": "new_host"}],
        timeout=5,
    )

    assert result is True
    assert captured["url"] == "https://hooks.example.com/hook"
    assert captured["json"]["scan_id"] == 42
    assert captured["json"]["report_url"] is None
    assert captured["timeout"] == 5


def test_send_webhook_returns_false_on_request_exception(monkeypatch):
    def fake_post(url, json, timeout):
        raise requests.ConnectionError("boom")

    monkeypatch.setattr(requests, "post", fake_post)

    result = send_webhook("https://hooks.example.com/hook", 1, "t", [])
    assert result is False


def test_send_webhook_returns_false_on_http_error(monkeypatch):
    class FailingResponse:
        def raise_for_status(self):
            raise requests.HTTPError("500 error")

    monkeypatch.setattr(requests, "post", lambda url, json, timeout: FailingResponse())

    result = send_webhook("https://hooks.example.com/hook", 1, "t", [])
    assert result is False
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_webhook.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'shadowline.notify.webhook'`

- [ ] **Step 3: Implement `src/shadowline/notify/webhook.py`**

```python
import logging

import requests

logger = logging.getLogger("shadowline.notify")


def send_webhook(
    url: str | None,
    scan_id: int,
    started_at: str,
    findings: list[dict],
    timeout: int = 10,
) -> bool:
    if not url:
        return False

    payload = {
        "scan_id": scan_id,
        "started_at": started_at,
        "findings": findings,
        "report_url": None,
    }
    try:
        response = requests.post(url, json=payload, timeout=timeout)
        response.raise_for_status()
        return True
    except requests.RequestException as exc:
        logger.warning("Webhook delivery failed: %s", exc)
        return False
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_webhook.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Commit**

```bash
git add src/shadowline/notify/webhook.py tests/test_webhook.py
git commit -m "feat: add best-effort webhook notifier"
```

---

### Task 11: CLI — `init` and `scan` commands

**Files:**
- Create: `src/shadowline/cli.py`
- Test: `tests/test_cli_scan.py`

**Interfaces:**
- Consumes: `load_api_key`, `load_targets`, `load_app_config` (Task 7); `ShodanClient`, `ShodanClientError` (Task 8); `get_connection`, `init_schema`, `start_scan`, `finish_scan`, `get_all_hosts`, `get_active_hosts`, `persist_scan`, `get_findings_for_scan` (Tasks 3-4-6); `ScanResult`, `ExistingHost`, `compute_diff` (Task 5); `write_report` (Task 9); `send_webhook` (Task 10).
- Produces: Typer `app` object with `init` and `scan` commands. `report` and `history` commands are added in Task 12 on the same `app`.

- [ ] **Step 1: Write the failing integration test**

`tests/test_cli_scan.py`:

```python
from datetime import datetime, timezone

from typer.testing import CliRunner

from shadowline.baseline.db import get_connection, get_findings_for_scan, get_latest_scan_id, init_schema
from shadowline.cli import app
from shadowline.scanner.shodan_client import ShodanClient

runner = CliRunner()


class FakeShodanApi:
    def __init__(self, host_data):
        self.host_data = host_data

    def host(self, ip):
        return self.host_data.get(ip, {"data": []})


def test_init_creates_config_files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["init"])
    assert result.exit_code == 0
    assert (tmp_path / "targets.yaml").exists()
    assert (tmp_path / "config.yaml").exists()


def test_init_does_not_overwrite_existing_files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "targets.yaml").write_text("custom content")
    result = runner.invoke(app, ["init"])
    assert result.exit_code == 0
    assert (tmp_path / "targets.yaml").read_text() == "custom content"


def test_scan_dry_run_does_not_persist(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SHODAN_API_KEY", "fake-key")

    (tmp_path / "targets.yaml").write_text(
        "targets:\n  - type: ip\n    value: 203.0.113.10\n"
        "scan:\n  protocols: [mqtt]\n"
    )
    (tmp_path / "config.yaml").write_text(f"db_path: \"{tmp_path / 'baseline.db'}\"\n")

    fake_api = FakeShodanApi({"203.0.113.10": {"data": [{"port": 1883, "data": "mqtt banner"}]}})
    monkeypatch.setattr(
        "shadowline.cli.ShodanClient",
        lambda api_key: ShodanClient(client=fake_api),
    )

    result = runner.invoke(app, ["scan", "--dry-run"])
    assert result.exit_code == 0
    assert not (tmp_path / "baseline.db").exists()


def test_scan_persists_findings_and_writes_report(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SHODAN_API_KEY", "fake-key")

    db_path = tmp_path / "baseline.db"
    (tmp_path / "targets.yaml").write_text(
        "targets:\n  - type: ip\n    value: 203.0.113.10\n"
        "scan:\n  protocols: [mqtt]\n"
    )
    (tmp_path / "config.yaml").write_text(
        f"db_path: \"{db_path}\"\nreport_dir: \"{tmp_path / 'reports'}\"\n"
    )

    fake_api = FakeShodanApi({"203.0.113.10": {"data": [{"port": 1883, "data": "mqtt banner"}]}})
    monkeypatch.setattr(
        "shadowline.cli.ShodanClient",
        lambda api_key: ShodanClient(client=fake_api),
    )

    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 0
    assert db_path.exists()

    conn = get_connection(str(db_path))
    init_schema(conn)
    scan_id = get_latest_scan_id(conn)
    findings = get_findings_for_scan(conn, scan_id)
    assert len(findings) == 1
    assert findings[0]["finding_type"] == "new_host"
    conn.close()

    assert list((tmp_path / "reports").glob("scan_*.json"))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_cli_scan.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'shadowline.cli'`

- [ ] **Step 3: Implement `src/shadowline/cli.py` (init + scan only — report/history added in Task 12)**

```python
import importlib.resources
import logging
from datetime import datetime, timezone
from pathlib import Path

import typer

from shadowline.baseline.db import (
    finish_scan,
    get_active_hosts,
    get_all_hosts,
    get_connection,
    get_findings_for_scan,
    init_schema,
    persist_scan,
    start_scan,
)
from shadowline.baseline.diff import ExistingHost, ScanResult, compute_diff
from shadowline.config import ConfigError, load_api_key, load_app_config, load_targets
from shadowline.notify.webhook import send_webhook
from shadowline.report.generator import write_report
from shadowline.scanner.shodan_client import ShodanClient, ShodanClientError

app = typer.Typer(help="Continuous public-exposure monitoring for industrial protocols via Shodan.")
logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("shadowline.cli")


@app.command()
def init():
    """Create targets.yaml and config.yaml in the current directory, if not already present."""
    data_dir = importlib.resources.files("shadowline.data")
    for source_name, dest_name in [
        ("targets.example.yaml", "targets.yaml"),
        ("config.example.yaml", "config.yaml"),
    ]:
        dest = Path.cwd() / dest_name
        if dest.exists():
            typer.echo(f"{dest_name} already exists, skipping.")
            continue
        dest.write_text(data_dir.joinpath(source_name).read_text(encoding="utf-8"), encoding="utf-8")
        typer.echo(f"Created {dest_name}")


def _row_to_existing_host(row) -> ExistingHost:
    return ExistingHost(id=row["id"], ip=row["ip"], port=row["port"], protocol=row["protocol"], status=row["status"])


def _row_to_dict(row) -> dict:
    return dict(row)


@app.command()
def scan(dry_run: bool = typer.Option(False, "--dry-run", help="Scan without saving to baseline or notifying.")):
    """Run a full scan against targets.yaml."""
    try:
        api_key = load_api_key()
        targets_config = load_targets("targets.yaml")
        app_config = load_app_config("config.yaml")
    except ConfigError as exc:
        typer.echo(f"Configuration error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    client = ShodanClient(api_key=api_key)

    scan_results: list[ScanResult] = []
    for target in targets_config.targets:
        try:
            ips = client.resolve_target(target.type, target.value)
        except ShodanClientError as exc:
            logger.warning("Skipping target %s (%s): %s", target.value, target.type, exc)
            continue
        for ip in ips:
            try:
                host_results = client.query_host(ip, targets_config.protocols)
            except ShodanClientError as exc:
                logger.warning("Skipping host %s: %s", ip, exc)
                continue
            for result in host_results:
                scan_results.append(
                    ScanResult(
                        ip=result["ip"],
                        port=result["port"],
                        protocol=result["protocol"],
                        banner=result["banner"],
                    )
                )

    if dry_run:
        typer.echo(f"Dry run: {len(scan_results)} service(s) found across {len(targets_config.targets)} target(s).")
        for result in scan_results:
            typer.echo(f"  {result.ip}:{result.port} ({result.protocol})")
        return

    conn = get_connection(app_config.db_path)
    init_schema(conn)

    scan_id = start_scan(conn, targets_count=len(targets_config.targets))
    now = datetime.now(timezone.utc).isoformat()

    existing_hosts = [_row_to_existing_host(row) for row in get_all_hosts(conn)]
    findings = compute_diff(scan_results, existing_hosts)
    persist_scan(conn, scan_id, scan_results, findings, now)
    finish_scan(conn, scan_id)

    findings_rows = [_row_to_dict(row) for row in get_findings_for_scan(conn, scan_id)]
    active_hosts_rows = [_row_to_dict(row) for row in get_active_hosts(conn)]

    if findings_rows:
        html_path, json_path = write_report(
            app_config.report_dir, scan_id, now, findings_rows, active_hosts_rows
        )
        typer.echo(f"Report written: {html_path}")
        send_webhook(targets_config.webhook_url, scan_id, now, findings_rows, app_config.webhook_timeout)
    else:
        typer.echo("No drift detected. No report generated.")

    conn.close()
    typer.echo(f"Scan #{scan_id} complete: {len(findings_rows)} finding(s).")
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_cli_scan.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Run the full test suite**

Run: `pytest tests/ -v`
Expected: All tests across every module pass.

- [ ] **Step 6: Commit**

```bash
git add src/shadowline/cli.py tests/test_cli_scan.py
git commit -m "feat: add CLI init and scan commands"
```

---

### Task 12: CLI — `report` and `history` commands

**Files:**
- Modify: `src/shadowline/cli.py` (append two commands)
- Test: `tests/test_cli_report_history.py`

**Interfaces:**
- Consumes: `get_latest_scan_id`, `get_findings_for_scan`, `get_active_hosts`, `get_host_history` from `db.py` (Task 4); `write_report` from `report/generator.py` (Task 9). All already imported in `cli.py` from Task 11 except `get_latest_scan_id` and `get_host_history`, which must be added to the import block.
- Produces: `report` and `history` Typer commands on the same `app` object.

- [ ] **Step 1: Write the failing tests**

`tests/test_cli_report_history.py`:

```python
from datetime import datetime, timezone

from typer.testing import CliRunner

from shadowline.baseline.db import (
    create_host,
    get_connection,
    init_schema,
    insert_finding,
    start_scan,
)
from shadowline.cli import app

runner = CliRunner()


def test_report_with_no_prior_scan_reports_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text(f"db_path: \"{tmp_path / 'baseline.db'}\"\n")
    result = runner.invoke(app, ["report"])
    assert result.exit_code == 1
    assert "No scans" in result.output


def test_report_regenerates_latest_scan(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "baseline.db"
    (tmp_path / "config.yaml").write_text(
        f"db_path: \"{db_path}\"\nreport_dir: \"{tmp_path / 'reports'}\"\n"
    )

    conn = get_connection(str(db_path))
    init_schema(conn)
    scan_id = start_scan(conn, targets_count=1)
    host_id = create_host(conn, "1.1.1.1", 1883, "mqtt", "b", "2026-08-09T00:00:00")
    insert_finding(conn, scan_id, host_id, "new_host", "mqtt", "2026-08-09T00:00:00")
    conn.close()

    result = runner.invoke(app, ["report"])
    assert result.exit_code == 0
    assert list((tmp_path / "reports").glob("scan_*.json"))


def test_history_shows_findings_for_host(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "baseline.db"
    (tmp_path / "config.yaml").write_text(f"db_path: \"{db_path}\"\n")

    conn = get_connection(str(db_path))
    init_schema(conn)
    scan_id = start_scan(conn, targets_count=1)
    host_id = create_host(conn, "5.5.5.5", 502, "modbus", "b", "2026-08-09T00:00:00")
    insert_finding(conn, scan_id, host_id, "new_host", "modbus", "2026-08-09T00:00:00")
    conn.close()

    result = runner.invoke(app, ["history", "--host", "5.5.5.5"])
    assert result.exit_code == 0
    assert "new_host" in result.output
    assert "5.5.5.5" in result.output


def test_history_no_findings_for_host_says_so(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "baseline.db"
    (tmp_path / "config.yaml").write_text(f"db_path: \"{db_path}\"\n")
    conn = get_connection(str(db_path))
    init_schema(conn)
    conn.close()

    result = runner.invoke(app, ["history", "--host", "9.9.9.9"])
    assert result.exit_code == 0
    assert "No history" in result.output
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_cli_report_history.py -v`
Expected: FAIL with `Missing command "report"` / `Missing command "history"` (Typer's "No such command" errors).

- [ ] **Step 3: Update the `db` import block at the top of `src/shadowline/cli.py`** to add the two new functions:

```python
from shadowline.baseline.db import (
    finish_scan,
    get_active_hosts,
    get_all_hosts,
    get_connection,
    get_findings_for_scan,
    get_host_history,
    get_latest_scan_id,
    init_schema,
    persist_scan,
    start_scan,
)
```

- [ ] **Step 4: Append the `report` and `history` commands to `src/shadowline/cli.py`**

```python
@app.command()
def report():
    """Regenerate the HTML/JSON report for the most recent scan, without calling Shodan."""
    app_config = load_app_config("config.yaml")
    conn = get_connection(app_config.db_path)
    init_schema(conn)

    scan_id = get_latest_scan_id(conn)
    if scan_id is None:
        typer.echo("No scans found. Run 'shadowline scan' first.", err=True)
        conn.close()
        raise typer.Exit(code=1)

    findings_rows = [_row_to_dict(row) for row in get_findings_for_scan(conn, scan_id)]
    active_hosts_rows = [_row_to_dict(row) for row in get_active_hosts(conn)]
    now = datetime.now(timezone.utc).isoformat()

    html_path, json_path = write_report(
        app_config.report_dir, scan_id, now, findings_rows, active_hosts_rows
    )
    conn.close()
    typer.echo(f"Report regenerated: {html_path}")


@app.command()
def history(host: str = typer.Option(..., "--host", help="IP address to show history for.")):
    """Show the finding history for a specific host."""
    app_config = load_app_config("config.yaml")
    conn = get_connection(app_config.db_path)
    init_schema(conn)

    rows = get_host_history(conn, host)
    conn.close()

    if not rows:
        typer.echo(f"No history for {host}.")
        return

    for row in rows:
        typer.echo(f"{row['created_at']}  {row['finding_type']:<12}  {row['ip']}:{row['port']} ({row['protocol']})")
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `pytest tests/test_cli_report_history.py -v`
Expected: PASS (4 passed)

- [ ] **Step 6: Run the complete test suite**

Run: `pytest tests/ -v`
Expected: All tests pass across every module (protocols, db schema/crud/persist, diff, config, shodan_client, report generator, webhook, cli).

- [ ] **Step 7: Commit**

```bash
git add src/shadowline/cli.py tests/test_cli_report_history.py
git commit -m "feat: add CLI report and history commands"
```

---

### Task 13: README, CONTRIBUTING, and protocol-extension doc

**Files:**
- Modify: `README.md` (replace placeholder from Task 1 with full content)
- Create: `CONTRIBUTING.md`
- Create: `CHANGELOG.md`
- Create: `docs/adding-a-protocol.md`
- Create: `docs/architecture.md`

**Interfaces:**
- Produces: no code interfaces — documentation only, required by the original spec sections 9 and its point 8 (CONTRIBUTING.md).

- [ ] **Step 1: Write `README.md`**

```markdown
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
```

- [ ] **Step 2: Write `CONTRIBUTING.md`**

```markdown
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
```

- [ ] **Step 3: Write `CHANGELOG.md`**

```markdown
# Changelog

## [Unreleased]

### Added
- Initial v1: Shodan-backed scanning for MQTT, Modbus-TCP, BACnet, and generic services
- SQLite baseline with drift detection (new_host, new_port, new_protocol, disappeared, reappeared)
- Standalone HTML + JSON report generation
- Generic webhook notification
- CLI: `init`, `scan` (with `--dry-run`), `report`, `history`
```

- [ ] **Step 4: Write `docs/adding-a-protocol.md`**

```markdown
# Adding a new protocol to shadowline

shadowline's protocol support is defined in one place:
`src/shadowline/scanner/protocols.py`.

## Steps

1. Open `src/shadowline/scanner/protocols.py` and add an entry to `PROTOCOL_PORTS`:

   ```python
   PROTOCOL_PORTS: dict[str, list[int]] = {
       "mqtt": [1883, 8883],
       "modbus": [502],
       "bacnet": [47808],
       "dnp3": [20000],  # your new protocol
   }
   ```

2. Add a test in `tests/test_protocols.py`:

   ```python
   def test_protocol_for_dnp3_port():
       assert protocol_for_port(20000) == "dnp3"
   ```

3. Run `pytest tests/test_protocols.py -v` and confirm it passes.

4. That's it. The new protocol is now:
   - usable in `targets.yaml` under `scan.protocols: [dnp3]`
   - picked up by `ShodanClient.query_host()` when it appears in a Shodan response
   - eligible for `new_protocol` drift detection in `baseline/diff.py` with no further
     changes, since the diff engine reasons about protocol names generically rather than
     hardcoding the three built-in protocols

## Notes on port ambiguity

If a protocol commonly shares a port with another service (uncommon for the industrial
protocols shadowline targets, but possible), prefer being conservative — only add ports
that are a strong signal for that specific protocol, since a false `new_protocol` finding
is noisy for anyone relying on shadowline's alerts.
```

- [ ] **Step 5: Write `docs/architecture.md`**

```markdown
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
```

- [ ] **Step 6: Commit**

```bash
git add README.md CONTRIBUTING.md CHANGELOG.md docs/adding-a-protocol.md docs/architecture.md
git commit -m "docs: write README, CONTRIBUTING, and architecture docs"
```

---

### Task 14: GitHub Actions CI

**Files:**
- Create: `.github/workflows/ci.yml`

**Interfaces:**
- Produces: a CI workflow that runs on every push and pull request, gating on `pytest` and `ruff check .`.

- [ ] **Step 1: Write `.github/workflows/ci.yml`**

```yaml
name: CI

on:
  push:
  pull_request:

jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        python-version: ["3.11", "3.12"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
      - name: Install dependencies
        run: pip install -e ".[dev]"
      - name: Run tests
        run: pytest
      - name: Lint
        run: ruff check .
```

- [ ] **Step 2: Verify the workflow file is valid YAML**

Run: `python -c "import yaml; yaml.safe_load(open('.github/workflows/ci.yml'))"`
Expected: No output (no exception raised means valid YAML).

- [ ] **Step 3: Run the full local test suite and linter one final time**

Run: `pytest tests/ -v && ruff check .`
Expected: All tests pass, `ruff check .` reports no issues (fix any it finds before committing).

- [ ] **Step 4: Commit**

```bash
git add .github/workflows/ci.yml
git commit -m "ci: add GitHub Actions workflow for pytest and ruff"
```

---

## Post-implementation checklist (manual, not automated)

These come from the original spec's section 13 and are **not** implementation tasks —
do them after all 14 tasks above are complete, before making the repo public:

- [ ] Run `shadowline scan` against a real target you own/control, confirm the full
  flow works end-to-end (not just tests with fakes).
- [ ] Confirm no real API key, IP, or credential ever entered git history
  (`git log -p -- targets.yaml config.yaml` should show nothing beyond the tracked
  `.example.yaml` files).
- [ ] Generate a real screenshot/GIF of the HTML report using example data for the
  README (replace the current text-only Quickstart section with a visual).
- [ ] Create the GitHub repo, add topics: `osint`, `iot-security`,
  `attack-surface-monitoring`, `shodan`, `ot-security`.
- [ ] Tag first release `v0.1.0` with release notes covering what's in v1 and what's
  roadmap (Censys, more protocols, native Slack/Discord).
