from __future__ import annotations

import sqlite3
from pathlib import Path

from shadowline.baseline.diff import Finding, ScanResult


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


def get_scan(conn: sqlite3.Connection, scan_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()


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
    deduped_results = list({(r.ip, r.port): r for r in scan_results}.values())

    for result in deduped_results:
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
            msg = f"expected existing host row for ({result.ip}, {result.port})"
            assert existing is not None, msg
            host_id = existing["id"]
            reactivate_host(conn, host_id, result.banner, now)
        else:
            msg = f"expected existing host row for ({result.ip}, {result.port})"
            assert existing is not None, msg
            host_id = existing["id"]
            touch_host(conn, host_id, result.banner, now)

        if finding is not None:
            insert_finding(conn, scan_id, host_id, finding.finding_type, finding.detail, now)

    for finding in findings:
        if finding.finding_type != "disappeared":
            continue
        existing = get_host(conn, finding.ip, finding.port)
        msg = f"expected existing host row for ({finding.ip}, {finding.port})"
        assert existing is not None, msg
        mark_disappeared(conn, existing["id"], now)
        insert_finding(conn, scan_id, existing["id"], finding.finding_type, finding.detail, now)
