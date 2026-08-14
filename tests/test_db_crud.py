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
    get_scan,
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


def test_get_scan_returns_matching_row(conn):
    scan_id = start_scan(conn, targets_count=2)
    row = get_scan(conn, scan_id)
    assert row is not None
    assert row["id"] == scan_id
    assert row["targets_count"] == 2
    assert row["started_at"] is not None


def test_get_scan_missing_returns_none(conn):
    assert get_scan(conn, 999) is None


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
