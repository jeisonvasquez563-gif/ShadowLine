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
from shadowline.baseline.diff import ExistingHost, ScanResult, compute_diff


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
        ExistingHost(
            id=row["id"],
            ip=row["ip"],
            port=row["port"],
            protocol=row["protocol"],
            status=row["status"],
        )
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
    existing = [
        ExistingHost(
            id=row["id"],
            ip=row["ip"],
            port=row["port"],
            protocol=row["protocol"],
            status=row["status"],
        )
    ]
    scan_id_2 = start_scan(conn, targets_count=1)
    persist_scan(conn, scan_id_2, [], compute_diff([], existing), now="t2")
    assert get_host(conn, "1.1.1.1", 502)["status"] == "disappeared"

    row = get_host(conn, "1.1.1.1", 502)
    existing = [
        ExistingHost(
            id=row["id"],
            ip=row["ip"],
            port=row["port"],
            protocol=row["protocol"],
            status=row["status"],
        )
    ]
    scan_id_3 = start_scan(conn, targets_count=1)
    third_results = [ScanResult(ip="1.1.1.1", port=502, protocol="modbus")]
    persist_scan(conn, scan_id_3, third_results, compute_diff(third_results, existing), now="t3")

    assert get_host(conn, "1.1.1.1", 502)["status"] == "active"
    findings = get_findings_for_scan(conn, scan_id_3)
    assert findings[0]["finding_type"] == "reappeared"


def test_persist_scan_with_duplicate_ip_port_does_not_raise_integrity_error(conn):
    scan_id = start_scan(conn, targets_count=1)
    scan_results = [
        ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt", banner="b1"),
        ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt", banner="b2"),
    ]
    findings = compute_diff(scan_results, existing_hosts=[])

    persist_scan(conn, scan_id, scan_results, findings, now="2026-08-09T00:00:00")

    host = get_host(conn, "1.1.1.1", 1883)
    assert host is not None
    assert host["status"] == "active"
    stored_findings = get_findings_for_scan(conn, scan_id)
    assert len(stored_findings) == 1


def test_persist_scan_touches_unchanged_active_host_without_finding(conn):
    scan_id_1 = start_scan(conn, targets_count=1)
    results = [ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt", banner="v1")]
    persist_scan(conn, scan_id_1, results, compute_diff(results, []), now="t1")

    row = get_host(conn, "1.1.1.1", 1883)
    existing = [
        ExistingHost(
            id=row["id"],
            ip=row["ip"],
            port=row["port"],
            protocol=row["protocol"],
            status=row["status"],
        )
    ]
    scan_id_2 = start_scan(conn, targets_count=1)
    results_2 = [ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt", banner="v2")]
    findings_2 = compute_diff(results_2, existing)
    persist_scan(conn, scan_id_2, results_2, findings_2, now="t2")

    assert findings_2 == []
    assert get_findings_for_scan(conn, scan_id_2) == []
    assert get_host(conn, "1.1.1.1", 1883)["banner"] == "v2"
    assert get_host(conn, "1.1.1.1", 1883)["last_seen"] == "t2"
