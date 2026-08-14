import json

from typer.testing import CliRunner

from shadowline.baseline.db import (
    create_host,
    get_connection,
    get_scan,
    init_schema,
    insert_finding,
    start_scan,
)
from shadowline.cli import app

runner = CliRunner()


def test_report_with_no_prior_scan_reports_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text(f"db_path: \"{tmp_path.as_posix()}/baseline.db\"\n")
    result = runner.invoke(app, ["report"])
    assert result.exit_code == 1
    assert "No scans" in result.output


def test_report_regenerates_latest_scan(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "baseline.db"
    (tmp_path / "config.yaml").write_text(
        f"db_path: \"{db_path.as_posix()}\"\nreport_dir: \"{(tmp_path / 'reports').as_posix()}\"\n"
    )

    conn = get_connection(str(db_path))
    init_schema(conn)
    scan_id = start_scan(conn, targets_count=1)
    persisted_started_at = get_scan(conn, scan_id)["started_at"]
    host_id = create_host(conn, "1.1.1.1", 1883, "mqtt", "b", "2026-08-09T00:00:00")
    insert_finding(conn, scan_id, host_id, "new_host", "mqtt", "2026-08-09T00:00:00")
    conn.close()

    result = runner.invoke(app, ["report"])
    assert result.exit_code == 0
    json_files = list((tmp_path / "reports").glob("scan_*.json"))
    assert json_files

    report_data = json.loads(json_files[0].read_text())
    assert report_data["started_at"] == persisted_started_at


def test_history_shows_findings_for_host(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    db_path = tmp_path / "baseline.db"
    (tmp_path / "config.yaml").write_text(f"db_path: \"{db_path.as_posix()}\"\n")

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
    (tmp_path / "config.yaml").write_text(f"db_path: \"{db_path.as_posix()}\"\n")
    conn = get_connection(str(db_path))
    init_schema(conn)
    conn.close()

    result = runner.invoke(app, ["history", "--host", "9.9.9.9"])
    assert result.exit_code == 0
    assert "No history" in result.output
