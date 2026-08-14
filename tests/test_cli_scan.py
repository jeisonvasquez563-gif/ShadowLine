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
    (tmp_path / "config.yaml").write_text(
        f"db_path: \"{(tmp_path / 'baseline.db').as_posix()}\"\n"
    )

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
        f"db_path: \"{db_path.as_posix()}\"\n"
        f"report_dir: \"{(tmp_path / 'reports').as_posix()}\"\n"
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
