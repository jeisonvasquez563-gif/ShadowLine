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
    get_host_history,
    get_latest_scan_id,
    get_scan,
    init_schema,
    persist_scan,
    start_scan,
)
from shadowline.baseline.diff import ExistingHost, ScanResult, compute_diff
from shadowline.config import (
    AppConfig,
    ConfigError,
    load_api_key,
    load_app_config,
    load_targets,
)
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
        text = data_dir.joinpath(source_name).read_text(encoding="utf-8")
        dest.write_text(text, encoding="utf-8")
        typer.echo(f"Created {dest_name}")


def _row_to_existing_host(row) -> ExistingHost:
    return ExistingHost(
        id=row["id"],
        ip=row["ip"],
        port=row["port"],
        protocol=row["protocol"],
        status=row["status"],
    )


def _row_to_dict(row) -> dict:
    return dict(row)


def _load_app_config_or_exit() -> AppConfig:
    try:
        return load_app_config("config.yaml")
    except ConfigError as exc:
        typer.echo(f"Configuration error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def scan(
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Scan without saving to baseline or notifying."
    ),
):
    """Run a full scan against targets.yaml."""
    try:
        api_key = load_api_key()
        targets_config = load_targets("targets.yaml")
    except ConfigError as exc:
        typer.echo(f"Configuration error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    app_config = _load_app_config_or_exit()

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
        num_services = len(scan_results)
        num_targets = len(targets_config.targets)
        typer.echo(f"Dry run: {num_services} service(s) found across {num_targets} target(s).")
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
        send_webhook(
            targets_config.webhook_url,
            scan_id,
            now,
            findings_rows,
            app_config.webhook_timeout,
        )
    else:
        typer.echo("No drift detected. No report generated.")

    conn.close()
    typer.echo(f"Scan #{scan_id} complete: {len(findings_rows)} finding(s).")


@app.command()
def report():
    """Regenerate the HTML/JSON report for the most recent scan, without calling Shodan."""
    app_config = _load_app_config_or_exit()
    conn = get_connection(app_config.db_path)
    init_schema(conn)

    scan_id = get_latest_scan_id(conn)
    if scan_id is None:
        typer.echo("No scans found. Run 'shadowline scan' first.", err=True)
        conn.close()
        raise typer.Exit(code=1)

    findings_rows = [_row_to_dict(row) for row in get_findings_for_scan(conn, scan_id)]
    active_hosts_rows = [_row_to_dict(row) for row in get_active_hosts(conn)]
    scan_row = get_scan(conn, scan_id)
    started_at = scan_row["started_at"]

    html_path, json_path = write_report(
        app_config.report_dir, scan_id, started_at, findings_rows, active_hosts_rows
    )
    conn.close()
    typer.echo(f"Report regenerated: {html_path}")


@app.command()
def history(host: str = typer.Option(..., "--host", help="IP address to show history for.")):
    """Show the finding history for a specific host."""
    app_config = _load_app_config_or_exit()
    conn = get_connection(app_config.db_path)
    init_schema(conn)

    rows = get_host_history(conn, host)
    conn.close()

    if not rows:
        typer.echo(f"No history for {host}.")
        return

    for row in rows:
        output = (
            f"{row['created_at']}  {row['finding_type']:<12}  "
            f"{row['ip']}:{row['port']} ({row['protocol']})"
        )
        typer.echo(output)
