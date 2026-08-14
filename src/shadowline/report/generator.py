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
