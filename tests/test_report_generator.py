import json

from shadowline.report.generator import render_report, write_report

SAMPLE_FINDINGS = [
    {
        "finding_type": "new_host",
        "ip": "1.1.1.1",
        "port": 1883,
        "protocol": "mqtt",
        "detail": "mqtt",
    },
    {
        "finding_type": "reappeared",
        "ip": "2.2.2.2",
        "port": 502,
        "protocol": "modbus",
        "detail": "modbus",
    },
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


def test_render_report_escapes_malicious_field_values():
    malicious_findings = [
        {
            "finding_type": "new_host",
            "ip": "<script>alert(1)</script>",
            "port": 1883,
            "protocol": "mqtt",
            "detail": "mqtt",
        },
    ]
    html = render_report(1, "2026-08-09T00:00:00", malicious_findings, [])
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html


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
