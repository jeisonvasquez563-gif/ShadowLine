from shadowline.baseline.diff import ExistingHost, Finding, ScanResult, compute_diff


def test_completely_new_host_produces_new_host_finding():
    scan_results = [ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt")]
    findings = compute_diff(scan_results, existing_hosts=[])
    assert findings == [
        Finding(ip="1.1.1.1", port=1883, finding_type="new_host", detail="mqtt")
    ]


def test_new_port_on_known_ip_same_protocol_family():
    existing = [ExistingHost(id=1, ip="1.1.1.1", port=1883, protocol="mqtt", status="active")]
    scan_results = [ScanResult(ip="1.1.1.1", port=502, protocol="modbus")]
    findings = compute_diff(scan_results, existing)
    assert findings == [
        Finding(ip="1.1.1.1", port=502, finding_type="new_protocol", detail="modbus"),
        Finding(ip="1.1.1.1", port=1883, finding_type="disappeared", detail="mqtt"),
    ]


def test_new_port_same_protocol_already_known_on_ip():
    scan_results = [ScanResult(ip="1.1.1.1", port=8883, protocol="mqtt")]
    existing = [ExistingHost(id=1, ip="1.1.1.1", port=1883, protocol="mqtt", status="active")]
    findings = compute_diff(scan_results, existing)
    assert findings == [
        Finding(ip="1.1.1.1", port=8883, finding_type="new_port", detail="mqtt"),
        Finding(ip="1.1.1.1", port=1883, finding_type="disappeared", detail="mqtt"),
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


def test_duplicate_ip_port_in_scan_results_produces_single_finding():
    scan_results = [
        ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt"),
        ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt"),
    ]
    findings = compute_diff(scan_results, existing_hosts=[])
    assert findings == [
        Finding(ip="1.1.1.1", port=1883, finding_type="new_host", detail="mqtt")
    ]


def test_mixed_scenario_produces_all_relevant_findings():
    scan_results = [
        ScanResult(ip="1.1.1.1", port=1883, protocol="mqtt"),  # still active, no finding
        ScanResult(ip="2.2.2.2", port=502, protocol="modbus"),  # reappeared
        ScanResult(ip="3.3.3.3", port=47808, protocol="bacnet"),  # brand new host
    ]
    existing = [
        ExistingHost(id=1, ip="1.1.1.1", port=1883, protocol="mqtt", status="active"),
        ExistingHost(id=2, ip="2.2.2.2", port=502, protocol="modbus", status="disappeared"),
        # will disappear
        ExistingHost(id=3, ip="4.4.4.4", port=1883, protocol="mqtt", status="active"),
    ]
    findings = compute_diff(scan_results, existing)
    findings_by_type = {f.finding_type for f in findings}
    assert findings_by_type == {"reappeared", "new_host", "disappeared"}
    assert len(findings) == 3
