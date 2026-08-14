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
    deduped = list({(r.ip, r.port): r for r in scan_results}.values())

    existing_by_key: dict[tuple[str, int], ExistingHost] = {
        (h.ip, h.port): h for h in existing_hosts
    }
    known_protocols_by_ip: dict[str, set[str]] = {}
    for host in existing_hosts:
        known_protocols_by_ip.setdefault(host.ip, set()).add(host.protocol)

    findings: list[Finding] = []
    seen_keys: set[tuple[str, int]] = set()

    for result in deduped:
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
