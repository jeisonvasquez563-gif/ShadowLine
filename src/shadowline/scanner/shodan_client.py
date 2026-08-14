import shodan

from shadowline.scanner.protocols import GENERIC_PROTOCOL, ports_for_protocols, protocol_for_port


class ShodanClientError(Exception):
    pass


class ShodanClient:
    def __init__(self, api_key: str | None = None, client=None):
        self._api = client if client is not None else shodan.Shodan(api_key)

    def resolve_target(self, target_type: str, value: str) -> list[str]:
        if target_type == "ip":
            return [value]

        if target_type == "domain":
            try:
                resolved = self._api.dns.resolve([value])
            except shodan.APIError as exc:
                raise ShodanClientError(f"DNS resolve failed for {value}: {exc}") from exc
            ip = resolved.get(value)
            return [ip] if ip else []

        if target_type == "cidr":
            try:
                return [result["ip_str"] for result in self._api.search_cursor(f"net:{value}")]
            except shodan.APIError as exc:
                raise ShodanClientError(f"CIDR search failed for {value}: {exc}") from exc

        raise ValueError(f"Unknown target type: {target_type}")

    def query_host(self, ip: str, protocols: list[str]) -> list[dict]:
        try:
            host = self._api.host(ip)
        except shodan.APIError as exc:
            raise ShodanClientError(f"Host lookup failed for {ip}: {exc}") from exc

        allowed_ports = ports_for_protocols(protocols)
        include_generic = GENERIC_PROTOCOL in protocols

        results = []
        for item in host.get("data", []):
            port = item.get("port")
            if port is None:
                continue
            protocol = protocol_for_port(port)
            if protocol == GENERIC_PROTOCOL:
                if not include_generic:
                    continue
            elif port not in allowed_ports:
                continue
            results.append(
                {
                    "ip": ip,
                    "port": port,
                    "protocol": protocol,
                    "banner": item.get("data", "") or "",
                }
            )
        return results
