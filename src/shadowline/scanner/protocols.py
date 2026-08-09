PROTOCOL_PORTS: dict[str, list[int]] = {
    "mqtt": [1883, 8883],
    "modbus": [502],
    "bacnet": [47808],
}

GENERIC_PROTOCOL = "generic_new_service"


def protocol_for_port(port: int) -> str:
    for protocol, ports in PROTOCOL_PORTS.items():
        if port in ports:
            return protocol
    return GENERIC_PROTOCOL


def ports_for_protocols(protocols: list[str]) -> set[int]:
    ports: set[int] = set()
    for protocol in protocols:
        if protocol == GENERIC_PROTOCOL:
            continue
        ports.update(PROTOCOL_PORTS.get(protocol, []))
    return ports
