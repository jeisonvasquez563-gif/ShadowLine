from shadowline.scanner.protocols import (
    PROTOCOL_PORTS,
    ports_for_protocols,
    protocol_for_port,
)


def test_protocol_for_known_ports():
    assert protocol_for_port(1883) == "mqtt"
    assert protocol_for_port(8883) == "mqtt"
    assert protocol_for_port(502) == "modbus"
    assert protocol_for_port(47808) == "bacnet"


def test_protocol_for_unknown_port_is_generic():
    assert protocol_for_port(9999) == "generic_new_service"


def test_ports_for_protocols_combines_selected():
    assert ports_for_protocols(["mqtt", "modbus"]) == {1883, 8883, 502}


def test_ports_for_protocols_ignores_generic_marker():
    assert ports_for_protocols(["bacnet", "generic_new_service"]) == {47808}


def test_protocol_ports_table_matches_spec():
    assert PROTOCOL_PORTS == {
        "mqtt": [1883, 8883],
        "modbus": [502],
        "bacnet": [47808],
    }
