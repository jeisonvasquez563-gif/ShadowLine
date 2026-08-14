import pytest
import shodan

from shadowline.scanner.shodan_client import ShodanClient, ShodanClientError


class FakeShodanApi:
    def __init__(self, dns_map=None, search_results=None, host_data=None, raise_on=None):
        self.dns_map = dns_map or {}
        self.search_results = search_results or []
        self.host_data = host_data or {}
        self.raise_on = raise_on or set()

        class _Dns:
            def __init__(self, outer):
                self._outer = outer

            def resolve(self, hostnames):
                if "dns" in self._outer.raise_on:
                    raise shodan.APIError("dns failure")
                return {h: self._outer.dns_map.get(h) for h in hostnames}

        self.dns = _Dns(self)

    def search_cursor(self, query):
        if "search" in self.raise_on:
            raise shodan.APIError("search failure")
        yield from self.search_results

    def host(self, ip):
        if "host" in self.raise_on:
            raise shodan.APIError("host failure")
        return self.host_data.get(ip, {"data": []})


def test_resolve_ip_target_returns_ip_directly():
    client = ShodanClient(client=FakeShodanApi())
    assert client.resolve_target("ip", "203.0.113.10") == ["203.0.113.10"]


def test_resolve_domain_target_uses_dns_resolve():
    fake = FakeShodanApi(dns_map={"example.com": "203.0.113.10"})
    client = ShodanClient(client=fake)
    assert client.resolve_target("domain", "example.com") == ["203.0.113.10"]


def test_resolve_domain_target_unresolved_returns_empty():
    fake = FakeShodanApi(dns_map={"example.com": None})
    client = ShodanClient(client=fake)
    assert client.resolve_target("domain", "example.com") == []


def test_resolve_domain_target_api_error_wrapped():
    fake = FakeShodanApi(raise_on={"dns"})
    client = ShodanClient(client=fake)
    with pytest.raises(ShodanClientError, match="DNS resolve failed"):
        client.resolve_target("domain", "example.com")


def test_resolve_cidr_target_uses_net_search():
    fake = FakeShodanApi(search_results=[{"ip_str": "203.0.113.10"}, {"ip_str": "203.0.113.11"}])
    client = ShodanClient(client=fake)
    assert client.resolve_target("cidr", "203.0.113.0/24") == [
        "203.0.113.10",
        "203.0.113.11",
    ]


def test_resolve_cidr_target_api_error_wrapped():
    fake = FakeShodanApi(raise_on={"search"})
    client = ShodanClient(client=fake)
    with pytest.raises(ShodanClientError, match="CIDR search failed"):
        client.resolve_target("cidr", "203.0.113.0/24")


def test_resolve_unknown_target_type_raises_value_error():
    client = ShodanClient(client=FakeShodanApi())
    with pytest.raises(ValueError, match="Unknown target type"):
        client.resolve_target("carrier-pigeon", "x")


def test_query_host_filters_by_configured_protocols():
    fake = FakeShodanApi(
        host_data={
            "203.0.113.10": {
                "data": [
                    {"port": 1883, "data": "mqtt banner"},
                    {"port": 502, "data": "modbus banner"},
                    {"port": 9999, "data": "unlisted"},
                ]
            }
        }
    )
    client = ShodanClient(client=fake)
    results = client.query_host("203.0.113.10", protocols=["mqtt"])
    assert results == [
        {"ip": "203.0.113.10", "port": 1883, "protocol": "mqtt", "banner": "mqtt banner"}
    ]


def test_query_host_includes_generic_when_selected():
    fake = FakeShodanApi(
        host_data={
            "203.0.113.10": {"data": [{"port": 9999, "data": "mystery service"}]}
        }
    )
    client = ShodanClient(client=fake)
    results = client.query_host("203.0.113.10", protocols=["mqtt", "generic_new_service"])
    assert results == [
        {
            "ip": "203.0.113.10",
            "port": 9999,
            "protocol": "generic_new_service",
            "banner": "mystery service",
        }
    ]


def test_query_host_excludes_generic_when_not_selected():
    fake = FakeShodanApi(
        host_data={"203.0.113.10": {"data": [{"port": 9999, "data": "mystery"}]}}
    )
    client = ShodanClient(client=fake)
    results = client.query_host("203.0.113.10", protocols=["mqtt"])
    assert results == []


def test_query_host_api_error_wrapped():
    fake = FakeShodanApi(raise_on={"host"})
    client = ShodanClient(client=fake)
    with pytest.raises(ShodanClientError, match="Host lookup failed"):
        client.query_host("203.0.113.10", protocols=["mqtt"])
