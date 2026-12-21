from ipaddress import IPv4Address, IPv4Network

import pytest
from fakes import project_of, texts

from dockscreen.model.networking import DaemonNetwork
from dockscreen.policy import hostgateway
from dockscreen.policy.hostgateway import AddressSpace

POOL = "172.31.0.0/16"


def project(networks=None, **services):
    """A hardened definition of project p, whose services are on its internal network default."""
    default_networks = {"default": {"name": "p_default", "internal": True}}
    return {"name": "p",
            "services": {name: {"networks": {"default": None}, **service}
                         for name, service in services.items()},
            "networks": default_networks if networks is None else networks}


def changes(definition, address_space):
    return hostgateway.changes(project_of(definition), address_space)


def needs_addresses(definition):
    return hostgateway.needs_addresses(project_of(definition))


def space(*networks, routes=(), pool=POOL):
    return AddressSpace.of(networks, [IPv4Network(r) for r in routes], pool)


def daemon_network(name, subnet, gateway=None, is_internal=True):
    return DaemonNetwork(name, is_internal, IPv4Network(subnet),
                         IPv4Address(gateway) if gateway else next(IPv4Network(subnet).hosts()))


def apply(definition, address_space):
    patch = changes(definition, address_space)
    return patch.apply_to_definition(definition), patch


def test_host_gateway_resolves_to_the_host_on_a_new_internal_network_whose_subnet_is_pinned():
    definition = project(php={"extra_hosts": ["host.docker.internal=host-gateway", "db=10.0.0.5"]})

    changed, patch = apply(definition, space())

    subnet = IPv4Network(changed["networks"]["default"]["ipam"]["config"][0]["subnet"])
    gateway = str(next(subnet.hosts()))
    assert subnet.subnet_of(IPv4Network(POOL)) and subnet.prefixlen == 24
    assert changed["networks"]["default"]["ipam"]["config"][0]["gateway"] == gateway
    assert changed["services"]["php"]["extra_hosts"] == [f"host.docker.internal={gateway}", "db=10.0.0.5"]
    assert texts(patch.notices()) == [
        (f"network default: assigned it a free subnet, {subnet}, so that its services reach the host at "
         f"{gateway} for host-gateway in extra_hosts"),
        (f"service php: host.docker.internal resolves to {gateway}, the host's address on internal network "
         "default, not to host-gateway, which cannot be reached from there")]


def test_a_network_gets_the_same_subnet_each_time_and_another_network_another():
    definition = project(php={"extra_hosts": ["host.docker.internal=host-gateway"]})
    other = {**definition, "name": "q",
             "networks": {"default": {"name": "q_default", "internal": True}}}

    first, _ = apply(definition, space())
    again, _ = apply(definition, space())
    elsewhere, _ = apply(other, space())

    assert first["networks"] == again["networks"] != elsewhere["networks"]


def test_a_new_subnet_avoids_the_daemons_networks_and_the_hosts_routes():
    definition = project(php={"extra_hosts": ["host.docker.internal=host-gateway"]})
    pool = "172.31.0.0/23"  # two /24s

    changed, _ = apply(definition, space(daemon_network("other", "172.31.0.0/24"), pool=pool))
    routed, _ = apply(definition, space(routes=["172.31.1.0/24"], pool=pool))

    assert changed["networks"]["default"]["ipam"]["config"][0]["subnet"] == "172.31.1.0/24"
    assert routed["networks"]["default"]["ipam"]["config"][0]["subnet"] == "172.31.0.0/24"
    with pytest.raises(ValueError, match="no free /24 subnet in subnet_pool 172.31.0.0/23"):
        changes(definition, space(daemon_network("other", "172.31.0.0/24"),
                                              routes=["172.31.1.0/24"], pool=pool))


def test_the_default_route_takes_nothing():
    definition = project(php={"extra_hosts": ["host.docker.internal=host-gateway"]})

    changed, _ = apply(definition, space(routes=["0.0.0.0/0"]))

    assert "ipam" in changed["networks"]["default"]


def test_an_existing_network_keeps_the_subnet_docker_gave_it():
    definition = project(php={"extra_hosts": ["host.docker.internal=host-gateway"]})

    changed, patch = apply(definition, space(daemon_network("p_default", "192.168.48.0/20", "192.168.48.1")))

    assert changed["networks"]["default"]["ipam"] == {
        "config": [{"subnet": "192.168.48.0/20", "gateway": "192.168.48.1"}]}
    assert changed["services"]["php"]["extra_hosts"] == ["host.docker.internal=192.168.48.1"]
    assert texts(patch.notices())[0].startswith("network default: kept the subnet docker gave it")


def test_a_subnet_the_project_pins_is_kept_and_used():
    networks = {"default": {"name": "p_default", "internal": True,
                            "ipam": {"config": [{"subnet": "10.9.0.0/24", "gateway": "10.9.0.254"}]}}}
    definition = project(networks, php={"extra_hosts": ["host.docker.internal=host-gateway"]})

    changed, patch = apply(definition, space())

    assert changed["networks"] == networks
    assert changed["services"]["php"]["extra_hosts"] == ["host.docker.internal=10.9.0.254"]
    assert len(texts(patch.notices())) == 1


def test_an_internal_external_network_gives_the_address_docker_has_for_it():
    networks = {"isolated": {"name": "abox_isolated", "external": True}}
    definition = project(networks, php={"networks": {"isolated": None},
                                        "extra_hosts": {"host.docker.internal": "host-gateway"}})

    changed, _ = apply(definition, space(daemon_network("abox_isolated", "10.8.0.0/24")))
    _, unknown_patch = apply(definition, space())
    _, bridged_patch = apply(
        definition, space(daemon_network("abox_isolated", "10.8.0.0/24", is_internal=False)))

    assert changed["networks"] == networks  # docker made it: nothing to pin
    assert changed["services"]["php"]["extra_hosts"] == {"host.docker.internal": "10.8.0.1"}
    assert len(unknown_patch) == len(bridged_patch) == 0


def test_a_service_that_also_reaches_outside_keeps_host_gateway():
    networks = {"default": {"name": "p_default", "internal": True}, "outside": {"name": "p_outside"}}
    definition = project(networks, squid={"networks": {"default": None, "outside": None},
                                          "extra_hosts": ["host.docker.internal=host-gateway"]},
                         host_mode={"network_mode": "host", "extra_hosts": ["h=host-gateway"]})

    assert len(changes(definition, space())) == 0
    assert not needs_addresses(definition)


def test_services_on_one_network_share_its_subnet_and_others_are_left_alone():
    definition = project(php={"extra_hosts": ["host.docker.internal:host-gateway"]},
                         cli={"extra_hosts": ["xdebug=host-gateway", "xdebug=10.0.0.9"]},
                         db={})

    changed, patch = apply(definition, space())

    gateway = changed["networks"]["default"]["ipam"]["config"][0]["gateway"]
    assert changed["services"]["php"]["extra_hosts"] == [f"host.docker.internal:{gateway}"]
    assert changed["services"]["cli"]["extra_hosts"] == [f"xdebug={gateway}", "xdebug=10.0.0.9"]
    assert "extra_hosts" not in changed["services"]["db"]
    assert len(texts(patch.notices())) == 3  # one network, two services


def test_addresses_are_needed_only_for_host_gateway_on_internal_or_external_networks():
    assert needs_addresses(project(php={"extra_hosts": ["h=host-gateway"]}))
    external = {"e": {"name": "e", "external": True}}
    assert needs_addresses(project(external, php={"networks": {"e": None},
                                                              "extra_hosts": ["h=host-gateway"]}))
    assert not needs_addresses(project(php={"extra_hosts": ["h=10.0.0.1"]}))
    assert not needs_addresses(project({"default": {"name": "p_default"}},
                                                   php={"extra_hosts": ["h=host-gateway"]}))


def test_a_daemon_network_is_read_from_docker_network_inspect():
    data = {"Name": "p_default", "Internal": True,
            "IPAM": {"Config": [{"Subnet": "fd00::/64"},
                                {"Subnet": "172.20.0.0/16", "Gateway": "172.20.0.1"}]}}

    assert DaemonNetwork.from_inspect(data) == DaemonNetwork(
        "p_default", True, IPv4Network("172.20.0.0/16"), IPv4Address("172.20.0.1"))
    assert DaemonNetwork.from_inspect({"Name": "none", "IPAM": {"Config": []}}) == DaemonNetwork(
        "none", False, None, None)
