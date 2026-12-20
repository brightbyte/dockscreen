from ipaddress import IPv4Address, IPv4Network

import pytest

from dockscreen.model import networking
from dockscreen.model.networking import DaemonNetwork, DeclaredNetwork, NetworkMode, NetworkModeKind


@pytest.mark.parametrize(("text", "kind"), [
    ("none", NetworkModeKind.NONE),
    ("bridge", NetworkModeKind.BRIDGE),
    ("default", NetworkModeKind.BRIDGE),
    ("host", NetworkModeKind.HOST),
    ("container:db", NetworkModeKind.CONTAINER),
    ("service:db", NetworkModeKind.SERVICE),
    ("p_default", NetworkModeKind.NETWORK),
    ("odd:name", NetworkModeKind.NETWORK),
])
def test_network_mode_of_tells_the_kind(text, kind):
    assert NetworkMode.of(text) == NetworkMode(text, kind)


def test_network_keys_are_the_default_network_unless_the_service_names_some_or_has_a_mode():
    assert networking.network_keys({}) == ["default"]
    assert networking.network_keys({"networks": {"front": None, "back": {}}}) == ["front", "back"]
    assert networking.network_keys({"network_mode": "host", "networks": {"front": None}}) == []


def test_declared_network_name_is_compose_scoped_unless_named_or_external():
    definition = {"name": "p", "networks": {"default": {}, "named": {"name": "other"},
                                            "outside": {"external": True}}}

    assert [n.name for n in networking.declared_networks(definition)] == ["p_default", "other", "outside"]


def test_declared_network_of_an_undeclared_key_is_made_by_the_project_and_not_internal():
    network = DeclaredNetwork.of({"name": "p"}, "default")

    assert (network.is_external, network.is_internal, network.may_be_internal) == (False, False, False)


def test_an_external_network_is_not_internal_by_declaration_but_may_be():
    network = DeclaredNetwork.of({"networks": {"x": {"external": True, "internal": True}}}, "x")

    assert (network.is_internal, network.may_be_internal) == (False, True)


def test_daemon_network_from_inspect_reads_subnet_gateway_and_compose_labels():
    network = DaemonNetwork.from_inspect({
        "Name": "p_default", "Internal": True,
        "IPAM": {"Config": [{"Subnet": "fd00::/64"}, {"Subnet": "172.30.1.0/24"}]},
        "Labels": {"com.docker.compose.project": "p", "com.docker.compose.network": "default"}})

    assert (network.subnet, network.gateway) == (IPv4Network("172.30.1.0/24"), IPv4Address("172.30.1.1"))
    assert network.compose_project == "p"


@pytest.mark.parametrize("data", [
    {"Name": "renamed", "Labels": {"com.docker.compose.project": "p", "com.docker.compose.network": "x"}},
    {"Name": "p_x", "Labels": {"com.docker.compose.project": "p"}},
    {"Name": "p_x"},
])
def test_daemon_network_has_no_compose_project_without_both_labels_and_compose_s_name(data):
    assert DaemonNetwork.from_inspect(data).compose_project is None
