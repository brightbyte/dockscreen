from ipaddress import IPv4Address, IPv4Network

import pytest

from dockscreen.model.networking import DaemonNetwork, NetworkMode, NetworkModeKind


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
