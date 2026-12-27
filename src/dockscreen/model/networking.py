"""This module defines the vocabulary for judging the networks of compose services and containers: the
network mode a service or container asks for, a network as the daemon has it, and the patterns of network
names that the config file and the command line allow. A network as a compose
project declares it is model.project's DeclaredNetwork.
"""

import ipaddress
from collections.abc import Iterable, Mapping
from enum import Enum
from ipaddress import IPv4Address, IPv4Network
from types import MappingProxyType
from typing import Any, NamedTuple, Self

from dockscreen.model.project import NETWORK_LABEL, PROJECT_LABEL


class NetworkModeKind(Enum):
    """Enum of the kinds of network mode that a service or container may ask for."""
    NONE = "none"  # no network
    BRIDGE = "bridge"  # docker's default bridge, which docker also calls `default`
    HOST = "host"  # the host's network namespace
    CONTAINER = "container"  # the network namespace of another container, `container:<name>`
    SERVICE = "service"  # the network namespace of another service of the project, `service:<name>`
    NETWORK = "network"  # a network by name


class NetworkMode(NamedTuple):
    """Value object for one network mode, as a service's network_mode or docker's --network gives it.

    Instances come from NetworkMode.of.

    Attributes:
    - text: the mode as given, such as `default`, `container:db` or a network's name
    - kind: what the mode asks for (NetworkModeKind)
    """
    text: str
    kind: NetworkModeKind

    @classmethod
    def of(cls, text: str) -> Self:
        """Returns the network mode that text gives."""
        prefix, colon, _ = text.partition(":")
        kind = _PREFIXED_MODES.get(prefix) if colon else _UNNAMED_MODES.get(text)
        return cls(text, kind or NetworkModeKind.NETWORK)


_PREFIXED_MODES = {"container": NetworkModeKind.CONTAINER, "service": NetworkModeKind.SERVICE}
_UNNAMED_MODES = {"none": NetworkModeKind.NONE, "bridge": NetworkModeKind.BRIDGE,
                  "default": NetworkModeKind.BRIDGE, "host": NetworkModeKind.HOST}


class DaemonNetwork(NamedTuple):
    """Record of a network as the daemon has it. It holds the name, whether it is internal, its IPv4 subnet
    and gateway, and its labels.

    Instances come from DaemonNetwork.from_inspect.

    Attributes:
    - name: the network's name
    - is_internal: whether the network is internal
    - subnet: its IPv4 subnet, or None if it has none
    - gateway: the host's address on it, or None if it has none
    - labels: its labels, by name
    """
    name: str
    is_internal: bool
    subnet: IPv4Network | None
    gateway: IPv4Address | None
    labels: Mapping[str, str] = MappingProxyType({})

    @classmethod
    def from_inspect(cls, data: Mapping[str, Any]) -> Self:
        """Returns the network that `docker network inspect` describes with data."""
        name, is_internal = data.get("Name", ""), bool(data.get("Internal"))
        labels = MappingProxyType(dict(data.get("Labels") or {}))
        for entry in (data.get("IPAM") or {}).get("Config") or []:
            subnet, gateway = ipv4_network(entry.get("Subnet")), ipv4_address(entry.get("Gateway"))
            if subnet:
                return cls(name, is_internal, subnet, gateway or first_host(subnet), labels)
        return cls(name, is_internal, None, None, labels)

    @property
    def compose_project(self) -> str | None:
        """Returns the name of the compose project that made it, as its labels say; None unless the labels
        name a project and a key, and it has the name compose gives such a network, `<project>_<key>`.
        """
        project, key = self.labels.get(PROJECT_LABEL), self.labels.get(NETWORK_LABEL)
        return project if project and key and self.name == f"{project}_{key}" else None


def first_host(subnet: IPv4Network | str) -> IPv4Address:
    """Returns the first host address of subnet, which docker gives the bridge by default."""
    return next(IPv4Network(subnet).hosts())


def ipv4_network(value: Any) -> IPv4Network | None:
    """Returns value as an IPv4 network, or None if it is not one (an IPv6 subnet, or nothing)."""
    try:
        network = ipaddress.ip_network(value, strict=False) if value else None
    except ValueError:
        return None
    return network if isinstance(network, IPv4Network) else None


def ipv4_address(value: Any) -> IPv4Address | None:
    """Returns value as an IPv4 address, or None if it is not one."""
    try:
        address = ipaddress.ip_address(value) if value else None
    except ValueError:
        return None
    return address if isinstance(address, IPv4Address) else None


def is_network_pattern(text: str) -> bool:
    """Tells whether text is a network name, or a prefix of names that ends in "*" ("shop_*", or "*" for any
    name); "*" may stand only at the end.
    """
    return bool(text) and "*" not in text[:-1]


def matches_network_pattern(name: str, patterns: Iterable[str]) -> bool:
    """Tells whether one of patterns allows the network called name: a pattern that is name itself, or one
    that ends in "*" and whose text before it starts name (is_network_pattern).
    """
    return any(name == pattern or (pattern.endswith("*") and name.startswith(pattern[:-1]))
               for pattern in patterns)
