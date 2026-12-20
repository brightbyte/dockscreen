"""This module defines the vocabulary for judging the networks of compose services and containers: the
network mode a service or container asks for, a network as a compose project declares it, and a network as
the daemon has it.

A project's own network is internal only if the project declares it so. Whether an external network is
internal only the daemon can tell, so a project's declaration says nothing about it (DeclaredNetwork).
"""

import ipaddress
from collections.abc import Mapping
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


def network_keys(service: Mapping[str, Any]) -> list[str]:
    """Returns the keys of the project's networks that service is on, in the order compose gives them. A
    service with a network_mode is on none of the project's networks, and one that names none is on the
    default network.

    Parameters:
    - service: the service's keys, as the project's definition gives them
    """
    if service.get("network_mode"):
        return []
    return list(service.get("networks") or {}) or ["default"]


class DeclaredNetwork(NamedTuple):
    """View of one top-level network of a compose project's definition, as the project declares it. It
    holds the network's key, its keys in the definition, and the project's name.

    Instances come from DeclaredNetwork.of and declared_networks. A key the definition does not declare
    gives a network with no keys: one that the project makes, and that is not internal.

    Attributes:
    - key: the network's key in the definition
    - definition: the network's keys, as the definition gives them; it must not be changed in place
    - project_name: the project's name, or None if it has none
    """
    key: str
    definition: Mapping[str, Any]
    project_name: str | None

    @classmethod
    def of(cls, project_definition: Mapping[str, Any], key: str) -> Self:
        """Returns the network called key that project_definition declares."""
        networks = project_definition.get("networks") or {}
        return cls(key, networks.get(key) or {}, project_definition.get("name"))

    @property
    def is_external(self) -> bool:
        """Tells whether it was made outside the project, which joins it as it exists."""
        return bool(self.definition.get("external"))

    @property
    def is_internal(self) -> bool:
        """Tells whether the project makes it, as an internal network. False for an external network: only the
        daemon tells whether that is internal.
        """
        return not self.is_external and bool(self.definition.get("internal"))

    @property
    def may_be_internal(self) -> bool:
        """Tells whether it is internal, or external, which the daemon may have as internal."""
        return self.is_internal or self.is_external

    @property
    def name(self) -> str:
        """Returns the name the daemon has it under: its `name`, or else, for an external network, its key,
        and for one the project makes, `<project>_<key>`.
        """
        if explicit_name := self.definition.get("name"):
            return str(explicit_name)
        return self.key if self.is_external else f"{self.project_name}_{self.key}"


def declared_networks(project_definition: Mapping[str, Any]) -> list[DeclaredNetwork]:
    """Returns the top-level networks of project_definition, in its order."""
    return [DeclaredNetwork.of(project_definition, key) for key in project_definition.get("networks") or {}]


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
