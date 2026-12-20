"""This module provides functions for working out how the services of a compose project reach the host
through an internal network. They come as substitutions (projectpatch), which dockscreen makes after
hardening.

A service reaches the host by a name that extra_hosts maps to `host-gateway`, such as
`host.docker.internal`. Docker resolves host-gateway to the host's address on its default bridge, which a
container reaches through its network's gateway. An internal network has no gateway, so that address cannot
be reached from it. The host still has an address on the bridge of the internal network itself, and
containers on the network reach host services that listen there (docker-fw decides which may). So
dockscreen maps the name to that address instead.

Docker chooses a network's subnet only when compose creates the network, after the container's extra_hosts
are fixed. So dockscreen chooses the subnet itself, and pins it in the network's ipam config: the subnet of
the network docker has now, if it exists, and otherwise a free /24 from the configured subnet pool. The
search starts at a place that the project and network names decide, so that a network gets the same subnet
each time compose makes it.
"""

import hashlib
import ipaddress
from collections.abc import Iterable, Mapping
from ipaddress import IPv4Address, IPv4Network
from typing import Any, NamedTuple, Self

from dockscreen.policy.notice import Notice, NoticeSeverity
from dockscreen.policy.projectpatch import ProjectPatch, Substitution

HOST_GATEWAY = "host-gateway"
SUBNET_PREFIX = 24


class DaemonNetwork(NamedTuple):
    """Record of a network as the daemon has it. It holds what the host's address on the network depends
    on: the name, whether it is internal, and its IPv4 subnet and gateway.

    Instances come from DaemonNetwork.from_inspect.

    Attributes:
    - name: the network's name
    - is_internal: whether the network is internal
    - subnet: its IPv4 subnet, or None if it has none
    - gateway: the host's address on it, or None if it has none
    """
    name: str
    is_internal: bool
    subnet: IPv4Network | None
    gateway: IPv4Address | None

    @classmethod
    def from_inspect(cls, data: Mapping[str, Any]) -> Self:
        """Returns the network that `docker network inspect` describes with data."""
        for entry in (data.get("IPAM") or {}).get("Config") or []:
            subnet, gateway = _ipv4_network(entry.get("Subnet")), _ipv4_address(entry.get("Gateway"))
            if subnet:
                return cls(data.get("Name", ""), bool(data.get("Internal")), subnet,
                           gateway or _first_host(subnet))
        return cls(data.get("Name", ""), bool(data.get("Internal")), None, None)


class AddressSpace(NamedTuple):
    """Record of the IPv4 addresses that a new network may not take, and of the pool it takes them from. It
    holds the networks the daemon has, the routes of the host, and the pool.

    Attributes:
    - networks: the daemon's networks, by name
    - routes: the destinations of the host's routes, apart from the default route
    - pool: the range that dockscreen chooses new subnets from
    """
    networks: Mapping[str, DaemonNetwork]
    routes: tuple[IPv4Network, ...]
    pool: IPv4Network

    @classmethod
    def of(cls, networks: Iterable[DaemonNetwork], routes: Iterable[IPv4Network], pool: str) -> Self:
        """Returns the address space of networks and routes, with pool as the range of new subnets."""
        return cls({n.name: n for n in networks}, tuple(r for r in routes if r.prefixlen > 0),
                   IPv4Network(pool))


def needs_addresses(definition: Mapping[str, Any]) -> bool:
    """Tells whether changes may change definition, the hardened one, so that it needs the address space: a
    service maps a name to host-gateway, and every network it is on is internal or external.
    """
    networks = definition.get("networks") or {}
    return any(_maps_host_gateway(service.get("extra_hosts")) and service_networks(service)
               and all((networks.get(key) or {}).get("internal") or (networks.get(key) or {}).get("external")
                       for key in service_networks(service))
               for service in services_of(definition).values())


def changes(definition: Mapping[str, Any], space: AddressSpace) -> ProjectPatch:
    """Returns the patch that maps host-gateway in each service's extra_hosts to the host's address on the
    service's internal network, and that pins the subnets of those networks.

    A service is left alone if one of its networks is not internal, because host-gateway works through
    that network, and if docker does not have one of its external networks, because nothing then tells
    whether that network is internal. The host's address is on the first of the service's networks.

    Raises ValueError if the pool has no free subnet for a network.

    Parameters:
    - definition: the project's definition, hardened (hardening.changes)
    - space: the addresses the daemon and the host use, and the pool
    """
    project_networks = definition.get("networks") or {}
    gateways: dict[str, IPv4Address | None] = {}
    pins: list[Substitution] = []
    mappings: list[Substitution] = []
    taken = [*(n.subnet for n in space.networks.values() if n.subnet), *space.routes]
    for name, service in services_of(definition).items():
        extra_hosts = service.get("extra_hosts")
        keys = service_networks(service)
        if not _maps_host_gateway(extra_hosts) or not keys \
                or not all(_is_internal(project_networks.get(key) or {}, space) for key in keys):
            continue
        key = keys[0]
        if key not in gateways:
            pin = _pinned_subnet(definition, key, space, taken)
            if pin:
                pins.append(pin[0])
            gateways[key] = pin[1] if pin else _gateway(project_networks.get(key) or {}, space)
        gateway = gateways[key]
        if gateway is not None:
            mappings.append(_mapping(name, extra_hosts, key, gateway))
    return ProjectPatch.of([*pins, *mappings])


def services_of(definition: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Returns the services of definition, with {} for a service that compose wrote as null."""
    return {name: service or {} for name, service in (definition.get("services") or {}).items()}


def service_networks(service: Mapping[str, Any]) -> list[str]:
    """Returns the keys of the networks service is on, in the order compose gives them. A service with a
    network_mode is on none of the project's networks, and one that names none is on the default network.
    """
    if service.get("network_mode"):
        return []
    return list(service.get("networks") or {}) or ["default"]


def _is_internal(network: Mapping[str, Any], space: AddressSpace) -> bool:
    """Tells whether network is internal. For an external network, the daemon tells; one it does not have
    counts as not internal.
    """
    if not network.get("external"):
        return bool(network.get("internal"))
    daemon_network = space.networks.get(network.get("name", ""))
    return bool(daemon_network and daemon_network.is_internal and daemon_network.gateway)


def _gateway(network: Mapping[str, Any], space: AddressSpace) -> IPv4Address | None:
    """Returns the host's address on network, which the project does not make or already pins; None if
    nothing tells.
    """
    if network.get("external"):
        daemon_network = space.networks.get(network.get("name", ""))
        return daemon_network.gateway if daemon_network else None
    for entry in (network.get("ipam") or {}).get("config") or []:
        subnet = _ipv4_network(entry.get("subnet"))
        if subnet:
            return _ipv4_address(entry.get("gateway")) or _first_host(subnet)
    return None


def _pinned_subnet(definition: Mapping[str, Any], key: str, space: AddressSpace,
                   taken: list[IPv4Network]) -> tuple[Substitution, IPv4Address] | None:
    """Returns the substitution that pins the subnet of the network called key, with the host's address on
    it; None if the project does not make the network or already gives its ipam config. A subnet it
    chooses is added to taken.

    The subnet is the one docker has for the network now, so that compose finds the network's config
    unchanged; otherwise it is a free one from the pool (_free_subnet).
    """
    network = (definition.get("networks") or {}).get(key) or {}
    ipam = network.get("ipam") or {}
    if network.get("external") or ipam.get("config"):
        return None
    name = network.get("name") or f"{definition.get('name')}_{key}"
    daemon_network = space.networks.get(name)
    if daemon_network and daemon_network.subnet and daemon_network.gateway:
        subnet, gateway = daemon_network.subnet, daemon_network.gateway
        how = "kept the subnet docker gave it"
    else:
        subnet = _free_subnet(name, space.pool, taken)
        gateway, how = _first_host(subnet), "assigned it a free subnet"
        taken.append(subnet)
    text = (f"{how}, {subnet}, so that its services reach the host at {gateway} "
            f"for {HOST_GATEWAY} in extra_hosts")
    config_entry = {"subnet": str(subnet), "gateway": str(gateway)}
    notice = Notice(text, NoticeSeverity.INFO)
    return Substitution(key, "ipam", {**ipam, "config": [config_entry]}, notice, section="networks"), gateway


def _free_subnet(name: str, pool: IPv4Network, taken: list[IPv4Network]) -> IPv4Network:
    """Returns the first /24 of pool that overlaps nothing in taken, searching from a place that name
    decides, round the pool. Raises ValueError if there is none.
    """
    candidates = list(pool.subnets(new_prefix=SUBNET_PREFIX)) if pool.prefixlen <= SUBNET_PREFIX else []
    if candidates:
        # a stable hash: Python's own hash() of a str changes from process to process
        start = int.from_bytes(hashlib.sha256(name.encode()).digest()[:4], "big") % len(candidates)
        for subnet in candidates[start:] + candidates[:start]:
            if not any(subnet.overlaps(other) for other in taken):
                return subnet
    raise ValueError(f"network {name}: no free /{SUBNET_PREFIX} subnet in subnet_pool {pool}, which "
                     f"{HOST_GATEWAY} in extra_hosts needs; set subnet_pool in the config file, or pin the "
                     "network's subnet in its ipam config")


def _mapping(name: str, extra_hosts: Any, key: str, gateway: IPv4Address) -> Substitution:
    """Returns the substitution that replaces host-gateway in the extra_hosts of the service called name
    by gateway, the host's address on the network called key.
    """
    hosts = [host for host, address in _host_entries(extra_hosts) if address == HOST_GATEWAY]
    text = (f"{', '.join(hosts)} resolves to {gateway}, the host's address on internal network {key}, "
            f"not to {HOST_GATEWAY}, which cannot be reached from there")
    return Substitution(name, "extra_hosts", _with_gateway(extra_hosts, str(gateway)),
                        Notice(text, NoticeSeverity.INFO))


def _maps_host_gateway(extra_hosts: Any) -> bool:
    """Tells whether extra_hosts maps a name to host-gateway."""
    return any(address == HOST_GATEWAY for _, address in _host_entries(extra_hosts))


def _host_entries(extra_hosts: Any) -> list[tuple[str, str]]:
    """Returns the (name, address) pairs of extra_hosts, in either of compose's spellings: a list of
    "name=address" or "name:address", or a mapping of names to an address or a list of them.
    """
    if isinstance(extra_hosts, Mapping):
        return [(host, str(address)) for host, value in extra_hosts.items()
                for address in (value if isinstance(value, list) else [value])]
    return [_split_entry(entry) for entry in extra_hosts or [] if isinstance(entry, str)]


def _split_entry(entry: str) -> tuple[str, str]:
    """Returns the name and address of an extra_hosts entry. A name has no colon, but an IPv6 address
    does, so "=" is the separator if there is one, and the first ":" otherwise.
    """
    separator = "=" if "=" in entry else ":"
    host, _, address = entry.partition(separator)
    return host, address


def _with_gateway(extra_hosts: Any, gateway: str) -> Any:
    """Returns extra_hosts with gateway in place of host-gateway, in the same spelling."""
    if isinstance(extra_hosts, Mapping):
        return {host: [gateway if a == HOST_GATEWAY else a for a in value] if isinstance(value, list)
                else (gateway if value == HOST_GATEWAY else value)
                for host, value in extra_hosts.items()}
    return [_with_entry_gateway(entry, gateway) for entry in extra_hosts]


def _with_entry_gateway(entry: Any, gateway: str) -> Any:
    """Returns the extra_hosts entry with gateway in place of host-gateway, keeping its separator."""
    if not isinstance(entry, str):
        return entry
    host, address = _split_entry(entry)
    separator = entry[len(host)]
    return f"{host}{separator}{gateway}" if address == HOST_GATEWAY else entry


def _first_host(subnet: IPv4Network | str) -> IPv4Address:
    """Returns the first host address of subnet, which docker gives the bridge by default."""
    return next(IPv4Network(subnet).hosts())


def _ipv4_network(value: Any) -> IPv4Network | None:
    """Returns value as an IPv4 network, or None if it is not one (an IPv6 subnet, or nothing)."""
    try:
        network = ipaddress.ip_network(value, strict=False) if value else None
    except ValueError:
        return None
    return network if isinstance(network, IPv4Network) else None


def _ipv4_address(value: Any) -> IPv4Address | None:
    """Returns value as an IPv4 address, or None if it is not one."""
    try:
        address = ipaddress.ip_address(value) if value else None
    except ValueError:
        return None
    return address if isinstance(address, IPv4Address) else None
