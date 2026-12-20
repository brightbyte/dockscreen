"""This module provides functions for reading the ports that a compose project publishes, and for telling
which of them docker will not publish.

Docker publishes no port of a container that is only on internal networks. Hardening makes a project's
networks internal (hardening), so a project that publishes a port loses it, unless the config or the command
line allows bridge. dockscreen says so before it runs the project, and `compose forward` forwards such
ports from this host instead (commands.compose_forward).
"""

from collections.abc import Collection, Mapping
from typing import Any, NamedTuple

from dockscreen.policy.hostgateway import service_networks, services_of
from dockscreen.policy.notice import Notice, NoticeSeverity

UNPUBLISHED_HELP = ("`docker compose list-ports` says where they are reached; --allow-bridge publishes "
                    'them for one run, and network_modes = ["bridge"] in the project\'s section of the '
                    "config file for every run")


class PortMapping(NamedTuple):
    """Record of one port that a service publishes. It holds the service, the port in the container, the
    port on the host, the host address and the protocol, as the project gives them.

    Its string value is the mapping as compose writes it, such as `8080:80` or `53/udp`.

    Attributes:
    - service: the service's name
    - target: the port in the container
    - published: the port on the host, or None to leave the choice to docker
    - host_ip: the host address to publish on, or None for docker's default
    - protocol: "tcp" or "udp"
    """
    service: str
    target: int
    published: int | None
    host_ip: str | None
    protocol: str

    def __str__(self) -> str:
        mapping = f"{self.published}:{self.target}" if self.published is not None else str(self.target)
        return mapping if self.protocol == "tcp" else f"{mapping}/{self.protocol}"


def published_ports(definition: Mapping[str, Any], services: Collection[str] = ()) -> list[PortMapping]:
    """Returns the ports that the services of definition publish, in the order of the services.

    Raises ValueError for a port that is not a number, such as a range compose did not expand.

    Parameters:
    - definition: the project's definition, as compose resolves it
    - services: the services whose ports to return; empty for all
    """
    return [_mapping(name, port) for name, service in services_of(definition).items()
            if not services or name in services
            for port in service.get("ports") or []]


def unpublished_notices(definition: Mapping[str, Any]) -> list[Notice]:
    """Returns a warning for each service of definition that publishes ports but is only on internal
    networks, whose ports docker therefore does not publish. A service on an external network is left
    out, because only docker knows whether that network is internal.

    Parameters:
    - definition: the project's definition, hardened (hardening.changes)
    """
    networks = definition.get("networks") or {}
    notices = []
    for name, service in services_of(definition).items():
        keys = service_networks(service)
        ports = service.get("ports") or []
        if ports and keys and all((networks.get(key) or {}).get("internal")
                                  and not (networks.get(key) or {}).get("external") for key in keys):
            mappings = ", ".join(str(_mapping(name, port)) for port in ports)
            notices.append(Notice(f"ports {mappings} not published: its networks are internal; "
                                  "`docker compose forward` forwards them",
                                  NoticeSeverity.WARNING, f"service {name}", UNPUBLISHED_HELP))
    return notices


def _mapping(service: str, port: Any) -> PortMapping:
    """Returns the PortMapping of port, an entry of the service's ports as compose resolves them.

    Raises ValueError if a port is not a number.
    """
    if not isinstance(port, Mapping):
        # A ValueError, as below: callers report it as a project they cannot read.
        raise ValueError(  # noqa: TRY004
            f"service {service}: ports entry {port!r} is not in compose's long syntax")
    published = port.get("published")
    try:
        target = int(port["target"])
        published_port = int(published) if published not in (None, "") else None
    except (KeyError, TypeError, ValueError):
        raise ValueError(f"service {service}: port {published}:{port.get('target')} is not a single port") \
            from None
    return PortMapping(service, target, published_port, port.get("host_ip") or None,
                       port.get("protocol") or "tcp")
