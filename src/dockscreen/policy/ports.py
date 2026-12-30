"""This module provides functions for reading the ports that a compose project publishes, and for telling
which of them docker will not publish.

Docker publishes no port of a container that is only on internal networks. Hardening makes a project's
networks internal (hardening), so a project that publishes a port loses it, unless the config or the command
line allows bridge. dockscreen publishes their TCP ports with a fixed host port through forwarders of its
own (portforwarder), unless the config turns that off. It says so before it runs the project about the other
ports, which `compose forward` forwards from this host instead (commands.compose_forward).
"""

from collections.abc import Collection, Mapping
from typing import Any, NamedTuple

from dockscreen.model.project import Project
from dockscreen.policy import checks, egressproxy
from dockscreen.policy.notice import Notice, NoticeSeverity
from dockscreen.policy.rules import base

# The address that docker publishes a port on where the project names none (hardening), and that the
# forwarders publish on (portforwarder)
LOOPBACK = "127.0.0.1"
UNPUBLISHED_HELP = ("`docker compose list-ports` says where they are reached; to publish them, "
                    + base.bridge_hint(base.ANY_PROJECT_SECTION))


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


def published_ports(project: Project, services: Collection[str] = ()) -> list[PortMapping]:
    """Returns the ports that the services of definition publish, in the order of the services.

    Raises ValueError for a port that is not a number, such as a range compose did not expand.

    Parameters:
    - project: the project, as compose resolves it
    - services: the services whose ports to return; empty for all
    """
    return [port_mapping(service.name, port) for service in project.services
            if not services or service.name in services
            for port in service.definition.get("ports") or []]


def unpublished_notices(project: Project) -> list[Notice]:
    """Returns a warning for each service of definition that publishes ports but is only on internal
    networks, whose ports docker therefore does not publish. A service on an external network is left
    out, because only docker knows whether that network is internal.

    Parameters:
    - project: the project, hardened (hardening.changes)
    """
    notices = []
    for service in project.services:
        name, networks = service.name, service.networks
        ports = service.definition.get("ports") or []
        # dockscreen adds the proxy's network only once docker shows it internal (egressproxy)
        if ports and networks and all(n.is_internal or n.key == egressproxy.NETWORK_KEY for n in networks):
            mappings = ", ".join(str(port_mapping(name, port)) for port in ports)
            notices.append(Notice(f"ports {mappings} not published: its networks are internal; "
                                  "`docker compose forward` forwards them",
                                  NoticeSeverity.WARNING, f"service {name}", UNPUBLISHED_HELP,
                                  checks.PORT_FORWARDING))
    return notices


def port_mapping(service: str, port: Any) -> PortMapping:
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
