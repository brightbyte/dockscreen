"""This module provides the port forwarders that dockscreen adds to a project, so that the ports its services
publish work on the networks that hardening makes internal.

docker publishes no port of a container that is only on internal networks. So dockscreen adds a forwarder to
each network that it made internal and whose services publish TCP ports with a fixed host port: an HAProxy
service of its own, on that network and on a bridged network of its own, through which docker publishes the
ports. It passes each connection on to the service by name. It is the counterpart of the squids
(egressproxy.Squids): an inbound filtered bridge.

docker publishes the forwarder's ports on the address that the port names, which is 127.0.0.1 where the
project names none (hardening): `8080:80` alone would mean every address, the LAN included. The policy
refuses other addresses unless the config allows them (publish_addresses). The forwarder listens on the
published host port, which is unique on the host, so services that share a container port do not clash in it.
UDP ports, ports without a fixed host port, and ports on networks that the project itself declares internal
are not forwarded: they keep the warning that they are not published (ports.unpublished_notices).

One forwarder per network: a forwarder on two internal networks would be a relay, through which a service on
one could reach the services of the other. Forwarders that shared a bridged network could reach each other.
"""

import copy
from collections.abc import Collection, Iterable
from typing import Any, NamedTuple

from dockscreen.model.project import Project
from dockscreen.policy import checks, ports
from dockscreen.policy.notice import Notice, NoticeSeverity
from dockscreen.policy.ports import PortMapping

# Docker Hub's official image, pinned: the forwarder stands between the host and the project, so moving to
# another image is a decision, not something a pull does. It runs as the image's unprivileged haproxy user.
HAPROXY_IMAGE = ("haproxy:3.2.29"
                 "@sha256:c7c13243c8cc6793365e823506234e8d03857faa12eef4bedc1ae0cfc0da81a8")
HAPROXY_CONFIG_IN_CONTAINER = "/usr/local/etc/haproxy/haproxy.cfg"
FORWARDER_SERVICE_PREFIX = "dockscreen-forwarder-"
INBOUND_NETWORK_PREFIX = "dockscreen-inbound-"
# Resolving the services through docker's DNS at run time, not once at the start, lets the forwarder start
# before them and follow a container that compose recreates with another address. Connections stay open as
# long as the client keeps them, as with a direct connection.
HAPROXY_PREAMBLE = """\
global
    log stdout format raw local0

resolvers docker
    nameserver dns 127.0.0.11:53

defaults
    mode tcp
    log global
    option tcplog
    timeout connect 5s
    timeout client 24h
    timeout server 24h
    default-server init-addr libc,none resolvers docker
"""


class Route(NamedTuple):
    """Record of one port that a forwarder publishes: the network whose forwarder it is, and the port as the
    service publishes it.

    Attributes:
    - network_key: the key of the network that dockscreen made internal, which the forwarder is on
    - mapping: the port as the project publishes it; its published port is the port that the forwarder
      listens on and that docker publishes on 127.0.0.1
    """
    network_key: str
    mapping: PortMapping


class Forwarders(NamedTuple):
    """Record of the port forwarders that dockscreen adds to a project, one for each network that it made
    internal and whose services publish ports that it forwards. They are dockscreen's own services, not the
    project's, so they are added to the project only after the policy checked it (apply_to).

    Attributes:
    - routes: the ports that the forwarders publish, in the order of the services
    """
    routes: tuple[Route, ...] = ()

    @property
    def network_keys(self) -> list[str]:
        """Returns the keys of the networks that get a forwarder, sorted."""
        return sorted({route.network_key for route in self.routes})

    def apply_to(self, project: Project) -> Project:
        """Returns project with a forwarder service for each network (forwarder_service), each on a bridged
        network of its own, with its HAProxy config as a config of the project. The services lose the
        ports that the forwarders publish, which docker would not publish for them.
        """
        definition = copy.deepcopy(project.definition)
        for key in self.network_keys:
            routes = [route for route in self.routes if route.network_key == key]
            definition["services"][FORWARDER_SERVICE_PREFIX + key] = forwarder_service(key, routes)
            definition["networks"][INBOUND_NETWORK_PREFIX + key] = None
            definition.setdefault("configs", {})[FORWARDER_SERVICE_PREFIX + key] = {
                "content": haproxy_config(routes)}
        for route in self.routes:
            service = definition["services"][route.mapping.service]
            service["ports"] = [port for port in service["ports"]
                                if ports.port_mapping(route.mapping.service, port) != route.mapping]
        return project.with_definition(definition)

    def notices(self) -> list[Notice]:
        """Returns the notice that names the ports that the forwarders publish, if there are any."""
        if not self.routes:
            return []
        names = ", ".join(f"{route.mapping.service} {route.mapping}" for route in self.routes)
        return [Notice(f"ports {names} are published through a forwarder (networks "
                       f"{', '.join(self.network_keys)})", NoticeSeverity.INFO,
                       check=checks.PORT_FORWARDING)]


def forwarders(project: Project, made_internal: Collection[str]) -> Forwarders:
    """Returns the forwarders for the TCP ports with a fixed host port that the services of project publish,
    where each service is only on internal networks, one of which dockscreen made internal. A service's
    ports go through the forwarder of the first such network.

    Raises ValueError for a port that is not a number (ports.port_mapping).

    Parameters:
    - project: the project, hardened
    - made_internal: the keys of the networks that hardening made internal
    """
    routes = []
    for service in project.services:
        keys = [key for key in service.network_keys if key in made_internal]
        if not keys or not all(network.is_internal for network in service.networks):
            continue
        mappings = (ports.port_mapping(service.name, port) for port in service.definition.get("ports") or [])
        routes += [Route(keys[0], mapping) for mapping in mappings if _is_forwardable(mapping)]
    return Forwarders(tuple(routes))


def _is_forwardable(mapping: PortMapping) -> bool:
    """Tells whether the forwarder can publish mapping: a TCP port with a fixed host port."""
    return mapping.protocol == "tcp" and mapping.published is not None


def forwarder_service(network_key: str, routes: Iterable[Route]) -> dict[str, Any]:
    """Returns the definition of the forwarder service for the network whose key is network_key, which
    publishes the ports of routes on their host addresses, 127.0.0.1 where they name none: HAProxy runs as
    the image's unprivileged user, with no capabilities, on that network and on a bridged network of its own.

    Its root file system is not read-only: compose copies a config with content into the container, which
    docker refuses for a read-only one.
    """
    return {
        "image": HAPROXY_IMAGE,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        # HAProxy itself in the foreground, not the image's entrypoint script; it logs to stdout, for docker
        # compose logs
        "entrypoint": ["haproxy", "-db", "-f", HAPROXY_CONFIG_IN_CONTAINER],
        "configs": [{"source": FORWARDER_SERVICE_PREFIX + network_key,
                     "target": HAPROXY_CONFIG_IN_CONTAINER}],
        "networks": {network_key: None, INBOUND_NETWORK_PREFIX + network_key: None},
        "ports": [{"target": route.mapping.published, "published": str(route.mapping.published),
                   "host_ip": route.mapping.host_ip or ports.LOOPBACK, "protocol": "tcp"}
                  for route in routes],
    }


def haproxy_config(routes: Iterable[Route]) -> str:
    """Returns the HAProxy config that listens on the published port of each route and passes each
    connection on to the route's service, on its port in the container.
    """
    sections = [f"\nlisten port-{route.mapping.published}\n"
                f"    bind :{route.mapping.published}\n"
                f"    server {route.mapping.service} {route.mapping.service}:{route.mapping.target}\n"
                for route in routes]
    return HAPROXY_PREAMBLE + "".join(sections)
