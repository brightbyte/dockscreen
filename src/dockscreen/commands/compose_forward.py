"""This module implements `docker compose forward`, dockscreen's own command. It forwards the TCP ports that a
project's services publish from this host to their containers, for as long as it runs.

Docker publishes no port of a container that is only on internal networks, and dockscreen makes a project's
networks internal. The host still reaches the containers' own addresses on those networks, so a process on
the host can forward a port to them. Unlike docker, the command listens on the loopback address unless told
otherwise, so that a project's ports do not reach the LAN by default. It looks up a service's container
when a connection comes, and again when connecting fails, so it follows a container that compose recreates.

With rootless docker, the networks are in a namespace of their own, which the host does not reach, so the
command refuses to run there, as it does for another host's daemon.
"""

import asyncio
import contextlib
import errno
import socket
import sys
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, NamedTuple

from dockscreen.commands import helptext
from dockscreen.host.docker import Docker, DockerError, is_remote
from dockscreen.host.runtime import Runtime
from dockscreen.model.project import Project
from dockscreen.policy import ports
from dockscreen.policy.ports import PortMapping
from dockscreen.screen import inspect
from dockscreen.util import commandline, messages

ADDRESS_OPTION = "--address"
LOOPBACK = "127.0.0.1"
PROJECT_LABEL, SERVICE_LABEL = "com.docker.compose.project", "com.docker.compose.service"
USAGE = f"usage: dockscreen compose [compose options] forward [{ADDRESS_OPTION} ADDRESS] [SERVICE...]"
PRIVILEGED_PORT_HELP = ("ports below net.ipv4.ip_unprivileged_port_start need root; lower that sysctl, or "
                        "publish another port")
NOT_REACHABLE_HELP = ("with rootless docker or another host's daemon, the containers' addresses cannot be "
                      "reached from here")
BUFFER_SIZE = 65536

# Connects to a service's container on a port: returns the open stream, or raises OSError.
Connector = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


class Listener(NamedTuple):
    """Record of a socket that listens on this host for one published port. It holds the port mapping and
    the bound socket.

    Attributes:
    - mapping: the port the service publishes
    - socket: the bound socket, which listens on the mapping's port, or on a port the system chose
    """
    mapping: PortMapping
    socket: socket.socket

    @property
    def address(self) -> str:
        """Returns the address and port it listens on, as ADDRESS:PORT."""
        host, port = self.socket.getsockname()[:2]
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def forward(parent_cli: commandline.CommandLine, runtime: Runtime) -> int:
    """Forwards the TCP ports the services publish from this host to their containers, until interrupted.

    It listens on 127.0.0.1, or on the address that --address names, on each port the project publishes,
    and lists them. A port without a number on the host gets a free one. If a port cannot be bound, nothing
    is forwarded. UDP ports are not forwarded. Needs a local, rootful docker.

    Parameters:
    - parent_cli: the compose command line, with `forward` as its command; its arguments are --address and
      the services to forward, none for all
    - runtime: the Runtime of the command
    """
    assert parent_cli.cmd == "forward"
    parsed = _parse_args(parent_cli.args)
    if parsed is None:
        messages.print_notice(USAGE)
        return 2
    address, services = parsed
    global_args = list(parent_cli.lead_args)
    docker = runtime.docker
    if not can_reach_containers(global_args, docker):
        return _stop("forward needs a local, rootful docker", NOT_REACHABLE_HELP)
    loaded = project_ports(global_args, runtime, services)
    if loaded is None:
        return 1
    project, mappings = loaded
    for mapping in mappings:
        if mapping.protocol != "tcp":
            messages.print_notice(messages.Message(messages.WARN,
                                                   f"service {mapping.service}: {mapping} not forwarded"))
    tcp_mappings = [m for m in mappings if m.protocol == "tcp"]
    if not tcp_mappings:
        messages.print_notice("no ports to forward")
        return 1
    listeners = _bind_all(tcp_mappings, address)
    if listeners is None:
        return 1
    for listener in listeners:
        messages.print_line(f"{listener.address} -> {listener.mapping.service}:{listener.mapping.target}")
    sys.stdout.flush()  # the listing must show now, though stdout may be a pipe and the command runs on
    connect = _connector(docker, project.definition.get("name", ""))
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_serve(listeners, connect))
    return 0


def can_reach_containers(global_args: Sequence[str], docker: Docker) -> bool:
    """Tells whether this host reaches the containers' own addresses: the daemon is this host's own, and
    rootful.

    Parameters:
    - global_args: the compose options before the subcommand
    - docker: the docker to ask
    """
    return not is_remote(global_args, docker) and not docker.is_rootless()


def project_ports(global_args: Sequence[str], runtime: Runtime, services: Sequence[str]
                  ) -> tuple[Project, list[PortMapping]] | None:
    """Returns the project that global_args select and the ports its services publish, or None after
    printing why there are none to give.

    Parameters:
    - global_args: the compose options before the subcommand, which select the project
    - runtime: the Runtime of the command
    - services: the services whose ports to give; empty for all
    """
    try:
        project = inspect.project(global_args, runtime)
        mappings = ports.published_ports(project.definition, services)
    except DockerError as e:
        messages.print_notice(e)
        return None
    except inspect.ProjectRefusal as e:
        for found in e.findings:
            messages.print_notice(found)
        return None
    except ValueError as e:
        _stop(str(e))
        return None
    unknown_services = sorted(set(services) - set(project.definition.get("services") or {}))
    if unknown_services:
        _stop(f"no such service: {', '.join(unknown_services)}")
        return None
    return project, mappings


def _stop(text: str, help: str | None = None) -> int:
    """Prints text as the reason the command stops, with help, and returns the exit status 1."""
    messages.print_notice(messages.Message(messages.BAD, text, help))
    return 1


def _parse_args(args: Sequence[str]) -> tuple[str, list[str]] | None:
    """Returns the address to listen on and the services that args name, or None if args are not
    `[--address ADDRESS] [SERVICE...]`.
    """
    address, services = LOOPBACK, []
    remaining = list(args)
    while remaining:
        arg = remaining.pop(0)
        if arg == ADDRESS_OPTION and remaining:
            address = remaining.pop(0)
        elif arg.startswith(f"{ADDRESS_OPTION}="):
            address = arg.partition("=")[2]
        elif arg.startswith("-") or not arg:
            return None
        else:
            services.append(arg)
    return (address, services) if address else None


def _bind_all(mappings: Sequence[PortMapping], address: str) -> list[Listener] | None:
    """Returns a listening socket on address for each of mappings, or None after printing why one could not
    be bound. Then no socket stays open.
    """
    listeners: list[Listener] = []
    for mapping in mappings:
        try:
            listeners.append(Listener(mapping, _listening_socket(address, mapping.published or 0)))
        except OSError as e:
            for listener in listeners:
                listener.socket.close()
            messages.print_notice(_bind_failure(mapping, address, e))
            return None
    return listeners


def _listening_socket(address: str, port: int) -> socket.socket:
    """Returns a TCP socket that listens on address and port; raises OSError if it cannot."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((address, port))
        sock.listen()
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock


def _bind_failure(mapping: PortMapping, address: str, error: OSError) -> messages.Message:
    """Returns the message that says why the port of mapping could not be bound on address."""
    is_privileged = error.errno == errno.EACCES and mapping.published is not None and mapping.published < 1024
    text = f"service {mapping.service}: cannot listen on {address}:{mapping.published or 0}: {error.strerror}"
    return messages.Message(messages.BAD, text, PRIVILEGED_PORT_HELP if is_privileged else None)


def _connector(docker: Docker, project_name: str) -> Connector:
    """Returns the function that connects to a port of a service's container in the project called
    project_name. It looks the container's address up once, and again when connecting fails.
    """
    addresses: dict[str, str] = {}

    async def connect(service: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if service in addresses:
            with contextlib.suppress(OSError):
                return await asyncio.open_connection(addresses[service], port)
        address = await asyncio.to_thread(_container_address, docker, project_name, service)
        if address is None:
            raise OSError(f"service {service} has no running container")
        addresses[service] = address
        return await asyncio.open_connection(address, port)

    return connect


def _container_address(docker: Docker, project_name: str, service: str) -> str | None:
    """Returns an IPv4 address of a running container of the service, or None if it has none."""
    try:
        for container in docker.running_containers({PROJECT_LABEL: project_name, SERVICE_LABEL: service}):
            address = address_of(docker.inspect_container(container))
            if address:
                return address
    except DockerError:
        return None
    return None


def address_of(container: dict[str, Any]) -> str | None:
    """Returns the first IPv4 address that `docker container inspect` gives for the container, or None."""
    networks = (container.get("NetworkSettings") or {}).get("Networks") or {}
    return next((n["IPAddress"] for n in networks.values() if (n or {}).get("IPAddress")), None)


async def _serve(listeners: Sequence[Listener], connect: Connector) -> None:
    """Accepts connections on listeners and relays each to its service's container, until cancelled."""
    servers = [await asyncio.start_server(_handler(listener.mapping, connect), sock=listener.socket)
               for listener in listeners]
    await asyncio.gather(*(server.serve_forever() for server in servers))


def _handler(mapping: PortMapping, connect: Connector
             ) -> Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]:
    """Returns the handler that relays a connection to the port of mapping on its service's container."""

    async def handle(client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        try:
            container_reader, container_writer = await connect(mapping.service, mapping.target)
        except OSError as e:
            messages.print_notice(messages.Message(messages.WARN, f"service {mapping.service}: {e}"))
            client_writer.close()
            return
        try:
            await asyncio.gather(_pipe(client_reader, container_writer),
                                 _pipe(container_reader, client_writer))
        finally:
            container_writer.close()
            client_writer.close()

    return handle


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Copies reader to writer until reader ends, then ends writer's side of the connection, so that the
    other direction can still finish.
    """
    with contextlib.suppress(ConnectionError):
        while data := await reader.read(BUFFER_SIZE):
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()


def help(name: str) -> helptext.HelpTopic:
    """Returns the help of the command name, from the docstring of forward.

    Parameters:
    - name: the command, as the dispatcher knows it
    """
    address_help = helptext.HelpOption(f"{ADDRESS_OPTION} ADDRESS", f"Listen on ADDRESS, not {LOOPBACK}")
    return helptext.command_topic(name, forward, options=(address_help,))
