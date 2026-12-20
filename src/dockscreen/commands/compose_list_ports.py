"""This module implements `docker compose list-ports`, dockscreen's own command. It lists where this host
reaches the ports that a project's services publish, as docker has them now.

A port docker published is reached on the address and port docker bound. Docker publishes no port of a
container that is only on internal networks; such a port is reached on the container's own address, which
the host reaches through the bridge, unless docker is rootless or another host's.
"""

from typing import Any

from dockscreen.commands import compose_forward, helptext
from dockscreen.host.docker import Docker, DockerError
from dockscreen.host.runtime import Runtime
from dockscreen.model.project import PROJECT_LABEL, SERVICE_LABEL
from dockscreen.policy.ports import PortMapping
from dockscreen.util import commandline, messages

USAGE = "usage: dockscreen compose [compose options] list-ports [SERVICE...]"
ALL_ADDRESSES = frozenset({"", "0.0.0.0", "::"})
ALL_ADDRESSES_HELP = "other hosts reach it too; publish it on 127.0.0.1 to keep it on this host"
UNPUBLISHED_HELP = "`docker compose forward` forwards it to 127.0.0.1"
UNREACHABLE_HELP = ("with rootless docker or another host's daemon, the container's address cannot be "
                    "reached from here; `docker compose forward` does not help either")


def list_ports(parent_cli: commandline.CommandLine, runtime: Runtime) -> int:
    """Lists where this host reaches the ports that the services publish, as docker has them now.

    A port docker published is listed with the address and port docker bound; one bound on all addresses
    is reachable from other hosts too. A port docker did not publish, because the service is only on
    internal networks, is listed with the container's own address and port.

    Parameters:
    - parent_cli: the compose command line, with `list-ports` as its command; its arguments are the services
      to list, none for all
    - runtime: the Runtime of the command
    """
    assert parent_cli.cmd == "list-ports"
    services = list(parent_cli.args)
    if any(arg.startswith("-") or not arg for arg in services):
        messages.print_notice(USAGE)
        return 2
    global_args = list(parent_cli.lead_args)
    loaded = compose_forward.project_ports(global_args, runtime, services)
    if loaded is None:
        return 1
    project, mappings = loaded
    docker = runtime.docker
    is_reachable = compose_forward.can_reach_containers(global_args, docker)
    try:
        lines = [line for mapping in mappings
                 for line in _lines(mapping, docker, project.definition.get("name", ""), is_reachable)]
    except DockerError as e:
        messages.print_notice(e)
        return 1
    for line in lines:
        messages.print_line(line)
    return 0


def _lines(mapping: PortMapping, docker: Docker, project_name: str, is_reachable: bool
           ) -> list[messages.Message]:
    """Returns the lines that say where the port of mapping is reached, one per binding of each running
    container of its service. Raises DockerError if docker cannot say.

    Parameters:
    - mapping: the port the service publishes
    - docker: the docker to ask
    - project_name: the name of the project
    - is_reachable: whether this host reaches the containers' own addresses
    """
    labels = {PROJECT_LABEL: project_name, SERVICE_LABEL: mapping.service}
    containers = [docker.inspect_container(c) for c in docker.running_containers(labels)]
    if not containers:
        return [messages.Message(messages.WARN, f"{mapping.service}:{_port(mapping)}: no running container")]
    lines = []
    for container in containers:
        name = mapping.service if len(containers) == 1 else str(container.get("Name", "")).lstrip("/")
        target = f"{name}:{_port(mapping)}"
        bindings = ((container.get("NetworkSettings") or {}).get("Ports") or {}).get(_port(mapping)) or []
        for binding in bindings:
            host_ip = binding.get("HostIp") or ""
            if host_ip in ALL_ADDRESSES:
                lines.append(messages.Message(
                    messages.WARN, f"{_address(host_ip or '0.0.0.0', binding.get('HostPort'))} -> {target} "
                    "(all addresses)", ALL_ADDRESSES_HELP))
            else:
                lines.append(messages.Message(messages.GOOD,
                                              f"{_address(host_ip, binding.get('HostPort'))} -> {target}"))
        if not bindings:
            lines.append(_unpublished_line(container, mapping, target, is_reachable))
    return lines


def _unpublished_line(container: dict[str, Any], mapping: PortMapping, target: str, is_reachable: bool
                      ) -> messages.Message:
    """Returns the line for a port that docker did not publish: the container's own address, if this host
    reaches it.
    """
    address = compose_forward.address_of(container) if is_reachable else None
    if address is None:
        return messages.Message(messages.WARN, f"{target}: not published", UNREACHABLE_HELP)
    text = f"{_address(address, mapping.target)} -> {target} (container address, not published)"
    return messages.Message(messages.ROUTINE, text, UNPUBLISHED_HELP)


def _port(mapping: PortMapping) -> str:
    """Returns the container port of mapping as docker names it, such as `80/tcp`."""
    return f"{mapping.target}/{mapping.protocol}"


def _address(host: str, port: object) -> str:
    """Returns host and port as HOST:PORT, with an IPv6 host in brackets."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def help(name: str) -> helptext.HelpTopic:
    """Returns the help of the command name, from the docstring of list_ports.

    Parameters:
    - name: the command, as the dispatcher knows it
    """
    return helptext.command_topic(name, list_ports)
