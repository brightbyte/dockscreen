"""Feature: `compose list-ports` and `compose forward` reach the ports that internal networks do not publish

Rules (compose_list_ports, compose_forward):
- list-ports lists, for each port a service publishes, where this host reaches it now: the address docker
  bound, or the container's own address on its internal network;
- a service without a running container is listed as such;
- forward listens on 127.0.0.1 for each port the services publish, lists them, and relays each connection
  to the service's container until it is interrupted;
- forward stops before it forwards anything if a port cannot be bound.

The scenarios start one container of their own (given_running_service): these commands act on running
containers, which no hand-off would make.
"""

import queue
import signal
import socket
import threading
import urllib.request

import pytest
from realdocker import NGINX_UNPRIVILEGED, require
from steps import (
    given_image,
    given_running_service,
    given_service,
    then_said,
    then_status,
    when_dockscreen,
)

pytestmark = pytest.mark.e2e

NGINX_PORT = 8080  # where nginx-unprivileged listens, as user 101


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def given_published_web(world, port):
    given_image(world, NGINX_UNPRIVILEGED)
    given_service(world, "web", image=NGINX_UNPRIVILEGED, ports=[f"{port}:{NGINX_PORT}"])


def require_rootful(world):
    options = world.docker("info", "--format", "{{json .SecurityOptions}}").stdout
    require("rootless" not in options, "docker is rootless: the host cannot reach the containers' addresses")


def test_list_ports_gives_the_container_address_of_a_port_that_is_not_published(world):
    require_rootful(world)
    given_published_web(world, free_port())
    address = given_running_service(world, "web", NGINX_UNPRIVILEGED)
    when_dockscreen(world, "compose", "list-ports")
    then_status(world, 0)
    then_said(world, f"{address}:{NGINX_PORT} -> web:{NGINX_PORT}/tcp (container address, not published)")


def test_list_ports_says_when_a_service_has_no_running_container(world):
    given_published_web(world, free_port())
    when_dockscreen(world, "compose", "list-ports")
    then_status(world, 0)
    then_said(world, f"web:{NGINX_PORT}/tcp: no running container")


def test_forward_relays_a_port_to_the_services_container(world):
    require_rootful(world)
    port = free_port()
    given_published_web(world, port)
    given_running_service(world, "web", NGINX_UNPRIVILEGED)
    process = world.start("compose", "forward")
    try:
        listed = _first_line(process, timeout=60)
        assert listed.strip() == f"127.0.0.1:{port} -> web:{NGINX_PORT}", listed
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=10) as response:
            assert response.status == 200 and b"nginx" in response.read()
    finally:
        process.send_signal(signal.SIGINT)  # our own child, which Popen still holds
        _, stderr = process.communicate(timeout=30)
    assert process.returncode == 0, stderr


def test_forward_stops_when_a_port_cannot_be_bound(world):
    require_rootful(world)  # forward refuses rootless docker before it binds anything
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]
        given_published_web(world, port)
        when_dockscreen(world, "compose", "forward")
    then_status(world, 1)
    then_said(world, f"service web: cannot listen on 127.0.0.1:{port}")


def _first_line(process, timeout):
    """Returns the first line process prints on stdout, or fails after timeout seconds."""
    lines: queue.Queue[str] = queue.Queue()
    threading.Thread(target=lambda: lines.put(process.stdout.readline()), daemon=True).start()
    try:
        return lines.get(timeout=timeout)
    except queue.Empty:
        raise AssertionError(f"forward listed nothing within {timeout}s") from None
