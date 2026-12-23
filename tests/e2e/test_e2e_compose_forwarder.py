"""Feature: the ports of services on the networks that dockscreen makes internal are published on loopback

Rules (policy.portforwarder, projectscreening, compose_list_ports):
- each network that dockscreen makes internal, whose services publish TCP ports with a host port, gets a
  forwarder of its own, through which docker publishes those ports on 127.0.0.1 only, whatever address the
  project names;
- list-ports lists such a port for its service, where the forwarder publishes it;
- compose down removes the forwarder and its network, though they are not in the project's own files;
- forward_ports = false in the config leaves the ports unpublished;
- a port that names no address is published on 127.0.0.1, with bridge allowed too, and one that names an
  address other than loopback is refused, unless publish_addresses in the config allows it.

The scenarios that reach a port start the project that dockscreen generated with plain docker compose: whether
the forwarder works shows only once it runs, which no hand-off would make. They label what they start, and
remove it after the scenario. Neither needs a rootful docker: docker publishes the port, as for any other
container.
"""

import json
import socket
import time
import urllib.request

import pytest
from realdocker import PYTHON
from steps import (
    World,
    given_config,
    given_image,
    given_project_section,
    given_service,
    project_resources,
    then_handed_off,
    then_passed,
    then_refused,
    then_said,
    then_status,
    when_compose_starts_the_generated_project,
    when_dockscreen,
)

pytestmark = pytest.mark.e2e

# Where web listens. Python's image runs as root, so web runs as dockscreen's default user, which needs to
# write nothing to serve a directory listing of /
WEB_PORT = 8080
WEB_COMMAND = ["python3", "-m", "http.server", str(WEB_PORT), "--directory", "/"]
FORWARDER_SERVICE = "dockscreen-forwarder-default"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def given_published_web(world: World, port: int) -> None:
    """Given the service web, Python's http.server, which publishes its port on port, naming no address
    (`PORT:TARGET`), which docker alone would publish on every address."""
    given_web(world, f"{port}:{WEB_PORT}")


def given_web(world: World, port_spec: str) -> None:
    """Given the service web, Python's http.server, which publishes its port as port_spec gives it."""
    given_image(world, PYTHON)
    given_service(world, "web", image=PYTHON, command=WEB_COMMAND, ports=[port_spec])


def fetch_status(port: int, timeout: float = 15) -> int:
    """Returns the HTTP status of fetching / from 127.0.0.1 on port. Tries again until timeout runs out, as
    the forwarder resolves web only once web is up.
    """
    deadline = time.monotonic() + timeout
    while True:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as response:
                return response.status
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


def forwarder_bindings(world: World, port: int) -> list[dict[str, str]]:
    """Returns the bindings of port on the running forwarder, as `docker container inspect` gives them."""
    listed = world.docker("ps", "--quiet", "--filter", f"label=com.docker.compose.project={world.name}",
                          "--filter", f"label=com.docker.compose.service={FORWARDER_SERVICE}")
    container = listed.stdout.strip()
    assert container, "the forwarder has no running container"
    inspected = world.docker("container", "inspect", "--format", "{{json .NetworkSettings.Ports}}", container)
    return json.loads(inspected.stdout).get(f"{port}/tcp") or []


def test_a_published_port_is_reached_on_loopback_through_the_forwarder(world):
    port = free_port()
    given_published_web(world, port)
    when_dockscreen(world, "compose", "up", "--detach")
    then_passed(world)
    then_said(world, f"ports web {port}:{WEB_PORT} are published through a forwarder")
    when_compose_starts_the_generated_project(world)
    assert fetch_status(port) == 200
    assert {binding["HostIp"] for binding in forwarder_bindings(world, port)} == {"127.0.0.1"}


def test_list_ports_lists_a_forwarded_port_for_its_service(world):
    port = free_port()
    given_published_web(world, port)
    when_dockscreen(world, "compose", "up", "--detach")
    when_compose_starts_the_generated_project(world)
    when_dockscreen(world, "compose", "list-ports")
    then_status(world, 0)
    then_said(world, f"127.0.0.1:{port} -> web:{WEB_PORT}/tcp")


def test_the_config_can_turn_the_forwarder_off(world):
    port = free_port()
    given_config(world, "forward_ports = false")
    given_published_web(world, port)
    when_dockscreen(world, "compose", "up", "--detach")
    then_passed(world)
    then_said(world, f"ports {port}:{WEB_PORT} not published")
    assert FORWARDER_SERVICE not in then_handed_off(world).compose_file["services"]


def test_compose_down_removes_the_forwarder_and_its_network(world):
    given_published_web(world, free_port())
    when_dockscreen(world, "compose", "up", "--detach")
    when_compose_starts_the_generated_project(world)
    when_dockscreen(world, "compose", "down")
    down = then_handed_off(world, "down")
    generated = world.base / "down.yaml"
    generated.write_text(json.dumps(down.compose_file))
    removed = world.docker("compose", "--project-directory", str(world.project_dir), "-f", str(generated),
                           "--project-name", world.name, "down")
    assert removed.status == 0, removed.stderr
    assert project_resources(world, "ps", "--all") == []
    assert project_resources(world, "network", "ls") == []


def test_with_bridge_allowed_docker_publishes_a_port_that_names_no_address_on_loopback(world):
    port = free_port()
    given_published_web(world, port)
    when_dockscreen(world, "compose", "--allow-bridge", "up", "--detach")
    then_passed(world)
    web = then_handed_off(world).compose_file["services"]["web"]
    assert [(p["published"], p["host_ip"]) for p in web["ports"]] == [(str(port), "127.0.0.1")]


def test_a_port_on_another_address_is_refused_unless_the_config_allows_it(world):
    port = free_port()
    given_web(world, f"0.0.0.0:{port}:{WEB_PORT}")
    when_dockscreen(world, "compose", "up", "--detach")
    then_refused(world, "service web: ports publish on 0.0.0.0, which other hosts can reach")
    given_project_section(world, "publish_addresses = ['0.0.0.0']")
    when_dockscreen(world, "compose", "up", "--detach")
    then_passed(world)
