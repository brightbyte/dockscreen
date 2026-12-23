"""Feature: the networks that dockscreen makes internal reach outside only through a proxy

Rules (policy.egressproxy, projectscreening):
- with a squid config, each network that dockscreen makes internal gets a squid of its own, on that network
  and on a bridged network of its own; the services on it reach outside only through that squid, and only
  what the squid config allows;
- compose down removes the squids and their networks, though they are not in the project's own files;
- `--proxy NETWORK[.HOST][:PORT]` puts a `docker run` container on the proxy's network, with the proxy
  variables.

The compose scenarios start the project that dockscreen generated with plain docker compose: whether the
squids work shows only once they run, which no hand-off would make. They label what they start (LABEL), and
remove it after the scenario.
"""

import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from realdocker import ALPINE, require
from steps import (
    LABEL,
    World,
    given_config,
    given_image,
    given_service,
    then_handed_off,
    then_passed,
    then_started_container,
    when_dockscreen,
)

pytestmark = pytest.mark.e2e

ALLOWED_URL, DENIED_URL = "http://example.com/", "http://example.org/"
# Lets through requests to the host of ALLOWED_URL, and nothing else
SQUID_CONFIG = """http_port 3128
acl allowed dstdomain example.com
http_access allow allowed
http_access deny all
"""
SQUID_SERVICE, OUTSIDE_NETWORK = "dockscreen-squid-default", "dockscreen-outside-default"


def given_squid_config(world: World, text: str = SQUID_CONFIG) -> Path:
    """Given a squid config beside the config file, which names it; returns its path.

    Only you may be able to change it, and squid, which runs as nobody, must be able to read it.
    """
    directory = world.config_file.parent
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = directory / "squid.conf"
    path.write_text(text)
    path.chmod(0o644)
    given_config(world, "squid_config = 'squid.conf'")
    return path


def given_a_daemon_with_health_start_intervals(world: World) -> None:
    """Given a daemon that knows a healthcheck's start_interval, which the squids have: Docker 25 or newer."""
    version = world.docker("version", "--format", "{{.Server.Version}}").stdout.strip()
    major = version.split(".")[0]
    require(major.isdigit() and int(major) >= 25, f"docker {version} is older than 25, which the squids need")


def given_internet(world: World) -> None:
    """Given that this host reaches ALLOWED_URL and DENIED_URL, as the squid has to."""
    for url in (ALLOWED_URL, DENIED_URL):
        try:
            urllib.request.urlopen(url, timeout=10).close()
        except urllib.error.HTTPError:
            pass  # an answer, even a refusal of urllib's user agent, is reaching the host
        except OSError as e:
            require(False, f"this host does not reach {url}: {e}")


def when_compose_starts_the_generated_project(world: World) -> None:
    """When plain docker compose starts the project as dockscreen handed it on, and waits until it is
    healthy. Everything it makes is labelled, and its containers and networks are removed after the scenario.
    """
    project = then_handed_off(world).compose_file
    given_image(world, project["services"][SQUID_SERVICE]["image"])
    for service in project["services"].values():
        service["labels"] = {**(service.get("labels") or {}), LABEL: "1"}
    for key in project["networks"]:
        project["networks"][key] = {**(project["networks"][key] or {}), "labels": {LABEL: "1"}}
    generated = world.base / "generated.yaml"
    generated.write_text(json.dumps(project))
    try:
        started = world.docker("compose", "--project-directory", str(world.project_dir), "-f", str(generated),
                               "up", "--detach", "--wait")
        assert started.status == 0, started.stderr
    finally:
        world.containers += project_resources(world, "ps", "--all")
        world.networks += project_resources(world, "network", "ls")


def project_resources(world: World, *listing: str) -> list[str]:
    """Returns the ids that the docker listing (`ps --all`, `network ls`) gives for the scenario's project."""
    found = world.docker(*listing, "--quiet", "--filter", f"label=com.docker.compose.project={world.name}")
    return found.stdout.split()


def fetch_from(world: World, service: str, url: str, through_proxy: bool = True) -> int:
    """Returns the exit status of wget fetching url in the running container of service, through the proxy
    variables the container has, or past them.
    """
    container = world.docker("ps", "--quiet", "--filter", f"label=com.docker.compose.project={world.name}",
                             "--filter", f"label=com.docker.compose.service={service}").stdout.strip()
    assert container, f"service {service} has no running container"
    past_proxy = [] if through_proxy else ["env", "-u", "http_proxy", "-u", "HTTP_PROXY"]
    fetched = world.docker("exec", container, *past_proxy, "wget", "-q", "-T", "10", "-O", "/dev/null", url)
    return fetched.status


def test_a_service_on_a_network_made_internal_reaches_only_what_its_squid_allows(world):
    given_a_daemon_with_health_start_intervals(world)
    given_internet(world)
    given_image(world, ALPINE)
    given_squid_config(world)
    given_service(world, "app", command=["sleep", "600"])
    when_dockscreen(world, "compose", "up", "--detach")
    then_passed(world)
    when_compose_starts_the_generated_project(world)
    assert fetch_from(world, "app", ALLOWED_URL) == 0
    assert fetch_from(world, "app", DENIED_URL) != 0  # squid answers 403
    assert fetch_from(world, "app", ALLOWED_URL, through_proxy=False) != 0  # the network is internal


def test_compose_down_removes_the_squid_and_its_network(world):
    given_a_daemon_with_health_start_intervals(world)
    given_image(world, ALPINE)
    given_squid_config(world)
    given_service(world, "app", command=["sleep", "600"])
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


@pytest.mark.parametrize("spec, url", [
    pytest.param("{network}.squid:3129", "http://squid:3129", id="host and port"),
    pytest.param("{network}", "http://{network}:3128", id="the network's name and squid's usual port"),
])
def test_proxy_puts_a_container_on_the_proxys_network_with_the_proxy_variables(world, spec, url):
    network = f"{world.name}_egress"
    created = world.docker("network", "create", "--internal", f"--label={LABEL}=1", network)
    assert created.status == 0, created.stderr
    world.networks.append(network)
    given_image(world, ALPINE)
    when_dockscreen(world, "--proxy", spec.format(network=network), "run", ALPINE, "true")
    then_passed(world)
    container = then_started_container(world)
    assert list(container["NetworkSettings"]["Networks"]) == [network]
    assert f"HTTP_PROXY={url.format(network=network)}" in container["Config"]["Env"]
