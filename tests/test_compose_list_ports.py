from fakes import FakeImages, compose_project, docker_dispatch

from dockscreen.model.project import SERVICE_LABEL
from dockscreen.util import messages


class ContainerImages(FakeImages):
    """FakeImages with running containers, by service, as `docker container inspect` describes them."""

    def __init__(self, containers=None, is_rootless=False):
        super().__init__()
        self.containers, self.rootless = containers or {}, is_rootless

    def is_rootless(self):
        return self.rootless

    def running_containers(self, labels):
        service = labels[SERVICE_LABEL]
        return [f"{service}#{n}" for n in range(len(self.containers.get(service, [])))]

    def inspect_container(self, ref):
        service, _, n = ref.partition("#")
        return self.containers[service][int(n)]


def container(name, address, ports=None):
    return {"Name": f"/{name}", "NetworkSettings": {"Networks": {"p_default": {"IPAddress": address}},
                                                    "Ports": ports or {}}}


def project(**services):
    return {"name": "p",
            "services": {name: {"image": "x:1", "ports": ports} for name, ports in services.items()}}


def list_ports(tmp_path, config, images, *args):
    runtime, _ = compose_project(tmp_path, config, images)
    return docker_dispatch(["compose", "list-ports", *args], runtime)


def report(out):
    return [line[1:] for line in out.splitlines()]


def test_each_port_is_listed_where_docker_has_it(tmp_path, capsys):
    images = ContainerImages({
        "web": [container("p-web-1", "172.31.9.2",
                          {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
                           "443/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8443"},
                                       {"HostIp": "::", "HostPort": "8443"}]})],
        "app": [container("p-app-1", "172.31.9.3")]})
    config = project(web=[{"target": 80, "published": "8080"}, {"target": 443, "published": "8443"}],
                     app=[{"target": 3000, "published": "3000"}], db=[{"target": 5432}])

    assert list_ports(tmp_path, config, images) == 0

    assert report(capsys.readouterr().out) == [
        f"{messages.GOOD} 127.0.0.1:8080 -> web:80/tcp",
        f"{messages.WARN} 0.0.0.0:8443 -> web:443/tcp (all addresses)",
        f"{messages.WARN} [::]:8443 -> web:443/tcp (all addresses)",
        f"{messages.ROUTINE} 172.31.9.3:3000 -> app:3000/tcp (container address, not published)",
        f"{messages.WARN} db:5432/tcp: no running container"]



def test_a_port_that_a_forwarder_publishes_is_listed_for_its_service(tmp_path, capsys):
    images = ContainerImages({
        "web": [container("p-web-1", "172.31.9.2")],
        "dockscreen-forwarder-default": [container(
            "p-dockscreen-forwarder-default-1", "172.31.9.5",
            {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]})]})
    config = {**project(web=[{"target": 80, "published": "8080"}]), "networks": {"default": {}}}

    assert list_ports(tmp_path, config, images) == 0

    assert report(capsys.readouterr().out) == [f"{messages.GOOD} 127.0.0.1:8080 -> web:80/tcp"]


def test_replicas_are_listed_by_container_name(tmp_path, capsys):
    replicas = [container("p-web-1", "172.31.9.2"), container("p-web-2", "172.31.9.4")]
    images = ContainerImages({"web": replicas})

    list_ports(tmp_path, project(web=[{"target": 80}]), images, "web")

    assert [line.split(" ", 1)[1] for line in report(capsys.readouterr().out)] == [
        "172.31.9.2:80 -> p-web-1:80/tcp (container address, not published)",
        "172.31.9.4:80 -> p-web-2:80/tcp (container address, not published)"]


def test_with_rootless_docker_an_unpublished_port_has_no_address(tmp_path, capsys):
    images = ContainerImages({"web": [container("p-web-1", "10.0.2.100")]}, is_rootless=True)

    list_ports(tmp_path, project(web=[{"target": 80}]), images)

    assert report(capsys.readouterr().out) == [f"{messages.WARN} web:80/tcp: not published"]


def test_arguments_other_than_services_are_refused(tmp_path, capsys):
    assert list_ports(tmp_path, project(web=[]), ContainerImages(), "--all") == 2
    assert list_ports(tmp_path, project(web=[]), ContainerImages(), "db") == 1
    assert "no such service: db" in capsys.readouterr().err
