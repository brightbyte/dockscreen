import asyncio
import errno
import socket

from fakes import FakeImages, compose_project, docker_dispatch

from dockscreen.commands import compose_forward
from dockscreen.commands.compose_forward import Listener
from dockscreen.model.project import SERVICE_LABEL
from dockscreen.policy.ports import PortMapping


class ForwardImages(FakeImages):
    """FakeImages with a rootful daemon, and running containers with the addresses given, by service."""

    def __init__(self, addresses=None, is_rootless=False):
        super().__init__()
        self.addresses, self.rootless = addresses or {}, is_rootless
        self.lookups = 0

    def is_rootless(self):
        return self.rootless

    def running_containers(self, labels):
        self.lookups += 1
        service = labels[SERVICE_LABEL]
        return [service] if service in self.addresses else []

    def inspect_container(self, ref):
        return {"NetworkSettings": {"Networks": {"p_default": {"IPAddress": self.addresses[ref]}}}}


def project(*ports, **service):
    return {"name": "p", "services": {"web": {"image": "x:1", "ports": list(ports), **service}}}


def port(published, target=80, protocol="tcp"):
    return {"target": target, "published": str(published) if published is not None else None,
            "protocol": protocol}


def run_forward(tmp_path, config, *args, images=None, serve=None, monkeypatch=None):
    images = images or ForwardImages()
    runtime, _ = compose_project(tmp_path, config, images)
    if serve:
        monkeypatch.setattr(compose_forward, "_serve", serve)
    return docker_dispatch(["compose", "forward", *args], runtime)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_the_ports_are_bound_on_loopback_and_listed(tmp_path, monkeypatch, capsys):
    bound = []

    async def serve(listeners, connect):
        bound.extend((listener.socket.getsockname(), listener.mapping) for listener in listeners)
        for listener in listeners:
            listener.socket.close()

    published = free_port()
    code = run_forward(tmp_path, project(port(published), port(None, 81), port(None, 53, "udp")),
                       serve=serve, monkeypatch=monkeypatch)

    assert code == 0
    assert [(address[0], mapping.target) for address, mapping in bound] == [("127.0.0.1", 80),
                                                                            ("127.0.0.1", 81)]
    assert bound[0][0][1] == published and bound[1][0][1] != 0  # the system chose the second
    out, err = capsys.readouterr()
    assert f"127.0.0.1:{published} -> web:80" in out and f"127.0.0.1:{bound[1][0][1]} -> web:81" in out
    assert "service web: 53/udp not forwarded" in err


def test_the_address_option_chooses_where_to_listen(tmp_path, monkeypatch):
    bound = []

    async def serve(listeners, connect):
        bound.extend(listener.socket.getsockname()[0] for listener in listeners)
        for listener in listeners:
            listener.socket.close()

    run_forward(tmp_path, project(port(None)), "--address=127.0.0.2", serve=serve, monkeypatch=monkeypatch)

    assert bound == ["127.0.0.2"]


def test_a_port_that_cannot_be_bound_stops_everything(tmp_path, monkeypatch, capsys):
    served = []

    async def serve(listeners, connect):
        served.append(listeners)

    first = free_port()
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        busy = taken.getsockname()[1]
        code = run_forward(tmp_path, project(port(first), port(busy, 81)), serve=serve,
                           monkeypatch=monkeypatch)

    assert code == 1 and not served
    assert f"service web: cannot listen on 127.0.0.1:{busy}" in capsys.readouterr().err
    with socket.socket() as again:
        again.bind(("127.0.0.1", first))  # the first port was let go


def test_a_privileged_port_that_cannot_be_bound_names_the_sysctl_in_helpful_mode():
    denied = OSError(errno.EACCES, "Permission denied")

    message = compose_forward._bind_failure(PortMapping("web", 80, 80, None, "tcp"), "127.0.0.1", denied)
    other = compose_forward._bind_failure(PortMapping("web", 80, 8080, None, "tcp"), "127.0.0.1", denied)

    assert message.text == "service web: cannot listen on 127.0.0.1:80: Permission denied"
    assert "ip_unprivileged_port_start" in message.help and other.help is None


def test_rootless_docker_is_refused(tmp_path, capsys):
    code = run_forward(tmp_path, project(port(8080)), images=ForwardImages(is_rootless=True))

    assert code == 1 and "forward needs a local, rootful docker" in capsys.readouterr().err


def test_bad_arguments_and_unknown_services_are_refused(tmp_path, capsys):
    assert run_forward(tmp_path, project(port(8080)), "--nope") == 2
    assert run_forward(tmp_path, project(port(8080)), "db") == 1
    assert "no such service: db" in capsys.readouterr().err


def test_a_connection_is_relayed_to_the_services_container(capsys):
    images = ForwardImages({"web": "127.0.0.1"})

    async def scenario():
        async def echo(reader, writer):
            writer.write(b"echo:" + await reader.read(100))
            writer.write_eof()

        container = await asyncio.start_server(echo, "127.0.0.1", 0)
        target = container.sockets[0].getsockname()[1]
        listener = Listener(PortMapping("web", target, None, None, "tcp"),
                            compose_forward._listening_socket("127.0.0.1", 0))
        serving = asyncio.ensure_future(compose_forward._serve([listener],
                                                               compose_forward._connector(images, "p")))
        replies = []
        for text in (b"one", b"two"):
            reader, writer = await asyncio.open_connection("127.0.0.1", listener.socket.getsockname()[1])
            writer.write(text)
            writer.write_eof()
            replies.append(await reader.read())
            writer.close()
        serving.cancel()
        container.close()
        return replies

    assert asyncio.run(scenario()) == [b"echo:one", b"echo:two"]
    assert images.lookups == 1  # the address was looked up once


def test_a_service_without_a_running_container_closes_the_connection(capsys):
    async def scenario():
        listener = Listener(PortMapping("web", 80, None, None, "tcp"),
                            compose_forward._listening_socket("127.0.0.1", 0))
        serving = asyncio.ensure_future(
            compose_forward._serve([listener], compose_forward._connector(ForwardImages(), "p")))
        reader, writer = await asyncio.open_connection("127.0.0.1", listener.socket.getsockname()[1])
        reply = await reader.read()
        writer.close()
        serving.cancel()
        return reply

    assert asyncio.run(scenario()) == b""
    assert "service web: service web has no running container" in capsys.readouterr().err


def test_the_listing_is_flushed_before_forwarding_starts(tmp_path, monkeypatch):
    import io
    import sys

    class PipeLike(io.StringIO):
        """A stdout that, like a pipe, shows only what was flushed."""
        shown = ""

        def flush(self):
            self.shown = self.getvalue()

    pipe = PipeLike()
    monkeypatch.setattr(sys, "stdout", pipe)
    shown_while_serving = []

    async def serve(listeners, connect):
        shown_while_serving.append(pipe.shown)
        for listener in listeners:
            listener.socket.close()

    run_forward(tmp_path, project(port(None)), serve=serve, monkeypatch=monkeypatch)

    assert "-> web:80" in shown_while_serving[0]
