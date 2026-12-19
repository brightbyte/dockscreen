import subprocess

import pytest

from dockscreen.host.docker import Docker, DockerError, DockerNotFoundError, _first_file_of_tar


def test_a_missing_binary_is_docker_not_found(tmp_path):
    docker = Docker(str(tmp_path / "no-docker"))

    with pytest.raises(DockerNotFoundError, match="'docker' not found in PATH"):
        docker.context()
    with pytest.raises(DockerNotFoundError):
        docker.read_file("c1", "/etc/passwd")
    with pytest.raises(DockerNotFoundError):
        docker.start("c1", should_attach=True, should_be_interactive=False, detach_keys=None)


def test_with_env_adds_variables_to_the_environment_of_what_it_runs(monkeypatch):
    seen = []
    def run(cmd, **kwargs):
        seen.append(kwargs.get("env"))
        return subprocess.CompletedProcess(cmd, 0, "default\n", "")

    plain = Docker.new_for_testing(run)
    monkeypatch.setenv("KEPT", "1")

    plain.context()
    plain.with_env({"UID": "7"}).context()

    assert seen[0] is None  # this process's own environment
    assert seen[1]["UID"] == "7" and seen[1]["KEPT"] == "1"
    assert plain.env is None


class Ps:
    """subprocess.run for `docker ps`: its output, and the command."""

    def __init__(self, out="", code=0, err=""):
        self.out, self.code, self.err = out, code, err
        self.commands = []

    def __call__(self, cmd, **kwargs):
        self.commands.append(cmd)
        return subprocess.CompletedProcess(cmd, self.code, self.out, self.err)


def test_label_values_are_read_from_every_container_with_the_label_running_or_not():
    ps = Ps("/a\n\n/b\n")

    assert Docker.new_for_testing(ps).label_values("project", "proj", "dir") == ["/a", "", "/b"]
    assert ps.commands == [["docker", "ps", "--all", "--filter", "label=project=proj", "--format",
                            '{{.Label "dir"}}']]


def test_docker_failing_to_say_is_an_error():
    with pytest.raises(DockerError, match="docker ps failed") as raised:
        Docker.new_for_testing(Ps(code=1, err="daemon down")).label_values("project", "proj", "dir")
    assert raised.value.output == "daemon down"


def test_first_file_of_tar():
    import io
    import tarfile
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        data = b"root:x:0:0\n"
        info = tarfile.TarInfo("passwd")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/shadow"
        archive.addfile(link)
    assert _first_file_of_tar(buffer.getvalue()) == "root:x:0:0\n"
    assert _first_file_of_tar(b"not a tar") is None


def test_networks_are_inspected_together_after_listing_their_ids():
    outputs = iter([("n1\nn2\n", 0), ('[{"Name": "a"}, {"Name": "b"}]', 0)])
    commands = []
    def run(cmd, **kwargs):
        commands.append(cmd)
        out, code = next(outputs)
        return subprocess.CompletedProcess(cmd, code, out, "")

    assert Docker.new_for_testing(run).networks() == [{"Name": "a"}, {"Name": "b"}]
    assert commands[1] == ["docker", "network", "inspect", "--", "n1", "n2"]


def test_networks_fail_when_docker_cannot_list_them():
    def run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, "", "Cannot connect")

    with pytest.raises(DockerError, match="docker network ls failed"):
        Docker.new_for_testing(run).networks()
