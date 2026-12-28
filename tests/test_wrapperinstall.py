import os

import pytest

from dockscreen.host import wrapperinstall


def executable(directory, name):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    return path


def path_env(*directories):
    return {"PATH": os.pathsep.join(str(directory) for directory in directories)}


@pytest.fixture
def host(tmp_path):
    """A dockscreen in bin, and a real docker in usr, after it on PATH."""
    dockscreen = executable(tmp_path / "bin", "dockscreen")
    executable(tmp_path / "usr", "docker")
    return tmp_path, dockscreen, path_env(tmp_path / "bin", tmp_path / "usr")


def test_install_links_docker_to_dockscreen_next_to_it(host):
    tmp_path, dockscreen, env = host

    change = wrapperinstall.install(None, env)

    link = tmp_path / "bin" / "docker"
    assert change == (str(link), str(dockscreen), True)
    assert os.readlink(link) == str(dockscreen)


def test_install_into_a_directory_of_choice(host):
    tmp_path, dockscreen, _ = host
    (tmp_path / "front").mkdir()
    env = path_env(tmp_path / "front", tmp_path / "usr", tmp_path / "bin")

    assert wrapperinstall.install(str(tmp_path / "front"), env).is_changed
    assert os.path.realpath(tmp_path / "front" / "docker") == str(dockscreen)


def test_install_twice_changes_nothing(host):
    _, _, env = host
    wrapperinstall.install(None, env)

    assert not wrapperinstall.install(None, env).is_changed


@pytest.mark.parametrize("problem", ["not on PATH", "after docker", "other docker", "no dockscreen"])
def test_install_refuses_where_docker_would_not_be_dockscreen(host, problem):
    tmp_path, _, env = host
    directory = None
    if problem == "not on PATH":
        directory = str(tmp_path / "elsewhere")
        (tmp_path / "elsewhere").mkdir()
    elif problem == "after docker":
        env = path_env(tmp_path / "usr", tmp_path / "bin")
    elif problem == "other docker":
        executable(tmp_path / "bin", "docker")
    else:
        env = path_env(tmp_path / "usr")

    with pytest.raises(wrapperinstall.InstallError):
        wrapperinstall.install(directory, env)


def test_uninstall_removes_only_the_link_to_dockscreen(host):
    tmp_path, _, env = host
    wrapperinstall.install(None, env)

    assert wrapperinstall.uninstall(None, env).is_changed
    assert not os.path.lexists(tmp_path / "bin" / "docker")
    assert not wrapperinstall.uninstall(None, env).is_changed

    executable(tmp_path / "bin", "docker")
    with pytest.raises(wrapperinstall.InstallError):
        wrapperinstall.uninstall(None, env)
    assert (tmp_path / "bin" / "docker").exists()
