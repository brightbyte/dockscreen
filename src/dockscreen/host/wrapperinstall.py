"""This module installs dockscreen as `docker`, and removes it again: a symlink named `docker`, in a directory
on PATH ahead of any other docker, to the dockscreen on PATH.

The installed package has no `docker` command of its own, because it would take the place of the real docker
wherever its directory is on PATH, such as in a virtual environment, without anyone choosing that. This makes
the choice one command.
"""

import os
import shutil
from collections.abc import Mapping
from typing import NamedTuple

DOCKER_NAME = "docker"
DOCKSCREEN_NAME = "dockscreen"


class InstallError(Exception):
    """Exception raised when dockscreen cannot be installed as docker, or the link cannot be removed."""


class LinkChange(NamedTuple):
    """Record of what install or uninstall did with the link.

    Attributes:
    - link: the path of the link named docker
    - target: the dockscreen it points to
    - is_changed: whether the link was created or removed; False if it was there already, or was not there
    """
    link: str
    target: str
    is_changed: bool


def install(directory: str | None, env: Mapping[str, str]) -> LinkChange:
    """Creates a symlink named docker in directory to the dockscreen on PATH, and returns what it did. Leaves
    the link alone if it is there already.

    Raises InstallError if dockscreen is not on PATH, directory is not on PATH, another docker comes before it
    on PATH, or directory has a docker that is not dockscreen.

    Parameters:
    - directory: the directory for the link; None for the directory of the dockscreen on PATH
    - env: the environment, for PATH
    """
    target = _dockscreen_path(env)
    link = _link_path(directory, target)
    path = _path_directories(env)
    link_directory = os.path.dirname(link)
    if link_directory not in path:
        raise InstallError(f"{link_directory} is not on PATH")
    earlier = _other_docker_before(link_directory, path, target)
    if earlier is not None:
        raise InstallError(f"{earlier} comes before {link_directory} on PATH, so `docker` would still run it")
    if os.path.lexists(link):
        if _is_link_to(link, target):
            return LinkChange(link, target, False)
        raise InstallError(f"{link} exists and is not dockscreen")
    try:
        os.symlink(target, link)
    except OSError as e:
        raise InstallError(f"cannot create {link}: {e.strerror}") from e
    return LinkChange(link, target, True)


def uninstall(directory: str | None, env: Mapping[str, str]) -> LinkChange:
    """Removes the symlink named docker in directory, if it is a link to the dockscreen on PATH, and returns
    what it did.

    Raises InstallError if dockscreen is not on PATH, or the docker in directory is not a link to it.

    Parameters:
    - directory: the directory of the link; None for the directory of the dockscreen on PATH
    - env: the environment, for PATH
    """
    target = _dockscreen_path(env)
    link = _link_path(directory, target)
    if not os.path.lexists(link):
        return LinkChange(link, target, False)
    if not _is_link_to(link, target):
        raise InstallError(f"{link} is not a link to dockscreen")
    try:
        os.remove(link)
    except OSError as e:
        raise InstallError(f"cannot remove {link}: {e.strerror}") from e
    return LinkChange(link, target, True)


def _dockscreen_path(env: Mapping[str, str]) -> str:
    """Returns the path of the dockscreen on PATH in env. Raises InstallError if there is none."""
    found = shutil.which(DOCKSCREEN_NAME, path=os.pathsep.join(_path_directories(env)))
    if found is None:
        raise InstallError("dockscreen is not on PATH")
    return found


def _link_path(directory: str | None, target: str) -> str:
    """Returns the path of the link named docker: in directory, or else next to target."""
    return os.path.join(os.path.abspath(directory) if directory else os.path.dirname(target), DOCKER_NAME)


def _path_directories(env: Mapping[str, str]) -> list[str]:
    """Returns the absolute directories on PATH in env, normalized, in order. Relative entries are left out,
    as the search for the real docker leaves them out.
    """
    entries = env.get("PATH", "").split(os.pathsep)
    return [os.path.normpath(entry) for entry in entries if os.path.isabs(entry)]


def _other_docker_before(directory: str, path: list[str], target: str) -> str | None:
    """Returns the first executable docker on path before directory that is not target, or None."""
    for entry in path[:path.index(directory)]:
        candidate = os.path.join(entry, DOCKER_NAME)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK) and not _is_link_to(candidate, target):
            return candidate
    return None


def _is_link_to(path: str, target: str) -> bool:
    """Tells whether path is a symlink that leads to the same file as target."""
    return os.path.islink(path) and os.path.realpath(path) == os.path.realpath(target)
