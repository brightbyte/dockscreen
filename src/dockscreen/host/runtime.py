"""This module defines the Runtime class, a snapshot of the facts that dockscreen takes from the process it
runs in. The entry point gathers them once.

Everything below the entry points gets these facts as a Runtime, so none of it reads the config file, the
invoking user's ids, the environment or the host's accounts on its own.
"""

import os
import sys
from collections.abc import Collection, Mapping, MutableMapping
from typing import NamedTuple, Self

from dockscreen.host import config, hostusers, idmapping
from dockscreen.host.docker import Docker, DockerNotFoundError
from dockscreen.model.settings import Config, ProxySettings
from dockscreen.util import messages


class Runtime(NamedTuple):
    """Snapshot of the facts that dockscreen takes from the process it runs in, so that nothing below the
    entry points reads the environment, the config file or this host's accounts on its own. It holds the
    settings, the real docker, the host's accounts, and the invoking user's ids, environment and
    directories, and what dockscreen's own options on the command line allow beyond the settings.

    Instances come from load_runtime, at the entry point. The dispatchers apply the own options
    (commands.ownoptions), with with_me_allowed and with_bridge_allowed.

    Attributes:
    - settings: the invoking user's settings (Config)
    - docker: the real docker (Docker)
    - accounts: the accounts on this host (HostAccounts)
    - subordinate: the ranges in /etc/subuid and /etc/subgid (SubordinateRanges)
    - me: the invoking user's real (uid, gid)
    - groups: the invoking user's groups on this host, the primary gid included
    - mapping: the translation between container ids and host ids on the daemon (IdMapping)
    - env: the environment, which compose and docker inherit; it must not be changed in place, and the
      method with_docker_env returns a runtime whose docker passes more variables
    - home: the invoking user's home directory
    - cwd: the directory dockscreen was started in
    - is_me_allowed: whether the command line allows the invoking user's own ids (--allow-me), for the users
      of the containers and services it judges; every policy the command builds reads it (screen.Screener)
    - project_user: the user that the services of a compose project run as where the project chooses none,
      as the command line gives it: ("--as", NAME) or ("--as-me", ""); None to leave the user to the images
      (runoptions.project_user_patch)
    - is_proxy_requested: whether the command line names the proxy in settings.proxy (--proxy), for the
      container of `docker run` and for the services on the networks that dockscreen makes internal
    - egress_filter: the squid config that the command line names as the projects' only way out
      (--egress-filter), which replaces the egress_filter of the settings (egress_filter_for); None for none
    - is_bridge_allowed: whether the command line allows networks that reach outside (--allow-bridge), which
      also sets aside the egress_filter of the settings
    """
    settings: Config
    docker: Docker
    accounts: hostusers.HostAccounts
    subordinate: hostusers.SubordinateRanges
    me: tuple
    groups: frozenset[int]
    mapping: idmapping.IdMapping
    env: MutableMapping
    home: str
    cwd: str
    is_me_allowed: bool = False
    project_user: tuple[str, str] | None = None
    is_proxy_requested: bool = False
    egress_filter: str | None = None
    is_bridge_allowed: bool = False

    @property
    def container_me(self) -> tuple[int, int]:
        """Returns the (uid, gid) that stands for the invoking user inside a container: `me`, except with
        rootless docker, where it is (0, 0)."""
        return self.mapping.me_in_container()

    @property
    def config_file(self) -> str:
        """Returns the path of the invoking user's own config file, which hints point to
        (config.user_file_path)."""
        return config.user_file_path(self.env, self.home)

    def with_docker_env(self, variables: Mapping[str, str]) -> Self:
        """Returns this runtime with variables added to the environment of the commands its docker runs.

        env, this process's own environment, stays as it is.
        """
        return self._replace(docker=self.docker.with_env(variables))

    def with_project_user(self, flag: str, value: str = "") -> Self:
        """Returns this runtime with the user that --as NAME or --as-me gives to a project's services.

        Parameters:
        - flag: `--as` or `--as-me`
        - value: the name that --as gives; "" for --as-me
        """
        return self._replace(project_user=(flag, value))

    def with_requested_proxy(self, proxy: ProxySettings) -> Self:
        """Returns this runtime with proxy as the proxy of its settings, which the command line asks for, as
        --proxy names it.
        """
        return self._replace(settings=self.settings._replace(proxy=proxy), is_proxy_requested=True)

    def with_egress_filter(self, path: str) -> Self:
        """Returns this runtime with path as the squid config for every project, and as their only way out,
        as --egress-filter names it.
        """
        return self._replace(egress_filter=path)

    def with_me_allowed(self) -> Self:
        """Returns this runtime with the invoking user's own ids allowed, as --allow-me allows them."""
        return self._replace(is_me_allowed=True)

    def with_bridge_allowed(self) -> Self:
        """Returns this runtime with "bridge" added to the network_modes of its settings, at the top level,
        so that it applies to every project as a config file that sets it would, as --allow-bridge allows it.
        """
        return self._replace(settings=self.settings.with_network_mode("bridge"), is_bridge_allowed=True)

    def with_allowed_networks(self, patterns: tuple[str, ...]) -> Self:
        """Returns this runtime with patterns, network names or prefixes, added to the allowed_networks of its
        settings, at the top level, so that every project may join those networks as a config file that lists
        them would allow, as --allowed-networks allows them.
        """
        return self._replace(settings=self.settings.with_allowed_networks(patterns))

    def egress_filter_for(self, settings: Config) -> str | None:
        """Returns the squid config that is the only way out of a project with settings, or None if it has
        none: the one --egress-filter names, else the egress_filter of settings, unless --allow-bridge or
        --proxy opens another way out. While there is one, the project may have no network that reaches
        outside some other way, whatever the settings allow (Screener.policy, projectscreening.check).

        Parameters:
        - settings: the settings that apply to the project (sections.effective_settings)
        """
        if self.egress_filter is not None:
            return self.egress_filter
        # the command line is the escape hatch from a filter that the config file sets
        if self.is_bridge_allowed or self.is_proxy_requested:
            return None
        return settings.egress_filter


def load_runtime() -> Runtime:
    """Gathers the Runtime of this process. Raises config.ConfigError for a config file that cannot be
    trusted, and DockerNotFoundError if there is no real docker.

    Creates the user's config file if it is missing (config.load_current). Warns about empty or
    relative PATH entries.
    """
    env = os.environ
    home = os.path.expanduser("~")
    me = (os.getuid(), os.getgid())
    _warn_about_relative_path(env)
    settings = config.load_current(env, home, me[0])
    docker = Docker(_real_docker_path(settings, env))
    accounts = hostusers.HostAccounts()
    return Runtime(
        settings=settings,
        docker=docker,
        accounts=accounts,
        subordinate=hostusers.SubordinateRanges(),
        me=me,
        groups=frozenset({me[1], *os.getgroups()}),
        mapping=idmapping.IdMapping(docker, me, accounts),
        env=env,
        home=home,
        cwd=os.getcwd(),
    )


def _warn_about_relative_path(env: Mapping[str, str]) -> None:
    """Warns if PATH in env has empty or relative entries."""
    # docker, compose and their plugins and credential helpers look up programs on PATH too
    if any(not os.path.isabs(directory) for directory in env.get("PATH", "").split(os.pathsep)):
        messages.print_warning("PATH has empty or relative entries: a project directory can supply the "
                               "programs that docker and compose run")


def _real_docker_path(settings: Config, env: Mapping[str, str],
                      wrappers: Collection[str] | None = None) -> str:
    """Returns the path of the docker to run: the docker that settings names, else the first docker on PATH
    that is not a wrapper. Raises DockerNotFoundError if there is none.

    wrappers: real paths of the wrappers to skip; by default the wrapper that this process was started as.
    """
    if wrappers is None:
        wrappers = {os.path.realpath(sys.argv[0])}
    # not plain "docker" as a fallback: exec would search PATH for it and find the wrapper or ./docker
    docker_path = settings.docker or _find_docker(env, wrappers)
    if not docker_path:
        raise DockerNotFoundError(messages.DOCKER_NOT_FOUND_MESSAGE)
    return docker_path


def _find_docker(env: Mapping[str, str], wrappers: Collection[str]) -> str | None:
    """Returns the first executable `docker` on PATH in env whose real path is not in wrappers, or None.

    This skips empty and relative PATH entries (an empty entry means the current directory): a project
    must not be able to supply the binary dockscreen runs.
    """
    for directory in env.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(directory):
            continue
        candidate = os.path.join(directory, "docker")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK) \
                and os.path.realpath(candidate) not in wrappers:
            return candidate
    return None
