"""This module defines the parts that the groups of the policy's rules have in common: the base class with
the settings they read, and the interface of the service they judge. It also provides functions for checking
keys against an allowlist and paths against a directory."""

import os
from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Protocol

from dockscreen.model import networking
from dockscreen.model.origin import Origin
from dockscreen.model.settings import SectionMatch
from dockscreen.util import commandline

if TYPE_CHECKING:
    from dockscreen.policy.rules.idrules import IdFacts


class JudgedService(Protocol):
    """Protocol of a service as Policy.check_service judges it. A compose service (project.Service)
    implements it, and so does a container read back as a service (container.Container). It gives the
    service's keys, the directory that the policy judges them against, the user that it runs as if known,
    whether the service reaches host files, and the origin of each key's value.
    """

    @property
    def definition(self) -> dict[str, Any]:
        """Returns its compose service keys."""
        ...

    @property
    def directory(self) -> str | None:
        """Returns the directory that the policy judges its relative paths and bind mounts against. Returns
        None for a container whose directory is not known; then only the configured mount_dirs allow its bind
        mounts. Only a compose service has keys with relative paths (directory_of).
        """
        ...

    @property
    def numeric_user(self) -> tuple[int, int] | None:
        """Returns the (uid, gid) it runs as, if that is known as two numbers by now; else None. The user of
        an image that dockscreen has not decided on yet is not known.
        """
        ...

    @property
    def reaches_host(self) -> bool:
        """Tells whether it reaches host files (mounts.service_reaches_host)."""
        ...

    def origin_of(self, key: str) -> Origin:
        """Returns where the value of key comes from."""
        ...


# Where a project's setting goes, for a hint that has no config file and directory at hand to name.
ANY_PROJECT_SECTION = "in the project's section of the config file"


def allow_hint(addition: str, place: str | None, option_hint: str = "") -> str:
    """Returns the ways to allow something that was refused, joined by "or"; "" if there are none.

    Parameters:
    - addition: what to add to the config file, such as '"bridge" to network_modes'
    - place: where in the config file to add it, such as `in the project's section of the config file`;
      None if the config file cannot allow it
    - option_hint: the command line option that allows it for one run; "" for none
    """
    ways = [option_hint] if option_hint else []
    if place:
        ways.append(f"add {addition} {place}")
    return ", or ".join(ways)


def bridge_hint(place: str | None) -> str:
    """Returns the ways to allow docker's default bridge, or a network that is not internal: the option for
    one run, and adding "bridge" to network_modes at place in the config file (allow_hint).
    """
    option_hint = f"pass {commandline.ALLOW_BRIDGE_OPTION} for this run"
    return allow_hint('"bridge" to network_modes', place, option_hint)


class RuleBase:
    """Base class of the mixins of Policy, not used on its own. It declares the settings that their rules
    read, which Policy holds and documents. It also provides what follows from those settings for every
    group of rules.

    The id rules judge by the settings and host facts about ids (idrules.IdFacts). These are one object,
    ids, for every group of rules to read.
    """
    ids: "IdFacts"
    mount_dirs: tuple
    trust: frozenset[Origin]
    config_file: str | None
    security_opts: tuple
    network_modes: tuple
    allowed_networks: tuple
    own_networks: Mapping[str, bool]
    image_repos: tuple
    publish_addresses: tuple
    privileged_ports: tuple
    configured_user: tuple | None
    allowed_users: tuple
    nobody_range: tuple[int, int]
    default_user: tuple[int, int]
    default_home: str
    default_origin: Origin
    section: SectionMatch

    def mount_roots(self, directory: str | None) -> tuple[str, ...]:
        """Returns the directories that bind mounts may come from, for a project in directory: directory
        first, then the configured mount_dirs. For None, it returns only the configured mount_dirs.

        Parameters:
        - directory: the project directory; None for no known directory
        """
        return (*([directory] if directory is not None else []), *self.mount_dirs)

    def _with_config_hint(self, problem: str, addition: str, directory: str | None,
                          option_hint: str = "") -> str:
        """Returns problem with a hint on allowing it (allow_hint): option_hint, if given, for this run, and
        adding addition to the config file, if there is one: to the section for directory, or to the top
        level if directory is None.
        """
        hint = allow_hint(addition, self._config_place(directory), option_hint)
        return f"{problem}; to allow it, {hint}" if hint else problem

    def _with_bridge_hint(self, problem: str, directory: str | None) -> str:
        """Returns problem with the hint on allowing networks that reach outside the project (bridge_hint),
        naming the config file as _with_config_hint does.
        """
        return f"{problem}; to allow it, {bridge_hint(self._config_place(directory))}"

    def _config_place(self, directory: str | None) -> str | None:
        """Returns where in the config file a setting goes for a project in directory: its section, or the
        top level if directory is None; None if there is no config file to name.
        """
        if not self.config_file:
            return None
        return f'under [projects."{directory}"] in {self.config_file}' if directory is not None \
            else f"in {self.config_file}"

    def _own_network_problems(self, name: str, directory: str | None) -> list[str]:
        """Returns a problem with the network called name, which the compose project in the directory made
        (own_networks), unless it is internal or network_modes allows "bridge": joined from elsewhere, it
        passes as it does for that project's own services.
        """
        if self.own_networks[name] or "bridge" in self.network_modes:
            return []
        problem = f"network {name!r} of this directory's project is not internal, so it reaches outside it"
        return [self._with_bridge_hint(problem, directory)]

    def _external_network_problems(self, name: str, directory: str | None, option_hint: str = ""
                                   ) -> list[str]:
        """Returns a problem unless allowed_networks allows the network called name, by name or prefix
        (networking.matches_network_pattern), which the project or the command line joins but did not make.
        The problem's hint names option_hint, if given, as the way to allow it for one run
        (_with_config_hint).
        """
        if networking.matches_network_pattern(name, self.allowed_networks):
            return []
        return [self._with_config_hint(f"external network {name!r} may belong to another project",
                                       f"{name!r} to allowed_networks", directory, option_hint)]

    def _outside_problem(self, subject: str, directory: str | None) -> str:
        """Returns the problem that subject is outside the mount roots of a project in directory, with a hint
        on allowing it in the config file. directory is None if no directory is known.
        """
        return self._with_config_hint(f"{subject} is outside {_roots_text(directory, self.mount_dirs)}",
                                      "a directory that contains it to mount_dirs", directory)


def unknown_key_problems(mapping: Mapping[str, Any], allowed_keys: Collection[str], key_kind: str,
                         allows_extensions: bool = True) -> list[str]:
    """Returns a problem for each key of mapping not in allowed_keys; `x-` keys pass unless allows_extensions
    is False.

    Parameters:
    - mapping: the keys to check, with their values
    - allowed_keys: the keys that may be there
    - key_kind: names the kind of key in the problems
    - allows_extensions: `x-` keys pass
    """
    return [
        f"{key_kind} {key!r} is not on the allow list"
        for key in mapping
        if key not in allowed_keys and not (allows_extensions and str(key).startswith("x-"))
    ]


def _roots_text(directory: str | None, mount_dirs: Sequence[str]) -> str:
    """Names the mount roots of a project in directory, with mount_dirs, for a message. directory is None if
    no directory is known.
    """
    if directory is None:
        return "the configured mount_dirs" if mount_dirs else "the configured mount_dirs, which are none"
    return f"{directory}" + (" and the configured mount_dirs" if mount_dirs else "")


def directory_of(service: JudgedService) -> str:
    """Returns the directory of a service that has keys with relative paths, which only a compose service
    has. container.as_service reads a container's requests back without relative paths, so the directory of
    a container may be unknown.
    """
    assert service.directory is not None, "only a compose service has keys with relative paths"
    return service.directory


def is_inside_any(path: str, roots: Iterable[str]) -> bool:
    """Tells whether path is inside one of roots (is_inside)."""
    return any(is_inside(path, root) for root in roots)


def is_inside(path: str, root: str) -> bool:
    """Tells whether path, resolved relative to root and through symlinks, is root or below it.

    Docker follows symlinks when it mounts or reads a path, so a project that contains `data -> /` must not
    pass with `./data`. Resolving also undoes `..` and repeated slashes. The result holds for the file system
    as it is when the check runs. A container that can write the project could swap a directory for a link
    afterwards (docs/design.md, Known gaps).
    """
    real_root = os.path.realpath(root)
    real_path = os.path.realpath(os.path.join(real_root, path))
    return os.path.commonpath([real_root, real_path]) == real_root
