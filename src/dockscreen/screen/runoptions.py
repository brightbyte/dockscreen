"""This module provides functions for turning the options of `docker compose run`, and dockscreen's own --as
and --as-me before the compose subcommand, into substitutions on the services they change, with the command
line as their origin, so that the policy can judge the services as they will run.

--as NAME and --as-me before the subcommand give the services that choose no user that user, instead of
their images' (project_user_patch). A service, or a hook, that chooses another user is refused, unless that
user is in the nobody range: the project chose it for a reason, such as who owns the files in its volumes,
while an image's user is the image's default for any project. It is a user from the command line, which the
policy trusts: what the id rules object to in it is a warning, not a refusal.

Compose applies these options to the service itself, from the command line, after reading the project:
`--user` replaces the service's user; `-v` adds a mount; `--cap-add` and `--cap-drop` each add to their own
list, and take the same capabilities out of the other list; `--env-from-file` reads a file on this host,
like an env_file. The other options of `run` set keys that the policy does not restrict.

Compose reads a `-v` source as a bind mount if it starts with `.`, `/` or `~`, and as a named volume
otherwise. Compose leaves the source as it is. The policy judges `~` as the home directory, and a relative
source against the project directory, so that the judged source reaches at least as far as the source that
can run. An `--env-from-file` path is read from the current directory.
"""

import os
from collections.abc import Iterator, Sequence
from typing import TYPE_CHECKING, Any

from dockscreen.host.runtime import Runtime
from dockscreen.model.origin import Origin
from dockscreen.model.project import Project, Service
from dockscreen.policy import checks
from dockscreen.policy.finding import Finding
from dockscreen.policy.notice import Notice
from dockscreen.policy.projectpatch import Persistence, ProjectPatch, Substitution, SubstitutionGroup
from dockscreen.policy.rules.useroptionrules import UserOption
from dockscreen.screen import inspect, userargs
from dockscreen.util import commandline, ids

if TYPE_CHECKING:
    from dockscreen.policy.policy import Policy

USER = ("--user", "-u")
VOLUME = ("--volume", "-v")
ENV_FILE = ("--env-from-file",)


def project_user_option(runtime: Runtime) -> UserOption | None:
    """Returns the user that the command line gives to the project's services (Runtime.project_user), as
    the policy judges it, with its account on this host; None if it gives none.
    """
    if runtime.project_user is None:
        return None
    flag, name = runtime.project_user
    account = runtime.container_me if flag == commandline.AS_ME_OPTION else runtime.accounts.user_ids(name)
    return UserOption(flag, name, account)


def project_user_patch(project: Project, option: UserOption, project_policy: "Policy"
                       ) -> tuple[ProjectPatch, list[Notice]]:
    """Returns the patch that gives the user that option stands for to each service of project that chooses
    no user, instead of its image's user, and the notice of resolving a name to that user. A service that
    chooses that same user gets it from the command line too, so that the policy trusts it as the command
    line's choice.

    Raises inspect.ProjectRefusal if the policy refuses option (Policy.check_user_options), or if a service
    or a hook of project chooses another user outside the nobody range.

    Parameters:
    - project: the project, with the names in its users resolved to ids (Policy.resolve_user_names)
    - option: --as NAME or --as-me, with its account (project_user_option)
    - project_policy: the policy for the project
    """
    refusals = project_policy.check_user_options([option])
    if refusals:
        raise inspect.ProjectRefusal(refusals)
    resolution = project_policy.resolve_user_options([option])[option]
    given = f"{option.flag} {option.value}".rstrip()
    conflicts = [Finding(f"{what} {spec} is not {resolution.user} ({given}); a service keeps the user it "
                         f"chooses, so leave out {given} or the service's user",
                         subject=f"service {service.name}", check=checks.USER_OPTION)
                 for service in project.services for what, spec in _chosen_users(service)
                 if not _is_compatible(spec, option.account, project_policy.nobody_range)]
    if conflicts:
        raise inspect.ProjectRefusal(conflicts)
    group = SubstitutionGroup(f"services {{names}} run as {resolution.user} ({given}), not as their images "
                              "choose",
                              "a program that expects its image's user may fail to write its own files",
                              checks.HARDENED_USER)
    patch = ProjectPatch.of([Substitution(service.name, "user", resolution.user, group=group,
                                          origin=Origin.COMMAND_LINE)
                             for service in project.services
                             if _is_user_given(service.definition.get("user"), option.account)])
    return patch, [resolution.notice] if resolution.notice else []


def _chosen_users(service: Service) -> Iterator[tuple[str, str]]:
    """Yields what chooses a user in service, and the user it chooses: the service's user, and the user of
    each of its post_start and pre_stop hooks that chooses one.
    """
    if service.definition.get("user"):
        yield "user", str(service.definition["user"])
    for key in ("post_start", "pre_stop"):
        for hook in service.definition.get(key) or []:
            if isinstance(hook, dict) and hook.get("user"):
                yield f"{key} user", str(hook["user"])


def _is_user_given(spec: Any, user: tuple[int, int] | None) -> bool:
    """Tells whether the command line gives user to a service that chooses spec: if it chooses none, or that
    same user.
    """
    return not spec or ids.parse_user(str(spec)) == user


def _is_compatible(spec: str, user: tuple[int, int] | None, nobody_range: tuple[int, int]) -> bool:
    """Tells whether a service may choose spec, a user, while the command line gives user to the project:
    spec is user, or in the nobody range. A spec that is not numeric `uid:gid` passes here: the policy
    refuses it anyway (Policy.check_user).
    """
    chosen = ids.parse_user(spec)
    low, high = nobody_range
    return chosen is None or chosen == user or all(low <= n <= high for n in chosen)


def substitutions(user_args: userargs.UserArgs[str], service: Service, runtime: Runtime) -> ProjectPatch:
    """Returns the patch that turns service into the service that `run` runs with the options of user_args.

    Parameters:
    - user_args: the arguments of `run`
    - service: the service that `run` runs
    - runtime: the Runtime of the command; relative paths are read from its current directory, and `~`
      stands for its home directory
    """
    substitutions = []
    definition = service.definition
    if users := _values(user_args, USER):
        substitutions.append(_set(service, "user", users[-1]))  # the last one wins, as in docker
    if mounts := [_mount(spec, runtime.home) for spec in _values(user_args, VOLUME)]:
        substitutions.append(_set(service, "volumes", [*(definition.get("volumes") or []), *mounts]))
    if env_files := [os.path.join(runtime.cwd, path) for path in _values(user_args, ENV_FILE)]:
        substitutions.append(_set(service, "env_file", [*_to_list(definition.get("env_file")), *env_files]))
    added_capabilities = _values(user_args, ("--cap-add",))
    dropped_capabilities = _values(user_args, ("--cap-drop",))
    cap_add, cap_drop = _capabilities(definition, added_capabilities, dropped_capabilities)
    if cap_add != list(definition.get("cap_add") or []):
        substitutions.append(_set(service, "cap_add", cap_add))
    if cap_drop != list(definition.get("cap_drop") or []):
        substitutions.append(_set(service, "cap_drop", cap_drop))
    return ProjectPatch.of(substitutions)


def _values(user_args: userargs.UserArgs[str], options: Sequence[str]) -> list[str]:
    """Returns the values user_args gives to any of options, in their order."""
    return [value for option, value in user_args.values if option in options]


def _set(service: Service, key: str, value: Any) -> Substitution:
    """Returns the substitution that sets key of service to value, from the command line."""
    return Substitution(service.name, key, value, origin=Origin.COMMAND_LINE, persistence=Persistence.RUN)


def _capabilities(definition: dict[str, Any], added_capabilities: list[str],
                  dropped_capabilities: list[str]) -> tuple[list, list]:
    """Returns (cap_add, cap_drop) of the service with definition, once compose applies --cap-add
    (added_capabilities) and --cap-drop (dropped_capabilities). Compose appends each capability to its own
    list and takes it out of the other list, added_capabilities first.
    """
    cap_add, cap_drop = list(definition.get("cap_add") or []), list(definition.get("cap_drop") or [])
    if added_capabilities:
        cap_add = [*cap_add, *added_capabilities]
        cap_drop = [c for c in cap_drop if c not in added_capabilities]
    if dropped_capabilities:
        cap_drop = [*cap_drop, *dropped_capabilities]
        cap_add = [c for c in cap_add if c not in dropped_capabilities]
    return cap_add, cap_drop


def _mount(spec: str, home: str) -> dict[str, Any]:
    """Returns the mount, in compose's long syntax, that a `-v` spec adds.

    A spec with more parts than source, target and options gets no type, and the policy refuses such a
    mount.
    """
    parts = spec.split(":")
    if len(parts) == 1:
        return {"type": "volume", "target": spec}  # an anonymous volume
    if len(parts) > 3:
        return {"source": spec}
    source, target, *options = parts
    if not source.startswith((".", "/", "~")):
        return {"type": "volume", "source": source, "target": target}
    if source.startswith("~"):
        source = home + source[1:]
    mount: dict[str, Any] = {"type": "bind", "source": source, "target": target}
    if "ro" in (options[0].split(",") if options else []):
        mount["read_only"] = True
    return mount


def _to_list(value: Any) -> list[Any]:
    """Returns an env_file value as a list of its entries."""
    if value is None:
        return []
    return [value] if isinstance(value, (str, dict)) else list(value)
