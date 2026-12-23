"""This module provides functions for working out the defaults to add to every service of a compose config.
They come as substitutions, together with the substitutions that replace the user names in the config by
their ids on this host (Policy.resolve_user_names). The module also provides the same defaults as an
amendment, for a container that `docker run` or `create` makes.

A project does not have to set these itself: a service without `cap_drop: [ALL]` or `no-new-privileges`
gets them. A project cannot weaken them either, because the policy still refuses `cap_add` and
`no-new-privileges:false`. The changes are a ProjectPatch (see projectpatch); `audit` reports them, and so
does every run.

A service that builds its image loses `pull_policy: build`, with which compose would rebuild the image on
every `up`: dockscreen builds only when the command line asks for it (imageusers), and compose must not
build behind its back. `--build` still rebuilds.

A port that names no host address is published on 127.0.0.1 only, instead of docker's every address, the
LAN included. The policy refuses other addresses unless the config allows them (publish_addresses).

Every network the project makes becomes internal, unless the config file allows "bridge" in network_modes: a
container then reaches only the containers of its project, and the host's address on the network
(hostgateway). External networks stay as they are.

The defaults are the second line of defense behind the user rules. no-new-privileges keeps a setuid binary of
the image from making the checked user root. Without capabilities, a process that became root anyway cannot
override the permissions of mounted host files (rules.servicerules, CAP_DROP).
"""

import json
from typing import Any

from dockscreen.model.origin import Origin
from dockscreen.model.project import Project
from dockscreen.policy import ports
from dockscreen.policy.commandlinepatch import Amendment, CommandLinePatch
from dockscreen.policy.notice import Notice, NoticeSeverity
from dockscreen.policy.policy import Policy
from dockscreen.policy.projectpatch import ProjectPatch, Substitution, SubstitutionGroup
from dockscreen.policy.rules import base, buildrules
from dockscreen.policy.rules.servicerules import CAP_DROP, SECURITY_OPT, drops_all, has_no_new_privileges


def changes(project: Project, policy: Policy) -> ProjectPatch:
    """Returns the patch that adds dockscreen's defaults to every service of project. The patch also resolves
    user names to ids (Policy.resolve_user_names).

    Parameters:
    - project: the project, as compose resolves it
    - policy: the policy whose rules resolve the names
    """
    patch = ProjectPatch()
    for service in project.services:
        name, definition = service.name, service.definition
        default_patch = ProjectPatch.of([*_default_substitutions(name, definition),
                                         *_build_policy_substitutions(name, definition),
                                         *_loopback_port_substitutions(name, definition)])
        patch += policy.resolve_user_names(name, definition) + default_patch
    if "bridge" not in policy.network_modes:
        patch += ProjectPatch.of(_internal_network_substitutions(project))
    return patch


def container_defaults() -> CommandLinePatch:
    """Returns the patch that adds the defaults to a container that `docker run` or `create` makes. The patch
    puts the defaults before the command line's own options, so that those options can override the
    defaults.
    """
    args = (f"--cap-drop={CAP_DROP}", f"--security-opt={SECURITY_OPT}")
    notice = Notice(f"added {' '.join(args)}", NoticeSeverity.INFO, help=CONTAINER_DEFAULTS_HELP)
    return CommandLinePatch.of([Amendment(args, notice)])


def _default_substitutions(name: str, service: dict[str, Any]) -> list[Substitution]:
    """Returns the substitutions that add cap_drop ALL and no-new-privileges where the service lacks them.

    Where the service sets nothing, the substitutions are routine, and dockscreen reports them for all
    services in one line. Where the service sets the key itself, dockscreen extends the service's choice,
    which is notable.
    """
    substitutions = []
    if not drops_all(service.get("cap_drop")):
        substitutions.append(_default_substitution(name, "cap_drop", service.get("cap_drop"), CAP_DROP,
                                                   f"lacks {CAP_DROP}"))
    if not has_no_new_privileges(service.get("security_opt")):
        substitutions.append(_default_substitution(name, "security_opt", service.get("security_opt"),
                                                   SECURITY_OPT, "lacks no-new-privileges"))
    return substitutions


def _build_policy_substitutions(name: str, service: dict[str, Any]) -> list[Substitution]:
    """Returns the substitution that replaces `pull_policy: build` by compose's default, missing, if the
    service builds its image with that policy.
    """
    if "build" not in service or service.get("pull_policy") != "build":
        return []
    text = f"pull_policy: build followed only with --build, since {buildrules.UNCHECKED_BUILD_REASON}"
    notice = Notice(text, NoticeSeverity.INFO, help=buildrules.BUILD_REVIEW_HELP)
    return [Substitution(name, "pull_policy", "missing", notice, origin=Origin.DOCKSCREEN)]


def _loopback_port_substitutions(name: str, service: dict[str, Any]) -> list[Substitution]:
    """Returns the substitution that publishes the ports of the service that name no host address on
    127.0.0.1, if it has any.
    """
    entries = service.get("ports") or []
    loopback_entries = [{**entry, "host_ip": ports.LOOPBACK}
                        if isinstance(entry, dict) and not entry.get("host_ip") else entry
                        for entry in entries]
    if loopback_entries == entries:
        return []
    return [Substitution(name, "ports", loopback_entries, group=LOOPBACK_PORTS)]


def _internal_network_substitutions(project: Project) -> list[Substitution]:
    """Returns the substitutions that make internal each network that project makes and that is not internal
    yet.
    """
    return [Substitution(n.key, "internal", True, group=INTERNAL_NETWORKS, section="networks")
            for n in project.networks if not n.is_external and not n.is_internal]


def _default_substitution(name: str, key: str, declared_values: list[Any] | None, value: str,
                          lacks: str) -> Substitution:
    """Returns the substitution that adds value to the list that the service declared for key, if any.
    The key then still holds the project's choice, and the policy judges it as the project's.
    """
    if not declared_values:
        return Substitution(name, key, [value], group=DEFAULTS, origin=Origin.DOCKSCREEN)
    text = f"{key} {lacks}; added {json.dumps([value])}"
    notice = Notice(text, NoticeSeverity.WARNING, help=NOT_REMOVABLE_REASON)
    return Substitution(name, key, [*declared_values, value], notice)


NOT_REMOVABLE_REASON = ("dockscreen always adds it, and cap_add is refused: a service that needs more cannot "
                        "run")
DEFAULTS_HELP = ("a service that needs a capability or a setuid program fails, and cap_add is refused: "
                 "it cannot run under dockscreen")
CONTAINER_DEFAULTS_HELP = ("a program that needs a capability or setuid fails: add --cap-add or "
                           "--security-opt yourself, which override these")


INTERNAL_NETWORKS = SubstitutionGroup(
    "made networks {names} internal: they reach only the project's containers",
    "nothing outside the project can be reached, and ports are published only through dockscreen's "
    "forwarders: to allow that, " + base.bridge_hint(base.ANY_PROJECT_SECTION))

LOOPBACK_PORTS = SubstitutionGroup(
    f"services {{names}} publish their ports on {ports.LOOPBACK} only, where they name no address",
    "to publish on another address, name it in ports, and allow it with publish_addresses in the config "
    "file")

DEFAULTS = SubstitutionGroup(
    f'added cap_drop: ["{CAP_DROP}"] and security_opt: ["{SECURITY_OPT}"] where missing, '
    "in services {names}", DEFAULTS_HELP)


def defaults_note() -> str:
    """Returns one general sentence about the defaults for generated files, instead of a line per service."""
    return (f'dockscreen also adds cap_drop: ["{CAP_DROP}"] and security_opt: ["{SECURITY_OPT}"] to every '
            "service that lacks them, resolves user and group names to ids on this host, runs a "
            "service that sets no user as the configured default user when its image would run as root, "
            f"publishes ports that name no address on {ports.LOOPBACK}, "
            'and makes the project\'s networks internal unless network_modes allows "bridge", '
            "so these are not repeated here")
