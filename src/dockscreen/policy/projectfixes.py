"""This module provides the fixes of `docker compose harden`. They are a patch that fixes every problem of a
project with a safe automatic fix, for the user to adopt as an override file.

Hardening is different: dockscreen applies it to every run, and refuses what these fixes would fix. These
fixes change what the project says, but only once the user writes them back. A problem without a safe fix
stays as it is, and Policy.check_project reports it on the result.
"""

import copy
import os
from collections.abc import Mapping
from typing import Any

from dockscreen.model.project import Project, Service
from dockscreen.policy import policy
from dockscreen.policy.finding import Finding
from dockscreen.policy.projectpatch import REMOVED, Persistence, ProjectPatch, Substitution
from dockscreen.policy.rules import servicerules
from dockscreen.policy.rules.base import is_inside_any
from dockscreen.policy.rules.userrules import image_finding
from dockscreen.policy.userdecision import UserDecision
from dockscreen.util import ids

# The value that a fix puts into `user`: the invoking user's own ids. dockscreen passes them to compose
# (ids.py) and allows them only with --allow-me. A literal value would only fit the user who ran harden.
USER_TEMPLATE = "${UID}:${GID}"

# The fixed value of each key that has a safe fix, where the policy objects to its value: a replacement, or
# REMOVED. Some values of the removed keys pass, such as `network_mode: none` or `ipc: private`, and removing
# those would widen what the service reaches.
_REPLACEMENTS = {"user": USER_TEMPLATE, "security_opt": [servicerules.SECURITY_OPT],
                 "cap_drop": [servicerules.CAP_DROP],
                 **dict.fromkeys((*servicerules.FORBIDDEN_KEYS, "runtime", *servicerules.NAMESPACE_KEYS),
                                 REMOVED)}


def fixes(project: Project, project_policy: policy.Policy) -> ProjectPatch:
    """Returns the patch that fixes the problems of project that have a mechanical fix. harden writes it out
    (Persistence.PROJECT).

    These problems have a fix: user and group, privileges, host namespaces, and bind mount sources outside the
    project. A source outside the project becomes a placeholder path for the user to edit. Unknown keys,
    volumes, networks, secrets, build contexts and env files have no safe automatic fix. They stay, and
    Policy.check_project reports them on the result.

    Parameters:
    - project: the project, hardened
    - project_policy: the policy that judges it
    """
    return ProjectPatch.of(
        Substitution(service.name, key, value, persistence=Persistence.PROJECT)
        for service in project.services
        for key, value in _service_fixes(service, project_policy.for_service(service.name),
                                         project.directory).items()
        if value is not None)


def _service_fixes(service: Service, service_policy: policy.Policy, directory: str) -> dict[str, Any]:
    """Returns the fixed value of each key of service that has a fix, REMOVED for a key to remove, and None
    for a key that needs no fix.

    Parameters:
    - service: the service, hardened
    - service_policy: the policy that judges it
    - directory: the project directory
    """
    definition = service.definition
    # A key that the hardened service lacks needs no fix: a service without a user runs as its image's, which
    # the image's decision judges (image_user_fixes), and hardening adds the others
    replaced = {key: value for key, value in _REPLACEMENTS.items()
                if key in definition
                and servicerules.SERVICE_CHECKS[key](service_policy, definition[key], service)}
    return {
        **replaced,
        "volumes_from": _fixed_volumes_from(definition.get("volumes_from")),
        "volumes": _fixed_volumes(definition.get("volumes"), service_policy, directory),
    }


def _fixed_volumes_from(volumes_from: list[str] | None) -> list[str] | object | None:
    """Returns volumes_from without the containers it names, REMOVED if nothing is left, and None if it names
    no container.
    """
    kept = [v for v in volumes_from or [] if not str(v).startswith("container:")]
    if kept == (volumes_from or []):
        return None
    return kept or REMOVED


def _fixed_volumes(volumes: list[dict[str, Any]] | None, service_policy: policy.Policy, directory: str
                   ) -> list[dict[str, Any]] | None:
    """Returns volumes with placeholders for the bind mount sources outside the mount roots (_fix_mount), or
    None if there are none.
    """
    fixed = [_fix_mount(mount, service_policy, directory) for mount in volumes or []]
    return fixed if fixed != (volumes or []) else None


def resolve_config_values(config: dict[str, Any], project_policy: policy.Policy, directory: str
                          ) -> dict[str, Any]:
    """Returns a copy of config as compose reads it, so that the policy can check the patch.
    USER_TEMPLATE becomes the invoking user's ids, and a relative placeholder mount source becomes a path in
    directory, the project directory.
    """
    resolved_config = copy.deepcopy(config)
    for service in resolved_config.get("services", {}).values():
        if service.get("user") == USER_TEMPLATE:
            service["user"] = ids.format_user(project_policy.ids.me)
        for mount in service.get("volumes", []):
            if mount.get("type") == "bind" and not os.path.isabs(mount["source"]):
                mount["source"] = os.path.join(directory, mount["source"].removeprefix("./"))
    return resolved_config


def _fix_mount(mount: dict[str, Any], service_policy: policy.Policy, directory: str) -> dict[str, Any]:
    """Returns mount unchanged, unless it is a bind mount whose source is outside the mount roots of
    service_policy, for a project in directory. Then it returns a copy whose source is a placeholder for the
    user to edit.
    """
    if mount.get("type") != "bind" or is_inside_any(mount["source"], service_policy.mount_roots(directory)):
        return mount
    return {**mount, "source": _placeholder_source(mount["source"], directory)}


def _placeholder_source(source: str, project_dir: str) -> str:
    """Returns a relative, upper-case stand-in for a source outside the project: /etc becomes ./ETC.

    The upper case keeps the placeholder from naming a real directory, which would be lower case. It also
    marks the path as something to edit.
    """
    relative_path = os.path.relpath(source, project_dir)
    if relative_path.startswith(os.pardir):
        relative_path = source.lstrip(os.sep)
    return "./" + relative_path.replace(os.sep, "_").upper()


def image_user_fixes(decisions: Mapping[str, UserDecision]) -> tuple[ProjectPatch, list[Finding], list[str]]:
    """Returns the patch that sets a user on each service whose image chose a user that is not acceptable,
    with the problems that remain and notes on the users it set.

    Parameters:
    - decisions: by service, the decisions on the images' users; dockscreen made them by looking at the
      images of the fixed definition
    """
    # setting a user does not fix an image that could not be read
    remaining_problems = [image_finding(name, decision) for name, decision in decisions.items()
                          if decision.has_failed]
    forbidding = {name: decision for name, decision in decisions.items()
                  if not decision.has_failed and decision.forbids_running}
    notes = [f"service {name}: image {decision.image.reference} chose a user that is not acceptable, so user "
             "is set explicitly" for name, decision in forbidding.items()]
    patch = ProjectPatch.of(Substitution(name, "user", USER_TEMPLATE, persistence=Persistence.PROJECT)
                            for name in forbidding)
    return patch, remaining_problems, notes
