"""This module implements `docker compose harden` (and `fix`), dockscreen's own command. It prints a compose
override that fixes the problems that have a safe fix.

The compose options before the subcommand (e.g. ["-f", "x.yml"]), which select the project, are the lead_args
of the command line.

harden takes the project through the stages that `up` takes it through, with the fixes of the policy
(projectfixes) added, and writes out the changes that hold for the project wherever it runs
(projectpatch.Persistence): the defaults and the fixes. Policy.check_project runs on the result and reports
the problems that are left. With --standalone, the override is for plain docker compose: it also holds the
changes that follow from the config file, the command line and this host, and the services, networks and
configs that dockscreen adds itself (the squids and the port forwarders). dockscreen refuses a project with
such a file, since it adds those services itself under names that it keeps for them. Neither holds the pins
of the checked images.

The function _render writes the difference between a config and its fixed copy as a compose override file.
Compose merges override lists by appending and cannot drop a key by omitting it, so removals use the `!reset`
tag and replaced lists use `!override`. _render writes the values as JSON, which is valid YAML.
"""

import json
import re
import sys
from collections.abc import Iterable
from typing import Any

from dockscreen.commands import helptext
from dockscreen.host.docker import DockerError
from dockscreen.host.runtime import Runtime
from dockscreen.policy import projectfixes
from dockscreen.policy.finding import Finding, failure_of
from dockscreen.policy.projectpatch import Persistence, ProjectPatch
from dockscreen.policy.report import Report
from dockscreen.screen import inspect, projectscreening
from dockscreen.screen.screener import Screener
from dockscreen.util import commandline, messages
from dockscreen.util.messages import printable_text


def harden(parent_cli: commandline.CommandLine, runtime: Runtime) -> int:
    """Prints a compose override that fixes the problems that have a safe fix. Exits with 1 if problems
    remain.

    The patch applies to the merged config as dockscreen will run it, with its defaults included. It holds
    only the changes needed on top of that config to pass the audit, and one comment names the defaults that
    dockscreen adds itself. Mount sources outside the project become placeholders for you to edit. The patch
    lists the problems without a safe automatic fix as comments. harden first pulls the images, as `up` would,
    to find the services that need a user of their own; it builds none.

    Where a user has to be set, harden sets `${UID}:${GID}`, which is your own. So harden checks the result as
    if you gave --allow-me, and the patch says that it needs --allow-me.

    With --standalone, the patch is for plain docker compose, without dockscreen: it applies to the project's
    own config, and holds the defaults, the users decided for the images, and the squids and port forwarders
    that dockscreen adds, with their networks. dockscreen refuses a project with that patch, since it adds
    those services itself.

    Parameters:
    - parent_cli: the compose command line, with `harden` or `fix` as its command, and --standalone as its
      argument if given; --allow-me in it makes no
      difference, since this checks the result as if the invoking user gave it either way
    - runtime: the Runtime of the command
    """
    assert parent_cli.cmd in ("harden", "fix")
    try:
        loaded_project = projectscreening.load_project(list(parent_cli.lead_args), runtime)
    except inspect.ProjectRefusal as e:
        for refusal in e.findings:
            messages.print_notice(refusal)
        return 1
    except (DockerError, ValueError) as e:
        messages.print_notice(failure_of(e))
        return 1
    screener = Screener(runtime.with_me_allowed()).with_own_networks(loaded_project.own_networks)
    static_policy = screener.project_policy(loaded_project.resolved_project)
    for refusal in static_policy.check_daemon(loaded_project.is_remote):
        messages.print_notice(refusal)
        return 1

    static_project = loaded_project.project_before_images()
    fixes = projectfixes.fixes(static_project, static_policy)
    # the patch as compose would read it, which is the config that runs. Compose interpolates the generated
    # file and makes its paths absolute, so ${UID} or ./ETC in it would read back differently from the checked
    # config
    resolved_config = projectfixes.resolve_config_values(fixes.apply_to_definition(static_project.definition),
                                                         static_policy, static_project.directory)
    # the patched project goes through the same stages as `up` would take it through
    check_result = projectscreening.check(loaded_project.with_hardened_definition(resolved_config), screener)
    notes: list[str] = []
    decided_changes = ProjectPatch()
    if isinstance(check_result, Report):
        remaining_problems = list(check_result.findings)
        messages.print_notice("the images were not looked at because of the problems below: "
                              "nothing was pulled or built")
    else:
        cleared_project = check_result
        with cleared_project.loaded_project.generated_files(screener.docker.binary) as command:
            decisions = projectscreening.acquire_and_decide(cleared_project, screener, command)
        if decisions.by_service:
            image_fixes, remaining_problems, notes = projectfixes.image_user_fixes(decisions.by_service)
            decided_changes = decisions.changes + image_fixes
        else:  # nothing could be looked at: pulling or building failed
            remaining_problems = list(decisions.report.findings)

    is_standalone = STANDALONE_OPTION in parent_cli.args
    written = (loaded_project.hardening + fixes + decided_changes).written(WRITTEN[is_standalone])
    written_project = written.apply_to(loaded_project.resolved_project)
    if is_standalone:
        written_project = loaded_project.with_own_services(written_project)
    sys.stdout.write(_render(loaded_project.resolved_project.definition, written_project.definition,
                             remaining_problems, notes=[*notes, NOT_WRITTEN_NOTES[is_standalone]],
                             header=HEADERS[is_standalone]))
    for problem in remaining_problems:
        messages.print_notice(f"cannot fix automatically: {problem}")
    return 1 if remaining_problems else 0


STANDALONE_OPTION = "--standalone"
# The changes that harden writes, without --standalone and with it (projectpatch.Persistence)
WRITTEN = {False: (Persistence.PROJECT,), True: (Persistence.PROJECT, Persistence.STANDALONE)}
SECTIONS = ("services", "networks", "configs")
_HEADER = "# Generated by `dockscreen harden`. Save as compose.override.yaml, or load it last with -f."
HEADERS = {False: _HEADER,
           True: ("# Generated by `dockscreen harden --standalone`, for plain docker compose. Load it last "
                  "with -f.")}
# What the override leaves to dockscreen, without --standalone and with it
NOT_WRITTEN_NOTES = {
    False: ("dockscreen also resolves user names to this host's ids, runs a service that sets no user as the "
            "configured default user when its image would run as root, makes the project's networks internal "
            'unless network_modes allows "bridge", and adds the services of its own that follow from the '
            "config file; `harden --standalone` writes those too, for running without dockscreen"),
    True: ("this holds what dockscreen does to the project, for running without dockscreen, except for "
           "pinning the checked images; dockscreen refuses a project with this file, since it adds its own "
           "services itself"),
}


_SAFE_YAML_KEY = re.compile(r"^[A-Za-z0-9_.-]+$")


def _render(original_config: dict[str, Any], fixed_config: dict[str, Any],
            unfixed_problems: Iterable[Finding] = (),
            notes: Iterable[str] = (), header: str = _HEADER) -> str:
    """Renders the compose override that turns original_config into fixed_config, as YAML text.

    original_config: the config compose applies the patch to, as dockscreen will run it (defaults included).
    unfixed_problems and notes become comments.

    The user saves this as a compose file, and much of it is the project's text: mount sources and problems in
    comments, and service names and keys. This escapes the comments (printable_text), so that a newline in
    them cannot end the comment and add keys of the project's choosing, such as `privileged: true`. It also
    quotes names and keys, unless they are plainly safe.
    """
    lines = [header]
    lines += [f"# note: {printable_text(note)}" for note in notes]
    lines += [f"# edit: {printable_text(note)}" for note in _mount_notes(original_config, fixed_config)]
    lines += [f"# not fixed: {printable_text(problem)}" for problem in unfixed_problems]

    changes = {section: _changes(original_config, fixed_config, section) for section in SECTIONS}
    if any(value == json.dumps(projectfixes.USER_TEMPLATE) for value in _values(changes["services"])):
        lines.append("# note: user ${UID}:${GID} runs a service as you: dockscreen allows that only with "
                     "--allow-me, and plain docker compose needs UID and GID exported.")
    if not any(changes.values()):
        return "\n".join([*lines, "services: {}", ""])

    for section, items in changes.items():
        lines += [f"{section}:"] if items else []
        for name, item in items.items():
            lines += _item_lines(name, item)
    return "\n".join([*lines, ""])


def _item_lines(name: str, item: dict[str, str] | str) -> list[str]:
    """Returns the lines of one service, network or config of the override: its changed keys, or its whole
    rendered value for one that the override adds.
    """
    if isinstance(item, str):
        return [f"  {json.dumps(name)}: {item}"]
    return [f"  {json.dumps(name)}:", *(f"    {_yaml_key(key)}: {value}" for key, value in item.items())]


def _values(items: dict[str, dict[str, str] | str]) -> list[str]:
    """Returns the rendered values of the changed keys of items (_changes)."""
    return [value for item in items.values() if isinstance(item, dict) for value in item.values()]


def _yaml_key(key: str) -> str:
    """Returns key as a YAML mapping key, quoted unless it is plainly safe."""
    return key if _SAFE_YAML_KEY.match(key) else json.dumps(key)


def _mount_notes(original_config: dict[str, Any], fixed_config: dict[str, Any]) -> list[str]:
    """Returns one note for each mount whose source fixed_config replaces with a placeholder."""
    notes = []
    for name, before in original_config.get("services", {}).items():
        after = fixed_config["services"][name]
        for old_mount, new_mount in zip(before.get("volumes", []), after.get("volumes", [])):
            if old_mount.get("source") != new_mount.get("source"):
                notes.append(
                    f"service {name}: mount source {old_mount['source']} was replaced by the placeholder "
                    f"{new_mount['source']}, which compose creates empty; point it at a path inside the "
                    "project")
    return notes


def _changes(original_config: dict[str, Any], fixed_config: dict[str, Any],
             section: str) -> dict[str, dict[str, str] | str]:
    """Returns, by name, what fixed_config changes in the items of section of original_config: {key: rendered
    YAML value} for the keys it changes, and the whole value as JSON for an item that it adds.
    """
    originals = original_config.get(section) or {}
    changes: dict[str, dict[str, str] | str] = {
        name: json.dumps(after or {}) for name, after in (fixed_config.get(section) or {}).items()
        if name not in originals}
    for name, before in originals.items():
        after = (fixed_config.get(section) or {}).get(name) or {}
        before = before or {}
        keys = sorted(set(before) | set(after))
        item = {key: _render_value(after.get(key)) for key in keys if before.get(key) != after.get(key)}
        changes.update({name: item} if item else {})
    return changes


def _render_value(value: Any) -> str:
    """Renders value as YAML for the override file, tagged so that it replaces the project's value."""
    if value is None:
        return "!reset null"
    if isinstance(value, list):
        return "!override " + json.dumps(value)
    return json.dumps(value)


def help(name: str) -> helptext.HelpTopic:
    """Returns the help of the command name, from the docstring of harden.

    Parameters:
    - name: the command, as the dispatcher knows it: harden, or its alias fix
    """
    return helptext.command_topic("harden", harden, aliases=("fix",))
