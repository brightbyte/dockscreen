"""This module provides the functions for applying dockscreen's own options before a docker or compose command
to the runtime that the command is screened in, and for refusing those that take a value where they do not
belong.

Both dispatchers (commands.docker, commands.docker_compose) apply them, each to the options of its own
level: the options before `compose` reach compose's command line too, and applying one twice changes
nothing. A gate called without its dispatcher gets a runtime without them.
"""

import os
from collections.abc import Callable, Collection, Mapping, Sequence
from types import MappingProxyType
from typing import Any, NamedTuple

from dockscreen.host import config
from dockscreen.host.runtime import Runtime
from dockscreen.model import networking
from dockscreen.policy import egressproxy
from dockscreen.util import commandline
from dockscreen.util.commandline import CommandLine


class ValueOption(NamedTuple):
    """Record of one of dockscreen's own options that take a value. It holds what the value must be, how to
    read it, and how it changes the runtime.

    Attributes:
    - value_form: what the value must be, as the refusal names it, such as "a numeric uid:gid"
    - read: returns the value as the runtime takes it, or None for a value of another form
    - apply: returns the runtime with the value applied, given the runtime and the value as read
    """
    value_form: str
    read: Callable[[str], Any]
    apply: Callable[[Runtime, Any], Runtime]


def _usable_squid_config(value: str) -> str | None:
    """Returns value as an absolute path, from the current directory, if squid can use the file there
    (config.squid_config_problem); else None. A filter that the caller named must not fail into a run
    without it.
    """
    path = os.path.abspath(value) if value else ""
    return path if path and config.squid_config_problem(path, os.getuid()) is None else None


def _network_patterns(value: str) -> tuple[str, ...] | None:
    """Returns the network names and prefixes in value, separated by commas, or None if one of them is not a
    network pattern (networking.is_network_pattern).
    """
    patterns = tuple(value.split(","))
    return patterns if all(networking.is_network_pattern(p) for p in patterns) else None


def _with_project_user_named(runtime: Runtime, name: str) -> Runtime:
    """Returns runtime with name as the user of the project's services, as --as NAME gives it."""
    return runtime.with_project_user(commandline.AS_OPTION, name)


VALUE_OPTIONS: Mapping[str, ValueOption] = MappingProxyType({
    # the name is looked up when the project is loaded, where the policy judges it (runoptions)
    commandline.AS_OPTION: ValueOption("the name of a local user", lambda name: name or None,
                                       _with_project_user_named),
    commandline.PROXY_OPTION: ValueOption("NETWORK[.HOST][:PORT]", egressproxy.parse_address,
                                          Runtime.with_requested_proxy),
    commandline.EGRESS_FILTER_OPTION: ValueOption(
        "the path of a squid config that only you or root can change and that anyone can read",
        _usable_squid_config, Runtime.with_egress_filter),
    commandline.ALLOWED_NETWORKS_OPTION: ValueOption(
        'network names, or prefixes that end in "*", separated by commas', _network_patterns,
        Runtime.with_allowed_networks),
})


# Own options that take a value that every command takes, also under --strict-screen, and that change nothing
# that is screened: docker_cli.main reads them
ANY_COMMAND_OPTIONS = frozenset({commandline.REPORT_FILE_OPTION})


def apply(cli: CommandLine, runtime: Runtime) -> Runtime:
    """Returns runtime with the own options of cli applied to everything the command judges: --allow-me
    allows the invoking user's ids (Runtime.with_me_allowed), --allow-bridge adds "bridge" to the
    network_modes of every project (Runtime.with_bridge_allowed), --as-me makes the invoking user the user of
    the project's services (Runtime.with_project_user), and each option that takes a value applies
    its value if it reads it (VALUE_OPTIONS). The dispatcher refuses any other value (value_refusal).

    Parameters:
    - cli: the command line, with dockscreen's own options read
    - runtime: the runtime to screen the command in
    """
    if cli.is_me_allowed:
        runtime = runtime.with_me_allowed()
    if cli.is_bridge_allowed:
        runtime = runtime.with_bridge_allowed()
    if cli.has_as_me:
        runtime = runtime.with_project_user(commandline.AS_ME_OPTION)
    for name, value in cli.own_values.items():
        if name in ANY_COMMAND_OPTIONS:
            continue
        option = VALUE_OPTIONS[name]
        if (read_value := option.read(value)) is not None:
            runtime = option.apply(runtime, read_value)
    return runtime


def value_refusal(cli: CommandLine, accepted: Collection[str], commands_by_option: Mapping[str, Sequence[str]]
                  ) -> str | None:
    """Returns the refusal of the first own option of cli that takes a value, if its command does not accept
    it, if its value is not of the option's form, or if --strict-screen was given: on a command line that is
    not trusted, these options would choose the user, or the way out, of what runs. --as-me goes where --as
    goes, and not with it. Also refuses --egress-filter with an option that opens another way out
    (EGRESS_FILTER_CONFLICT). Returns None if there is none to refuse.

    Parameters:
    - cli: the command line, with dockscreen's own options read
    - accepted: the options that take a value that the command accepts (CommandEntry.own_value_options)
    - commands_by_option: the commands that accept each option, by option, as the refusal names them
    """
    for name, value in cli.own_values.items():
        if name in ANY_COMMAND_OPTIONS:
            continue
        option = VALUE_OPTIONS[name]
        if name not in accepted or cli.is_strict or option.read(value) is None:
            return commandline.value_option_refusal(name, option.value_form, commands_by_option[name])
    if cli.has_as_me and (commandline.AS_OPTION not in accepted or cli.is_strict):
        return commandline.as_me_refusal(commands_by_option[commandline.AS_OPTION])
    if cli.has_as_me and commandline.AS_OPTION in cli.own_values:
        return AS_CONFLICT
    is_filter_bypassed = cli.is_bridge_allowed or commandline.PROXY_OPTION in cli.own_values
    if commandline.EGRESS_FILTER_OPTION in cli.own_values and is_filter_bypassed:
        return EGRESS_FILTER_CONFLICT
    return None


AS_CONFLICT = f"give {commandline.AS_OPTION} or {commandline.AS_ME_OPTION}, not both"
EGRESS_FILTER_CONFLICT = (f"{commandline.EGRESS_FILTER_OPTION} makes the filter the only way out: leave out "
                          f"{commandline.ALLOW_BRIDGE_OPTION} and {commandline.PROXY_OPTION}")
