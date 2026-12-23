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

from dockscreen.host.runtime import Runtime
from dockscreen.policy import egressproxy
from dockscreen.util import commandline, ids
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


def _absolute_path(value: str) -> str | None:
    """Returns value as an absolute path, from the current directory; None if it is empty."""
    return os.path.abspath(value) if value else None


VALUE_OPTIONS: Mapping[str, ValueOption] = MappingProxyType({
    commandline.FORCE_USER_OPTION: ValueOption("a numeric uid:gid", ids.parse_user, Runtime.with_forced_user),
    commandline.PROXY_OPTION: ValueOption("NETWORK.HOST:PORT or NETWORK:PORT", egressproxy.parse_address,
                                          Runtime.with_requested_proxy),
    commandline.PROXY_CONFIG_OPTION: ValueOption("the path of a squid config", _absolute_path,
                                                 Runtime.with_squid_config),
})


def apply(cli: CommandLine, runtime: Runtime) -> Runtime:
    """Returns runtime with the own options of cli applied to everything the command judges: --allow-me
    allows the invoking user's ids (Runtime.with_me_allowed), --allow-bridge adds "bridge" to the
    network_modes of every project (Runtime.with_network_mode), and each option that takes a value applies
    its value if it reads it (VALUE_OPTIONS). The dispatcher refuses any other value (value_refusal).

    Parameters:
    - cli: the command line, with dockscreen's own options read
    - runtime: the runtime to screen the command in
    """
    if cli.is_me_allowed:
        runtime = runtime.with_me_allowed()
    if cli.is_bridge_allowed:
        runtime = runtime.with_network_mode("bridge")
    for name, value in cli.own_values.items():
        option = VALUE_OPTIONS[name]
        if (read_value := option.read(value)) is not None:
            runtime = option.apply(runtime, read_value)
    return runtime


def value_refusal(cli: CommandLine, accepted: Collection[str], commands_by_option: Mapping[str, Sequence[str]]
                  ) -> str | None:
    """Returns the refusal of the first own option of cli that takes a value, if its command does not accept
    it, if its value is not of the option's form, or if --strict-screen was given: on a command line that is
    not trusted, these options would choose the user, or the way out, of what runs. Returns None if there is
    none to refuse.

    Parameters:
    - cli: the command line, with dockscreen's own options read
    - accepted: the options that take a value that the command accepts (CommandEntry.own_value_options)
    - commands_by_option: the commands that accept each option, by option, as the refusal names them
    """
    for name, value in cli.own_values.items():
        option = VALUE_OPTIONS[name]
        if name not in accepted or cli.is_strict or option.read(value) is None:
            return commandline.value_option_refusal(name, option.value_form, commands_by_option[name])
    return None
