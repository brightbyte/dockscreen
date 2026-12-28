"""This module defines CommandEntry, the record of what dockscreen does with one command of docker or compose,
and functions for reading a dispatcher's table of them.

Each dispatcher (commands.docker, commands.docker_compose) has one table, by command name. Its dispatch, its
refusals of dockscreen's own options and its help lists come from that table, so that what a command
supports is recorded in one place.
"""

from collections.abc import Callable, Mapping
from typing import NamedTuple, NoReturn

from dockscreen.commands.helptext import HelpTopic
from dockscreen.host.runtime import Runtime
from dockscreen.util.commandline import CommandLine

Gate = Callable[[CommandLine, Runtime], int]


class CommandEntry(NamedTuple):
    """Record of what dockscreen does with one command of docker or compose.

    Attributes:
    - gate: runs the command, given its command line and the runtime, and returns the exit status
    - help: returns dockscreen's help for the command, given its name; None if dockscreen has none
    - strict_names: the commands that --strict-screen is supported for, as its refusal lists them: the
      command's own name, or the subcommands of a command that has its own (`compose run`); empty if the
      command refuses --strict-screen
    - takes_allow_options: whether it takes --allow-me and --allow-bridge, which widen what its screening
      allows for the users and networks of containers
    - alias_of: the command this name stands for, whose help it shows; None for a command of its own
    - requires_args: whether the command needs arguments; without them it goes to the real docker, which
      says what is missing
    - is_container_command: whether `docker container NAME` is the same command
    - own_value_options: dockscreen's own options that take a value that the command accepts, such as
      --as for the compose commands that run a project's services
    - direct_commands: the words that the command takes as its own first argument when dockscreen is called
      as `dockscreen` rather than as docker: `dockscreen install` for `dockscreen dockscreen install`. Only
      words that docker has no command for, since they hide docker's
    """
    gate: Gate
    help: Callable[[str], HelpTopic] | None = None
    strict_names: tuple[str, ...] = ()
    takes_allow_options: bool = False
    alias_of: str | None = None
    requires_args: bool = False
    is_container_command: bool = False
    own_value_options: frozenset[str] = frozenset()
    direct_commands: frozenset[str] = frozenset()


def _hand_on(cli: CommandLine, runtime: Runtime) -> NoReturn:
    """Replaces this process with the real docker, run with the whole command line of cli."""
    runtime.docker.exec(cli.full_argv)


# What a dispatcher does with a command it does not know, and with one that dockscreen does not screen: hand
# it to the real docker, or to compose, unchanged.
PASSTHROUGH = CommandEntry(_hand_on)


def help_functions(commands: Mapping[str, CommandEntry]) -> dict[str, Callable[[str], HelpTopic]]:
    """Returns the help function of each command of commands that has one, by name, leaving out aliases."""
    return {name: entry.help for name, entry in commands.items() if entry.help and entry.alias_of is None}


def strict_names(commands: Mapping[str, CommandEntry]) -> list[str]:
    """Returns the commands of commands that --strict-screen is supported for (CommandEntry.strict_names)."""
    return [name for entry in commands.values() for name in entry.strict_names]


def strict_subcommand_names(command: str, subcommands: Mapping[str, CommandEntry]) -> tuple[str, ...]:
    """Returns the subcommands of command that --strict-screen is supported for, as `command subcommand`.

    Parameters:
    - command: the command that has subcommands, such as compose
    - subcommands: the table of its subcommands
    """
    return tuple(f"{command} {name}" for name in strict_names(subcommands))


def names_by_value_option(commands: Mapping[str, CommandEntry], prefix: str = "") -> dict[str, list[str]]:
    """Returns the commands of commands that accept each of dockscreen's own options that take a value
    (CommandEntry.own_value_options), by option, each name after prefix, such as "compose ".
    """
    names: dict[str, list[str]] = {}
    for name, entry in commands.items():
        for option in entry.own_value_options:
            names.setdefault(option, []).append(f"{prefix}{name}")
    return names


def names_taking_allow_options(commands: Mapping[str, CommandEntry]) -> list[str]:
    """Returns the commands of commands that take --allow-me and --allow-bridge (takes_allow_options)."""
    return [name for name, entry in commands.items() if entry.takes_allow_options]
