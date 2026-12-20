"""This module implements `docker compose` through dockscreen. It reads compose's part of the command line,
and dispatches the compose subcommands that dockscreen gates or adds. It forwards everything else to compose.

We deliberately do not use argparse for the docker compose surface. Anything we do not recognise must reach
docker compose untouched, so the only thing we parse is the position of the subcommand.
"""

from collections.abc import Callable, Mapping, Sequence
from types import MappingProxyType
from typing import NoReturn

from dockscreen.commands import (
    compose_audit,
    compose_build,
    compose_create,
    compose_exec,
    compose_forward,
    compose_harden,
    compose_lifecycle,
    compose_list_ports,
    compose_run,
    compose_up,
    helptext,
)
from dockscreen.host import shellenv
from dockscreen.host.runtime import Runtime
from dockscreen.policy.report import Report
from dockscreen.util import commandline, messages

# dockscreen's own options before the compose subcommand. --as-me is taken out too, so that dispatch can
# refuse it
OWN_OPTIONS = frozenset({
    commandline.SKIP_SCREENING_OPTION, commandline.ALLOW_ME_OPTION, commandline.ALLOW_BRIDGE_OPTION,
    commandline.AS_ME_OPTION,
    commandline.HELPFUL_OPTION, commandline.VERBOSE_OPTION,
})

# Global `docker compose` options that consume the following token as their value.
# Needed to tell `-f foo.yml up` (subcommand "up") from `-f up` (a value).
GLOBAL_OPTS_WITH_VALUE = frozenset({
    "--ansi",
    "--env-file",
    "-f", "--file",
    "--parallel",
    "--profile",
    "--progress",
    "--project-directory",
    "-p", "--project-name",
})

# Subcommands that create containers from the config. `alpha` is a group (older
# compose has `alpha watch`); screening it is cheap and errs on the safe side.
RUNTIME_SUBCOMMANDS = frozenset({"up", "create", "run", "watch", "scale", "alpha"})
# Subcommands that only build: they get the build-related checks, not the runtime policy.
BUILD_SUBCOMMANDS = frozenset({"build", "bake"})
SCREENED_SUBCOMMANDS = RUNTIME_SUBCOMMANDS | BUILD_SUBCOMMANDS
# Subcommands that stop, change or remove what the project's name stands for. Only the name is checked.
NAMED_PROJECT_SUBCOMMANDS = frozenset({"down", "rm", "stop", "kill", "restart", "start", "pause", "unpause"})

# dockscreen's own subcommands, which shadow compose's of the same name; each takes the compose command line
# and the Runtime, and returns the exit status
COMMANDS: Mapping[str, Callable[[commandline.CommandLine, Runtime], int]] = MappingProxyType({
    "audit": compose_audit.audit,
    "harden": compose_harden.harden,
    "fix": compose_harden.harden,
    "forward": compose_forward.forward,
    "list-ports": compose_list_ports.list_ports,
})
ALIASES = MappingProxyType({"fix": "harden"})  # alias -> command it stands for
# dockscreen's own help, for its own commands and for the commands it screens
COMMAND_HELP: Mapping[str, Callable[[str], helptext.HelpTopic]] = MappingProxyType({
    "audit": compose_audit.help,
    "harden": compose_harden.help,
    "forward": compose_forward.help,
    "list-ports": compose_list_ports.help,
})
SCREENED_HELP: Mapping[str, Callable[[str], helptext.HelpTopic]] = MappingProxyType({
    "up": compose_up.help, "watch": compose_up.help, "scale": compose_up.help, "alpha": compose_up.help,
    "create": compose_create.help,
    "run": compose_run.help,
    "build": compose_build.help, "bake": compose_build.help,
    "exec": compose_exec.help,
})


def gate(parent_cli: commandline.CommandLine, runtime: Runtime) -> int:
    """Screens and runs `docker compose …`. Returns the exit status, unless docker replaces this process.

    Errors that stop everything (config.ConfigError, DockerNotFoundError) are left to docker_cli.main.

    Parameters:
    - parent_cli: the docker command line, with `compose` as its command
    - runtime: the Runtime the `docker` wrapper loaded
    """
    assert parent_cli.cmd == "compose"
    # dockscreen runs the compose commands without docker's options before `compose`: -H or --context would
    # choose a daemon or config that the screening did not look at
    if parent_cli.lead_args:
        messages.print_notice("docker options before `compose` are not supported")
        return 1
    cli = parent_cli.subcommand(GLOBAL_OPTS_WITH_VALUE, OWN_OPTIONS)
    if cli.is_screening_skipped:
        for warning in commandline.SKIP_SCREENING_WARNINGS:
            messages.print_warning(warning)
        return runtime.docker.exec(cli.full_argv)
    # UID and GID, for `user: "${UID}:${GID}"` in compose files. Only compose gets them, not this process.
    # With --skip-screening, compose does not get them either, since that option leaves compose as it is
    variables = shellenv.exported_variables(runtime.container_me)
    runtime = runtime.with_docker_env(variables)
    if cli.is_bridge_allowed:
        runtime = runtime.with_network_mode("bridge")
    return ComposeCommand(cli, runtime).dispatch()


class ComposeCommand:
    """Command object for one `docker compose` command line, with dockscreen's own options taken out, for
    running it through dockscreen. Its dispatch method screens, helps with or forwards the command. It holds
    the command line and the runtime it runs in.

    The options before the subcommand, which select the project, are the lead_args of its command line.

    Attributes:
    - commandline: compose's part of the command line, with the subcommand as its command
    - runtime: the Runtime the command runs in
    """

    def __init__(self, cli: commandline.CommandLine, runtime: Runtime) -> None:
        self.commandline = cli
        self.runtime = runtime

    def dispatch(self) -> int:
        """Screens, helps with or forwards the command, and returns its exit status.

        Docker replaces this process if the command runs.
        """
        cli, runtime = self.commandline, self.runtime
        subcommand = cli.cmd
        messages.set_helpful(cli.is_helpful or subcommand == "audit")
        if cli.has_as_me:
            messages.print_notice(commandline.AS_ME_MESSAGE)
            return 2
        target = self._help_request()
        if target is not None:
            return self.show_help(target)
        if cli.is_strict and not supports_strict(subcommand):
            # refused, not ignored: a user who asks for strict screening must not get the lenient kind
            return Report.refusal(commandline.STRICT_REFUSAL).show()
        if subcommand is None:
            return self._passthrough(cli.argv)
        if subcommand in COMMANDS:
            return COMMANDS[subcommand](cli, runtime)
        if subcommand in SCREENED_SUBCOMMANDS:
            if subcommand == "run":
                return compose_run.gate(cli, runtime)
            if subcommand == "create":
                return compose_create.gate(cli, runtime)
            if subcommand in BUILD_SUBCOMMANDS:
                return compose_build.gate(cli, runtime)
            return compose_up.gate(cli, runtime)
        if subcommand in NAMED_PROJECT_SUBCOMMANDS:
            return compose_lifecycle.gate(cli, runtime)
        if subcommand == "exec":
            return compose_exec.gate(cli, runtime)
        return self._passthrough(cli.argv)

    def _help_request(self) -> str | None:
        """Determines the help that the command line asks for: None for none, "" for the overview, else a
        command.

        The command line asks for help with `help`, with `help COMMAND`, or with --help or -h as the first
        argument after the command. Only a leading --help or -h counts: after `run SERVICE`, the rest belongs
        to the service's command (`run app grep -h x`).
        """
        cli = self.commandline
        if cli.cmd is None:
            lead_args = cli.lead_args
            return "" if not lead_args or "--help" in lead_args or "-h" in lead_args else None
        if cli.cmd == "help":
            return cli.args[0] if cli.args else ""
        return cli.cmd if cli.args[:1] in (("--help",), ("-h",)) else None

    def show_help(self, target: str) -> int:
        """Prints dockscreen's help for target, then forwards to compose's own help, if compose has one.

        Parameters:
        - target: the subcommand to give the help of; "" for compose itself
        """
        if target == "":
            screened_topics, own_topics = helptext.topics(SCREENED_HELP), helptext.topics(COMMAND_HELP)
            helptext.show(lambda width: helptext.compose_overview(screened_topics, own_topics, width))
        elif target in COMMANDS:
            name = ALIASES.get(target, target)
            topic = COMMAND_HELP[name](name)
            helptext.show(lambda width: helptext.topic_lines(topic, "", width))
            return 0
        elif target in SCREENED_HELP:
            topic = SCREENED_HELP[target](target)
            helptext.show(lambda width: helptext.topic_lines(topic, "Docker Compose's own", width))
        cli = self.commandline
        argv = cli.argv
        if cli.cmd == "help":  # compose has no help command of its own
            argv = [*cli.lead_args, *([target] if target else []), "--help"]
        return self._passthrough(argv)

    def _passthrough(self, argv: Sequence[str]) -> NoReturn:
        """Replaces this process with `docker compose argv`, keeping tty, signals and exit code."""
        self.runtime.docker.exec([*self.commandline.prefix, *argv])


def supports_strict(subcommand: str | None) -> bool:
    """Tells whether dockscreen can screen the given compose subcommand with the command line untrusted.

    Parameters:
    - subcommand: the subcommand; None for none
    """
    return subcommand == "run"


def help(name: str) -> helptext.HelpTopic:
    """Returns the help of the command name, as the overview of docker's commands lists it.

    Parameters:
    - name: the command, as the dispatcher knows it: compose
    """
    assert name == "compose"
    return helptext.HelpTopic("dockscreen compose [OPTIONS] COMMAND",
                              "Docker Compose, with projects audited before they run")
