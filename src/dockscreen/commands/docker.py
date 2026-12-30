"""This module implements `docker` through dockscreen. Its dispatch gates or adds the commands that dockscreen
knows, and hands everything else to the real docker.

Each command dockscreen knows has an entry in COMMANDS: `compose` goes to docker_compose, and commands that
start containers from images go through their gate. dockscreen execs everything else to the real docker
unchanged.
"""

from collections.abc import Mapping, Sequence
from types import MappingProxyType

from dockscreen.commands import (
    commandentry,
    docker_bake,
    docker_compose,
    docker_create,
    docker_dockscreen,
    docker_exec,
    docker_run,
    docker_start,
    helptext,
    ownoptions,
)
from dockscreen.host.runtime import Runtime
from dockscreen.policy import checks
from dockscreen.policy.report import Report
from dockscreen.util import commandline, messages

# Global `docker` options that consume the following token as their value.
DOCKER_OPTS_WITH_VALUE = frozenset({
    "--config", "-c", "--context", "-H", "--host", "-l", "--log-level",
    "--tlscacert", "--tlscert", "--tlskey",
})
BUILDX_OPTS_WITH_VALUE = frozenset({"--builder"})
PASSTHROUGH = commandentry.PASSTHROUGH
BUILDX_COMMANDS = MappingProxyType({
    "bake": commandentry.CommandEntry(docker_bake.gate, strict_names=("bake",)),
})


def _buildx_gate(cli: commandline.CommandLine, runtime: Runtime) -> int:
    """Gates `docker buildx`, by its subcommand (BUILDX_COMMANDS)."""
    return _gate(BUILDX_COMMANDS, cli.subcommand(BUILDX_OPTS_WITH_VALUE), runtime)


# dockscreen's own options that take a value that `docker run`, `create` and `audit` accept, and that pass
# on to compose
PROXY_OPTIONS = frozenset({commandline.PROXY_OPTION})
COMMANDS = MappingProxyType({
    "run": commandentry.CommandEntry(docker_run.gate, docker_run.help, ("run",), takes_allow_options=True,
                                     requires_args=True, is_container_command=True,
                                     own_value_options=PROXY_OPTIONS),
    "create": commandentry.CommandEntry(docker_create.gate, docker_create.help, ("create",),
                                        takes_allow_options=True, requires_args=True,
                                        is_container_command=True, own_value_options=PROXY_OPTIONS),
    "start": commandentry.CommandEntry(docker_start.gate, docker_start.help, ("start",),
                                       takes_allow_options=True, is_container_command=True),
    "restart": commandentry.CommandEntry(docker_start.gate, docker_start.help, ("restart",),
                                         takes_allow_options=True, is_container_command=True),
    "audit": commandentry.CommandEntry(docker_run.audit, docker_run.help, ("audit",),
                                       takes_allow_options=True, own_value_options=PROXY_OPTIONS),
    # exec refuses --strict-screen: it starts a process in a running container at once, so there is
    # nothing to judge before it does
    "exec": commandentry.CommandEntry(docker_exec.gate, docker_exec.help, is_container_command=True),
    "compose": commandentry.CommandEntry(
        docker_compose.gate, docker_compose.help,
        commandentry.strict_subcommand_names("compose", docker_compose.COMMANDS), takes_allow_options=True,
        own_value_options=PROXY_OPTIONS),
    "buildx": commandentry.CommandEntry(
        _buildx_gate, strict_names=commandentry.strict_subcommand_names("buildx", BUILDX_COMMANDS)),
    "dockscreen": commandentry.CommandEntry(docker_dockscreen.gate, docker_dockscreen.help,
                                            direct_commands=docker_dockscreen.DIRECT_COMMANDS),
    "version": commandentry.CommandEntry(docker_dockscreen.docker_version),
})
STRICT_REFUSAL = commandline.strict_refusal(commandentry.strict_names(COMMANDS))
NAMES_BY_VALUE_OPTION = commandentry.names_by_value_option(COMMANDS)


class DockerCommand:
    """Command object for one `docker` command line, with dockscreen's own options taken out, for running it
    through dockscreen. Its dispatch method screens, helps with or hands on the command. It holds the command
    line, as main_commandline reads it, and the runtime it runs in.

    Attributes:
    - commandline: the command line
    - runtime: the Runtime the command runs in
    - is_direct: whether dockscreen was called as `dockscreen` rather than as docker, so that the words of
      CommandEntry.direct_commands are dockscreen's own
    """

    def __init__(self, cli: commandline.CommandLine, runtime: Runtime, is_direct: bool = False) -> None:
        self.commandline = cli
        self.runtime = runtime
        self.is_direct = is_direct

    def dispatch(self) -> int:
        """Runs the command, which it screens, helps with or passes on. Returns the exit status, unless docker
        replaces this process.
        """
        cli = _direct_form(self.commandline) if self.is_direct else self.commandline
        cli = _short_form(cli)
        cmd = cli.cmd
        messages.set_helpful(cli.is_helpful or cmd == "audit")
        if cli.is_screening_skipped:
            for warning in commandline.SKIP_SCREENING_WARNINGS:
                messages.print_warning(warning)
            return PASSTHROUGH.gate(cli, self.runtime)
        target = _help_request(cli)
        if target is not None:
            return self.show_help(cli, target)
        names_taking_allow_options = commandentry.names_taking_allow_options(COMMANDS)
        entry = COMMANDS.get(cmd or "", PASSTHROUGH)
        if cli.is_me_allowed and not entry.takes_allow_options:
            return Report.refusal(commandline.allow_me_refusal(names_taking_allow_options),
                                  checks.USAGE).show()
        if cli.is_bridge_allowed and not entry.takes_allow_options:
            return Report.refusal(commandline.allow_bridge_refusal(names_taking_allow_options),
                                  checks.USAGE).show()
        refusal = ownoptions.value_refusal(cli, entry.own_value_options, NAMES_BY_VALUE_OPTION)
        if refusal is not None:
            return Report.refusal(refusal, checks.USAGE).show()
        runtime = ownoptions.apply(cli, self.runtime)
        if entry.requires_args and not cli.args:
            return PASSTHROUGH.gate(cli, runtime)
        return _gate(COMMANDS, cli, runtime)

    def show_help(self, cli: commandline.CommandLine, target: str) -> int:
        """Prints dockscreen's help for target, then passes on to docker for docker's own help, if docker has
        one.

        Parameters:
        - cli: the command line that asks for help
        - target: the command to give the help of; "" for dockscreen itself
        """
        if target == "":
            topics = helptext.topics(commandentry.help_functions(COMMANDS))
            options = helptext.docker_options(commandentry.strict_names(COMMANDS),
                                              commandentry.names_taking_allow_options(COMMANDS))
            helptext.show(lambda width: helptext.docker_overview(topics, options, width))
            return PASSTHROUGH.gate(cli, self.runtime)
        if target == "compose":  # after help compose
            compose_cli = commandline.CommandLine("help", cli.args[1:], own_args=cli.own_args,
                                                  prefix=[*cli.lead_args, "compose"])
            return docker_compose.ComposeCommand(compose_cli, self.runtime).dispatch()
        help_cli = cli
        if cli.cmd == "help":
            help_cli = commandline.CommandLine(target, ["--help"], cli.lead_args, cli.own_args)
        help_function = COMMANDS.get(target, PASSTHROUGH).help
        if help_function is not None:
            topic = help_function(target)
            helptext.show(lambda width: helptext.topic_lines(topic, "Docker's own", width))
            if not topic.has_docker_help:
                return 0
        return PASSTHROUGH.gate(help_cli, self.runtime)


def _direct_form(cli: commandline.CommandLine) -> commandline.CommandLine:
    """Returns cli as dockscreen reads it when it is called as `dockscreen`: a word that a command takes as
    its own (CommandEntry.direct_commands) becomes that command's first argument, so that `dockscreen
    install` is `dockscreen dockscreen install`.
    """
    for name, entry in COMMANDS.items():
        if cli.cmd in entry.direct_commands:
            return commandline.CommandLine(name, [cli.cmd, *cli.args], cli.lead_args, cli.own_args,
                                           own_values=cli.own_values)
    return cli


def _short_form(cli: commandline.CommandLine) -> commandline.CommandLine:
    """Returns cli, with `docker container run` and the other gated commands read in their short form, such as
    `docker run`: they are the same commands. `container audit` is not ours, so it stays as it is, and so does
    anything else after `container`.
    """
    if cli.cmd != "container" or not cli.args \
            or not COMMANDS.get(cli.args[0], PASSTHROUGH).is_container_command:
        return cli
    return cli.subcommand(should_inherit_lead=True)


def _help_request(cli: commandline.CommandLine) -> str | None:
    """Determines the help that the command line asks for: None for none, "" for the overview, else a command.

    The command line asks for help with `help`, with `help COMMAND`, or with --help or -h as the first
    argument after the command. For run and create, -h means --hostname. `compose` gives its own help
    (ComposeCommand), except for `help compose`.
    """
    if cli.cmd is None:
        lead_args = cli.lead_args
        return "" if not lead_args or "--help" in lead_args or "-h" in lead_args else None
    if cli.cmd == "help":
        return cli.args[0] if cli.args else ""
    if cli.cmd == "compose":
        return None
    return cli.cmd if _wants_command_help(cli.cmd, cli.args) else None


def _wants_command_help(sub: str, args: Sequence[str]) -> bool:
    """Tells whether args ask for help, with --help or -h as the first argument. For run and create, -h is
    --hostname.
    """
    first_arg = tuple(args[:1])
    return first_arg == ("--help",) or (first_arg == ("-h",) and sub not in ("run", "create"))


def _gate(commands: Mapping[str, commandentry.CommandEntry], cli: commandline.CommandLine,
          runtime: Runtime) -> int:
    """Runs the command of cli through its entry in commands, or hands it to the real docker if commands has
    none. Refuses --strict-screen for a command that does not support it: a user who asks for strict
    screening must not get the lenient kind.
    """
    entry = commands.get(cli.cmd or "", PASSTHROUGH)
    if cli.is_strict and not entry.strict_names:
        return Report.refusal(STRICT_REFUSAL, checks.USAGE).show()
    return entry.gate(cli, runtime)
