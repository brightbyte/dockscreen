"""This module implements `docker compose` through dockscreen. It reads compose's part of the command line,
and dispatches the compose subcommands that dockscreen gates or adds. It forwards everything else to compose.

We deliberately do not use argparse for the docker compose surface. Anything we do not recognise must reach
docker compose untouched, so the only thing we parse is the position of the subcommand.
"""

from types import MappingProxyType

from dockscreen.commands import (
    commandentry,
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
    ownoptions,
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
# dockscreen's own options before the compose subcommand that take a value
OWN_VALUE_OPTIONS = frozenset({commandline.FORCE_USER_OPTION, commandline.PROXY_OPTION,
                               commandline.EGRESS_FILTER_OPTION})
# Those that the commands that run the project's services accept; compose run leaves the user to its own
# options
RUNNING_OPTIONS = frozenset({commandline.PROXY_OPTION, commandline.EGRESS_FILTER_OPTION})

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


PASSTHROUGH = commandentry.PASSTHROUGH
UP = commandentry.CommandEntry(compose_up.gate, compose_up.help, own_value_options=OWN_VALUE_OPTIONS)
BUILD = commandentry.CommandEntry(compose_build.gate, compose_build.help)
# Checks only the project's name.
NAMED_PROJECT = commandentry.CommandEntry(compose_lifecycle.gate)
HARDEN = commandentry.CommandEntry(compose_harden.harden, compose_harden.help)
# What dockscreen does with each compose subcommand it knows. dockscreen's own subcommands shadow compose's
# of the same name; their help says that compose has none (HelpTopic.has_docker_help).
COMMANDS = MappingProxyType({
    # create containers from the config. `alpha` is a group (older compose has `alpha watch`); screening it
    # is cheap and errs on the safe side.
    "up": UP, "watch": UP, "scale": UP, "alpha": UP,
    "create": commandentry.CommandEntry(compose_create.gate, compose_create.help,
                                        own_value_options=OWN_VALUE_OPTIONS),
    "run": commandentry.CommandEntry(compose_run.gate, compose_run.help, ("run",),
                                     own_value_options=RUNNING_OPTIONS),
    # only build: they get the build-related checks, not the runtime policy
    "build": BUILD, "bake": BUILD,
    "exec": commandentry.CommandEntry(compose_exec.gate, compose_exec.help),
    # stop, change or remove what the project's name stands for
    **dict.fromkeys(("down", "rm", "stop", "kill", "restart", "start", "pause", "unpause"), NAMED_PROJECT),
    "audit": commandentry.CommandEntry(compose_audit.audit, compose_audit.help,
                                       own_value_options=OWN_VALUE_OPTIONS),
    "harden": HARDEN,
    "fix": HARDEN._replace(alias_of="harden"),
    "forward": commandentry.CommandEntry(compose_forward.forward, compose_forward.help),
    "list-ports": commandentry.CommandEntry(compose_list_ports.list_ports, compose_list_ports.help),
})
STRICT_REFUSAL = commandline.strict_refusal(commandentry.strict_subcommand_names("compose", COMMANDS))
NAMES_BY_VALUE_OPTION = commandentry.names_by_value_option(COMMANDS, "compose ")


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
    cli = parent_cli.subcommand(GLOBAL_OPTS_WITH_VALUE, OWN_OPTIONS, own_value_opts=OWN_VALUE_OPTIONS)
    if cli.is_screening_skipped:
        for warning in commandline.SKIP_SCREENING_WARNINGS:
            messages.print_warning(warning)
        return PASSTHROUGH.gate(cli, runtime)
    # UID and GID, for `user: "${UID}:${GID}"` in compose files. Only compose gets them, not this process.
    # With --skip-screening, compose does not get them either, since that option leaves compose as it is
    variables = shellenv.exported_variables(runtime.container_me)
    runtime = ownoptions.apply(cli, runtime.with_docker_env(variables))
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
        entry = COMMANDS.get(subcommand or "", PASSTHROUGH)
        if cli.is_strict and not entry.strict_names:
            # refused, not ignored: a user who asks for strict screening must not get the lenient kind
            return Report.refusal(STRICT_REFUSAL).show()
        refusal = ownoptions.value_refusal(cli, entry.own_value_options, NAMES_BY_VALUE_OPTION)
        if refusal is not None:
            return Report.refusal(refusal).show()
        return entry.gate(cli, runtime)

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
        entry = COMMANDS.get(target, PASSTHROUGH)
        if target == "":
            topics = helptext.topics(commandentry.help_functions(COMMANDS))
            screened_topics = {name: t for name, t in topics.items() if t.has_docker_help}
            own_topics = {name: t for name, t in topics.items() if not t.has_docker_help}
            helptext.show(lambda width: helptext.compose_overview(screened_topics, own_topics, width))
        elif entry.help is not None:
            topic = entry.help(entry.alias_of or target)
            helptext.show(lambda width: helptext.topic_lines(topic, "Docker Compose's own", width))
            if not topic.has_docker_help:
                return 0
        help_cli = self.commandline
        if help_cli.cmd == "help":  # compose has no help command of its own
            help_cli = commandline.CommandLine(target or None, ["--help"], help_cli.lead_args,
                                               help_cli.own_args, help_cli.prefix)
        return PASSTHROUGH.gate(help_cli, self.runtime)


def help(name: str) -> helptext.HelpTopic:
    """Returns the help of the command name, as the overview of docker's commands lists it.

    Parameters:
    - name: the command, as the dispatcher knows it: compose
    """
    assert name == "compose"
    return helptext.HelpTopic("dockscreen compose [OPTIONS] COMMAND",
                              "Docker Compose, with projects audited before they run")
