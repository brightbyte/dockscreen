"""This module provides the parts that every reader of docker and compose command lines uses. These are the
names of dockscreen's own options, which docker and compose never see; the CommandLine class, which splits a
command line at its command and holds it without those options; and functions that find one thing in a
command line.

Before the subcommand (main_commandline and CommandLine.subcommand take these options out):
- --skip-screening runs the real thing with no checks and no defaults. dockscreen does not recognise it
  after the subcommand, so there docker or compose rejects it, which is the safe direction. dockscreen prints
  the warning every time, and the user cannot silence it, because someone may have copied the flag
  into a script or an alias.
- --allow-me lets services, containers and images run as the invoking user's own ids (see rules.idrules).
  For `run` and its kin, the command line's own user is trusted anyway, so it matters for the image's user
  and under --strict-screen. The commands that screen no user refuse it.
- --allow-bridge lets a compose project's networks, or a container's, reach outside it, for this run, as
  network_modes ["bridge"] at the top level of the config file does (see hardening and
  ServiceRules._check_network_mode). The commands that screen no network refuse it.
- --helpful (or --verbose) adds the second part of the messages that have a second part: the reason, and
  the cost.
  The audit commands do that anyway. dockscreen takes --verbose here rather than pass it on, so that it
  does not make docker or compose noisy as well.
- --strict-screen treats the command line as untrusted too: the policy refuses its requests that a
  project or an image may not make (see Policy.check_container). `audit`, `run`, `create`, `start`,
  `restart` and `buildx bake` support it so far; everything else refuses to run with it, rather than
  ignore it.
- --as NAME and --as-me, after compose and before up, create or audit, give the services that choose no user
  that user, instead of their images' (runoptions.project_user_patch). The other commands refuse them there.

After `audit`, for compose and docker alike: --brief prints only the verdict, in one line.

After `run` or `exec` (userargs and runargs replace these options by `--user=uid:gid`):
- --as NAME: a local user by name, resolved on this host.
- --as-me: the invoking user's own ids.

The helpers are not full parsers: each one knows only the options that take a value in the set it is
given. The callers handle the result so that a misreading leads to a refusal, or changes nothing.
"""

from collections.abc import Collection, Mapping, Sequence
from types import MappingProxyType

SKIP_SCREENING_OPTION = "--skip-screening"
ALLOW_ME_OPTION = "--allow-me"
ALLOW_BRIDGE_OPTION = "--allow-bridge"
AS_OPTION = "--as"
AS_ME_OPTION = "--as-me"
STRICT_SCREEN_OPTION = "--strict-screen"
PROXY_OPTION = "--proxy"
EGRESS_FILTER_OPTION = "--egress-filter"
ALLOWED_NETWORKS_OPTION = "--allowed-networks"
# The warnings that --skip-screening has turned screening off for a command.
SKIP_SCREENING_WARNINGS = (f"{SKIP_SCREENING_OPTION} given: screening is disabled.",
                           "nothing in this command is checked, and no defaults are added.")
HELPFUL_OPTION = "--helpful"
VERBOSE_OPTION = "--verbose"
BRIEF_OPTION = "--brief"
# After `audit`: --format json prints the outcome as JSON (policy.jsonreport)
FORMAT_OPTION = "--format"
JSON_FORMAT = "json"
# dockscreen's own options before the docker command
OWN_OPTIONS = frozenset({SKIP_SCREENING_OPTION, ALLOW_ME_OPTION, ALLOW_BRIDGE_OPTION, STRICT_SCREEN_OPTION,
                         HELPFUL_OPTION, VERBOSE_OPTION})
# --report-file PATH writes the outcome of screening to PATH as JSON (policy.reportfile), for any command
REPORT_FILE_OPTION = "--report-file"
# dockscreen's own options before the docker command that take a value
OWN_VALUE_OPTIONS = frozenset({PROXY_OPTION, REPORT_FILE_OPTION})

def strict_refusal(supported_commands: Sequence[str]) -> str:
    """Returns the refusal of --strict-screen before a command that does not support it, naming
    supported_commands.
    """
    return f"{STRICT_SCREEN_OPTION} is only supported for {listing(supported_commands)} so far"


def allow_me_refusal(supported_commands: Sequence[str]) -> str:
    """Returns the refusal of --allow-me before a command that does not support it, naming
    supported_commands.
    """
    return (f"{ALLOW_ME_OPTION} is only supported for {listing(supported_commands)}; for exec, choose the "
            f"user after the command with {AS_ME_OPTION}, {AS_OPTION} NAME or --user UID:GID")


def allow_bridge_refusal(supported_commands: Sequence[str]) -> str:
    """Returns the refusal of --allow-bridge before a command that does not support it, naming
    supported_commands.
    """
    return f"{ALLOW_BRIDGE_OPTION} is only supported for {listing(supported_commands)}"


def listing(names: Sequence[str]) -> str:
    """Returns names as an English list, such as "run, create and audit"."""
    return " and ".join(filter(None, [", ".join(names[:-1]), *names[-1:]]))


def value_option_refusal(option: str, value_form: str, supported_commands: Sequence[str]) -> str:
    """Returns the refusal of option, one of dockscreen's own options that take a value, with a value that is
    not of value_form, before a command that does not support it, or with --strict-screen. It names
    supported_commands.
    """
    return (f"{option} takes {value_form}, only before {listing(supported_commands)}, and not with "
            f"{STRICT_SCREEN_OPTION}")


def as_me_refusal(supported_commands: Sequence[str]) -> str:
    """Returns the refusal of --as-me before a command that does not support it, or with --strict-screen. It
    names supported_commands.
    """
    return (f"{AS_ME_OPTION} goes only before {listing(supported_commands)}, and not with "
            f"{STRICT_SCREEN_OPTION}; for run and exec, give it after the subcommand")


def _split_argv(argv: Sequence[str], value_opts: Collection[str] = (), own_opts: Collection[str] = (),
                own_value_opts: Collection[str] = ()
                ) -> tuple[str | None, tuple[str, ...], tuple[str, ...], frozenset[str], dict[str, str]]:
    """Splits argv at its command and returns (command, arguments after it, options before it, own options
    taken out, the values of own options taken out). The command is None, and the arguments are empty, if
    argv has no command before `--`.

    Only the own options before the command are taken out; the own options after the command, and any after
    `--`, stay.

    Parameters:
    - argv: the arguments, in the form [options...] [command [arguments...]]
    - value_opts: the options before the command that take the next token as their value, which is then
      not the command
    - own_opts: dockscreen's own options, to take out of those before the command
    - own_value_opts: dockscreen's own options that take a value, as `--opt value` or `--opt=value`, to take
      out of those before the command; one without a value gets ""
    """
    taken_options: set[str] = set()
    taken_values: dict[str, str] = {}
    kept_args: list[str] = []
    i = 0
    while i < len(argv):
        token = argv[i]
        name, equals_sign, value = token.partition("=")
        if token == "--":
            break
        if token in own_opts:
            taken_options.add(token)
            i += 1
        elif name in own_value_opts:
            if not equals_sign:
                i += 1
                value = argv[i] if i < len(argv) else ""
            taken_values[name] = value
            i += 1
        elif token in value_opts:
            kept_args += argv[i:i + 2]
            i += 2
        elif token.startswith("-"):
            kept_args.append(token)
            i += 1
        else:
            break
    remaining_args = (*kept_args, *argv[i:])
    subcommand_index = _find_subcommand(remaining_args, value_opts)
    if subcommand_index is None:
        return None, (), remaining_args, frozenset(taken_options), taken_values
    subcommand = remaining_args[subcommand_index]
    lead_args, args = remaining_args[:subcommand_index], remaining_args[subcommand_index + 1:]
    return subcommand, args, lead_args, frozenset(taken_options), taken_values


class CommandLine:
    """Record of one level of a docker command line, `docker run …` or the `up …` of `docker compose up …`,
    split at its command, with dockscreen's own options before the command taken out. It holds the options
    before the command, the command and the arguments after it, the dockscreen options that were given, and
    the command line before this level.

    Instances come from main_commandline, for the docker command line, and from the method subcommand, for
    the command line of a command that has commands of its own (compose, buildx, container). Nothing changes
    their attributes afterwards, though nothing enforces that.

    Attributes:
    - cmd: the command, or None if there is none
    - lead_args: the options before the command, at this level only; all of argv if there is no command
    - args: the arguments after the command; empty if there is none
    - own_args: dockscreen's own options that were given, at this level or a level before it; none of them
      is in argv
    - own_values: the values of dockscreen's own options that take one, by option, given at this level or
      a level before it; none of them is in argv
    - prefix: the docker command line before this level, up to and including the command it belongs to
      (`compose` for compose's command line); empty for docker's own
    """

    def __init__(self, cmd: str | None, args: Collection[str], lead_args: Collection[str] = (),
                 own_args: Collection[str] = (), prefix: Collection[str] = (),
                 own_values: Mapping[str, str] | None = None) -> None:
        """Holds a command line that is already split.

        Parameters:
        - cmd: the command; None for none
        - args: the arguments after the command
        - lead_args: the options before the command
        - own_args: dockscreen's own options that were given
        - prefix: the docker command line before this level (prefix in the class docstring)
        - own_values: the values of dockscreen's own options that take one, by option; None for none
        """
        self.cmd = cmd
        self.args = tuple(args)
        self.lead_args = tuple(lead_args)
        self.own_args = frozenset(own_args)
        self.prefix = tuple(prefix)
        self.own_values = MappingProxyType(dict(own_values or {}))

    def has_own(self, option: str) -> bool:
        """Tells whether option, one of dockscreen's own, was given."""
        return option in self.own_args

    @property
    def argv(self) -> list[str]:
        """Returns this level of the command line as docker or compose gets it: the options before the
        command, the command, and the arguments after it, without dockscreen's own options. The prefix is
        not part of it.
        """
        return [*self.lead_args, *([self.cmd] if self.cmd is not None else []), *self.args]

    @property
    def full_argv(self) -> list[str]:
        """Returns the whole docker command line: the prefix, then argv."""
        return [*self.prefix, *self.argv]

    @property
    def global_args(self) -> list[str]:
        """Returns the docker command line up to the command: the prefix, then the lead_args.

        Use it to build commands. To read an option, look at the lead_args of the option's own level,
        because the meaning of an option, and whether it takes a value, depends on the level.
        """
        return [*self.prefix, *self.lead_args]

    @property
    def is_screening_skipped(self) -> bool:
        """Tells whether --skip-screening was given."""
        return self.has_own(SKIP_SCREENING_OPTION)

    @property
    def is_me_allowed(self) -> bool:
        """Tells whether --allow-me was given."""
        return self.has_own(ALLOW_ME_OPTION)

    @property
    def is_bridge_allowed(self) -> bool:
        """Tells whether --allow-bridge was given."""
        return self.has_own(ALLOW_BRIDGE_OPTION)

    @property
    def has_as_me(self) -> bool:
        """Tells whether --as-me was given before the command."""
        return self.has_own(AS_ME_OPTION)

    @property
    def is_strict(self) -> bool:
        """Tells whether --strict-screen was given."""
        return self.has_own(STRICT_SCREEN_OPTION)

    @property
    def is_helpful(self) -> bool:
        """Tells whether --helpful or --verbose was given."""
        return self.has_own(HELPFUL_OPTION) or self.has_own(VERBOSE_OPTION)

    def subcommand(self, value_opts: Collection[str] = (), own_opts: Collection[str] = (),
                   should_inherit_lead: bool = False, own_value_opts: Collection[str] = ()) -> "CommandLine":
        """Returns the command line of the command, read from the arguments after it. For example, it returns
        `up -d` for the `compose -f a.yml up -d` of `docker compose -f a.yml up -d`.

        The result keeps the dockscreen options given here, and its prefix is this command line's, up to and
        including the command. With should_inherit_lead, the result takes the place of this command line
        instead: its lead_args start with this command line's lead_args, its prefix is this command line's
        prefix, and this command is dropped. That is only
        right where the subcommand means the same on its own, as `run` does for `container run`.

        Parameters:
        - value_opts: the command's options that take the next token as their value
        - own_opts: dockscreen's own options, to take out of those before its command
        - should_inherit_lead: whether the subcommand replaces this command, keeping the options before it
        - own_value_opts: dockscreen's own options that take a value, to take out of those before its command
        """
        cmd, args, lead_args, taken_options, taken_values = _split_argv(self.args, value_opts, own_opts,
                                                                        own_value_opts)
        own_values = {**self.own_values, **taken_values}
        if should_inherit_lead:
            return CommandLine(cmd, args, [*self.lead_args, *lead_args], self.own_args | taken_options,
                               self.prefix, own_values)
        prefix = [*self.prefix, *self.lead_args, *([self.cmd] if self.cmd is not None else [])]
        return CommandLine(cmd, args, lead_args, self.own_args | taken_options, prefix, own_values)


def main_commandline(argv: Sequence[str], value_opts: Collection[str] = (), own_opts: Collection[str] = (),
                     own_value_opts: Collection[str] = ()) -> CommandLine:
    """Returns the CommandLine of a docker command line.

    Parameters:
    - argv: the arguments, without the program
    - value_opts: docker's options that take the next token as their value, which is then not the command
    - own_opts: dockscreen's own options, to take out of those before the command
    - own_value_opts: dockscreen's own options that take a value, to take out of those before the command
    """
    cmd, args, lead_args, taken_options, taken_values = _split_argv(argv, value_opts, own_opts,
                                                                    own_value_opts)
    return CommandLine(cmd, args, lead_args, taken_options, own_values=taken_values)


def _find_subcommand(argv: Sequence[str], value_opts: Collection[str]) -> int | None:
    """Returns the index of the first argument that is not an option or an option's value, or None if
    there is none before `--`.

    Parameters:
    - argv: the arguments
    - value_opts: the options that take a value
    """
    i = 0
    while i < len(argv):
        token = argv[i]
        if token == "--":
            return None
        if token in value_opts:
            i += 2
        elif token.startswith("-"):
            i += 1
        else:
            return i
    return None


def option_values(args: Sequence[str], long_name: str, short_name: str | None) -> list[str]:
    """Returns every value given for the option, in order, in `--opt v`, `--opt=v`, `-o v`, `-ov` and `-o=v`
    forms, read as compose's flag parser reads them.

    Parameters:
    - args: the arguments
    - long_name: the option's long name, with its dashes
    - short_name: its short name, with its dash; None if it has none
    """
    values = []
    i = 0
    while i < len(args):
        token = args[i]
        if token in (long_name, short_name) and i + 1 < len(args):
            values.append(args[i + 1])
            i += 1
        elif token.startswith(long_name + "="):
            values.append(token[len(long_name) + 1:])
        elif short_name and token.startswith(short_name) and not token.startswith("--") and len(token) > 2:
            values.append(token[3:] if token[2] == "=" else token[2:])
        i += 1
    return values


def option_value(args: Sequence[str], name: str) -> str | None:
    """Returns the value of the first `--name value` or `--name=value` before any `--`, or None.

    Parameters:
    - args: the arguments
    - name: the option, with its dashes
    """
    for i, arg in enumerate(args):
        if arg == "--":
            break
        if arg.startswith(name + "="):
            return arg.partition("=")[2]
        if arg == name and i + 1 < len(args):
            return args[i + 1]
    return None


def strip_options(args: Sequence[str], names: Collection[str]) -> list[str]:
    """Returns args without the given options and their values, in `--opt v`, `--opt=v` and `-ov` forms.

    Parameters:
    - args: the arguments
    - names: options that take a value, long and short
    """
    kept_args = []
    i = 0
    while i < len(args):
        token = args[i]
        if token in names:
            i += 2
        # compose reads `-fvalue` and `-f=value` as -f with a value, so a short name matches a prefix
        elif any(token.startswith(n + "=") for n in names if n.startswith("--")) \
                or any(token.startswith(n) for n in names if not n.startswith("--")):
            i += 1
        else:
            kept_args.append(token)
            i += 1
    return kept_args


def positionals(args: Sequence[str], long_values: Collection[str],
                short_values: Collection[str]) -> list[str]:
    """Returns the arguments that are not options or option values, and everything after `--`.

    Parameters:
    - args: the arguments
    - long_values: long options that take a value
    - short_values: the letters of short options that take a value; such an option takes the next
      argument when it ends a cluster
    """
    positional_args: list[str] = []
    i = 0
    while i < len(args):
        token = args[i]
        if token == "--":
            positional_args += args[i + 1:]
            break
        if token.startswith("--"):
            i += 1 if "=" in token or token not in long_values else 2
        elif token.startswith("-") and token != "-":
            i += 2 if token[-1] in short_values else 1
        else:
            positional_args.append(token)
            i += 1
    return positional_args
