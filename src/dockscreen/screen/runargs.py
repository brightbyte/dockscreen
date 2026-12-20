"""This module provides functions for reading a `docker run` command line just far enough to run it as `docker
create` + `docker start`.

We need the image position and the few flags that `run` has and `create` lacks
(`-d`, `--sig-proxy`, `--detach-keys`, `-a`). Nothing security-relevant hangs
on this: the policy looks at the container the daemon created from the result,
and containerscreening checks that our reading of the command line matched the
daemon's (_verify_split).

Reading changes nothing except the options that `create` lacks. It keeps --as and --as-me as their
UserOption, as the module userargs does, until the policy resolves them.
"""

from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Generic, NamedTuple

from dockscreen.host import hostusers
from dockscreen.policy.rules.useroptionrules import Resolution, UserOption
from dockscreen.screen import userargs
from dockscreen.screen.userargs import Arg, ArgT
from dockscreen.util import commandline

# Long options of `docker run`/`create` that take a value in the next argument.
LONG_VALUE_FLAGS = frozenset({
    "--add-host", "--annotation", "--attach", "--blkio-weight", "--blkio-weight-device", "--cap-add",
    "--cap-drop", "--cgroup-parent", "--cgroupns", "--cidfile", "--cpu-period", "--cpu-quota",
    "--cpu-rt-period", "--cpu-rt-runtime", "--cpu-shares", "--cpus", "--cpuset-cpus", "--cpuset-mems",
    "--detach-keys", "--device", "--device-cgroup-rule", "--device-read-bps", "--device-read-iops",
    "--device-write-bps", "--device-write-iops", "--dns", "--dns-option", "--dns-search", "--domainname",
    "--entrypoint", "--env", "--env-file", "--expose", "--gpus", "--group-add", "--health-cmd",
    "--health-interval", "--health-retries", "--health-start-interval", "--health-start-period",
    "--health-timeout", "--hostname", "--ip", "--ip6", "--ipc", "--isolation", "--kernel-memory",
    "--label", "--label-file", "--link", "--link-local-ip", "--log-driver", "--log-opt", "--mac-address",
    "--memory", "--memory-reservation", "--memory-swap", "--memory-swappiness", "--mount", "--name",
    "--network", "--network-alias", "--oom-score-adj", "--pid", "--pids-limit", "--platform", "--publish",
    "--pull", "--restart", "--runtime", "--security-opt", "--shm-size", "--stop-signal", "--stop-timeout",
    "--storage-opt", "--sysctl", "--tmpfs", "--ulimit", "--user", "--userns", "--uts", "--volume",
    "--volume-driver", "--volumes-from", "--workdir",
})
SHORT_VALUE_FLAGS = frozenset("acehlmpuvw")
# Every option that takes the next argument as its value, ours included, as it is typed.
VALUE_OPTIONS = LONG_VALUE_FLAGS | {commandline.AS_OPTION} | {f"-{c}" for c in SHORT_VALUE_FLAGS}
# The options that have docker read a file on this host, by the compose key that names such files. Docker
# puts the file's content into the container and keeps no path, so the policy judges the paths as given.
HOST_FILE_OPTIONS = MappingProxyType({"--env-file": "env_file", "--label-file": "label_file"})
# Options of `docker exec` that take a value in the next argument, as userargs reads them.
EXEC_VALUE_FLAGS = frozenset({
    "--detach-keys", "-e", "--env", "--env-file", "-u", "--user", "-w", "--workdir",
})


class ParseError(Exception):
    """Exception raised when a `docker run` command line cannot be read, because it has no image or an option
    lacks its value.
    """


class RunArgs(NamedTuple, Generic[ArgT]):
    """Record of a `docker run` command line, read far enough to run it as `docker create` and `docker
    start`. It holds the arguments for `create`, the image and its command, the options that only `run`
    has, and what the command line says about the user.

    It is the counterpart of userargs.UserArgs for `docker run`. A `docker run` command line names an image
    where the others name a service or container, and it has the options that `create` lacks. Its users are
    kept in the same GivenUsers.

    Instances come from the function parse.

    Attributes:
    - create_args: the arguments for `docker create`, with --as and --as-me as their UserOption until
      resolved
    - image: the image, as the command line names it
    - command: what follows the image
    - should_detach: whether `-d` or `--detach` was given
    - detach_keys: the value of `--detach-keys`, or None
    - users: what the command line says about the user before the image (GivenUsers)
    - host_files: the files that the command line has docker read on this host, as given, by the compose key
      that names such files (HOST_FILE_OPTIONS). Docker records their content, not the paths.
    """
    create_args: tuple[ArgT, ...]
    image: str
    command: tuple[str, ...]
    should_detach: bool
    detach_keys: str | None
    users: userargs.GivenUsers
    host_files: Mapping[str, tuple[str, ...]] = MappingProxyType({})

    def with_users_resolved(self, resolutions: Mapping[UserOption, Resolution]) -> "RunArgs[str]":
        """Returns this record with --as and --as-me replaced by `--user=uid:gid`
        (userargs.resolve_user_options).
        """
        return RunArgs(userargs.resolve_user_options(self.create_args, resolutions), self.image, self.command,
                       self.should_detach, self.detach_keys, self.users, self.host_files)


class _State:
    """Private helper of the function parse that holds what parse has read of a command line so far."""
    def __init__(self, users: userargs.GivenUsers) -> None:
        self.users = users
        self.kept_args: list[Arg] = []
        self.should_detach = False
        self.detach_keys: str | None = None
        self.host_files: dict[str, list[str]] = {}


def parse(args: Sequence[str], me: tuple[int, int], accounts: hostusers.HostAccounts) -> RunArgs[Arg]:
    """Splits `docker run` arguments into the `docker create` arguments, the image, its command and
    the options `create` lacks, with --as and --as-me as their UserOption.

    Raises ParseError if there is no image or an option lacks its value. The users given are in the
    record's users, for the policy to judge and resolve.

    Parameters:
    - args: the arguments after `run`
    - me: the (uid, gid) that --as-me stands for
    - accounts: where the name given to --as is looked up (hostusers.HostAccounts)
    """
    users = userargs.GivenUsers(me, accounts)
    state = _State(users)
    i = 0
    while i < len(args):
        token = args[i]
        if token == "--":
            state.kept_args.append(token)
            i += 1
            break
        if token.startswith("--"):
            i = _parse_long(args, i, state)
        elif token.startswith("-") and token != "-":
            i = _parse_short(args, i, state)
        else:
            break
    if i >= len(args):
        raise ParseError("no image found in the command line")
    host_files = MappingProxyType({key: tuple(paths) for key, paths in state.host_files.items()})
    return RunArgs((*state.kept_args, *args[i:]), args[i], tuple(args[i + 1:]), state.should_detach,
                   state.detach_keys, users, host_files)


def _parse_long(args: Sequence[str], i: int, state: _State) -> int:
    """Reads the --option at args[i] into state. Returns the index after the option and its value."""
    token = args[i]
    name, equals_sign, value = token.partition("=")
    if name == commandline.AS_ME_OPTION:
        state.kept_args.append(state.users.record_me())
    elif name == commandline.AS_OPTION:
        if not equals_sign:
            i += 1
            value = _value_at(args, i, name)
        state.kept_args.append(state.users.record_account(value))
    elif name == "--detach":
        state.should_detach = value.lower() != "false" if equals_sign else True
    elif name == "--sig-proxy":
        pass
    elif name in ("--detach-keys", "--attach"):
        if not equals_sign:
            i += 1
            value = _value_at(args, i, name)
        if name == "--detach-keys":
            state.detach_keys = value
    else:
        state.kept_args.append(token)
        if name in LONG_VALUE_FLAGS and not equals_sign:
            i += 1
            value = _value_at(args, i, name)
            state.kept_args.append(value)
        if name == "--user":
            state.users.record_numeric(value)
        if name in HOST_FILE_OPTIONS:
            state.host_files.setdefault(HOST_FILE_OPTIONS[name], []).append(value)
    return i + 1


def _parse_short(args: Sequence[str], i: int, state: _State) -> int:
    """Reads the option cluster at args[i], such as -itv or -p80:80, into state. Returns the index after the
    cluster and its value.
    """
    token = args[i]
    kept_flags = ""
    is_next_value = False
    consumed_count = 1
    for j in range(1, len(token)):
        char = token[j]
        if char == "d":
            state.should_detach = True
        elif char in SHORT_VALUE_FLAGS:
            remainder = token[j + 1:]
            if char == "a":  # --attach has no `create` equivalent, so this drops it with its value
                if not remainder:
                    _value_at(args, i + 1, token)
                    consumed_count = 2
                break
            if char == "u":
                state.users.record_numeric(remainder or _value_at(args, i + 1, token))
            kept_flags += char + remainder
            is_next_value = not remainder
            break
        else:
            kept_flags += char
    if kept_flags:
        state.kept_args.append("-" + kept_flags)
    if is_next_value:
        state.kept_args.append(_value_at(args, i + 1, token))
        consumed_count = 2
    return i + consumed_count


def _value_at(args: Sequence[str], index: int, flag: str) -> str:
    """Returns args[index], the value of flag. Raises ParseError if args end before it."""
    if index >= len(args):
        raise ParseError(f"{flag} needs a value")
    return args[index]
