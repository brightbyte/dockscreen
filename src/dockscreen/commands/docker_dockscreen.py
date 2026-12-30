"""This module implements `docker dockscreen`, dockscreen's own command: it says that dockscreen is the docker
being run, and what it supports, and it installs dockscreen as `docker`. It also implements `docker version`,
which adds dockscreen's version to docker's.

A tool that calls `docker` cannot tell from the name whether dockscreen wraps it, and must not pass
dockscreen's own options, such as --strict-screen, to the real docker. `docker dockscreen version` is a safe
probe: the real docker refuses the unknown command with a non-zero status, and passes nothing on.
"""

import json
import os
import shlex
import sys
from importlib import metadata

from dockscreen.commands import commandentry, helptext
from dockscreen.host import wrapperinstall
from dockscreen.host.runtime import Runtime
from dockscreen.util import commandline, messages

# What a caller can rely on, by name: a caller tests for the ones it needs. While dockscreen is experimental,
# a name goes when its behaviour changes in a way that would break its callers, and a new name stands for the
# new behaviour.
# - strict-screen: --strict-screen judges a run command line as a compose project's, network and image
#   included (Policy.check_container)
# - allow-me, allow-bridge: these options, for compose and for the docker commands that judge a container
# - image-repos, network-modes, allowed-users: these settings of the config file
# - allowed-networks: allowed_networks in the config file, with prefixes that end in "*", and
#   --allowed-networks, which adds to it for a compose project
# - compose-as: --as NAME and --as-me after compose and before up, create or audit, for the services that
#   choose no user
# - proxy: --proxy
# - egress-filter: --egress-filter, a squid config as the only way out of a compose project
# - egress-filter-setting: egress_filter in the config file, as --egress-filter for the projects it applies
#   to, unless --allow-bridge or --proxy is given
# - forward-ports: the port forwarders, and forward_ports in the config file
# - publish-addresses: ports published on loopback by default, and publish_addresses in the config file
# - privileged-ports: host ports below 1024 refused by default, and privileged_ports in the config file
# - audit-json: `audit --format json` and `compose audit --format json`, with the codes of docs/checks.md
# - report-file: --report-file and DOCKSCREEN_REPORT_FILE
# - install: `docker dockscreen install` and `uninstall`, which are `dockscreen install` and `uninstall` when
#   dockscreen is called as dockscreen
FEATURES = ("strict-screen", "allow-me", "allow-bridge", "image-repos", "network-modes", "allowed-networks",
            "allowed-users", "compose-as", "proxy", "forward-ports", "publish-addresses", "egress-filter",
            "egress-filter-setting", "privileged-ports", "install", "audit-json",
            "report-file")
JSON_OPTION = "--json"
# What version takes for JSON: --format json, as the audits take it, and --json, which callers use already
FORMAT_JSON = f"{commandline.FORMAT_OPTION} {commandline.JSON_FORMAT}"
JSON_ARGS = ([JSON_OPTION], [commandline.FORMAT_OPTION, commandline.JSON_FORMAT],
             [f"{commandline.FORMAT_OPTION}={commandline.JSON_FORMAT}"])
VERSION = "version"
INSTALL = "install"
UNINSTALL = "uninstall"
# The words that `dockscreen` takes as this command's when it is called as dockscreen rather than as docker
# (CommandEntry.direct_commands): `dockscreen install` is `docker dockscreen install`. version is not one:
# `dockscreen version` is docker's.
DIRECT_COMMANDS = frozenset({INSTALL, UNINSTALL})
USAGES = (f"dockscreen dockscreen {VERSION} [{FORMAT_JSON} | {JSON_OPTION}]",
          f"dockscreen {INSTALL} [DIRECTORY]", f"dockscreen {UNINSTALL} [DIRECTORY]")
INSTALL_NOTES = (
    "A shell that has run docker before may still remember the real one: run `hash -r`, or open a new shell.",
    ("Programs that run with another PATH, such as sudo, cron, systemd units and IDEs, still run the real "
     "docker."),
)


def gate(parent_cli: commandline.CommandLine, runtime: Runtime) -> int:
    """Runs `docker dockscreen`, and returns the exit status: 0, or 2 for a command line it cannot read.

    Parameters:
    - parent_cli: the docker command line, with `dockscreen` as its command
    - runtime: the Runtime of the command, which the probe does not need
    """
    assert parent_cli.cmd == "dockscreen"
    args = list(parent_cli.args)
    if args[:1] == [VERSION] and (len(args) == 1 or args[1:] in JSON_ARGS):
        return _print_version(len(args) > 1)
    if args[:1] in ([INSTALL], [UNINSTALL]) and len(args) <= 2 and not args[-1].startswith("-"):
        return _install(args[0], args[1] if len(args) == 2 else None, runtime)
    messages.print_notice("usage: " + "\n       ".join(USAGES))
    return 2


def _print_version(is_json: bool) -> int:
    """Prints dockscreen's version, as JSON with the features it supports if is_json; returns 0."""
    if is_json:
        print(json.dumps({"name": "dockscreen", "version": version(), "features": list(FEATURES)}))
    else:
        print(f"dockscreen {version()}")
    return 0


def _install(command: str, directory: str | None, runtime: Runtime) -> int:
    """Runs install or uninstall, and returns the exit status: 0, or 1 if it could not.

    Parameters:
    - command: INSTALL or UNINSTALL
    - directory: the directory of the link named docker; None for the directory of the dockscreen on PATH
    - runtime: the Runtime, for PATH
    """
    try:
        if command == INSTALL:
            change = wrapperinstall.install(directory, runtime.env)
        else:
            change = wrapperinstall.uninstall(directory, runtime.env)
    except wrapperinstall.InstallError as e:
        messages.print_notice(f"cannot {command}: {e}")
        return 1
    _print_change(command, change)
    return 0


def _print_change(command: str, change: wrapperinstall.LinkChange) -> None:
    """Prints what install or uninstall did, and for install what a user needs to know about the link."""
    if command == UNINSTALL:
        print(f"removed {change.link}" if change.is_changed else f"{change.link} does not exist")
        return
    if not change.is_changed:
        print(f"{change.link} is dockscreen already")
        return
    print(f"installed {change.link} -> {change.target}")
    for note in INSTALL_NOTES:
        messages.print_notice(note)
    messages.print_notice(f"To undo it: dockscreen {UNINSTALL} {shlex.quote(os.path.dirname(change.link))}")


def docker_version(cli: commandline.CommandLine, runtime: Runtime) -> int:
    """Runs `docker version`: prints dockscreen's version, and the docker it wraps, as a section in the style
    of docker's own, then hands on to the real docker. With --format, it hands on at once: scripts read that
    output.

    Parameters:
    - cli: the docker command line, with `version` as its command
    - runtime: the Runtime, whose docker it hands on to
    """
    if not commandline.option_values(cli.args, "--format", "-f"):
        print(f"Wrapper: dockscreen\n Version:           {version()}\n"
              f" Wraps:             {runtime.docker.binary}\n")
        # exec replaces the process before Python would write out what is buffered
        sys.stdout.flush()
    return commandentry.PASSTHROUGH.gate(cli, runtime)


def version() -> str:
    """Returns the version of the installed dockscreen, or "unknown" when it runs from a source tree that is
    not installed.
    """
    try:
        return metadata.version("dockscreen")
    except metadata.PackageNotFoundError:
        return "unknown"


def help(name: str) -> helptext.HelpTopic:
    """Returns the help of the command name.

    Parameters:
    - name: the command, as the dispatcher knows it
    """
    assert name == "dockscreen"
    return helptext.HelpTopic(
        "\n        ".join(USAGES),
        "Print dockscreen's version, or install dockscreen as docker",
        ((f"{VERSION} prints dockscreen's version, and with {FORMAT_JSON} (or {JSON_OPTION}) the features it "
          "supports. The real docker refuses this command, so a tool can run `docker dockscreen version` to "
          "find out whether dockscreen wraps the docker it calls before it passes dockscreen's own options."),
         (f"{INSTALL} creates a symlink named docker to dockscreen, in DIRECTORY, by default the directory "
          "of the dockscreen on PATH, so that `docker` runs dockscreen. It refuses if DIRECTORY is not on "
          "PATH, if another docker comes before it on PATH, or if DIRECTORY has a docker that is not "
          f"dockscreen. {UNINSTALL} removes that symlink."),
         (f"Called as dockscreen, {INSTALL} and {UNINSTALL} need no `dockscreen` before them: "
          f"`dockscreen {INSTALL}`."),
         *INSTALL_NOTES),
        has_docker_help=False)
