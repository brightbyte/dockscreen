"""This module implements `docker dockscreen`, dockscreen's own command: it says that dockscreen is the docker
being run, and what it supports.

A tool that calls `docker` cannot tell from the name whether dockscreen wraps it, and must not pass
dockscreen's own options, such as --strict-screen, to the real docker. `docker dockscreen version` is a safe
probe: the real docker refuses the unknown command with a non-zero status, and passes nothing on.
"""

import json
from importlib import metadata

from dockscreen.commands import helptext
from dockscreen.policy.report import Report
from dockscreen.util import commandline, messages

# What a caller can rely on, by name. A name stays once it is listed: a caller tests for the ones it needs.
# - strict-screen: --strict-screen judges a run command line as a compose project's, network and image
#   included (Policy.check_container)
# - allow-me, allow-bridge: these options, for compose and for the docker commands that judge a container
# - image-repos, network-modes, external-networks: these settings of the config file
FEATURES = ("strict-screen", "allow-me", "allow-bridge", "image-repos", "network-modes", "external-networks")
JSON_OPTION = "--json"
USAGE = f"usage: dockscreen dockscreen version [{JSON_OPTION}]"


def gate(parent_cli: commandline.CommandLine) -> int:
    """Runs `docker dockscreen`, and returns the exit status: 0, or 2 for a command line it cannot read.

    Parameters:
    - parent_cli: the docker command line, with `dockscreen` as its command
    """
    assert parent_cli.cmd == "dockscreen"
    if parent_cli.is_strict:
        return Report.refusal(commandline.STRICT_REFUSAL).show()
    args = list(parent_cli.args)
    if args not in (["version"], ["version", JSON_OPTION]):
        messages.print_notice(USAGE)
        return 2
    if JSON_OPTION in args:
        print(json.dumps({"name": "dockscreen", "version": version(), "features": list(FEATURES)}))
    else:
        print(f"dockscreen {version()}")
    return 0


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
        f"dockscreen dockscreen version [{JSON_OPTION}]",
        "Print dockscreen's version, and with --json the features it supports",
        (("The real docker refuses this command, so a tool can run `docker dockscreen version` to find out "
          "whether dockscreen wraps the docker it calls before it passes dockscreen's own options."),),
        has_docker_help=False)
