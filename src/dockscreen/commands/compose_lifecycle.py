"""This module implements the compose commands that act on the containers a project already has: `down`, `rm`,
`stop`, `kill`, `restart`, `start`, `pause` and `unpause`. For these, dockscreen checks only the project's
name.

These commands stop, change or remove the resources the name stands for, so the policy refuses a name that
containers made from another directory already have (projectscreening.check_name). A name the user chooses on
the command line or in the environment is their choice, and dockscreen does not check it.
"""

from types import MappingProxyType

from dockscreen.host.runtime import Runtime
from dockscreen.policy.report import Report
from dockscreen.screen import projectscreening
from dockscreen.util import commandline

# Arguments that dockscreen adds after a subcommand. compose gets the project's own files, which lack the
# squids that dockscreen added (policy.egressproxy): to compose they are orphans, which down removes only
# when asked to, and down could not remove the networks they are on.
ADDED_ARGS = MappingProxyType({"down": ("--remove-orphans",)})


def gate(parent_cli: commandline.CommandLine, runtime: Runtime) -> int:
    """Runs `docker compose down`, `rm`, `stop` or another command that uses the project's name, if the name
    is free. Returns 1 if it is not; otherwise docker replaces this process.

    Parameters:
    - parent_cli: the compose command line, with the subcommand as its command; its lead_args are the compose
      options, which select the project
    - runtime: the Runtime of the command
    """
    assert parent_cli.cmd is not None
    global_args = parent_cli.lead_args
    reasons = projectscreening.check_name(global_args, runtime)
    if reasons:
        Report.of(reasons).show_screening()
        return 1
    added_args = ADDED_ARGS.get(parent_cli.cmd, ())
    runtime.docker.exec(["compose", *global_args, parent_cli.cmd, *added_args, *parent_cli.args])
