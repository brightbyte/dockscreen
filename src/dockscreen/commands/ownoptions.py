"""This module provides the function for applying dockscreen's own options before a docker or compose command
to the runtime that the command is screened in.

Both dispatchers (commands.docker, commands.docker_compose) apply them, each to the options of its own
level: the options before `compose` reach compose's command line too, and applying one twice changes
nothing. A gate called without its dispatcher gets a runtime without them.
"""

from dockscreen.host.runtime import Runtime
from dockscreen.util import ids
from dockscreen.util.commandline import CommandLine


def apply(cli: CommandLine, runtime: Runtime) -> Runtime:
    """Returns runtime with the own options of cli applied to everything the command judges: --allow-me
    allows the invoking user's ids (Runtime.with_me_allowed), --allow-bridge adds "bridge" to the
    network_modes of every project (Runtime.with_network_mode), and --force-user, if it gives a numeric
    uid:gid, sets the user of every service (Runtime.with_forced_user). The dispatcher refuses any other
    value of --force-user.

    Parameters:
    - cli: the command line, with dockscreen's own options read
    - runtime: the runtime to screen the command in
    """
    if cli.is_me_allowed:
        runtime = runtime.with_me_allowed()
    if cli.is_bridge_allowed:
        runtime = runtime.with_network_mode("bridge")
    if (forced_user := ids.parse_user(cli.forced_user or "")) is not None:
        runtime = runtime.with_forced_user(forced_user)
    return runtime
