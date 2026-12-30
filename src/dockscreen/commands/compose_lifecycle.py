"""This module implements the compose commands that act on the containers a project already has: `down`, `rm`,
`stop`, `kill`, `restart`, `start`, `pause` and `unpause`. For these, dockscreen checks only the project's
name.

These commands stop, change or remove the resources the name stands for, so the policy refuses a name that
containers made from another directory already have (projectscreening.check_name). A name the user chooses on
the command line or in the environment is their choice, and dockscreen does not check it.

compose runs them from the generated file, with the services and networks that dockscreen adds to the
project, the squids and the port forwarders (LoadedProject.with_own_services), so that they stop, start and
go with the project's own.
"""

from dockscreen.host.docker import DockerError
from dockscreen.host.runtime import Runtime
from dockscreen.policy import checks
from dockscreen.policy.notice import Notice, NoticeSeverity
from dockscreen.policy.report import Report
from dockscreen.screen import inspect, projectscreening
from dockscreen.util import commandline, messages

UNLOADED_NOTICE = Notice(
    "the project does not load: compose runs with its own files, without the squids and forwarders that "
    "dockscreen added, and leaves them and their networks alone", NoticeSeverity.WARNING,
    help="`docker ps` and `docker network ls` list them by the project's name", check=checks.READ_FAILURE)


def gate(parent_cli: commandline.CommandLine, runtime: Runtime) -> int:
    """Runs `docker compose down`, `rm`, `stop` or another command that uses the project's name, if the name
    is free. Returns 1 if it is not, and otherwise the status of the subcommand. For a project that cannot be
    loaded, docker replaces this process with compose, run from the project's own files, after a warning
    that the services and networks that dockscreen added are left out: compose then says what is wrong.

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
    subcommand = [parent_cli.cmd, *parent_cli.args]
    try:
        loaded_project = projectscreening.load_project(global_args, runtime)
    except (DockerError, inspect.ProjectRefusal, ValueError):
        messages.print_notice(UNLOADED_NOTICE)
        return runtime.docker.exec(["compose", *global_args, *subcommand])
    project = loaded_project.hardened_project_with_own_services
    with loaded_project.generated_files(runtime.docker.binary) as command:
        return runtime.docker.run_child([*command(project.definition), *subcommand])
