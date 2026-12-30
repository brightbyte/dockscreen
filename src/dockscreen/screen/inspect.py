"""This module provides functions for finding and loading the project that a compose command line selects,
as docker compose resolves it. It also provides functions for gathering the other facts that the policy
judges about the project, besides its config: its location, the containers that have its name, and the
configured mount directories that are risky.

These checks matter for two reasons. The policy judges bind mounts and host files against the project
directory, so that directory must be the one compose will use, located as compose does, and it must hold
nothing sensitive. And the project name decides the containers and volumes that compose acts on, so the
name must be this project's.
"""

import json
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from dockscreen.host import config
from dockscreen.host.docker import Docker, DockerError
from dockscreen.host.runtime import Runtime
from dockscreen.model.networking import DaemonNetwork
from dockscreen.model.project import PROJECT_LABEL, WORKING_DIR_LABEL, Project, ProjectLocation
from dockscreen.model.settings import all_mount_dirs
from dockscreen.policy import checks, policy
from dockscreen.policy.finding import Finding, Verdict
from dockscreen.policy.rules.base import is_inside
from dockscreen.screen.screener import Screener
from dockscreen.util import commandline

COMPOSE_FILE_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
# A project's .env that sets these makes compose read compose files that are not the ones located here.
COMPOSE_VARS_IN_ENV_FILE = re.compile(r"^\s*(export\s+)?COMPOSE_(FILE|PATH_SEPARATOR)\s*=", re.MULTILINE)
# No container may mount a directory that equals or contains one of these as a whole. As a project
# directory, everything under it would be "inside the project", which the project may bind mount, so a
# compose file in / or /etc would make the whole system mountable. As a configured mount dir, every project
# could mount it.
SENSITIVE_DIRS = ("/", "/etc", "/usr", "/var", "/boot", "/root", "/run", "/proc", "/sys", "/dev")
# Write access to the socket is control of the daemon, which is root on the host.
DOCKER_SOCKET = "/var/run/docker.sock"


class ProjectRefusal(Exception):
    """Exception raised when the policy refuses a project before its config is looked at. It holds the
    policy's findings.

    Attributes:
    - findings: the refusals
    """

    def __init__(self, findings: Sequence[Finding]) -> None:
        super().__init__("; ".join(str(f) for f in findings))
        self.findings = list(findings)


def project(args: Sequence[str], runtime: Runtime) -> Project:
    """Returns the project that args select, with its definition as compose resolves it.

    Raises ProjectRefusal if the policy refuses the project's location (Policy.check_location), and raises
    DockerError if compose cannot give the definition.

    Parameters:
    - args: the compose options before the subcommand, which select the project
    - runtime: the Runtime of the command
    """
    location = locate(args, runtime)
    refusals = Screener(runtime).policy(location.directory).check_location(location)
    if refusals:
        raise ProjectRefusal(refusals)
    return Project(_load_config(args, runtime.docker), location)


def locate(args: Sequence[str], runtime: Runtime) -> ProjectLocation:
    """Returns the location of the project that args select, as compose would find it.

    Raises DockerError if the location cannot be found, because compose reads the file from stdin or there
    is no compose file.

    Parameters:
    - args: the compose options before the subcommand, which select the project
    - runtime: the Runtime of the command, whose current directory and environment compose would start from
    """
    location = _project_location(args, runtime.cwd, runtime)
    return location._replace(sensitive_paths=tuple(_sensitive_paths_inside(location.directory, runtime)))


def _sensitive_paths(runtime: Runtime) -> list[str]:
    """Returns the paths whose directories must not be mountable: system directories, the home
    directory, the config files and the docker socket.
    """
    return [*SENSITIVE_DIRS, runtime.home, config.SYSTEM_FILE, runtime.config_file, DOCKER_SOCKET]


def _sensitive_paths_inside(directory: str, runtime: Runtime) -> list[str]:
    """Returns the sensitive paths that directory equals or contains, with symlinks resolved."""
    root = os.path.realpath(directory)
    return [path for path in _sensitive_paths(runtime) if is_inside(os.path.realpath(path), root)]


def sensitive_mount_dirs(runtime: Runtime) -> dict[str, list[str]]:
    """Returns the sensitive paths that each configured mount dir equals or contains, by mount dir, for
    Policy.check_mount_dirs.
    """
    return {directory: _sensitive_paths_inside(directory, runtime)
            for directory in all_mount_dirs(runtime.settings)}


def _load_config(global_args: Sequence[str], docker: Docker) -> dict[str, Any]:
    """Returns the config compose resolves for global_args, with every profile active and env files
    not inlined.

    Raises DockerError if compose cannot be run or its output cannot be read.
    """
    # '*' activates all profiles: `up svc` enables the profile of a named
    # service, which a plain `config` would leave out of the inspected set.
    # --no-env-resolution keeps env_file paths in the output instead of inlining
    # their contents, so the policy can see which files are read.
    cmd = [docker.binary, "compose", *global_args, "--profile", "*", "config", "--format", "json",
           "--no-env-resolution"]
    result = docker.capture(cmd)
    if result.returncode != 0:
        raise DockerError("docker compose config failed", result.stderr.strip())
    try:
        return json.loads(result.stdout)
    except ValueError as e:
        raise DockerError(f"cannot parse docker compose config output: {e}")


def working_directories(name: str, docker: Docker) -> list[str]:
    """Returns the directories that the containers with the project name were made from, as their labels
    say. For a container without that label, the list holds "".

    Volumes and networks say nothing about where they came from, so only containers count. Raises
    DockerError if docker cannot say.
    """
    return docker.label_values(PROJECT_LABEL, name, WORKING_DIR_LABEL)


def own_networks(names: Iterable[str], directory: str, docker: Docker) -> dict[str, bool]:
    """Returns the networks among names that the compose project in directory made, by name, with whether
    each is internal (Policy.own_networks).

    A network is the project's if compose labelled it as one of a project's, and if that project's
    containers were all made from directory, as their labels say (working_directories). The project's name
    does not matter, so another project in directory may join the network. A project without containers
    proves nothing: the network is then judged as one made outside. So is a network that docker cannot
    show.

    Parameters:
    - names: the names of the networks, as docker knows them
    - directory: the directory where the project must have been made
    - docker: the docker to ask
    """
    return {name: is_internal for name in names
            if (is_internal := _project_network_internal(name, directory, docker)) is not None}


def _project_network_internal(name: str, directory: str, docker: Docker) -> bool | None:
    """Returns whether the network called name is internal, if the compose project in directory made it
    (own_networks); otherwise None.
    """
    try:
        network = DaemonNetwork.from_inspect(docker.inspect_network(name))
        if network.compose_project is None:
            return None
        directories = working_directories(network.compose_project, docker)
    except DockerError:
        return None
    if not directories or any(d != directory for d in directories):
        return None
    return network.is_internal


def name_lookup_failure(name: str, error: DockerError) -> Finding:
    """Returns the failure to look at the containers with the project name (working_directories).

    It is a failure, which stops the command like a refusal: dockscreen does not take a name it could not
    check to be free.

    Parameters:
    - name: the project name
    - error: the error that docker gave
    """
    return Finding.of(error, Verdict.FAILED, check=checks.DOCKER_FAILURE).with_text(
        f"cannot tell whether another project is called {name!r}: {error}")


def name_conflicts(project_policy: policy.Policy, name: str, directory: str, docker: Docker) -> list[Finding]:
    """Checks the project's name against the containers that have it, with project_policy
    (Policy.check_project_name). Returns the findings, or the failure to look.

    Parameters:
    - project_policy: the policy to check with
    - name: the project name
    - directory: the project directory
    - docker: the docker to ask
    """
    try:
        directories = working_directories(name, docker)
    except DockerError as e:
        return [name_lookup_failure(name, e)]
    return project_policy.check_project_name(name, directory, directories)


def names_project(args: Sequence[str], env: Mapping[str, str]) -> bool:
    """Tells whether the user chose the project name, with -p or COMPOSE_PROJECT_NAME.

    dockscreen does not check a name that the user chose against other projects: the command line and the
    shell are trusted, and choosing the name of another project on purpose is the way to act on that
    project.

    Parameters:
    - args: the compose options before the subcommand, which select the project
    - env: the user's environment
    """
    chosen_names = commandline.option_values(args, "--project-name", "-p")
    return bool(chosen_names or env.get("COMPOSE_PROJECT_NAME"))


def _project_location(args: Sequence[str], cwd: str, runtime: Runtime) -> ProjectLocation:
    """Determines the project directory from args and cwd, as docker compose would.

    Raises DockerError if that is not possible: for a compose file read from stdin, or for the reasons listed
    under the function _find_compose_dir.
    """
    env = runtime.env
    explicit_directories = commandline.option_values(args, "--project-directory", None)
    if explicit_directories:  # the last one wins, as in compose
        return ProjectLocation(os.path.realpath(os.path.join(cwd, explicit_directories[-1])))

    files = commandline.option_values(args, "--file", "-f")
    if not files and env.get("COMPOSE_FILE"):
        files = env["COMPOSE_FILE"].split(env.get("COMPOSE_PATH_SEPARATOR", os.pathsep))
    if "-" in files:
        # compose reads stdin once, so there is no file to locate a project directory from, or to check
        raise DockerError("a compose file read from stdin cannot be inspected")
    if files:  # compose takes the project directory from the first file
        return ProjectLocation(os.path.realpath(os.path.dirname(os.path.join(cwd, files[0]))))

    env_files = commandline.option_values(args, "--env-file", None)
    return _find_compose_dir(cwd, env_files, runtime.home, runtime.me[0])


def _find_compose_dir(start: str, env_files: Iterable[str], home: str, uid: int) -> ProjectLocation:
    """Finds the directory of the nearest compose file, walking up from start as compose does. It also finds
    the .env files on the way, and the env_files entries, that could send compose elsewhere.

    The walk stops at home and at the first directory that uid does not own. A compose file found there was
    not put there for this project, so it makes the location foreign. The starting directory is the user's
    own choice, so the ownership rule does not apply to it. Raises DockerError if there is no compose file.
    """
    home = os.path.realpath(home)
    redirects = [path for path in (os.path.join(start, f) for f in env_files) if _sets_compose_vars(path)]
    directory = os.path.realpath(start)
    while True:
        has_file = any(os.path.exists(os.path.join(directory, n)) for n in COMPOSE_FILE_NAMES)
        if directory != os.path.realpath(start) and (directory == home or os.stat(directory).st_uid != uid):
            if has_file:
                return ProjectLocation(directory, is_foreign=True, redirects=tuple(redirects))
            raise DockerError("no compose file found")
        if _sets_compose_vars(env_file := os.path.join(directory, ".env")):
            redirects.append(env_file)
        if has_file:
            return ProjectLocation(directory, redirects=tuple(redirects))
        parent = os.path.dirname(directory)
        if parent == directory:
            raise DockerError("no compose file found")
        directory = parent


def _sets_compose_vars(path: str) -> bool:
    """Tells whether the .env file at path sets COMPOSE_FILE or COMPOSE_PATH_SEPARATOR.

    dockscreen does not read .env files, so such a setting would send compose to a different project
    directory than the one the policy checks mounts against. A file that cannot be read sets nothing.
    """
    try:
        with open(path) as f:
            content = f.read()
    except OSError:
        return False
    return bool(COMPOSE_VARS_IN_ENV_FILE.search(content))
