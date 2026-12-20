"""This module defines the Docker class and the errors it raises. Docker is a client for the docker
commands that dockscreen needs, as thin wrappers around the real binary."""

import io
import json
import os
import signal
import subprocess
import tarfile
from collections.abc import Callable, Mapping, Sequence
from typing import Any, NoReturn, Self

from dockscreen.util import commandline, messages

# /etc/passwd and /etc/group come from an untrusted image, which could make them large enough to exhaust
# memory when they are read; real ones are a few kilobytes.
MAX_FILE_BYTES = 1 << 20
FORWARDED_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)


class DockerError(Exception):
    """Exception raised when docker or compose cannot give screening the thing that screening asked for,
    such as a project, an image or a definition. It holds docker's output about the failure.

    Attributes:
    - output: docker's output, which may span lines; "" if docker printed nothing
    """

    def __init__(self, message: str, output: str | None = None) -> None:
        super().__init__(message)
        self.output = output or None


class DockerNotFoundError(DockerError):
    """Exception raised when the real docker binary cannot be found."""


class Docker:
    """Client for the real docker binary. It runs the docker and compose commands that dockscreen needs and
    reads their output. It holds the path of the binary and the environment its commands run with.

    Its commands run with the environment property. The method with_env returns a copy that passes more
    variables. Tests get an instance from new_for_testing, with a stand-in for running processes.

    Attributes:
    - binary: the path of the real docker
    """

    def __init__(self, binary: str, env: Mapping[str, str] | None = None) -> None:
        """Wraps binary, the real docker (runtime._real_docker_path).

        Parameters:
        - binary: the path of the real docker
        - env: the environment of everything this Docker runs; None for this process's own
        """
        self.binary, self.env = binary, env
        self._run_proc = subprocess.run

    @classmethod
    def new_for_testing(cls, run_proc: Callable[..., Any], binary: str = "docker") -> Self:
        """Returns a Docker that runs binary with run_proc.

        Parameters:
        - run_proc: a stand-in for subprocess.run
        - binary: the path of the docker that run_proc stands in for
        """
        docker = cls(binary)
        docker._run_proc = run_proc
        return docker

    @property
    def environment(self) -> Mapping[str, str]:
        """Returns the environment of the commands this Docker runs."""
        return os.environ if self.env is None else self.env

    def with_env(self, variables: Mapping[str, str]) -> Self:
        """Returns a copy of this Docker that also passes variables in the environment of its commands."""
        docker = type(self)(self.binary, {**self.environment, **variables})
        docker._run_proc = self._run_proc
        return docker

    def run(self, args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess:
        """Runs `docker args` to completion and returns the completed process. Raises DockerNotFoundError if
        the binary does not exist.

        Parameters:
        - args: docker's arguments
        - kwargs: as subprocess.run takes them
        """
        return self._launch(self._run_proc, [self.binary, *args], **kwargs)

    def exec(self, args: Sequence[str]) -> NoReturn:
        """Replaces this process with `docker args`, keeping tty, signals and exit code.

        Exits with a message if the binary does not exist.
        """
        messages.print_helpful_hint()
        try:
            if self.env is None:
                os.execvp(self.binary, [self.binary, *args])
            else:
                os.execvpe(self.binary, [self.binary, *args], self.env)
        except FileNotFoundError:
            messages.exit_with_error(messages.DOCKER_NOT_FOUND_MESSAGE)

    def create(self, args: Sequence[str]) -> tuple[int, str | None]:
        """Runs `docker create args` and returns (exit code, container id or None if the creation failed).

        stderr stays on the terminal, so pull progress shows.
        """
        result = self.run(["create", *args], stdout=subprocess.PIPE, text=True)
        return result.returncode, (result.stdout.strip() if result.returncode == 0 else None)

    def inspect_container(self, ref: str) -> dict[str, Any]:
        """Returns `docker container inspect` of ref, as a dict.

        Raises DockerError if there is no such container.
        """
        return self._inspect("container", ref)

    def inspect_image(self, ref: str) -> dict[str, Any]:
        """Returns `docker image inspect` of ref, as a dict. Raises DockerError if there is no such image."""
        return self._inspect("image", ref)

    def inspect_network(self, ref: str) -> dict[str, Any]:
        """Returns `docker network inspect` of ref, as a dict.

        Raises DockerError if there is no such network.
        """
        return self._inspect("network", ref)

    def networks(self) -> list[dict[str, Any]]:
        """Returns `docker network inspect` of every network the daemon has, as dicts.

        Raises DockerError if docker cannot list or inspect them.
        """
        listed = self.run(["network", "ls", "--quiet", "--no-trunc"], capture_output=True, text=True)
        if listed.returncode != 0:
            raise DockerError("docker network ls failed", listed.stderr.strip())
        ids = listed.stdout.split()
        if not ids:
            return []
        result = self.run(["network", "inspect", "--", *ids], capture_output=True, text=True)
        if result.returncode != 0:
            raise DockerError("docker network inspect failed", result.stderr.strip())
        return json.loads(result.stdout)

    def _inspect(self, kind: str, ref: str) -> dict[str, Any]:
        # `--`: a ref from the project or the command line must not be read as an option
        result = self.run([kind, "inspect", "--", ref], capture_output=True, text=True)
        if result.returncode != 0:
            raise DockerError(f"docker {kind} inspect failed", result.stderr.strip())
        return json.loads(result.stdout)[0]

    def read_file(self, container: str, path: str) -> str | None:
        """Returns the text of a file in a container that has not been started, or None if the file cannot be
        read.

        Raises DockerError if the file is larger than MAX_FILE_BYTES.
        """
        # `docker cp SRC -` streams a tar archive to stdout, so nothing from the image is written
        # to the host; -L reads through a symlink, as docker does when it resolves the user
        process = self._launch(subprocess.Popen, [self.binary, "cp", "-L", f"{container}:{path}", "-"],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        data = process.stdout.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            process.kill()
            process.wait()
            raise DockerError(f"{path} in the image is larger than {MAX_FILE_BYTES} bytes")
        if process.wait() != 0:
            return None

        # `docker cp` returns a tar archive of one file
        return _first_file_of_tar(data)

    def start(self, container: str, should_attach: bool, should_be_interactive: bool,
              detach_keys: str | None) -> int:
        """Runs `docker start` on container and returns its exit status.

        Parameters:
        - container: the container's name or id
        - should_attach, should_be_interactive: --attach and --interactive
        - detach_keys: --detach-keys; None for docker's default
        """
        messages.print_helpful_hint()
        args = ["start"]
        if should_attach:
            args.append("--attach")
        if should_be_interactive:
            args.append("--interactive")
        if detach_keys:
            args.append(f"--detach-keys={detach_keys}")
        return self.run([*args, "--", container]).returncode

    def remove(self, container: str) -> None:
        """Removes container, running or not, ignoring failures."""
        self.run(["rm", "--force", "--", container], capture_output=True)

    def running_containers(self, labels: Mapping[str, str]) -> list[str]:
        """Returns the ids of the running containers that have every label in labels, with its value.

        Raises DockerError if docker cannot say.
        """
        filters = [arg for label, value in labels.items() for arg in ("--filter", f"label={label}={value}")]
        result = self.run(["ps", "--quiet", "--no-trunc", "--filter", "status=running", *filters],
                          capture_output=True, text=True)
        if result.returncode != 0:
            raise DockerError("docker ps failed", result.stderr.strip())
        return result.stdout.split()

    def label_values(self, label: str, value: str, wanted_label: str) -> list[str]:
        """Returns the values of wanted_label on the containers, running or not, whose label is set to value.

        Empty for a container without wanted_label. Raises DockerError if docker cannot say.

        Parameters:
        - label: the label to filter by
        - value: its value
        - wanted_label: the label whose values are returned
        """
        result = self.run(["ps", "--all", "--filter", f"label={label}={value}", "--format",
                           f'{{{{.Label "{wanted_label}"}}}}'], capture_output=True, text=True)
        if result.returncode != 0:
            raise DockerError("docker ps failed", result.stderr.strip())
        return result.stdout.splitlines()

    def context(self) -> str | None:
        """Returns the name of the current docker context, or None if docker cannot tell."""
        result = self.run(["context", "show"], capture_output=True, text=True)
        return result.stdout.strip() if result.returncode == 0 else None

    def context_endpoint(self, name: str) -> str | None:
        """Returns the address of the daemon that the docker context called name connects to, such as
        `unix:///run/user/1000/docker.sock`, or None if docker cannot tell.
        """
        result = self.run(["context", "inspect", "--format", "{{.Endpoints.docker.Host}}", "--", name],
                          capture_output=True, text=True)
        return result.stdout.strip() or None if result.returncode == 0 else None

    def is_rootless(self) -> bool:
        """Tells whether the daemon runs without root privileges (rootless docker). False if docker cannot
        tell, such as when the daemon is not running.
        """
        result = self.run(["info", "--format", "{{json .SecurityOptions}}"], capture_output=True, text=True)
        if result.returncode != 0:
            return False
        try:
            options = json.loads(result.stdout)
        except ValueError:
            return False
        return isinstance(options, list) \
            and any("name=rootless" in str(option).split(",") for option in options)

    def capture(self, cmd: Sequence[str]) -> subprocess.CompletedProcess:
        """Runs cmd and returns the completed process with its output captured as text.

        Parameters:
        - cmd: a whole command line, such as `docker compose ... config`
        """
        return self._launch(self._run_proc, cmd, capture_output=True, text=True, check=False)

    def run_child(self, cmd: Sequence[str]) -> int:
        """Runs cmd on this terminal and returns its exit status. The status is 128 + the signal if a signal
        ended the command, and 127 if docker does not exist.

        Termination signals are passed on; Ctrl-C reaches the child from the terminal itself.

        Parameters:
        - cmd: a whole command line, docker's binary first
        """
        messages.print_helpful_hint()
        try:
            process = self._launch(subprocess.Popen, cmd)
        except DockerNotFoundError:
            messages.print_notice(messages.DOCKER_NOT_FOUND_MESSAGE)
            return 127

        def forward(number: int, frame: Any) -> None:
            process.send_signal(number)

        previous_handlers = {s: signal.signal(s, forward) for s in FORWARDED_SIGNALS}
        try:
            while True:
                try:
                    code = process.wait()
                    break
                except KeyboardInterrupt:
                    continue  # the terminal sent the same SIGINT to the child
        finally:
            for number, handler in previous_handlers.items():
                signal.signal(number, handler)
        return 128 - code if code < 0 else code

    def _launch(self, launch: Callable[..., Any], cmd: Sequence[str], **kwargs: Any) -> Any:
        """Runs cmd with launch (_run_proc or subprocess.Popen), and with env if that is set; returns the
        result. Raises DockerNotFoundError if the binary does not exist.
        """
        if self.env is not None:
            kwargs["env"] = self.env
        try:
            return launch(cmd, **kwargs)
        except FileNotFoundError:
            raise DockerNotFoundError(messages.DOCKER_NOT_FOUND_MESSAGE) from None


def _first_file_of_tar(data: bytes) -> str | None:
    """Returns the text of the first entry of a tar archive, or None if the entry is not a regular file or
    the archive cannot be read.

    The archive comes from the image. Anything but a regular file (a device, a link that was not followed)
    has no text to read, so this treats such an entry as a missing file; docker would not find names in it
    either.
    """
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            member = archive.next()
            file = archive.extractfile(member) if member is not None and member.isreg() else None
            return None if file is None else file.read().decode("utf-8", errors="replace")
    except tarfile.TarError:
        return None


def is_remote(global_args: Sequence[str], docker: Docker) -> bool:
    """Tells whether the daemon that docker talks to might not be this host's own. On another host's daemon
    the checks mean nothing, because they compare ids and paths with this host's.

    A current context counts as this host's own if its daemon address is a unix socket, as with DOCKER_HOST
    (rootless docker's installer makes such a context). --host and --context on the command line always
    count as another daemon.

    Parameters:
    - global_args: docker's options before the subcommand, which may choose the daemon (--host, --context)
    - docker: the docker to ask about its context
    """
    env = docker.environment
    if commandline.option_values(global_args, "--host", "-H"):
        return True
    if commandline.option_values(global_args, "--context", "-c"):
        return True
    docker_host = env.get("DOCKER_HOST", "")
    if docker_host and not docker_host.startswith("unix://"):
        return True
    # the current context comes from DOCKER_CONTEXT, or else from docker's config file
    context = env.get("DOCKER_CONTEXT") or docker.context()
    if context == "default":
        return False
    endpoint = docker.context_endpoint(context) if context else None
    return not (endpoint or "").startswith("unix://")
