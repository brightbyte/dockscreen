"""This module provides functions for finding out the user that the image of each compose service would run
it as. The functions do whatever it takes: dockscreen pulls or builds the images as compose would, and then
looks at them, so that the policy can decide the user by the rule that `docker run` uses (rules.userrules).
The calling code says which services' images to look at (serviceinfo).

An image is untrusted, so dockscreen cannot take its user from its name or its config alone. dockscreen
first acquires the images of the services that start, following the project's own pull policy, so that
automatic updates keep happening. A service that builds its image from a Dockerfile is built only when the
command line asks for it: a build runs whatever the Dockerfile says, image_repos does not judge its FROM
lines, and the project alone must not be able to start one. These are then the images that run, since the
policy pins them. Next, dockscreen looks at each
image it was asked about, through a container that docker creates from it and that no one starts
(Screener.inspect_container_image).
"""

from collections.abc import Collection, Sequence
from typing import Any

from dockscreen.host.docker import Docker, DockerError
from dockscreen.model.image import Image, ImageInspection, UnseenImage
from dockscreen.model.origin import Origin
from dockscreen.model.project import Project
from dockscreen.policy import checks, finding
from dockscreen.policy.finding import Finding, Verdict
from dockscreen.policy.rules import buildrules
from dockscreen.screen.screener import Screener
from dockscreen.util import commandline, messages


def find(command: Sequence[str], project: Project, started_services: Collection[str],
         services_to_look_at: Collection[str], args: Sequence[str], screener: Screener,
         is_build_requested: bool = False) -> tuple[dict[str, ImageInspection | UnseenImage], list[Finding]]:
    """Gets the images of the services in started_services, as `up` would. Then it looks at the images of the
    services in services_to_look_at, as far as the policy needs in order to decide the users they may run
    as.

    Returns (the inspections of the images by service, the failures to get the images and the refusals of
    images that are not built). For an image that dockscreen could not look at, the inspection is an
    UnseenImage. If getting any image failed or was refused, this looks at no image.

    Parameters:
    - command: the compose command line (up to the subcommand) on the project's definition, as it will run
    - project: the project the services are in
    - started_services: the services that start; this gets their images
    - services_to_look_at: the services whose images this looks at; each must be in started_services
    - args: the arguments after the subcommand, which may carry --no-build or --pull
    - screener: the Screener to pull, build and look with
    - is_build_requested: the command line asks for the images to be built (`--build`, `watch`); otherwise
      this builds nothing, and refuses a service whose image is not built yet
    """
    findings = _acquire(command, project.definition, started_services, args, screener.docker,
                        is_build_requested)
    if findings:
        return {}, findings
    return {name: _look(project, name, screener) for name in sorted(services_to_look_at)}, []


def image_name(config: dict[str, Any], name: str, service: dict[str, Any]) -> str:
    """Returns the image that compose uses for the service called name in config: the service's own image,
    or <project>-<service> if the service builds it.

    Parameters:
    - config: the project's definition
    - name: the service's name
    - service: the service's keys
    """
    return service.get("image") or f"{config.get('name', '')}-{name}"


def _acquire(command: Sequence[str], config: dict[str, Any], started_services: Collection[str],
             args: Sequence[str], docker: Docker, is_build_requested: bool) -> list[Finding]:
    """Pulls the images of the services in started_services, as `up` would, following each service's pull
    policy and args. Builds the images of those that build theirs if is_build_requested.

    Returns the failures, or the refusal of the images that are not built; empty if everything was acquired.
    """
    services_to_pull, services_to_build, unbuilt_services = [], [], []
    pull_override = commandline.option_value(args, "--pull")
    for name in sorted(started_services):
        service = config["services"][name]
        image = image_name(config, name, service)
        is_present = _image_exists(docker, image)
        if "build" in service:
            if is_build_requested and "--no-build" not in args:
                services_to_build.append(name)
            elif not is_present:
                unbuilt_services.append(name)
            continue
        pull_policy = pull_override or service.get("pull_policy") or "missing"
        if pull_policy == "never":
            continue
        if pull_policy in ("missing", "if_not_present"):
            if not is_present:
                services_to_pull.append(name)
        else:
            # always, and the periodic ones: pulling each run never serves stale images
            services_to_pull.append(name)
    if unbuilt_services:
        return [_unbuilt_refusal(unbuilt_services)]
    for subcommand, names in (("pull", services_to_pull), ("build", services_to_build)):
        # `--`: the names are the project's; the policy refuses those that start with `-` as well
        if names and docker.run_child([*command, subcommand, "--", *names]) != 0:
            return finding.failures([f"docker compose {subcommand} {' '.join(names)} failed"],
                                    check=checks.DOCKER_FAILURE)
    return []


def _unbuilt_refusal(names: Sequence[str]) -> Finding:
    """Returns the refusal of the services called names, whose images are not built. It says why
    dockscreen does not build them, and how to build them after a review; the help says what to review.
    """
    joined = " ".join(names)
    subject = (f"service {joined} needs to build its image" if len(names) == 1
               else f"services {', '.join(names)} need to build their images")
    text = (f"{subject}, and {buildrules.UNCHECKED_BUILD_REASON}: review it, then run "
            f"`docker compose build {joined}`, or pass --build")
    return Finding(text, Verdict.REFUSED, help=buildrules.BUILD_REVIEW_HELP, check=checks.IMAGE_BUILD)


def _image_exists(docker: Docker, image: str) -> bool:
    """Tells whether docker has image locally."""
    try:
        docker.inspect_image(image)
    except DockerError:
        return False
    return True


def _look(project: Project, name: str, screener: Screener) -> ImageInspection | UnseenImage:
    """Looks at the image of the service called name, as far as the policy needs in order to decide the user
    it may run as (Screener.inspect_container_image). It looks through a container that docker creates from
    the image, and that dockscreen removes again. Returns an UnseenImage if looking fails.
    """
    config = project.definition
    service = config["services"][name]
    image = Image(image_name(config, name, service), is_built="build" in service)
    platform = ["--platform", service["platform"]] if service.get("platform") else []
    # a container that no one starts shows the user docker would run, and docker cp can copy its files out;
    # --pull=never: the image looked at must be the one acquired above, not a newer one pulled in between
    _, container = screener.docker.create(["--pull=never", *platform, "--", image.reference])
    if container is None:
        return UnseenImage(image, "the image is not available locally")
    try:
        container_info = screener.docker.inspect_container(container)
        service_reaches_host = project.service(name).reaches_host
        inspection, _ = screener.inspect_container_image(project.directory, container, container_info,
                                                         Origin.IMAGE, has_mounts=service_reaches_host,
                                                         reference=image.reference, is_built=image.is_built)
        return inspection
    except (DockerError, ValueError, KeyError) as e:
        return UnseenImage(image, messages.with_output(e))
    finally:
        screener.docker.remove(container)
