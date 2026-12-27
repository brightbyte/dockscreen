"""This module defines the Screener class. A Screener gets the things that screening one command needs from
the invoking user and this host (the runtime): the policy for each target, and the facts about an image,
which it looks at through docker.

The checks of one project, image or container need settings that depend on the target and on its
location: the settings of the config file with the project and image sections that apply
(sections.effective_settings), the id rules with those settings, and the policy (Policy) built from them.
The directory is the target's own. It is a compose project's directory, the current directory for a
container that a command line runs, and none for a container that existed before, since docker does not
record where it created that container.
"""

from collections.abc import Iterable, Mapping, Sequence
from types import MappingProxyType
from typing import Any, NamedTuple

from dockscreen.host import hostusers
from dockscreen.host.docker import Docker
from dockscreen.host.runtime import Runtime
from dockscreen.model.container import env_value
from dockscreen.model.image import Image, ImageInspection
from dockscreen.model.mounts import container_reaches_host
from dockscreen.model.origin import TRUSTED_ORIGINS, Origin
from dockscreen.model.project import Project, ServiceImages
from dockscreen.model.settings import NO_SECTION, SectionMatch
from dockscreen.policy import sections
from dockscreen.policy.decisions import Decisions
from dockscreen.policy.finding import Finding
from dockscreen.policy.policy import Policy
from dockscreen.policy.report import Report
from dockscreen.policy.rules import idrules
from dockscreen.policy.rules.useroptionrules import Resolution, UserOption
from dockscreen.policy.userdecision import UserDecision


class Screener(NamedTuple):
    """Factory of the policies that screening one command needs, and service object that inspects images
    through docker and has the policy decide their users (inspect_container_image, decide_container_user,
    decide). It holds the runtime and the way a refusal tells the user to allow their own ids.

    Create one per command from its Runtime, which says whether the command line allows the invoking user's
    own ids (Runtime.is_me_allowed). Pass an own_ids_hint for a command that cannot allow them with
    --allow-me.

    Attributes:
    - runtime: the Runtime of the command
    - own_ids_hint: how the command allows the invoking user's ids, said when they are refused
      (idrules.IdFacts)
    - own_networks: the external networks of the project being screened that the compose project in its
      directory made, by name, with whether each is internal (inspect.own_networks); every policy holds
      them (Policy.own_networks)
    """
    runtime: Runtime
    own_ids_hint: str = idrules.ALLOW_ME_HINT
    own_networks: Mapping[str, bool] = MappingProxyType({})

    def with_own_networks(self, own_networks: Mapping[str, bool]) -> "Screener":
        """Returns this screener with own_networks as the external networks of the project being screened
        that the project in its directory made (inspect.own_networks).
        """
        return self._replace(own_networks=MappingProxyType(dict(own_networks)))

    @property
    def docker(self) -> Docker:
        """Returns the docker to pull, build, create, inspect and start with."""
        return self.runtime.docker

    @property
    def ids(self) -> idrules.IdFacts:
        """Returns the facts the id rules judge by: the invoking user's ids and whether they are allowed, and
        this host's accounts and subordinate ranges.
        """
        runtime = self.runtime
        return idrules.IdFacts(runtime.container_me, runtime.is_me_allowed, runtime.accounts,
                               runtime.subordinate, runtime.mapping, runtime.groups, self.own_ids_hint)

    @property
    def local_accounts(self) -> hostusers.HostAccounts:
        """Returns the accounts of this host, for naming the users an image runs as."""
        return self.runtime.accounts

    def policy(self, directory: str | None, section: SectionMatch = NO_SECTION,
               trust: frozenset[Origin] = TRUSTED_ORIGINS) -> Policy:
        """Returns the policy for a project in directory. The policy uses the image section that section
        names, and trusts the origins in trust.

        Parameters:
        - directory: the project directory; None if no project section applies
        - section: which image section applies (SectionMatch); none by default
        - trust: the origins whose values are taken as given
        """
        settings = sections.effective_settings(self.runtime.settings, section.repository, directory)
        if self.runtime.egress_filter_for(settings) is not None:
            # the filter is the only way out, whatever the config file allows
            settings = settings._replace(network_modes=())
        target_policy = Policy.for_settings(settings, self.ids, self.runtime.config_file)
        return target_policy.with_section(section).with_trust(trust).with_own_networks(self.own_networks)

    def check_given_users(self, given_options: Iterable[UserOption]) -> Report:
        """Returns the report on the users that the command line gives, as the policy for the current
        directory judges them (Policy.check_user_options). The report holds their refusals, if any.

        Parameters:
        - given_options: the user options the command line gives (GivenUsers.options)
        """
        return Report.of(self.policy(self.runtime.cwd).check_user_options(given_options))

    def resolve_given_users(self, given_options: Iterable[UserOption]) -> dict[UserOption, Resolution]:
        """Returns the users that --as and --as-me stand for, among the user options that the command line
        gives. The policy for the current directory resolves them (Policy.resolve_user_options).

        Parameters:
        - given_options: the user options the command line gives (GivenUsers.options)
        """
        return self.policy(self.runtime.cwd).resolve_user_options(given_options)

    def section_for(self, image: Image) -> SectionMatch:
        """Returns the image section that applies to image, judged by its name and by the repository it was
        pulled from (sections.section_for).
        """
        return sections.section_for(self.runtime.settings, image.reference, image.digests, image.is_built)

    def project_policy(self, project: Project, section_images: Mapping[str, Image] | None = None) -> Policy:
        """Returns the policy for project, which gives each service the settings of its image section, if one
        applies (Policy.for_service).

        Parameters:
        - project: the project
        - section_images: the images of project's services that were found (ServiceImages.section_images),
          or None before dockscreen looks for them. Before that, each service gets the section that its image
          name points to. After dockscreen has looked, each service gets the section that its image was proven
          to come from (section_for), and a service whose image was not found gets none.
        """
        directory = project.directory
        per_service = {}
        for service in project.services:
            name, definition = service.name, service.definition
            if section_images is None:
                repository = sections.repository_for_name(self.runtime.settings,
                                                          str(definition.get("image") or ""),
                                                          "build" in definition)
                section = SectionMatch(repository, None)
            else:
                section = self.section_for(section_images[name]) if name in section_images else NO_SECTION
            per_service[name] = self.policy(directory, section)
        return self.policy(directory).with_per_service(per_service)

    def decide(self, project: Project, images: ServiceImages | None, failures: Sequence[Finding] = ()
               ) -> Decisions:
        """Returns the decisions of the policy for project (project_policy) about its services' users. The
        policy decides from the facts found about their images; the Decisions also hold the failures to
        acquire the images.

        Parameters:
        - project: the project
        - images: what was found of its images; None if acquiring them failed
        - failures: the failures to acquire them
        """
        section_images, inspections = (images.section_images, images.inspections) if images else (None, {})
        return Decisions.of(project, self.project_policy(project, section_images), self.local_accounts,
                            inspections, failures)

    def decide_container_user(self, directory: str | None, container: str, container_info: dict[str, Any],
                              origin: Origin | None = None, has_mounts: bool | None = None,
                              reference: str | None = None, is_built: bool = False) -> UserDecision:
        """Decides the user that the container's image may run as (rules.userrules), for a project in
        directory. directory is the current one for a container that a command line runs, and None for a
        container that existed before. This looks at the image as far as the policy needs
        (inspect_container_image), and the policy then decides from the facts found
        (Policy.decide_image_user).

        Returns a UserDecision. Its origin is the origin of the container's user, if that user does not come
        from the image. Raises DockerError if docker cannot inspect the image, or if its passwd or group file
        is too large.

        Parameters:
        - directory: the project's directory, as above
        - container, container_info: the container created from the image, and what docker inspect shows of it
        - origin: where the container's user comes from, if known (ImageInspection.user_origin if not)
        - has_mounts: whether the container reaches host files or devices; worked out from container_info if
          not given
        - reference: the image name as the command line or the service gave it (the container's if None)
        - is_built: whether the service builds the image from a Dockerfile; no image section of the config
          file applies then
        """
        inspection, image_policy = self.inspect_container_image(directory, container, container_info, origin,
                                                                has_mounts, reference, is_built)
        return image_policy.decide_image_user(inspection, origin or inspection.user_origin)

    def inspect_container_image(self, directory: str | None, container: str, container_info: dict[str, Any],
                                origin: Origin | None = None, has_mounts: bool | None = None,
                                reference: str | None = None, is_built: bool = False
                                ) -> tuple[ImageInspection, Policy]:
        """Looks at the container's image as far as the policy for the image needs, without judging it.
        Returns the facts found, and the policy for the image's section (section_for).

        This first takes what docker inspect shows of the image. It reads the passwd and group files from the
        container only if the policy needs them (Policy.needs_user_files). A missing file has no names in it,
        for docker and for dockscreen alike. Raises DockerError if docker cannot inspect the image, or if its
        passwd or group file is too large.

        Parameters:
        - directory, container, container_info, origin, has_mounts, reference, is_built: as the method
          decide_container_user takes them
        """
        # by the id docker created the container from: someone may have moved the name to another image since
        image_info = self.docker.inspect_image(container_info["Image"])
        image = Image(reference or container_info["Config"].get("Image") or "", container_info["Image"],
                      is_built,
                      tuple(image_info.get("RepoDigests") or ()))
        reaches_host = has_mounts if has_mounts is not None else container_reaches_host(container_info)
        # the container has the merged environment: a HOME that differs from the image's was chosen for it
        container_home = env_value(container_info["Config"].get("Env"), "HOME")
        image_home = env_value(image_info["Config"].get("Env"), "HOME")
        image_user = image_info["Config"].get("User") or ""
        container_user = container_info["Config"].get("User") or ""
        inspection = ImageInspection(image, image_user, container_user, reaches_host,
                                     container_home != image_home)
        image_policy = self.policy(directory, self.section_for(image))
        if image_policy.needs_user_files(origin or inspection.user_origin):
            passwd = self.docker.read_file(container, "/etc/passwd") or ""
            group = self.docker.read_file(container, "/etc/group") or ""
            inspection = inspection.with_user_files(passwd, group)
        return inspection, image_policy
