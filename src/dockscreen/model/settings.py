"""This module defines the Config class, dockscreen's settings as the config files give them. It also
defines SectionMatch, the record of the image section that applies to an image.

The module host.config reads the files; the module policy.sections works out which sections apply to an
image and to a project.
"""

from types import MappingProxyType
from typing import NamedTuple


class ConfigSection(NamedTuple):
    """Record of the settings of one image or project section of the config files. It holds the settings the
    section sets; None, or () for a list, leaves a setting to the levels above.

    Attributes:
    - user, default_user, default_home, nobody_range, egress_filter, forward_ports, allowed_users,
      mount_dirs, security_opts, network_modes, allowed_networks, image_repos, publish_addresses,
      privileged_ports: as in Config
    """
    user: tuple[int, int] | None = None
    default_user: tuple[int, int] | None = None
    default_home: str | None = None
    nobody_range: tuple[int, int] | None = None
    egress_filter: str | None = None
    forward_ports: bool | None = None
    allowed_users: tuple = ()
    mount_dirs: tuple = ()
    security_opts: tuple = ()
    network_modes: tuple = ()
    allowed_networks: tuple = ()
    image_repos: tuple = ()
    publish_addresses: tuple = ()
    privileged_ports: tuple = ()


class ProxySettings(NamedTuple):
    """Record of an egress proxy that runs on a docker network of its own, which the config file names or
    --proxy gives. It holds the proxy's network, its URL, and further hosts to reach without it.

    Attributes:
    - network: the name of the docker network that the proxy is on; it must be internal, so that the proxy
      is the only way out of it
    - url: the proxy's URL, such as http://proxy:3128, as the services get it in HTTP_PROXY and HTTPS_PROXY
    - no_proxy: further hosts and domains that the services reach without the proxy, besides their own
      project's services and localhost
    """
    network: str
    url: str
    no_proxy: tuple[str, ...] = ()


class Config(NamedTuple):
    """Record of dockscreen's settings, as the config files give them, with their sections per image
    repository and per project directory. It holds the top-level settings, filled in with the defaults, the
    sections, and which settings a file set.

    The user's settings come from host.config.load_current. The settings that apply to one image and
    project come from policy.sections.effective_settings; they have no sections of their own. The method
    with_network_mode and with_allowed_networks return copies, for command line options that allow what the
    files could.

    Attributes:
    - user: the (uid, gid) an image runs as when nothing chose a user, or None
    - default_user: the (uid, gid) that replaces an image's root user
    - default_home: the HOME of the default user; "" leaves HOME alone
    - nobody_range: the inclusive range of ids any image or project may use
    - egress_filter: the absolute path of the squid config for the proxies that dockscreen adds to the
      networks it makes internal (policy.egressproxy), as the projects' only way out
      (Runtime.egress_filter_for), or None for no such proxies
    - forward_ports: whether dockscreen adds port forwarders to the networks it makes internal, so that the
      ports their services publish are published on 127.0.0.1 (policy.portforwarder)
    - allowed_users: further (uid, gid) pairs whose ids any image, project or strict command line may use;
      each id is allowed on its own
    - mount_dirs: the absolute directories bind mounts may come from
    - security_opts: the security options allowed besides no-new-privileges
    - network_modes: the network access a project may have besides internal networks: "bridge" (networks
      that reach outside, network_mode bridge) and "host" (network_mode host)
    - allowed_networks: the networks, made outside the project, that it may join: names, or prefixes of names
      that end in "*" (networking.matches_network_pattern)
    - image_repos: the repositories a project's services may pull images from, normalised
      (image.repository_pattern); empty for any repository
    - publish_addresses: the host addresses besides loopback that a project's services may publish ports on
    - privileged_ports: the host ports below 1024 that a project's services may publish
    - docker: the absolute path of the real docker, or None
    - subnet_pool: the IPv4 range that dockscreen takes a network's subnet from, when a service reaches the
      host from an internal network (policy.hostgateway)
    - proxy: the egress proxy on a network of its own (ProxySettings), for the containers and services that
      a command line or project puts on that network; None for none
    - images: the image sections, by normalised repository (ConfigSection)
    - projects: the project sections, by absolute directory (ConfigSection)
    - configured_keys: the names of the settings a config file sets; the others are defaults
    """
    user: tuple[int, int] | None = None
    default_user: tuple[int, int] = (65534, 65534)
    default_home: str = "/tmp"
    nobody_range: tuple[int, int] = (65530, 65534)
    egress_filter: str | None = None
    forward_ports: bool = True
    allowed_users: tuple = ()
    mount_dirs: tuple = ()
    security_opts: tuple = ()
    network_modes: tuple = ()
    allowed_networks: tuple = ()
    image_repos: tuple = ()
    publish_addresses: tuple = ()
    privileged_ports: tuple = ()
    docker: str | None = None
    subnet_pool: str = "172.31.0.0/16"
    proxy: ProxySettings | None = None
    images: MappingProxyType = MappingProxyType({})
    projects: MappingProxyType = MappingProxyType({})
    configured_keys: frozenset = frozenset()

    def with_network_mode(self, mode: str) -> "Config":
        """Returns these settings with mode added to the top-level network_modes, if it is not there yet."""
        modes = self.network_modes
        return self._replace(network_modes=modes if mode in modes else (*modes, mode))

    def with_allowed_networks(self, patterns: tuple[str, ...]) -> "Config":
        """Returns these settings with patterns, network names or prefixes, added to the top-level
        allowed_networks.
        """
        return self._replace(allowed_networks=(*self.allowed_networks, *patterns))


class SectionMatch(NamedTuple):
    """Record of the image section of the config file that applies to an image, or of the reason that the
    section for the image's repository does not apply.

    Instances come from policy.sections.section_for; NO_SECTION stands for a target that is not an image.

    Attributes:
    - repository: the repository of the image section that applies, or None
    - problem: the reason that a section for the image's repository does not apply, for audit; None if
      there is none
    """
    repository: str | None
    problem: str | None


NO_SECTION = SectionMatch(None, None)  # for a target that is not an image, or an image that no section is for


def all_mount_dirs(config: Config) -> tuple[str, ...]:
    """Returns every mount dir the config names, the top level's and every section's, once each."""
    sections = [*config.images.values(), *config.projects.values()]
    return tuple(dict.fromkeys([*config.mount_dirs, *(d for s in sections for d in s.mount_dirs)]))
