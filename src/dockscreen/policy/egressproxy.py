"""This module provides functions for giving containers an egress proxy, where the proxy is their only way
out. There are two kinds of proxy.

Squid proxies that dockscreen adds (Squids). Hardening makes a project's networks internal, so that its
services reach nothing outside the project. If the config file or --egress-filter names a squid config,
dockscreen adds a squid to each such network: a service of its own, on that network and on a bridged network
of its own, which is the network's way out, filtered by the squid config. One squid per network keeps squid
from relaying between networks that the project keeps apart.

A proxy on a network of its own (model.settings.ProxySettings), which runs outside the project. The config
file names it, or --proxy does. With --proxy, the services on the networks that hardening made internal join
the proxy's network instead (joining_services). A service that the project puts on the proxy's network
itself, and a container that `docker run` or `create` puts there (run_patch), is on it already. The proxy's
network must be internal too: an ordinary network would give them a way out that bypasses the proxy.
Whoever calls these functions checks that with the daemon first.

Each service or container gets HTTP_PROXY, HTTPS_PROXY and NO_PROXY, so that the proxy is its way out. A
container that reaches outside some other way gets no proxy: the proxy's own container, on the proxy's
network and on one that reaches outside, must not send its requests to itself. Neither do services on
networks that the project itself declares internal, which asked for no way out, nor services with a
network_mode, which cannot join networks.

The proxy is the local environment's choice, not the project's: in compose it overrides the project's own
proxy variables, which could not reach anything from an internal network anyway. A command line's own -e
and --env override it, since the command line is trusted.
"""

import copy
from collections.abc import Collection, Iterable, Mapping
from types import MappingProxyType
from typing import Any, NamedTuple

from dockscreen.model.origin import Origin
from dockscreen.model.project import DeclaredNetwork, Project, Service
from dockscreen.model.settings import ProxySettings
from dockscreen.policy import checks
from dockscreen.policy.commandlinepatch import Amendment, CommandLinePatch
from dockscreen.policy.notice import Notice, NoticeSeverity
from dockscreen.policy.projectpatch import ProjectPatch, Substitution, SubstitutionGroup

# The key of the proxy's network in the project's definition
NETWORK_KEY = "dockscreen-proxy"
PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
NO_PROXY_VARIABLES = ("NO_PROXY", "no_proxy")
# Hosts that the services reach without the proxy, besides the project's services
DIRECT_HOSTS = ("localhost", "127.0.0.1", "host.docker.internal")

# The squid that dockscreen adds to each network it makes internal. Pinned, since squid is what stands between
# the services and the internet: moving to another image is a decision, not something a pull does.
SQUID_IMAGE = ("ubuntu/squid:7.2-26.04"
               "@sha256:78cf5ffa2ebbafd96f070d9041070d16e6c078b3936931c57bc86961e24e6326")
SQUID = "/usr/sbin/squid-gnutls"
SQUID_CONFIG_IN_CONTAINER = "/etc/squid/squid.conf"
# The name under which the services reach the squid of each of their networks
SQUID_ALIAS = "dockscreen-proxy"
# squid's usual port: the port of the squids whose config names none that dockscreen can read, and the port
# that --proxy takes when it names none
PROXY_PORT = 3128
SQUID_SERVICE_PREFIX = "dockscreen-squid-"
OUTSIDE_NETWORK_PREFIX = "dockscreen-outside-"
# Squid runs as nobody on a read-only image; a tmpfs takes the mode of the directory it covers, which in the
# image is not nobody's
SQUID_TMPFS_DIRS = ("/var/log/squid", "/var/spool/squid", "/var/cache/squid", "/run", "/tmp")
class Squids(NamedTuple):
    """Record of the squid proxies that dockscreen adds to a project, one for each network that it made
    internal and that has services to proxy. They are dockscreen's own services, not the project's, so they
    are added to the project only after the policy checked it (apply_to). The services get the proxy
    variables beforehand, in a ProjectPatch (squid_patch).

    Attributes:
    - config: the absolute path of the squid config that every squid reads
    - dependents: the network keys whose squid each service needs, by service
    - port: the port that squid listens on, as the squid config sets it (http_port)
    """
    config: str = ""
    dependents: Mapping[str, tuple[str, ...]] = MappingProxyType({})
    port: int = PROXY_PORT

    @property
    def network_keys(self) -> list[str]:
        """Returns the keys of the networks that get a squid, sorted."""
        return sorted({key for keys in self.dependents.values() for key in keys})

    def apply_to(self, project: Project) -> Project:
        """Returns project with a squid service for each network (squid_service), each on a bridged network
        of its own, and with each service depending on the squids of its networks, which compose then
        starts first, and only once they are healthy.
        """
        definition = copy.deepcopy(project.definition)
        for key in self.network_keys:
            definition["services"][SQUID_SERVICE_PREFIX + key] = squid_service(key, self.config)
            definition["networks"][OUTSIDE_NETWORK_PREFIX + key] = None
        for name, keys in self.dependents.items():
            service = definition["services"][name]
            service["depends_on"] = {**(service.get("depends_on") or {}),
                                     **{SQUID_SERVICE_PREFIX + key: {"condition": "service_healthy",
                                                                     "required": True} for key in keys}}
        return project.with_definition(definition)


def squid_service(network_key: str, config: str) -> dict[str, Any]:
    """Returns the definition of the squid service for the network whose key is network_key, with the squid
    config in config: squid runs as nobody, with no capabilities, on a read-only image, on that network under
    SQUID_ALIAS and on a bridged network of its own.
    """
    return {
        "image": SQUID_IMAGE,
        "user": "65534:65534",
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        # squid itself, not the image's service manager: a container that never has privileges needs none to
        # drop. It logs requests to stdout and its cache log to stderr, for docker compose logs.
        "entrypoint": [SQUID, "-N", "-d", "1", "-f", SQUID_CONFIG_IN_CONTAINER],
        "read_only": True,
        "tmpfs": [f"{directory}:mode=1777" for directory in SQUID_TMPFS_DIRS],
        "volumes": [{"type": "bind", "source": config, "target": SQUID_CONFIG_IN_CONTAINER,
                     "read_only": True}],
        "networks": {network_key: {"aliases": [SQUID_ALIAS]}, OUTSIDE_NETWORK_PREFIX + network_key: None},
        "healthcheck": {"test": ["CMD", SQUID, "-k", "check", "-f", SQUID_CONFIG_IN_CONTAINER],
                        "interval": "30s", "timeout": "5s", "start_period": "10s", "start_interval": "1s"},
    }


def parse_address(spec: str) -> ProxySettings | None:
    """Returns the proxy that spec names, as --proxy gives it: NETWORK.HOST:PORT. Without .HOST, the proxy's
    host name is the network's name; without :PORT, its port is PROXY_PORT. The network's name ends at the
    first dot. Returns None for a spec of another form.
    """
    target, _, port = spec.partition(":")
    network, _, host = target.partition(".")
    port = port or str(PROXY_PORT)
    if not network or not port.isdigit() or not 0 < int(port) < 65536:
        return None
    return ProxySettings(network, f"http://{host or network}:{port}")


def squid_dependents(project: Project, made_internal: Collection[str]) -> dict[str, tuple[str, ...]]:
    """Returns, for each service of project on a network that dockscreen made internal and with no other way
    out (_has_no_other_way_out), the keys of those of its networks, which get a squid.

    Parameters:
    - project: the project, hardened
    - made_internal: the keys of the networks that hardening made internal
    """
    dependents = {service.name: tuple(k for k in service.network_keys if k in made_internal)
                  for service in project.services if _has_no_other_way_out(service, "")}
    return {name: keys for name, keys in dependents.items() if keys}


def squid_patch(project: Project, squids: Squids) -> ProjectPatch:
    """Returns the patch that gives the services that need the squids (Squids.dependents) the proxy
    variables for them, over the project's own. Reporting the patch names the services and the squid config.
    """
    group = SubstitutionGroup(f"services {{names}} reach outside the project only through squid, with "
                              f"{squids.config} (networks {', '.join(squids.network_keys)})",
                              check=checks.EGRESS_PROXY)
    services = [project.service(name) for name in squids.dependents]
    proxy = ProxySettings("", f"http://{SQUID_ALIAS}:{squids.port}")
    return _variables_patch(project, services, proxy, group)


def unknown_port_notice(config: str) -> Notice:
    """Returns the warning that the squid config in config names no port that dockscreen can read, so that
    the services use PROXY_PORT.
    """
    return Notice(f"squid config {config}: found no http_port line with a port: the services use port "
                  f"{PROXY_PORT}", NoticeSeverity.WARNING,
                  help=f"put http_port {PROXY_PORT} in the squid config itself, not in a file that it "
                       "includes", check=checks.EGRESS_FILTER)


def no_proxy_notice(network_keys: Iterable[str]) -> Notice:
    """Returns the notice that the networks whose keys are network_keys, which dockscreen made internal, have
    no proxy.
    """
    return Notice(f"networks {', '.join(network_keys)} have no proxy: their services reach nothing outside "
                  "the project", NoticeSeverity.INFO,
                  help="name a squid config with egress_filter in the config file or with --egress-filter, "
                       "or a running proxy with --proxy", check=checks.EGRESS_PROXY)


def unusable_squid_notice(problem: str, network_keys: Iterable[str]) -> Notice:
    """Returns the warning that the squid config cannot be used, for problem, so that the networks whose keys
    are network_keys get no proxy.
    """
    return Notice(f"squid config {problem}: networks {', '.join(network_keys)} get no proxy, and their "
                  "services reach nothing outside the project", NoticeSeverity.WARNING,
                  check=checks.EGRESS_FILTER)


def is_proxy_network(network: DeclaredNetwork, proxy_network: str) -> bool:
    """Tells whether network is the proxy's: an external network called proxy_network."""
    return network.is_external and network.name == proxy_network


def joining_services(project: Project, made_internal: Collection[str], proxy: ProxySettings) -> list[Service]:
    """Returns the services of project that join the proxy's network: those on a network that dockscreen
    made internal, with no other way out (_has_no_other_way_out), and not on the proxy's network already.

    Parameters:
    - project: the project, hardened
    - made_internal: the keys of the networks that hardening made internal
    - proxy: the proxy that the config file names
    """
    return [service for service in project.services
            if set(service.network_keys) & set(made_internal) and not _is_on_proxy_network(service, proxy)
            and _has_no_other_way_out(service, proxy.network)]


def joined_services(project: Project, proxy: ProxySettings) -> list[Service]:
    """Returns the services of project that the project puts on the proxy's network itself, and that have no
    other way out (_has_no_other_way_out). The proxy's own service, on a network that reaches outside too,
    is not one of them.
    """
    return [service for service in project.services
            if _is_on_proxy_network(service, proxy) and _has_no_other_way_out(service, proxy.network)]


def proxy_variables(proxy: ProxySettings, direct_hosts: Iterable[str] = ()) -> dict[str, str]:
    """Returns the proxy variables, by name: HTTP_PROXY and HTTPS_PROXY for the proxy, and NO_PROXY for the
    hosts to reach without it, in both cases.

    Parameters:
    - proxy: the proxy that the config file names
    - direct_hosts: hosts to reach without the proxy besides localhost and the configured no_proxy, such
      as the services of a project
    """
    no_proxy = ",".join([*DIRECT_HOSTS, *direct_hosts, *proxy.no_proxy])
    return {**dict.fromkeys(PROXY_VARIABLES, proxy.url), **dict.fromkeys(NO_PROXY_VARIABLES, no_proxy)}


def proxy_patch(project: Project, joining: Collection[Service], joined: Collection[Service],
                proxy: ProxySettings) -> ProjectPatch:
    """Returns the patch that puts the joining services on the proxy's network, as an external network of
    project, and gives them and the joined services the proxy variables, over the project's own. Reporting
    the patch names the services and the proxy.

    Parameters:
    - project: the project, hardened
    - joining: the services that join the proxy's network (joining_services)
    - joined: the services on the proxy's network already (joined_services)
    - proxy: the proxy that the config file names
    """
    group = SubstitutionGroup(f"services {{names}} reach outside the project only through the proxy at "
                              f"{proxy.url} (network {proxy.network})", check=checks.EGRESS_PROXY)
    substitutions = [Substitution(NETWORK_KEY, "name", proxy.network, section="networks"),
                     Substitution(NETWORK_KEY, "external", True, section="networks")] if joining else []
    for service in joining:
        # a service that names no network is on the default network, which it must keep
        networks = {**(service.definition.get("networks") or {"default": None}), NETWORK_KEY: None}
        substitutions.append(Substitution(service.name, "networks", networks, origin=Origin.CONFIG))
    return ProjectPatch.of(substitutions) + _variables_patch(project, [*joining, *joined], proxy, group)


def _variables_patch(project: Project, services: Iterable[Service], proxy: ProxySettings,
                     group: SubstitutionGroup) -> ProjectPatch:
    """Returns the patch that gives services the variables for proxy, over their own, reported in group. The
    project's services are reached without the proxy.
    """
    values = proxy_variables(proxy, (service.name for service in project.services))
    return ProjectPatch.of(
        Substitution(service.name, "environment", {**(service.definition.get("environment") or {}), **values},
                     group=group, origin=Origin.CONFIG)
        for service in services)


def run_patch(proxy: ProxySettings, networks: Iterable[str] = (), has_variables: bool = True
              ) -> CommandLinePatch:
    """Returns the patch that puts a container that `docker run` or `create` makes on networks, and gives it
    the proxy variables if has_variables, as defaults that the command line's own -e and --env override.

    Parameters:
    - proxy: the proxy
    - networks: the networks that the container joins besides those of the command line, such as the proxy's
      for --proxy
    - has_variables: whether the container gets the proxy variables: it does not if it reaches outside some
      other way
    """
    variables = proxy_variables(proxy) if has_variables else {}
    args = (*(f"--network={name}" for name in networks),
            *(f"--env={name}={value}" for name, value in variables.items()))
    notice = Notice(f"set the proxy variables for {proxy.url} (network {proxy.network})", NoticeSeverity.INFO,
                    check=checks.EGRESS_PROXY)
    return CommandLinePatch.of([Amendment(args, notice if variables else None)])


def _is_on_proxy_network(service: Service, proxy: ProxySettings) -> bool:
    """Tells whether service is on the proxy's network."""
    return any(is_proxy_network(network, proxy.network) for network in service.networks)


def _has_no_other_way_out(service: Service, proxy_network: str) -> bool:
    """Tells whether every network of service besides the one called proxy_network is internal. A service
    that reaches outside some other way, such as the proxy's own service, gets no proxy.
    """
    return all(network.is_internal for network in service.networks
               if not is_proxy_network(network, proxy_network))


def unavailable_notice(proxy: ProxySettings, reason: str, consequence: str) -> Notice:
    """Returns the warning that the proxy cannot be used, for reason, with its consequence.

    Parameters:
    - proxy: the proxy that the config file names
    - reason: why, as words that follow the proxy network's name, such as "is not there"
    - consequence: what follows, such as "services web, db reach nothing outside the project"
    """
    return Notice(f"proxy network {proxy.network!r} {reason}: {consequence}", NoticeSeverity.WARNING,
                  help="start the proxy, or change [proxy] in the config file", check=checks.EGRESS_PROXY)


def unavailable_run_patch(proxy: ProxySettings, reason: str) -> CommandLinePatch:
    """Returns the patch that changes nothing in a `docker run` or `create` command line, and warns that its
    container gets no proxy, for reason (unavailable_notice).
    """
    notice = unavailable_notice(proxy, reason, "the container gets no proxy variables")
    return CommandLinePatch.of([Amendment((), notice)])
