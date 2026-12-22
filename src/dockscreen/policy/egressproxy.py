"""This module provides functions for giving containers the egress proxy that the config file names
(model.settings.ProxySettings), where the proxy is their only way out.

Hardening makes a project's networks internal, so that its services reach nothing outside the project. With
a proxy, the services on such a network join the proxy's network as well (joining_services). A service that
the project puts on the proxy's network itself, and a container that `docker run` or `create` puts there
(run_patch), is on it already. Each of them gets HTTP_PROXY, HTTPS_PROXY and NO_PROXY, in both cases, so
that the proxy is its way out. The proxy's network must be internal too: an ordinary network would give
them a way out that bypasses the proxy. Whoever calls these functions checks that with the daemon first.

A container that reaches outside some other way gets no proxy: the proxy's own container, on the proxy's
network and on one that reaches outside, must not send its requests to itself. Neither do services on
networks that the project itself declares internal, which asked for no way out, nor services with a
network_mode, which cannot join networks.

The proxy is the local environment's choice, not the project's: in compose it overrides the project's own
proxy variables, which could not reach anything from an internal network anyway. A command line's own -e
and --env override it, since the command line is trusted.
"""

from collections.abc import Collection, Iterable

from dockscreen.model.origin import Origin
from dockscreen.model.project import DeclaredNetwork, Project, Service
from dockscreen.model.settings import ProxySettings
from dockscreen.policy.commandlinepatch import Amendment, CommandLinePatch
from dockscreen.policy.notice import Notice, NoticeSeverity
from dockscreen.policy.projectpatch import ProjectPatch, Substitution, SubstitutionGroup

# The key of the proxy's network in the project's definition
NETWORK_KEY = "dockscreen-proxy"
PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
NO_PROXY_VARIABLES = ("NO_PROXY", "no_proxy")
# Hosts that the services reach without the proxy, besides the project's services
DIRECT_HOSTS = ("localhost", "127.0.0.1", "host.docker.internal")


def is_proxy_network(network: DeclaredNetwork, proxy: ProxySettings) -> bool:
    """Tells whether network is the proxy's: an external network with the proxy network's name."""
    return network.is_external and network.name == proxy.network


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
            and _has_no_other_way_out(service, proxy)]


def joined_services(project: Project, proxy: ProxySettings) -> list[Service]:
    """Returns the services of project that the project puts on the proxy's network itself, and that have no
    other way out (_has_no_other_way_out). The proxy's own service, on a network that reaches outside too,
    is not one of them.
    """
    return [service for service in project.services
            if _is_on_proxy_network(service, proxy) and _has_no_other_way_out(service, proxy)]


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
                              f"{proxy.url} (network {proxy.network})")
    values = proxy_variables(proxy, (service.name for service in project.services))
    substitutions = [Substitution(NETWORK_KEY, "name", proxy.network, section="networks"),
                     Substitution(NETWORK_KEY, "external", True, section="networks")] if joining else []
    for service in joining:
        # a service that names no network is on the default network, which it must keep
        networks = {**(service.definition.get("networks") or {"default": None}), NETWORK_KEY: None}
        substitutions.append(Substitution(service.name, "networks", networks, origin=Origin.CONFIG))
    for service in [*joining, *joined]:
        environment = {**(service.definition.get("environment") or {}), **values}
        substitutions.append(Substitution(service.name, "environment", environment, group=group,
                                          origin=Origin.CONFIG))
    return ProjectPatch.of(substitutions)


def run_patch(proxy: ProxySettings) -> CommandLinePatch:
    """Returns the patch that gives a container that `docker run` or `create` puts on the proxy's network the
    proxy variables, as defaults that the command line's own -e and --env override.
    """
    args = tuple(f"--env={name}={value}" for name, value in proxy_variables(proxy).items())
    notice = Notice(f"set the proxy variables for {proxy.url} (network {proxy.network})", NoticeSeverity.INFO)
    return CommandLinePatch.of([Amendment(args, notice)])


def _is_on_proxy_network(service: Service, proxy: ProxySettings) -> bool:
    """Tells whether service is on the proxy's network."""
    return any(is_proxy_network(network, proxy) for network in service.networks)


def _has_no_other_way_out(service: Service, proxy: ProxySettings) -> bool:
    """Tells whether every network of service besides the proxy's is internal. A service that reaches
    outside some other way, such as the proxy's own service, gets no proxy.
    """
    return all(network.is_internal for network in service.networks if not is_proxy_network(network, proxy))


def unavailable_notice(proxy: ProxySettings, reason: str, consequence: str) -> Notice:
    """Returns the warning that the proxy cannot be used, for reason, with its consequence.

    Parameters:
    - proxy: the proxy that the config file names
    - reason: why, as words that follow the proxy network's name, such as "is not there"
    - consequence: what follows, such as "services web, db reach nothing outside the project"
    """
    return Notice(f"proxy network {proxy.network!r} {reason}: {consequence}", NoticeSeverity.WARNING,
                  help="start the proxy, or change [proxy] in the config file")


def unavailable_run_patch(proxy: ProxySettings, reason: str) -> CommandLinePatch:
    """Returns the patch that changes nothing in a `docker run` or `create` command line, and warns that its
    container gets no proxy, for reason (unavailable_notice).
    """
    notice = unavailable_notice(proxy, reason, "the container gets no proxy variables")
    return CommandLinePatch.of([Amendment((), notice)])
