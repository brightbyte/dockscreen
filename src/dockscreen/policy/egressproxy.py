"""This module provides functions for giving the services of a compose project the egress proxy that the
config file names (model.settings.ProxySettings).

Hardening makes a project's networks internal, so that its services reach nothing outside the project. With
a proxy, the services on such a network join the proxy's network as well, and get HTTP_PROXY, HTTPS_PROXY
and NO_PROXY, in both cases, so that the proxy is their way out. The proxy's network must be internal too:
an ordinary network would give the services a way out that bypasses the proxy. Whoever calls these
functions checks that with the daemon first.

The proxy is the local environment's choice, not the project's: it overrides the project's own proxy
variables, which could not reach anything from an internal network anyway. Services on networks that the
project itself declares internal asked for no way out, and get no proxy; neither do services with a
network_mode, which cannot join networks.
"""

from collections.abc import Collection

from dockscreen.model.origin import Origin
from dockscreen.model.project import Project, Service
from dockscreen.model.settings import ProxySettings
from dockscreen.policy.notice import Notice, NoticeSeverity
from dockscreen.policy.projectpatch import ProjectPatch, Substitution, SubstitutionGroup

# The key of the proxy's network in the project's definition
NETWORK_KEY = "dockscreen-proxy"
PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
NO_PROXY_VARIABLES = ("NO_PROXY", "no_proxy")
# Hosts that the services reach without the proxy, besides the project's services
DIRECT_HOSTS = ("localhost", "127.0.0.1", "host.docker.internal")


def proxied_services(project: Project, made_internal: Collection[str]) -> list[Service]:
    """Returns the services of project that are on a network that dockscreen made internal.

    Parameters:
    - project: the project, hardened
    - made_internal: the keys of the networks that hardening made internal
    """
    return [service for service in project.services if set(service.network_keys) & set(made_internal)]


def proxy_patch(project: Project, services: Collection[Service], proxy: ProxySettings) -> ProjectPatch:
    """Returns the patch that puts services on the proxy's network, as an external network of project, and
    gives them the proxy variables. Reporting the patch names the services and the proxy.

    Parameters:
    - project: the project, hardened
    - services: the services that get the proxy (proxied_services)
    - proxy: the proxy that the config file names
    """
    group = SubstitutionGroup(f"services {{names}} reach outside the project only through the proxy at "
                              f"{proxy.url} (network {proxy.network})")
    no_proxy = ",".join([*DIRECT_HOSTS, *(service.name for service in project.services), *proxy.no_proxy])
    proxy_values = {**dict.fromkeys(PROXY_VARIABLES, proxy.url),
                    **dict.fromkeys(NO_PROXY_VARIABLES, no_proxy)}
    substitutions = [Substitution(NETWORK_KEY, "name", proxy.network, section="networks"),
                     Substitution(NETWORK_KEY, "external", True, section="networks")]
    for service in services:
        # a service that names no network is on the default network, which it must keep
        networks = {**(service.definition.get("networks") or {"default": None}), NETWORK_KEY: None}
        environment = {**(service.definition.get("environment") or {}), **proxy_values}
        substitutions += [Substitution(service.name, "networks", networks, group=group, origin=Origin.CONFIG),
                          Substitution(service.name, "environment", environment, origin=Origin.CONFIG)]
    return ProjectPatch.of(substitutions)


def unavailable_notice(proxy: ProxySettings, services: Collection[Service], reason: str) -> Notice:
    """Returns the warning that services get no proxy, for reason, such as that its network is missing."""
    names = ", ".join(service.name for service in services)
    return Notice(f"proxy network {proxy.network!r} {reason}: services {names} reach nothing outside the "
                  "project", NoticeSeverity.WARNING,
                  help="start the proxy, or change [proxy] in the config file")
