"""This module defines the ServiceRules class and the checks of each key (SERVICE_CHECKS), for judging the
keys of a service. The service is a compose service, or a container read back into compose service keys.

The lists name each key either as harmless (any value is fine) or as checked (it has an entry in
SERVICE_CHECKS that validates the value). The policy refuses a key that is neither, so a Compose feature that
Docker adds tomorrow stays denied until someone has reviewed it. Every check returns a list of human-readable
problems; an empty list means the value is acceptable.

In short, the rules protect against three kinds of service:
- one that gets root on the host through the kernel or the daemon (privileges, devices, host namespaces,
  another runtime);
- one that reads or writes host files (mounts, files read on the host, other containers' mounts);
- one that runs something unchecked beside its main process (hooks, develop.watch actions).

Each constant and check below names its threat and the defense against it.
"""

import ipaddress
import os
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any

from dockscreen.model import image
from dockscreen.model.networking import NetworkMode, NetworkModeKind
from dockscreen.model.origin import Origin
from dockscreen.policy.rules.base import (
    JudgedService,
    RuleBase,
    directory_of,
    is_inside,
    is_inside_any,
    unknown_key_problems,
)
from dockscreen.policy.rules.buildrules import BuildRules
from dockscreen.policy.rules.idrules import IdFacts, UserRelation
from dockscreen.policy.rules.userrules import UserRules
from dockscreen.util import fileaccess, ids

if TYPE_CHECKING:
    from dockscreen.policy.policy import Policy

NO_NEW_PRIVILEGES = frozenset({"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"})

# What every service must have; hardening adds them where they are missing.
#
# cap_drop ALL: docker's default capability set lets a root process in the container override file
# permissions (CAP_DAC_OVERRIDE, CAP_FOWNER), change owners (CAP_CHOWN), switch to any id (CAP_SETUID,
# CAP_SETGID), create device nodes (CAP_MKNOD) and forge packets on the bridge network (CAP_NET_RAW). The
# user rules keep a service from running as root, but an image's setuid binary or a later bug could still
# make it root inside the container. Without capabilities, that root cannot use the bypasses on mounted
# files.
#
# no-new-privileges: the kernel ignores the setuid and setgid bits and file capabilities when the process
# executes a program. So a setuid-root binary that the image ships (sudo, su, or a binary made for the
# purpose) cannot turn the checked user into root. The user decision is only worth something with this set.
CAP_DROP = "ALL"
SECURITY_OPT = "no-new-privileges:true"

# Service keys that the policy refuses whenever they carry a value; harden removes them. Each is a way to
# root on the host or out of the project:
# - privileged: every capability and every device, and no seccomp or AppArmor profile; such a container
#   can mount the host's disks.
# - cap_add: single capabilities are enough to escape, e.g. CAP_SYS_ADMIN (mount, cgroup release agents),
#   CAP_DAC_READ_SEARCH (open_by_handle_at reads any host file, the "shocker" escape), CAP_SYS_PTRACE,
#   CAP_SYS_MODULE. cap_drop: [ALL] does not help, since docker applies cap_add after cap_drop.
# - devices, device_cgroup_rules: raw access to host devices, such as the disk under / (/dev/sda), and
#   the rules that let the container create and use such device nodes itself.
# - gpus: host devices, and the GPU runtime's hooks, which run on the host with the container's input.
# - cgroup_parent: puts the container in a cgroup of the host's choosing (system.slice, another
#   container's). There it is outside the limits that docker gives it, and it can starve the processes
#   there or share their resources.
# - external_links: links to containers outside the project. They are reachable by name, and older docker
#   copies their environment variables (passwords, tokens) into this container.
# - group_add: older docker daemons look a number up as a group name in the image's /etc/group first. So
#   an image with a group named "65534" whose gid is 0 gets gid 0. dockscreen can neither pin the value nor
#   read the group file for a service that sets user:.
FORBIDDEN_KEYS = (
    "privileged", "cap_add", "devices", "device_cgroup_rules", "gpus", "cgroup_parent", "external_links",
    "group_add",
)

# Namespaces that may not be the host's or another container's (`host`, `container:NAME`):
# - pid: the container sees and signals the host's processes, and reaches their files through
#   /proc/PID/root and /proc/PID/cwd.
# - ipc: the host's System V and POSIX shared memory, which databases, X11 and audio servers use.
# - uts: the hostname; the host's own services and logs take it as theirs.
# - userns_mode: `host` turns off the daemon's user namespace remapping, where it is on, so root in the
#   container is root on the host.
# - cgroup: the host's cgroup tree.
# - network_mode: the host's network reaches services that listen only on the host's 127.0.0.1 (a docker API
#   on tcp, databases, local admin interfaces), and a container on it can bind the host's ports. Another
#   container's network sees that container's traffic and its localhost. It has a check of its own in
#   SERVICE_CHECKS, since it may also name a network; projectfixes removes all of these keys alike.
NAMESPACE_KEYS = ("pid", "ipc", "uts", "userns_mode", "cgroup", "network_mode")
IMAGE_ID_PREFIX = "sha256:"

# Service keys whose value cannot widen access beyond the container. Network exposure (extra_hosts, dns,
# logging) is deliberately not restricted; ports are, but only in the host address they are published on
# (SERVICE_CHECKS). Some keys are only harmless because of other rules:
# - sysctls can only set namespaced kernel settings, because docker refuses the others; those change the
#   host only in a host namespace, which the rules above refuse;
# - secrets and configs name the project's top-level secrets and configs, which the rules in ProjectRules
#   check;
# - tmpfs mounts memory, not host paths.
HARMLESS_SERVICE_KEYS = frozenset({
    "annotations", "attach", "blkio_config", "command", "configs", "container_name", "cpu_count",
    "cpu_percent", "cpu_period", "cpu_quota", "cpu_rt_period", "cpu_rt_runtime", "cpu_shares", "cpus",
    "cpuset", "depends_on", "dns", "dns_opt", "dns_search", "domainname", "entrypoint", "environment",
    "expose", "extra_hosts", "healthcheck", "hostname", "init", "isolation", "labels", "links",
    "logging", "mac_address", "mem_limit", "mem_reservation", "mem_swappiness", "memswap_limit",
    "networks", "oom_kill_disable", "oom_score_adj", "pids_limit", "platform", "profiles",
    "pull_policy", "read_only", "restart", "scale", "secrets", "shm_size", "stdin_open",
    "stop_grace_period", "stop_signal", "storage_opt", "sysctls", "tmpfs", "tty", "ulimits",
    "working_dir",
})

# Keys that must be present: a missing value is a problem in itself.
REQUIRED_SERVICE_KEYS = frozenset({"user", "security_opt", "cap_drop"})
MOUNT_KEYS = frozenset({
    "type", "source", "target", "read_only", "consistency", "bind", "volume", "tmpfs", "image",
})

MOUNT_SUBKEYS = {
    "bind": frozenset({"propagation", "create_host_path", "selinux", "recursive"}),
    "volume": frozenset({"nocopy", "subpath"}),
    "tmpfs": frozenset({"size", "mode"}),
    "image": frozenset({"subpath"}),
}
DEPLOY_KEYS = frozenset({
    "mode", "replicas", "labels", "update_config", "rollback_config", "restart_policy", "resources",
    "placement", "endpoint_mode",
})

DEVELOP_KEYS = frozenset({"watch"})
WATCH_KEYS = frozenset({"path", "action", "target", "ignore", "include", "initial_sync"})

# Not sync+exec: its `exec` runs a command in the container with a user and a privileged flag of its own,
# as a hook does. That command is outside the checks of the service's user. (`exec` is not in WATCH_KEYS
# either.)
WATCH_ACTIONS = frozenset({"sync", "rebuild", "sync+restart"})
# The check _check_hooks judges the keys privileged and user; the other keys cannot widen access.
HOOK_KEYS = frozenset({"command", "user", "privileged", "working_dir", "environment"})
SELINUX_HINT = "; if bind mounts fail on SELinux, add the :z or :Z mount option instead"


class ServiceRules(RuleBase):
    """Mixin of Policy with the rules for the keys of a service, not used on its own."""

    def _check_network_mode(self, value: Any, service: JudgedService) -> list[str]:
        """Checks network_mode: a service's one mode, or, for a container, each network it joins, since
        `docker run` takes --network more than once (Container.as_service). Returns the problems of each
        (_network_problems).
        """
        modes = value if isinstance(value, list) else [value]
        return [problem for mode in modes for problem in self._network_problems(str(mode), service.directory)]

    def _network_problems(self, mode: str, directory: str | None) -> list[str]:
        """Returns the problems with one network mode, of a project in directory. The host's network
        passes where network_modes allows "host", and docker's default bridge where it allows "bridge": the
        bridge reaches outside the project, as a network that is not internal does. A network by name that
        the current directory's compose project made (own_networks) passes as it does for that project's
        services: if it is internal, or network_modes allows "bridge". Any other network by name was made
        outside, so external_networks must name it. Another container's network is refused.
        """
        kind = NetworkMode.of(mode).kind
        if kind in (NetworkModeKind.NONE, NetworkModeKind.SERVICE):
            return []
        if kind is NetworkModeKind.BRIDGE:
            if "bridge" in self.network_modes:
                return []
            return [self._with_bridge_hint(f"network_mode: {mode} reaches outside the project", directory)]
        if kind is NetworkModeKind.HOST and "host" in self.network_modes:
            return []
        if kind in (NetworkModeKind.HOST, NetworkModeKind.CONTAINER):
            return [f"network_mode: {mode} shares a namespace outside the project"]
        if mode in self.own_networks:
            if self.own_networks[mode] or "bridge" in self.network_modes:
                return []
            problem = (f"network {mode!r} of this directory's project is not internal, so it reaches outside "
                       "it")
            return [self._with_bridge_hint(problem, directory)]
        return self._external_network_problems(mode, directory)

    def _check_ports(self, value: Any, service: JudgedService) -> list[str]:
        """Checks ports: a port that names a host address must name loopback, or an address that
        publish_addresses allows. Other addresses reach the LAN, or beyond; `0.0.0.0` is every address.
        Hardening gives the ports that name none 127.0.0.1. A host port below 1024 must be one that
        privileged_ports allows: a user needs root to listen on one, but docker listens for them.
        """
        entries = [port for port in value or [] if isinstance(port, dict)]
        addresses = {str(port["host_ip"]) for port in entries if port.get("host_ip")}
        address_problems = [
            self._with_config_hint(f"ports publish on {address}, which other hosts can reach",
                                   f"{address!r} to publish_addresses", service.directory)
            for address in sorted(addresses) if not _is_allowed_address(address, self.publish_addresses)]
        return address_problems + self._host_port_problems(entries, service.directory)

    def _host_port_problems(self, entries: list[dict], directory: str | None) -> list[str]:
        """Returns a problem for each host port below 1024 that entries publish and privileged_ports does not
        allow, and for each host port that is neither a port nor a range of ports.

        Parameters:
        - entries: the service's ports, in compose's long syntax
        - directory: the project directory, for the hint on allowing a port
        """
        published_values = [port.get("published") for port in entries]
        unreadable = [p for p in published_values if _host_ports(p) is None]
        low_ports = {n for p in published_values for n in _host_ports(p) or () if 0 < n < 1024}
        return [*(f"ports publish host port {p!r}, which is not a port or a range of ports"
                  for p in unreadable),
                *(self._with_config_hint(f"ports publish host port {n}, which only root may listen on",
                                         f"{n} to privileged_ports", directory)
                  for n in sorted(low_ports) if n not in self.privileged_ports)]

    def _check_image(self, value: Any, service: JudgedService) -> list[str]:
        """Checks image: when image_repos lists any repository, the image must come from one it lists. A
        service that builds its image is not pulled: dockscreen builds it instead (screen.imageusers), and the
        images its Dockerfile starts FROM are not checked. An image that dockscreen pinned by id passed this
        check by the name it replaced.
        """
        if (not self.image_repos or "build" in service.definition or not isinstance(value, str)
                or service.origin_of("image") is Origin.DOCKSCREEN):
            return []
        if value.startswith(IMAGE_ID_PREFIX):
            return [f"image {value!r} is an id, which names no repository"]
        repository = image.repository(value)
        if repository is None:
            return [f"image {value!r} is not an image reference"]
        if image.is_listed(repository, self.image_repos):
            return []
        name = image.display_name(repository)
        return [self._with_config_hint(f"image {value!r} is from {name}, which image_repos does not list",
                                       f"{name!r} to image_repos", service.directory)]

    def check_security_opt(self, value: Any, service: JudgedService) -> list[str]:
        """Checks security_opt. Returns the options that are not allowed, and a problem if no-new-privileges
        is missing.

        Allowed are no-new-privileges and the configured security_opts.

        Parameters:
        - value: the value of security_opt; None if it is missing
        - service: the service (JudgedService)
        """
        options = [str(o) for o in value or []]
        allowed_options = NO_NEW_PRIVILEGES | set(self.security_opts)
        problems = [f"security_opt {o!r} is not allowed{SELINUX_HINT if _is_selinux_label(o) else ''}"
                    for o in options if o not in allowed_options]
        if not has_no_new_privileges(options):
            problems.append(f"security_opt must include {SECURITY_OPT}")
        return problems

    def check_cap_drop(self, value: Any, service: JudgedService) -> list[str]:
        """Checks cap_drop; returns a problem unless it drops ALL.

        Parameters:
        - value: the value of cap_drop; None if it is missing
        - service: the service (JudgedService)
        """
        return [] if drops_all(value) else [f"cap_drop must include {CAP_DROP}"]

    def _check_runtime(self, value: Any, service: JudgedService) -> list[str]:
        """Checks runtime; returns a problem unless it is runc or unset.

        Any other runtime is a runtime that the daemon's configuration names. It may lack the isolation that
        runc gives (the GPU runtimes' host hooks, sysbox, a wrapper that an administrator added), or have an
        isolation that the other rules were not written for.
        """
        return [] if value in (None, "", "runc") else [f"runtime {value!r} is not allowed"]

    def _check_volumes_from(self, value: Any, service: JudgedService) -> list[str]:
        """Checks volumes_from; returns a problem for each source that is a container, not a service.

        A container outside the project can have any mounts that its creator chose. Taking its volumes also
        takes its bind mounts of host paths. Another service of the project is fine, because the policy
        checks it like this service.
        """
        return [
            f"volumes_from {source!r} reaches a container outside the project"
            for source in value or []
            if str(source).startswith("container:")
        ]

    def _check_volumes(self, value: Any, service: JudgedService) -> list[str]:
        """Checks a service's volumes. Returns their unknown keys and types, the bind mounts outside the
        mount roots, and the bind mounts that the service's uid and gid may not use.

        A bind mount gives the container the host path itself: to read, and to write unless it is read-only. A
        source outside the project is a project's way to ~/.ssh, /etc or the docker socket (which is root on
        the host). This compares the source after resolving symlinks (base.is_inside), because docker follows
        them: a link in the project that points to / is outside. Other types need no check here: the rules in
        ProjectRules check named volumes where the project defines them, tmpfs is memory, and an image mount
        holds another image's files.

        A bind mount inside the roots must also be a path that the service's uid and gid may use on this
        host, and a writable one must leave what the service writes there to the invoking user to manage
        (_access_problem). The check needs the numeric user, so it waits until dockscreen has pinned the
        user of an image that chose its own.
        """
        problems = []
        for mount in value or []:
            problems += unknown_key_problems(mount, MOUNT_KEYS, "mount key")
            for mount_type, allowed_keys in MOUNT_SUBKEYS.items():
                problems += unknown_key_problems(mount.get(mount_type) or {}, allowed_keys,
                                                 f"mount {mount_type} key")
            kind = mount.get("type")
            if kind == "bind":
                if not is_inside_any(mount.get("source", ""), self.mount_roots(service.directory)):
                    problems.append(self._outside_problem(f"bind mount {mount.get('source')!r}",
                                                          service.directory))
                elif problem := _access_problem(mount, service.numeric_user, service.directory, self.ids):
                    problems.append(problem)
            elif kind not in ("volume", "tmpfs", "image"):
                problems.append(f"mount type {kind!r} is not allowed")
        return problems

    def _check_develop(self, value: Any, service: JudgedService) -> list[str]:
        """Checks develop. Returns its unknown keys, and the watch rules that have a bad action or a path
        outside the project.

        `compose watch` copies the changes under a watch path into the container (sync). So a path outside
        the project would hand the container host files, such as ~/.aws, whenever they change.
        """
        value, directory = value or {}, directory_of(service)
        problems = unknown_key_problems(value, DEVELOP_KEYS, "develop key")
        for rule in value.get("watch") or []:
            problems += unknown_key_problems(rule, WATCH_KEYS, "develop.watch key")
            if rule.get("action") not in WATCH_ACTIONS:
                problems.append(f"develop.watch action {rule.get('action')!r} is not allowed")
            if not is_inside(rule.get("path", ""), directory):
                problems.append(f"develop.watch path {rule.get('path')!r} is outside {directory}")
        return problems

    def _check_deploy(self, value: Any, service: JudgedService) -> list[str]:
        """Checks deploy. Returns its unknown keys, and its reservations of host devices.

        A device reservation is another way to ask for GPUs and other host devices (see FORBIDDEN_KEYS).
        """
        value = value or {}
        problems = unknown_key_problems(value, DEPLOY_KEYS, "deploy key")
        reservations = (value.get("resources") or {}).get("reservations") or {}
        for key in ("devices", "generic_resources"):
            if reservations.get(key):
                problems.append(
                    f"deploy.resources.reservations.{key} grants host devices and is not allowed")
        return problems


def _access_problem(mount: dict[str, Any], user: tuple[int, int] | None, directory: str | None,
                    id_facts: IdFacts) -> str | None:
    """Returns the problem with a bind mount that user, a (uid, gid), may not use as the mount asks, or None.

    The container's process has these ids on this host, or the ids that the id mapping gives them (rootless
    docker), so the mode of the mounted path decides what it can do with the path (util.fileaccess). A path
    that it cannot read is refused. A path that it can read but not write is refused unless the mount is
    read-only. Without a known user there is nothing to judge, and neither is there for a path that does not
    exist: docker creates it, owned by root.

    A writable mount is refused, too, if the user is neither the invoking user nor in one of the invoking
    user's groups (IdFacts.relation_to): the invoking user could then not change or delete what the
    container writes there.

    Parameters:
    - mount: a bind mount, in compose's long syntax
    - user: the service's (uid, gid); None if not known
    - directory: the project directory that a relative source is relative to; None if not known
    - id_facts: the invoking user, and the translation of the container's ids to the host's
    """
    host_user = None if user is None else id_facts.mapping.to_host_user(user)
    if user is None or host_user is None:  # unmapped ids are refused as ids
        return None
    source = mount.get("source", "")
    is_read_only = bool(mount.get("read_only"))
    path = os.path.join(directory, source) if directory is not None else source
    if not os.path.exists(path):
        return None
    user_text = f"bind mount {source!r}: user {ids.format_user(user)}"
    denied = fileaccess.denied_access(path, *host_user, is_write_needed=not is_read_only)
    if denied is not None:
        hint = "; mount it read-only" if denied == "write" else ""
        return f"{user_text} may not {denied} it on this host{hint}"
    if is_read_only or id_facts.relation_to(host_user) is not UserRelation.UNRELATED:
        return None
    return (f"{user_text} would write files there that you could not change or delete; run it as you or as a "
            "user in one of your groups, or mount it read-only")


# A check of one service key: it takes the Policy, the value and the service, and returns the problems.
Check = Callable[["Policy", Any, JudgedService], list[str]]


def _forbid(key: str) -> Check:
    """Returns a check that refuses key whenever it carries a value."""
    return lambda policy, value, service: [f"{key} is not allowed"] if value else []


def _check_namespace(key: str) -> Check:
    """Returns a check for the namespace key. The check refuses the host's namespace and the namespaces of
    other containers.
    """
    def check(policy: "Policy", value: Any, service: JudgedService) -> list[str]:
        text = str(value)
        if text == "host" or text.startswith("container:"):
            return [f"{key}: {text} shares a namespace outside the project"]
        return []
    return check


def _check_host_files(key: str) -> Check:
    """Returns a check for key (env_file or label_file). The check refuses files outside the project
    directory.

    Compose reads these files on the host, as the user, and puts their content into the container's
    environment or labels. So a project that names ~/.aws/credentials, or similar files of the user, gets
    their content into a container it controls. These keys only show up in the definition when dockscreen
    loads it without env resolution. With env resolution, compose inlines the content and loses the path.
    """
    def check(policy: "Policy", value: Any, service: JudgedService) -> list[str]:
        problems, directory = [], directory_of(service)
        for entry in [value] if isinstance(value, (str, dict)) else value or []:
            path = entry.get("path") if isinstance(entry, dict) else entry
            if path and not is_inside(path, directory):
                problems.append(f"{key} {path!r} is outside {directory}")
        return problems
    return check


def _check_hooks(key: str) -> Check:
    """Returns a check for the hook key (post_start or pre_stop). The check refuses hooks that escalate.

    A hook is a command that compose runs in the container with `docker exec`, with a user and a privileged
    flag of its own. So a hook could run as root, or with every capability, beside a main process whose user
    the policy checked. The check refuses hooks with unknown keys, privileged hooks, and hooks whose user
    Policy.check_user refuses (rules.userrules).
    """
    def check(policy: "Policy", value: Any, service: JudgedService) -> list[str]:
        problems = []
        for hook in value or []:
            problems += unknown_key_problems(hook, HOOK_KEYS, f"{key} key")
            if hook.get("privileged"):
                problems.append(f"{key} privileged is not allowed")
            # without a user of its own, the hook runs as the service's checked user
            if hook.get("user") is not None:
                problems += policy.check_user(hook["user"], service)
        return problems
    return check

# The check of each service key that is not harmless (Check). The policy runs them in this order, which is
# the order of the problems it reports.
SERVICE_CHECKS: dict[str, Check] = {
    "user": UserRules.check_user,
    "cap_drop": ServiceRules.check_cap_drop,
    "security_opt": ServiceRules.check_security_opt,
    **{key: _forbid(key) for key in FORBIDDEN_KEYS},
    "runtime": ServiceRules._check_runtime,
    **{key: _check_namespace(key) for key in NAMESPACE_KEYS if key != "network_mode"},
    "network_mode": ServiceRules._check_network_mode,
    "image": ServiceRules._check_image,
    "ports": ServiceRules._check_ports,
    "volumes": ServiceRules._check_volumes,
    "volumes_from": ServiceRules._check_volumes_from,
    "build": BuildRules._check_build,
    "env_file": _check_host_files("env_file"),
    "label_file": _check_host_files("label_file"),
    "develop": ServiceRules._check_develop,
    "deploy": ServiceRules._check_deploy,
    "post_start": _check_hooks("post_start"),
    "pre_stop": _check_hooks("pre_stop"),
}


def _is_allowed_address(address: str, listed: Iterable[str]) -> bool:
    """Tells whether a port may be published on address: a loopback address, such as 127.0.0.1 or ::1, or one
    of the addresses listed, however either is spelled (`::0` is `::`).

    Parameters:
    - address: the host address that a port names
    - listed: the addresses that the config allows besides loopback, valid ones (publish_addresses)
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_loopback or ip in {ipaddress.ip_address(a) for a in listed}


def _host_ports(published: Any) -> range | None:
    """Returns the host ports that a port's published value names: none for a missing value or 0, which
    leave the choice to docker, one port, or a range such as "8000-8010"; None if the value is neither.
    """
    if published in (None, ""):
        return range(0)
    low, _, high = str(published).partition("-")
    try:
        first, last = int(low), int(high or low)
    except ValueError:
        return None
    return range(first, last + 1) if 0 <= first <= last < 65536 else None


def _is_selinux_label(option: str) -> bool:
    """Tells whether a security_opt option sets an SELinux label."""
    return option.startswith(("label=", "label:"))


def has_no_new_privileges(options: Iterable[Any] | None) -> bool:
    """Tells whether security_opt options turn on no-new-privileges."""
    return any(str(o) in NO_NEW_PRIVILEGES for o in options or [])


def drops_all(cap_drop: Iterable[Any] | None) -> bool:
    """Tells whether a cap_drop value drops ALL capabilities."""
    return CAP_DROP in {str(c).upper() for c in cap_drop or []}  # docker reads capability names in any case
