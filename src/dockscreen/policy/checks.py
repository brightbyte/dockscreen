"""This module defines the Check class and the catalog of dockscreen's checks: the stable code and the title
of each kind of finding and notice, by the rule or the step of screening that makes it.

A code names a check, not a message: one check can say different things, as a rule refuses a value for
different reasons. Callers, such as the JSON output of an audit, can rely on a code; the texts can change.
The codes follow Dockle's checkpoints in form (`DKL-DI-0001`), with names in place of numbers:
`DKS-SVC-PRIVILEGED` for the service key privileged.

Every finding and notice should carry a check. One that has none is reported under the code of its kind
(UNCODED_REFUSAL, UNCODED_FAILURE, UNCODED_NOTICE).
"""

from types import MappingProxyType
from typing import NamedTuple


class Check(NamedTuple):
    """Record of one of dockscreen's checks: its stable code, and a title that says what it asks for.

    Attributes:
    - code: the code, such as DKS-SVC-USER
    - title: what the check asks for, in the imperative, such as "Run as an allowed user"
    """
    code: str
    title: str


def _service_check(key: str, title: str) -> Check:
    """Returns the check of the service key called key."""
    return Check("DKS-SVC-" + key.upper().replace("_", "-"), title)


# The checks of service keys, by key (servicerules.SERVICE_CHECKS has the same keys), and of keys that are
# not on the allowlist
SERVICE_KEY_TITLES = {
    "user": "Run as a user that the policy allows",
    "cap_drop": "Drop all capabilities",
    "security_opt": "Keep no-new-privileges, and only the security options the config allows",
    **{key: f"Do not use {key}" for key in (
        "privileged", "cap_add", "devices", "device_cgroup_rules", "gpus", "cgroup_parent", "external_links",
        "group_add")},
    "runtime": "Use the default runtime, runc",
    **{key: f"Do not share the host's or another container's {key.removesuffix('_mode')} namespace"
       for key in ("pid", "ipc", "uts", "userns_mode", "cgroup")},
    "network_mode": "Use only the network modes the config allows",
    "image": "Pull images only from the repositories the config allows",
    "ports": "Publish ports only on the addresses and ports the config allows",
    "volumes": "Mount only what the container's user may use, from the allowed directories",
    "volumes_from": "Do not take volumes from containers outside the project",
    "build": "Build only from what the project may reach",
    "env_file": "Read env files only from inside the project",
    "label_file": "Read label files only from inside the project",
    "develop": "Watch only paths inside the project",
    "deploy": "Reserve no host devices",
    "post_start": "Run hooks without privileges, as an allowed user",
    "pre_stop": "Run hooks without privileges, as an allowed user",
}
SERVICE_KEY_CHECKS = MappingProxyType({key: _service_check(key, title)
                                       for key, title in SERVICE_KEY_TITLES.items()})
UNKNOWN_SERVICE_KEY = Check("DKS-SVC-UNKNOWN-KEY", "Use only service keys that dockscreen has reviewed")

# The checks of a project besides its services
TOP_LEVEL_KEY = Check("DKS-PRJ-TOP-LEVEL-KEY", "Use only top-level keys that dockscreen has reviewed")
SERVICE_NAMES = Check("DKS-PRJ-SERVICE-NAMES", "Give services names that dockscreen can tell apart")
RESERVED_NAMES = Check("DKS-PRJ-RESERVED-NAMES", "Do not use the names of the services dockscreen adds")
PROJECT_NAME = Check("DKS-PRJ-NAME", "Use a project name of this directory's own")
VOLUME = Check("DKS-PRJ-VOLUME", "Declare volumes that stay within the project")
NETWORK = Check("DKS-PRJ-NETWORK", "Join only networks the project made, or that the config allows")
FILE_SOURCE = Check("DKS-PRJ-FILE-SOURCE", "Take secrets and configs only from the allowed directories")
LOCATION = Check("DKS-PRJ-LOCATION", "Keep the project out of your home directory and its settings out of "
                                     "the project")
DAEMON = Check("DKS-PRJ-DAEMON", "Screen only against the local docker daemon")
EGRESS_FILTER = Check("DKS-PRJ-EGRESS-FILTER", "Give the egress filter a usable squid config, and no other "
                                               "way out")
MOUNT_DIRS = Check("DKS-PRJ-MOUNT-DIRS", "Configure mount dirs that do not contain sensitive paths")
SHELL_ENV = Check("DKS-PRJ-SHELL-ENV", "Know which of your shell's variables the project takes")

# The checks of images, and of what screening found in them
IMAGE_USER = Check("DKS-IMG-USER", "Run images as a user that the policy allows")
IMAGE_BUILD = Check("DKS-IMG-BUILD", "Review what the images' builds do")
BAKE = Check("DKS-BLD-BAKE", "Build only from what the bake file may reach")

# The checks of the command line
USER_OPTION = Check("DKS-CLI-USER", "Name users on the command line as dockscreen can resolve them")
USAGE = Check("DKS-CLI-USAGE", "Use dockscreen's options where they apply")
CONFIG_FILE = Check("DKS-CLI-CONFIG-FILE", "Keep the config file where only you can change it")

# The changes that dockscreen makes, reported as notices
CONTAINER_DEFAULTS = Check("DKS-HRD-DEFAULTS", "Drop capabilities and privileges by default")
HARDENED_USER = Check("DKS-HRD-USER", "Run as the user that dockscreen decided")
INTERNAL_NETWORKS = Check("DKS-HRD-INTERNAL-NETWORKS", "Make the project's networks internal")
LOOPBACK_PORTS = Check("DKS-HRD-LOOPBACK-PORTS", "Publish ports on loopback where they name no address")
PORT_FORWARDING = Check("DKS-HRD-PORT-FORWARDING", "Publish the ports of internal networks through a "
                                                    "forwarder")
HOST_GATEWAY = Check("DKS-HRD-HOST-GATEWAY", "Name the host as the containers reach it")
EGRESS_PROXY = Check("DKS-HRD-EGRESS-PROXY", "Give internal networks the egress filter's proxy")

# The failures to look: screening could not get far enough to judge
DOCKER_FAILURE = Check("DKS-FAIL-DOCKER", "Docker answers what screening asks")
READ_FAILURE = Check("DKS-FAIL-READ", "The project, the image or the command line can be read")

# The codes of findings and notices without a check of their own
UNCODED_REFUSAL = Check("DKS-REFUSED", "Other refusals")
UNCODED_FAILURE = Check("DKS-FAILED", "Other failures to look")
UNCODED_NOTICE = Check("DKS-NOTICE", "Other notices")

CATALOG: tuple[Check, ...] = tuple(dict.fromkeys([
    *SERVICE_KEY_CHECKS.values(), UNKNOWN_SERVICE_KEY,
    TOP_LEVEL_KEY, SERVICE_NAMES, RESERVED_NAMES, PROJECT_NAME, VOLUME, NETWORK, FILE_SOURCE, LOCATION,
    DAEMON, EGRESS_FILTER, MOUNT_DIRS, SHELL_ENV,
    IMAGE_USER, IMAGE_BUILD, BAKE,
    USER_OPTION, USAGE, CONFIG_FILE,
    CONTAINER_DEFAULTS, HARDENED_USER, INTERNAL_NETWORKS, LOOPBACK_PORTS, PORT_FORWARDING, HOST_GATEWAY,
    EGRESS_PROXY,
    DOCKER_FAILURE, READ_FAILURE,
]))
