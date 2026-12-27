"""This module provides functions for reading dockscreen's settings (model.settings.Config) from TOML files
that only the user or root can write.

dockscreen trusts the files completely, so it reads a file only when nothing but its owner could have
written it. As ssh's StrictModes requires, the user or root must own the file and every directory above
it, and group and others may not write to any of them. A project cannot configure dockscreen;
environment variables do not configure it either.

The user's file overrides the system file key by key, and it overrides [images] and [projects] section by
section. dockscreen creates a missing user file from config.template.toml, with every setting commented
out, so that the new file shows the defaults without overriding the system file.

The settings can also be given per image (`[images."REPOSITORY"]`) and per project
(`[projects."DIRECTORY"]`); the policy decides which of them apply to a target (policy.sections).
"""

import importlib.resources
import ipaddress
import os
import stat
import tomllib
import urllib.parse
from collections.abc import Callable, Iterable, Mapping
from types import MappingProxyType
from typing import Any

from dockscreen.model import networking
from dockscreen.model.image import repository_pattern, split_reference
from dockscreen.model.settings import Config, ConfigSection, ProxySettings
from dockscreen.util import ids, messages

SYSTEM_FILE = "/etc/dockscreen/config.toml"
# What the top level, an image section and a project section may set.
SETTINGS = frozenset(ConfigSection._fields)
# Settings that the policy applies to a whole project, never per image: an image section could not set them.
# An image section could not widen image_repos either: the image it would apply to is the one being judged.
PROJECT_SETTINGS = frozenset({"allowed_users", "network_modes", "allowed_networks", "image_repos",
                              "egress_filter", "forward_ports", "publish_addresses",
                              "privileged_ports"})
NETWORK_MODES = frozenset({"bridge", "host"})
KEYS = SETTINGS | {"docker", "subnet_pool", "proxy", "images", "projects"}
PROXY_KEYS = frozenset({"network", "url", "no_proxy"})


class ConfigError(Exception):
    """Exception raised when a config file cannot be trusted or read, which stops dockscreen from running."""


def user_file_path(env: Mapping[str, str], home: str) -> str:
    """Returns the path of the user's config file, $XDG_CONFIG_HOME/dockscreen/config.toml.

    If XDG_CONFIG_HOME in env is not absolute, this ignores it and uses home/.config instead, as XDG says.
    A relative path would be read from the current directory, which is the project's, so a project could
    supply the config that dockscreen trusts completely.

    Parameters:
    - env: the user's environment
    - home: the user's home directory
    """
    base = env.get("XDG_CONFIG_HOME", "")
    if not os.path.isabs(base):
        base = os.path.join(home, ".config")
    return os.path.join(base, "dockscreen", "config.toml")


def load_current(env: Mapping[str, str], home: str, uid: int) -> Config:
    """Loads the configuration of the user with this environment, home directory and uid.

    Creates the user's file if it is missing, with a notice. Raises ConfigError as _load does.
    """
    path = user_file_path(env, home)
    if _create_user_file(path):
        messages.print_notice(f"created {path}, which shows the defaults")
    return _load([SYSTEM_FILE, path], uid)


def _create_user_file(path: str) -> bool:
    """Writes the template to path, with its directories, if nothing is there; returns whether it wrote the
    template.

    Failing to write the template is not an error: dockscreen runs with the defaults. An existing file, or a
    symlink in its place, is never touched: following a link someone placed there would write the
    template to the link's target, as the user.
    """
    template = importlib.resources.files("dockscreen.host").joinpath("config.template.toml").read_bytes()
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError:
        return False
    with os.fdopen(fd, "wb") as f:
        f.write(template)
    return True


def _load(paths: Iterable[str], uid: int, check: Callable[[str, int], None] | None = None) -> Config:
    """Reads the files in paths and merges them over the defaults; later files win, and missing files are
    skipped.

    check(path, uid) raises ConfigError for a file that cannot be trusted (check_strict_modes by default).
    Raises ConfigError too for a file that cannot be read or parsed, or that sets something invalid.
    """
    check = check or check_strict_modes
    config = Config()
    for path in paths:
        data = _read(path, uid, check)
        if data is not None:
            config = _merge(config, path, data)
    return config


def _merge(config: Config, path: str, data: dict[str, Any]) -> Config:
    """Returns config with data, which was read from path, merged over it: keys in data replace the keys
    in config, and sections in data replace the sections in config with the same name.

    Raises ConfigError, naming path, for an unknown key or an invalid value.
    """
    unknown_keys = sorted(set(data) - KEYS)
    if unknown_keys:
        raise ConfigError(f"{path}: unknown key {unknown_keys[0]!r}")
    image_sections = {_repository_key(path, name): _image_section(path, name, value)
                      for name, value in _table(path, "images", data.get("images", {})).items()}
    project_sections = {_project_key(path, name): _section(path, f"projects {name!r}", value)
                        for name, value in _table(path, "projects", data.get("projects", {})).items()}
    top_level_section = _section(path, "", {k: v for k, v in data.items() if k in SETTINGS})
    changes = {key: value for key, value in top_level_section._asdict().items() if key in data}
    if "docker" in data:
        # a relative path would be found from the current directory, which is the project's
        if not isinstance(data["docker"], str) or not os.path.isabs(data["docker"]):
            raise ConfigError(f"{path}: docker must be an absolute path")
        changes["docker"] = data["docker"]
    if "subnet_pool" in data:
        changes["subnet_pool"] = _subnet_pool(path, data["subnet_pool"])
    if "proxy" in data:
        changes["proxy"] = _proxy(path, data["proxy"])
    return config._replace(**changes, images=MappingProxyType({**config.images, **image_sections}),
                           projects=MappingProxyType({**config.projects, **project_sections}),
                           configured_keys=config.configured_keys | (set(data) & SETTINGS))


def _table(path: str, key: str, value: object) -> dict[str, Any]:
    """Returns value if it is a table; otherwise raises ConfigError, naming key and path."""
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: {key} must be a table of sections")
    return value


def _image_section(path: str, name: str, data: object) -> ConfigSection:
    """Returns the ConfigSection that data sets for the image section called name; raises ConfigError as
    _section does, and for a setting that applies only to projects (PROJECT_SETTINGS).
    """
    project_keys = sorted(PROJECT_SETTINGS & set(data)) if isinstance(data, dict) else []
    if project_keys:
        raise ConfigError(f"{path}: images {name!r} {project_keys[0]} applies to projects, not images")
    return _section(path, f"images {name!r}", data)


def _section(path: str, section_name: str, data: object) -> ConfigSection:
    """Returns the ConfigSection that data sets; raises ConfigError for an unknown key or an invalid value.

    section_name names the section in errors ("" for the top level).
    """
    prefix = f"{path}: {section_name} " if section_name else f"{path}: "
    if not isinstance(data, dict):
        raise ConfigError(f"{prefix}must be a table")
    unknown_keys = sorted(set(data) - SETTINGS)
    if unknown_keys:
        raise ConfigError(f"{prefix}unknown key {unknown_keys[0]!r}")
    settings = {key: SETTING_READERS[key](prefix, key, value) for key, value in data.items()}
    if "egress_filter" in settings:
        # the squid config lies beside the config file that names it
        directory = os.path.dirname(os.path.abspath(path))
        settings["egress_filter"] = os.path.join(directory, settings["egress_filter"])
    return ConfigSection(**settings)


def _read(path: str, uid: int, check: Callable[[str, int], None]) -> dict[str, Any] | None:
    """Returns the TOML in path, or None if there is no file.

    The file must pass check(path, uid). Raises ConfigError if it does not, or if the file cannot be read
    or parsed.
    """
    try:
        with open(path, "rb") as f:
            check(path, uid)
            # check looked at the path, but this reads the file that is already open: the two must be one file
            opened_stat, path_stat = os.fstat(f.fileno()), os.stat(path)
            if (opened_stat.st_dev, opened_stat.st_ino) != (path_stat.st_dev, path_stat.st_ino):
                raise ConfigError(f"{path}: the file was replaced while it was read")
            return tomllib.load(f)
    except FileNotFoundError:
        return None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: {e}") from None
    except OSError as e:
        raise ConfigError(f"{path}: {e.strerror}") from None


def check_strict_modes(path: str, uid: int, stat_path: Callable[[str], os.stat_result] = os.stat) -> None:
    """Checks that uid or root owns path and every directory above it, and that no one else can write to
    them, as ssh's StrictModes does; raises ConfigError if not.

    Otherwise anyone who could write there could configure dockscreen.
    """
    current_path = os.path.realpath(path)
    while True:
        path_stat = stat_path(current_path)
        if path_stat.st_uid not in (uid, 0):
            raise ConfigError(f"{path}: {current_path} is owned by uid {path_stat.st_uid}, not by you or "
                              "root")
        if path_stat.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ConfigError(f"{path}: {current_path} is writable by group or others")
        parent = os.path.dirname(current_path)
        if parent == current_path:
            return
        current_path = parent


def squid_config_problem(path: str, uid: int, stat_path: Callable[[str], os.stat_result] = os.stat
                         ) -> str | None:
    """Returns why squid cannot use the squid config in path, or None if it can: anyone who could change the
    file would choose what squid lets through (check_strict_modes), and squid, which runs as nobody, must be
    able to read it.

    Parameters:
    - path: the squid config's absolute path
    - uid: the invoking user's uid
    - stat_path: os.stat, or what stands in for it
    """
    try:
        check_strict_modes(path, uid, stat_path)
        mode = stat_path(os.path.realpath(path)).st_mode
    except ConfigError as e:
        return str(e)
    except OSError as e:
        return f"{path}: {e.strerror}"
    if not stat.S_ISREG(mode) or not mode & stat.S_IROTH:
        return f"{path}: squid, which runs as nobody, cannot read it"
    return None


def squid_http_port(path: str) -> int | None:
    """Returns the port of the first http_port line of the squid config in path, such as 3128 for
    `http_port 3128` or `http_port [::]:3128 name=main`; None if there is no such line, or if the file cannot
    be read. Lines of a file that the config includes are not read.
    """
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except (OSError, UnicodeDecodeError):
        return None
    ports = [words[1].rpartition(":")[2] for words in (line.split() for line in lines)
             if len(words) > 1 and words[0] == "http_port"]
    return int(ports[0]) if ports and ports[0].isdigit() else None


# Each reader of a setting takes the start of its error messages (the file and the section), the setting's
# name and the value the file gives, and returns the value for ConfigSection; it raises ConfigError for a
# value it does not accept.
SettingReader = Callable[[str, str, Any], Any]


def _user_value(prefix: str, key: str, value: object) -> tuple[int, int]:
    """Returns (uid, gid) for value "uid:gid"; raises ConfigError unless both are numeric ids."""
    user = ids.parse_user(value) if isinstance(value, str) else None
    if user is None:
        raise ConfigError(f"{prefix}{key} must be \"uid:gid\" with numeric ids, not {value!r}")
    return user


def _home(prefix: str, key: str, value: object) -> str:
    """Returns value as a home directory: absolute, or "" to leave HOME alone; raises ConfigError if not."""
    if not isinstance(value, str) or (value and not os.path.isabs(value)):
        raise ConfigError(f"{prefix}{key} must be an absolute path, or \"\" to leave HOME alone")
    return value


def _users(prefix: str, key: str, value: object) -> tuple[tuple[int, int], ...]:
    """Returns the (uid, gid) of each "uid:gid" in value; raises ConfigError unless value is a list of
    them.
    """
    if not isinstance(value, list):
        raise ConfigError(f"{prefix}{key} must be a list of \"uid:gid\" with numeric ids")
    return tuple(_user_value(prefix, key, entry) for entry in value)


def _list_of(entry_kind: str, is_valid_entry: Callable[[str], bool]) -> SettingReader:
    """Returns the reader of a setting whose value is a list of strings that is_valid_entry accepts. Its
    error says the value must be a list of entry_kind.
    """
    def read(prefix: str, key: str, value: object) -> tuple[str, ...]:
        if not isinstance(value, list) or not all(isinstance(e, str) and is_valid_entry(e) for e in value):
            raise ConfigError(f"{prefix}{key} must be a list of {entry_kind}")
        return tuple(value)
    return read


def _id_range(prefix: str, key: str, value: Any) -> tuple[int, ...]:
    """Returns value as an inclusive (low, high); raises ConfigError unless it leaves out root and the ids
    that mean "no id".
    """
    is_valid = isinstance(value, list) and len(value) == 2 and all(isinstance(v, int) for v in value)
    if not (is_valid and 0 < value[0] <= value[1] and not any(value[0] <= n <= value[1] for n in ids.NO_ID)
            and value[1] < max(ids.NO_ID)):  # also keeps out ids beyond 32 bits
        raise ConfigError(f"{prefix}{key} must be [low, high] with 0 < low <= high < 4294967295, "
                          "leaving out 65535")
    return tuple(value)


def _image_repos(prefix: str, key: str, value: object) -> tuple[str, ...]:
    """Returns the entries of image_repos in value, normalised (image.repository_pattern); raises ConfigError,
    starting with prefix, if value is not a list of them.
    """
    entries = _list_of("repositories", lambda _: True)(prefix, key, value)
    try:
        return tuple(repository_pattern(e) for e in entries)
    except ValueError as e:
        raise ConfigError(f"{prefix}{key}: {e}") from None


# The reader of each setting that the top level and the sections may give, by name: one for each field of
# ConfigSection.
def _path(prefix: str, key: str, value: object) -> str:
    """Returns value, a path; raises ConfigError, starting with prefix, unless it is a non-empty string."""
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{prefix}{key} must be a path")
    return value


def _is_ip_address(text: str) -> bool:
    """Tells whether text is an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _privileged_ports(prefix: str, key: str, value: object) -> tuple[int, ...]:
    """Returns value, a list of host ports below 1024; raises ConfigError, starting with prefix, if it is not
    one.
    """
    # bool is an int in Python, but true is no port
    if not isinstance(value, list) or not all(isinstance(e, int) and not isinstance(e, bool) and 0 < e < 1024
                                              for e in value):
        raise ConfigError(f"{prefix}{key} must be a list of ports from 1 to 1023")
    return tuple(value)


def _flag(prefix: str, key: str, value: object) -> bool:
    """Returns value, a flag; raises ConfigError, starting with prefix, unless it is true or false."""
    if not isinstance(value, bool):
        raise ConfigError(f"{prefix}{key} must be true or false")
    return value


SETTING_READERS: Mapping[str, SettingReader] = MappingProxyType({
    "user": _user_value,
    "default_user": _user_value,
    "default_home": _home,
    "nobody_range": _id_range,
    "egress_filter": _path,
    "forward_ports": _flag,
    "allowed_users": _users,
    "mount_dirs": _list_of("absolute paths", os.path.isabs),
    "security_opts": _list_of("security options", bool),
    "network_modes": _list_of(", ".join(sorted(NETWORK_MODES)), NETWORK_MODES.__contains__),
    "allowed_networks": _list_of('network names, or prefixes that end in "*"', networking.is_network_pattern),
    "image_repos": _image_repos,
    "publish_addresses": _list_of("IP addresses", _is_ip_address),
    "privileged_ports": _privileged_ports,
})


def _proxy(path: str, value: object) -> ProxySettings:
    """Returns the proxy that the [proxy] table value gives; raises ConfigError, naming path, unless it has a
    network name, an http or https URL with a host, and a list of hosts as no_proxy if any.
    """
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: proxy must be a table")
    data: dict[str, Any] = value
    unknown_keys = sorted(set(data) - PROXY_KEYS)
    if unknown_keys:
        raise ConfigError(f"{path}: proxy: unknown key {unknown_keys[0]!r}")
    network, url = data.get("network"), data.get("url")
    if not isinstance(network, str) or not network:
        raise ConfigError(f"{path}: proxy network must be the name of a docker network")
    parsed_url = urllib.parse.urlsplit(url if isinstance(url, str) else "")
    if not isinstance(url, str) or parsed_url.scheme not in ("http", "https") or not parsed_url.hostname:
        raise ConfigError(f"{path}: proxy url must be an http or https URL with a host, such as "
                          "\"http://proxy:3128\"")
    no_proxy = _list_of("hosts", bool)(f"{path}: proxy ", "no_proxy", data.get("no_proxy", []))
    return ProxySettings(network, url, no_proxy)


def _subnet_pool(path: str, value: object) -> str:
    """Returns value as a subnet pool; raises ConfigError unless it is an IPv4 network of /24 or wider."""
    try:
        pool = ipaddress.IPv4Network(value) if isinstance(value, str) else None
    except ValueError:
        pool = None
    if pool is None or pool.prefixlen > 24:
        raise ConfigError(f"{path}: subnet_pool must be an IPv4 network of /24 or wider, such as "
                          "\"172.31.0.0/16\"")
    return str(pool)


def _repository_key(path: str, name: str) -> str:
    """Returns the normalised repository an image section names; raises ConfigError for a tag or digest."""
    try:
        repository, tag, digest = split_reference(name)
    except ValueError as e:
        raise ConfigError(f"{path}: images {name!r}: {e}") from None
    if tag or digest:
        raise ConfigError(f"{path}: images {name!r} names a repository; leave out the tag or digest")
    return repository


def _project_key(path: str, name: str) -> str:
    """Returns the normalised directory a project section names; raises ConfigError unless it is absolute."""
    if not os.path.isabs(name):
        raise ConfigError(f"{path}: projects {name!r} must be an absolute directory")
    return os.path.normpath(name)
