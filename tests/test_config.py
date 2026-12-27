import os
import stat as stat_module
from types import SimpleNamespace

import pytest

from dockscreen.host import config
from dockscreen.model.settings import Config, ConfigSection, ProxySettings
from dockscreen.policy import sections


def write(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)
    return str(path)


def trusting(path, uid):
    """The tests' files live under /tmp, which is world-writable: strict_modes is tested on its own."""


def load(*paths):
    return config._load(list(paths), os.getuid(), check=trusting)


def test_no_files_means_the_defaults(tmp_path):
    settings = load(str(tmp_path / "missing.toml"))
    assert settings == Config()
    assert settings.default_user == (65534, 65534) and settings.nobody_range == (65530, 65534)


def test_every_key(tmp_path):
    path = write(tmp_path / "c.toml", '''
user = "4100:4101"
default_user = "4000:4001"
default_home = "/var/empty"
nobody_range = [70000, 70010]
egress_filter = "squid/default.conf"
forward_ports = false
allowed_users = ["1002:1000"]
mount_dirs = ["/data"]
security_opts = ["seccomp=/etc/docker/strict.json"]
network_modes = ["bridge"]
allowed_networks = ["shared_egress"]
image_repos = ["library/*", "ghcr.io/acme/app"]
publish_addresses = ["192.168.1.5", "::"]
privileged_ports = [80, 443]
docker = "/usr/local/bin/docker"
subnet_pool = "10.77.0.0/16"

[images.mariadb]
user = "999:999"
mount_dirs = ["/srv/db"]

[images."ghcr.io/acme/tool"]
default_home = ""

[images."ghcr.io/acme/app"]
security_opts = ["apparmor=acme"]

[projects."/home/me/src/shop"]
default_user = "5000:5000"
nobody_range = [80000, 80010]
allowed_users = ["1003:1000"]
network_modes = ["host"]
allowed_networks = ["shop_egress"]
image_repos = ["registry.shop.example/*"]
egress_filter = "/etc/squid/shop.conf"
forward_ports = true
''')
    settings = load(path)
    assert settings.user == (4100, 4101)
    assert settings.default_user == (4000, 4001)
    assert settings.default_home == "/var/empty"
    assert settings.nobody_range == (70000, 70010)
    assert settings.egress_filter == str(tmp_path / "squid/default.conf")  # beside the config file
    assert settings.projects["/home/me/src/shop"].egress_filter == "/etc/squid/shop.conf"
    assert settings.forward_ports is False
    assert settings.projects["/home/me/src/shop"].forward_ports is True
    assert settings.allowed_users == ((1002, 1000),)
    assert settings.mount_dirs == ("/data",)
    assert settings.security_opts == ("seccomp=/etc/docker/strict.json",)
    assert settings.network_modes == ("bridge",)
    assert settings.allowed_networks == ("shared_egress",)
    assert settings.image_repos == ("docker.io/library/*", "ghcr.io/acme/app")
    assert settings.publish_addresses == ("192.168.1.5", "::")
    assert settings.privileged_ports == (80, 443)
    assert settings.docker == "/usr/local/bin/docker"
    assert settings.subnet_pool == "10.77.0.0/16"
    # docker and subnet_pool are not settings the sections can have
    assert settings.configured_keys == config.SETTINGS
    assert dict(settings.images) == {
        "docker.io/library/mariadb": ConfigSection(user=(999, 999), mount_dirs=("/srv/db",)),
        "ghcr.io/acme/app": ConfigSection(security_opts=("apparmor=acme",)),
        "ghcr.io/acme/tool": ConfigSection(default_home="")}  # "" is a choice: no HOME
    assert dict(settings.projects) == {
        "/home/me/src/shop": ConfigSection(default_user=(5000, 5000), nobody_range=(80000, 80010),
                                           allowed_users=((1003, 1000),),
                                           network_modes=("host",), allowed_networks=("shop_egress",),
                                           image_repos=("registry.shop.example/*",),
                                           egress_filter="/etc/squid/shop.conf", forward_ports=True)}


def test_the_proxy_is_read_as_a_whole(tmp_path):
    path = write(tmp_path / "c.toml", '[proxy]\nnetwork = "egress"\nurl = "http://proxy:3128"\n'
                                      'no_proxy = ["intranet.example"]\n')
    assert load(path).proxy == ProxySettings("egress", "http://proxy:3128", ("intranet.example",))
    assert load(write(tmp_path / "d.toml", "")).proxy is None


def test_the_users_file_overrides_the_system_file_key_by_key_and_section_by_section(tmp_path):
    system = write(tmp_path / "etc.toml", '''
default_user = "4000:4000"
mount_dirs = ["/srv"]
[images.mariadb]
user = "999:999"
[images.redis]
user = "998:998"
mount_dirs = ["/srv/redis"]
''')
    user = write(tmp_path / "user.toml", '''
mount_dirs = ["/data"]
[images.redis]
user = "5000:5000"
''')
    settings = load(system, user)
    assert settings.default_user == (4000, 4000) and settings.mount_dirs == ("/data",)
    assert dict(settings.images) == {
        "docker.io/library/mariadb": ConfigSection(user=(999, 999)),
        "docker.io/library/redis": ConfigSection(user=(5000, 5000))}  # the whole section is replaced


@pytest.mark.parametrize("text, message", [
    ('typo = 1', "unknown key 'typo'"),
    ('default_user = "nobody"', 'default_user must be "uid:gid" with numeric ids'),
    ('default_user = "65534"', 'default_user must be "uid:gid"'),
    ('default_home = "tmp"', "default_home must be an absolute path"),
    ("default_home = 1", "default_home must be an absolute path"),
    ("nobody_range = [65534, 65530]", "nobody_range must be [low, high]"),
    ("nobody_range = [0, 10]", "nobody_range must be [low, high]"),
    ("nobody_range = [65530, 65535]", "nobody_range must be [low, high]"),
    ("nobody_range = [60000, 70000]", "leaving out 65535"),
    ("nobody_range = [100000, 4294967295]", "high < 4294967295"),
    ('[projects."/srv/shop"]\nnobody_range = [0, 10]',
     "projects '/srv/shop' nobody_range must be [low, high]"),
    ('mount_dirs = ["relative"]', "mount_dirs must be a list of absolute paths"),
    ('allowed_users = "1002:1000"', 'allowed_users must be a list of "uid:gid"'),
    ('allowed_users = ["agent"]', 'allowed_users must be "uid:gid" with numeric ids'),
    ('[images.mariadb]\nallowed_users = ["1002:1000"]',
     "images 'mariadb' allowed_users applies to projects, not images"),
    ('docker = "docker"', "docker must be an absolute path"),
    ('proxy = "http://proxy:3128"', "proxy must be a table"),
    ('[proxy]\nurl = "http://proxy:3128"', "proxy network must be the name of a docker network"),
    ('[proxy]\nnetwork = "egress"\nurl = "proxy:3128"', "proxy url must be an http or https URL with a host"),
    ('[proxy]\nnetwork = "egress"\nurl = "socks5://proxy:1080"', "proxy url must be an http or https URL"),
    ('[proxy]\nnetwork = "egress"\nurl = "http://p:1"\nport = 1', "proxy: unknown key 'port'"),
    ('[proxy]\nnetwork = "egress"\nurl = "http://p:1"\nno_proxy = "a"',
     "proxy no_proxy must be a list of hosts"),
    ('subnet_pool = "10.77.0.0/25"', "subnet_pool must be an IPv4 network of /24 or wider"),
    ('subnet_pool = "fd00::/48"', "subnet_pool must be an IPv4 network"),
    ('subnet_pool = "10.77.0.1/16"', "subnet_pool must be an IPv4 network"),
    ('[projects."/srv/shop"]\nsubnet_pool = "10.77.0.0/16"',
     "projects '/srv/shop' unknown key 'subnet_pool'"),
    ('[images."mariadb:11"]\nuser = "999:999"', "names a repository; leave out the tag or digest"),
    ('[images."Not A Name"]\nuser = "999:999"', "is not an image reference"),
    ('[images.mariadb]\nuser = "mysql"', 'images \'mariadb\' user must be "uid:gid"'),
    ('[images.mariadb]\ndocker = "/usr/bin/docker"', "images 'mariadb' unknown key 'docker'"),
    ('[images]\nmariadb = "999:999"', "images 'mariadb' must be a table"),
    ('[projects.shop]\nuser = "1:1"', "projects 'shop' must be an absolute directory"),
    ('security_opts = "seccomp=x"', "security_opts must be a list of security options"),
    ('network_modes = "bridge"', "network_modes must be a list of bridge, host"),
    ('network_modes = ["macvlan"]', "network_modes must be a list of bridge, host"),
    ('allowed_networks = "egress"', "allowed_networks must be a list of network names, or prefixes"),
    ('allowed_networks = [""]', "allowed_networks must be a list of network names, or prefixes"),
    ('allowed_networks = ["shop_*_db"]', "allowed_networks must be a list of network names, or prefixes"),
    ('[images.mariadb]\nnetwork_modes = ["host"]',
     "images 'mariadb' network_modes applies to projects, not images"),
    ('image_repos = "library/*"', "image_repos must be a list of repositories"),
    ('image_repos = ["mariadb:11"]', "image_repos: 'mariadb:11' names an image; leave out the tag or digest"),
    ('image_repos = ["ghcr.io/*/app"]', "image_repos: 'ghcr.io/*/app' is not an image reference"),
    ('[projects."/srv/shop"]\nimage_repos = ["Shop"]', "projects '/srv/shop' image_repos: 'Shop' is not"),
    ('[images.mariadb]\nimage_repos = ["*"]', "images 'mariadb' image_repos applies to projects, not images"),
    ('[images.mariadb]\negress_filter = "s.conf"',
     "images 'mariadb' egress_filter applies to projects, not images"),
    ('egress_filter = ""', "egress_filter must be a path"),
    ('forward_ports = "no"', "forward_ports must be true or false"),
    ('publish_addresses = ["lan"]', "publish_addresses must be a list of IP addresses"),
    ('[images.mariadb]\npublish_addresses = ["::"]',
     "images 'mariadb' publish_addresses applies to projects, not images"),
    ('privileged_ports = ["80"]', "privileged_ports must be a list of ports from 1 to 1023"),
    ('privileged_ports = [8080]', "privileged_ports must be a list of ports from 1 to 1023"),
    ('privileged_ports = [true]', "privileged_ports must be a list of ports from 1 to 1023"),
    ('[images.mariadb]\nprivileged_ports = [80]',
     "images 'mariadb' privileged_ports applies to projects, not images"),
    ('[images.mariadb]\nforward_ports = false',
     "images 'mariadb' forward_ports applies to projects, not images"),
    ('[image_users]\nmariadb = "999:999"', "unknown key 'image_users'"),
    ("default_user = ", "c.toml"),  # not TOML
])
def test_mistakes_are_errors_that_name_the_file(tmp_path, text, message):
    path = write(tmp_path / "c.toml", text)
    with pytest.raises(config.ConfigError, match=None) as raised:
        load(path)
    assert message in str(raised.value) and str(raised.value).startswith(path)


def fake_stat(owners):
    """os.stat for paths whose (uid, mode) are given; everything else is root's and 0755."""
    def stat(path):
        uid, mode = owners.get(path, (0, 0o755))
        return SimpleNamespace(st_uid=uid, st_mode=stat_module.S_IFDIR | mode)
    return stat


PATH = "/home/me/.config/dockscreen/config.toml"
MINE = {"/home/me": (1000, 0o755), "/home/me/.config": (1000, 0o700),
        "/home/me/.config/dockscreen": (1000, 0o700), PATH: (1000, 0o600)}


def test_strict_modes_accept_a_file_that_only_its_owner_or_root_can_write():
    config.check_strict_modes(PATH, 1000, fake_stat(MINE))


@pytest.mark.parametrize("change, message", [
    ({PATH: (1000, 0o620)}, f"{PATH} is writable by group or others"),
    ({PATH: (1000, 0o602)}, f"{PATH} is writable by group or others"),
    ({"/home/me/.config/dockscreen": (1000, 0o777)}, "dockscreen is writable by group or others"),
    ({"/home": (0, 0o1777)}, "/home is writable by group or others"),  # a file there can be renamed away
    ({PATH: (1001, 0o600)}, "is owned by uid 1001, not by you or root"),
    ({"/home/me": (1001, 0o755)}, "/home/me is owned by uid 1001"),
])
def test_strict_modes_refuse_what_someone_else_could_have_written(change, message):
    with pytest.raises(config.ConfigError, match=message):
        config.check_strict_modes(PATH, 1000, fake_stat({**MINE, **change}))


def test_a_file_that_fails_strict_modes_is_an_error(tmp_path):
    path = write(tmp_path / "c.toml", "")

    def refuse(path_, uid):
        raise config.ConfigError(f"{path_}: nope")

    with pytest.raises(config.ConfigError, match="nope"):
        config._load([path], os.getuid(), check=refuse)


def test_the_user_file_follows_xdg(tmp_path):
    assert config.user_file_path({"XDG_CONFIG_HOME": "/x"}, "/home/me") == "/x/dockscreen/config.toml"
    default = "/home/me/.config/dockscreen/config.toml"
    assert config.user_file_path({}, "/home/me") == default
    assert config.user_file_path({"XDG_CONFIG_HOME": "relative"}, "/home/me") == default


def test_a_missing_user_file_is_created_with_every_setting_commented_out(tmp_path):
    path = tmp_path / "xdg" / "dockscreen" / "config.toml"
    assert config._create_user_file(str(path))
    assert stat_module.S_IMODE(path.stat().st_mode) == 0o600
    assert stat_module.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert load(str(path)) == Config()  # the defaults, and nothing that overrides /etc


def test_the_template_examples_are_valid_settings(tmp_path):
    path = tmp_path / "config.toml"
    config._create_user_file(str(path))
    text = path.read_text()
    for key in sections.LIST_KEYS:  # each list's default, `[]`, comes before its example
        text = text.replace(f"#{key} = []\n", "")
    # settings and section headers are commented out as `#key` and `#[section]`, prose as `# text`
    path.write_text("\n".join(line[1:] if line.startswith("#") and not line.startswith("# ") else line
                              for line in text.splitlines()))
    settings = load(str(path))
    assert settings.mount_dirs == ("/srv/shared-data",)
    assert settings.allowed_users == ((1002, 1000),)
    assert settings.network_modes == ("bridge",)
    assert settings.allowed_networks == ("shared_egress", "tools_*")
    assert settings.image_repos == ("docker.io/library/*", "docker-registry.wikimedia.org/*")
    assert settings.subnet_pool == "172.31.0.0/16"
    assert settings.images["docker.io/library/mariadb"].user == (999, 999)
    assert settings.proxy == ProxySettings("egress", "http://proxy:3128", ("intranet.example.org",))
    assert list(settings.projects) == ["/home/me/src/shop"]


def test_an_existing_user_file_is_left_alone(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("mine")
    assert not config._create_user_file(str(path)) and path.read_text() == "mine"
    (tmp_path / "link.toml").symlink_to(tmp_path / "elsewhere.toml")
    assert not config._create_user_file(str(tmp_path / "link.toml"))
    assert not (tmp_path / "elsewhere.toml").exists()


def test_every_setting_of_a_section_has_a_reader():
    assert set(config.SETTING_READERS) == set(ConfigSection._fields) == config.SETTINGS


SQUID = "/home/me/.config/dockscreen/squid.conf"


def squid_stat(owners):
    """os.stat for the squid config SQUID, a file, and for the directories above it, as fake_stat gives
    them."""
    directories = fake_stat(owners)

    def stat(path):
        result = directories(path)
        return SimpleNamespace(st_uid=result.st_uid, st_mode=(stat_module.S_IFREG | (result.st_mode & 0o7777))
                               if path == SQUID else result.st_mode)
    return stat


def test_a_squid_config_that_only_you_can_change_and_squid_can_read_is_usable():
    assert config.squid_config_problem(SQUID, 1000, squid_stat({**MINE, SQUID: (1000, 0o644)})) is None


@pytest.mark.parametrize("mode, problem", [
    # whoever can change it chooses what squid lets through
    (0o664, f"{SQUID} is writable by group or others"),
    (0o640, "squid, which runs as nobody, cannot read it"),
])
def test_a_squid_config_that_others_can_change_or_squid_cannot_read_is_a_problem(mode, problem):
    assert problem in config.squid_config_problem(SQUID, 1000, squid_stat({**MINE, SQUID: (1000, mode)}))


def test_a_missing_squid_config_is_a_problem(tmp_path):
    assert config.squid_config_problem(str(tmp_path / "none.conf"), os.getuid()) is not None


@pytest.mark.parametrize("text, port", [
    ("http_port 3129\n", 3129),
    ("# http_port 1\nhttp_port [::]:3130 name=main\nhttp_port 3131\n", 3130),  # the first line counts
    ("include /etc/squid/ports.conf\n", None),  # not followed
    ("http_port\n", None),
])
def test_the_squid_port_is_the_first_http_port(tmp_path, text, port):
    assert config.squid_http_port(write(tmp_path / "squid.conf", text)) == port
