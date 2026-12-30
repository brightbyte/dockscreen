import json
import os

import pytest
from fakes import FakeDocker, compose_project, docker_dispatch, docker_line, make_runtime

from dockscreen import docker_cli
from dockscreen.commands import docker_compose
from dockscreen.commands.commandentry import CommandEntry
from dockscreen.commands.docker import DockerCommand
from dockscreen.host import config
from dockscreen.host.docker import Docker
from dockscreen.model.settings import Config, ProxySettings

DEFAULTS = ["--cap-drop=ALL", "--security-opt=no-new-privileges:true"]


@pytest.mark.parametrize("argv", [["ps"], ["compose", "ps"], ["run", "img"]])
def test_a_config_file_that_cannot_be_trusted_stops_everything(monkeypatch, capsys, argv):
    def broken():
        raise config.ConfigError("/home/me/.config/dockscreen/config.toml: /home/me is writable by others")
    monkeypatch.setattr(docker_cli, "load_runtime", broken)

    assert docker_cli.main(argv) == 1
    assert "refusing: config file /home/me/.config" in capsys.readouterr().err


def test_a_missing_docker_is_reported_without_a_traceback(monkeypatch, tmp_path, capsys):
    missing = Docker(str(tmp_path / "no-docker"))
    monkeypatch.setattr(docker_cli, "load_runtime", lambda: make_runtime(docker=missing))

    assert docker_cli.main(["run", "img"]) == 1
    assert capsys.readouterr().err == "[dockscreen] 'docker' not found in PATH\n"


def dispatch(argv, docker=None, **fields):
    """Runs argv as `dockscreen argv` with docker, by default one whose image runs as uid 100000 (app);
    returns (exit status, the argv lists docker was replaced with).
    """
    docker = docker or FakeDocker(image_user="app")
    return docker_dispatch(argv, make_runtime(docker=docker, **fields)), docker.executed


# --- routing ---------------------------------------------------------------

def test_compose_is_routed_to_dockscreen():
    assert dispatch(["compose", "-f", "a.yml", "ps"])[1] == [["compose", "-f", "a.yml", "ps"]]


@pytest.mark.parametrize("argv", [[], ["--help"], ["-h"], ["help"]])
def test_the_overview_precedes_dockers_own_help(capsys, argv):
    assert dispatch(argv)[1] == [argv]
    out = capsys.readouterr().out
    assert out.startswith("Usage:  dockscreen [OPTIONS] COMMAND")
    assert "--strict-screen" in out and "  run " in out and "  compose " in out
    assert out.rstrip().endswith("Docker's own help follows:")


@pytest.mark.parametrize("argv, routed_argv", [
    (["run", "--help"], ["run", "--help"]),
    (["help", "run"], ["run", "--help"]),
    (["container", "start", "--help"], ["start", "--help"]),  # read as the same command, `start`
    (["start", "-h"], ["start", "-h"]),
])
def test_a_command_dockscreen_audits_gets_our_help_then_dockers(capsys, argv, routed_argv):
    assert dispatch(argv)[1] == [routed_argv]
    assert capsys.readouterr().out.startswith("Usage:  dockscreen ")


def test_run_dash_h_is_the_hostname_as_in_docker(capsys):
    dispatch(["run", "-h"])
    assert capsys.readouterr().out == ""  # not help: run is attempted, and docker says what is missing


@pytest.mark.parametrize("argv", [["audit", "--help"], ["help", "audit"], ["audit", "-h"]])
def test_audit_gets_only_our_help(capsys, argv):
    assert dispatch(argv) == (0, [])
    out = capsys.readouterr().out
    assert out.startswith("Usage:  dockscreen [--strict-screen] audit") and "Exit status" in out


@pytest.mark.parametrize("argv", [["help", "ps"], ["ps", "--help"]])
def test_commands_dockscreen_leaves_alone_get_dockers_help(capsys, argv):
    assert dispatch(argv)[1] == [["ps", "--help"]] and capsys.readouterr().out == ""


def test_help_compose_is_the_compose_help():
    assert dispatch(["help", "compose", "up"])[1] == [["compose", "up", "--help"]]


def test_docker_options_before_compose_are_refused():
    assert dispatch(["--context", "x", "compose", "up"]) == (1, [])


@pytest.mark.parametrize("argv", [["ps"], ["images", "-a"], ["--version"], [],
                                  ["exec", "-u", "0:0", "c", "sh"],
                                  ["run", "--help"], ["run"], ["start", "--help"], ["container", "ls"]])
def test_other_commands_pass_through_unchanged(argv):
    assert dispatch(argv)[1] == [argv]


def test_commands_that_are_not_screened_say_nothing(capsys):
    assert dispatch(["ps"])[1] == [["ps"]] and capsys.readouterr().err == ""


@pytest.mark.parametrize("argv", [["exec", "-u", "root", "c", "sh"], ["exec", "-itu0", "c", "sh"],
                                  ["container", "exec", "--user=www-data", "c", "sh"]])
def test_exec_takes_numeric_users_only(argv, capsys):
    assert dispatch(argv) == (1, [])
    assert "--user takes numeric ids as uid:gid" in capsys.readouterr().err


def test_exec_as_a_local_user_reaches_docker_as_numeric_ids():
    executed = dispatch(["-l", "debug", "container", "exec", "--as=alice", "c", "sh"])[1]
    assert executed == [["-l", "debug", "exec", "--user=4242:4343", "c", "sh"]]  # `container exec` is `exec`


def test_exec_as_me_reaches_docker_as_the_callers_ids():
    executed = dispatch(["exec", "--as-me", "c", "sh"])[1]
    assert executed == [["exec", "--user=4242:4343", "c", "sh"]]  # fakes.ME


def test_our_options_before_compose_reach_compose(tmp_path):
    mine = {"name": "proj", "services": {"web": {"image": "x:1", "user": "4242:4343"}}}  # fakes.ME
    runtime, recorder = compose_project(tmp_path, mine)
    assert docker_dispatch(["--allow-me", "compose", "up"], runtime) == 0  # your ids, allowed
    assert recorder.children[-1][-1] == "up" and runtime.docker.forwarded == []


def test_allow_me_before_a_compose_command_is_not_passed_to_docker():
    assert dispatch(["--allow-me", "compose", "ps"])[1] == [["compose", "ps"]]


@pytest.mark.parametrize("argv", [["run", "img"], ["audit", "img"], ["container", "run", "img"]])
def test_allow_me_lets_an_image_run_as_the_caller(argv, capsys):
    def own():
        return FakeDocker(image_user="4242:4343")  # fakes.ME

    assert dispatch(argv, own())[0] == 1
    assert dispatch(["--allow-me", *argv], own())[0] in (0, 42)


def test_allow_me_lets_a_strictly_screened_command_line_choose_the_caller():
    def mine():
        mount = {"Binds": ["/work:/work"], "NetworkMode": "none"}
        return FakeDocker(image_user="app", container_user="4242:4343", info_extra={"HostConfig": mount})

    assert dispatch(["--strict-screen", "run", "--as-me", "img"], mine(), cwd="/work") == (1, [])
    assert dispatch(["--allow-me", "--strict-screen", "run", "--as-me", "img"], mine(), cwd="/work")[0] == 42


@pytest.mark.parametrize("argv", [["exec", "c", "sh"], ["ps"]])
def test_allow_me_is_refused_for_the_commands_that_screen_no_user(argv, capsys):
    # refused, not ignored, and nothing is handed to docker
    assert dispatch(["--allow-me", *argv]) == (1, [])
    assert "--allow-me is only supported for run, create, start, restart, audit and compose" \
        in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["--allow-bridge", "compose", "up"], ["compose", "--allow-bridge", "up"]])
def test_allow_bridge_lets_a_compose_project_reach_outside_for_this_run(tmp_path, argv, capsys):
    bridged = {"name": "proj", "services": {"web": {"image": "x:1", "user": "65534:65534",
                                                    "network_mode": "bridge"}}}
    runtime, recorder = compose_project(tmp_path, bridged)
    assert docker_dispatch(["compose", "up"], runtime) == 1
    assert "pass --allow-bridge for this run" in capsys.readouterr().err
    assert docker_dispatch(argv, runtime) == 0
    assert recorder.children[-1][-1] == "up"


def test_allow_bridge_before_a_compose_command_is_not_passed_to_docker():
    assert dispatch(["--allow-bridge", "compose", "ps"])[1] == [["compose", "ps"]]


def test_allow_bridge_lets_a_strictly_screened_container_onto_the_default_bridge(capsys):
    def bridged():
        return FakeDocker(image_user="nobody", info_extra={"HostConfig": {"NetworkMode": "bridge"}})

    assert dispatch(["--strict-screen", "run", "img"], bridged()) == (1, [])
    assert "network_mode: bridge reaches outside the project; to allow it, pass --allow-bridge for this run" \
        in capsys.readouterr().err
    assert dispatch(["--allow-bridge", "--strict-screen", "run", "img"], bridged())[0] == 42


@pytest.mark.parametrize("argv", [["exec", "c", "sh"], ["ps"]])
def test_allow_bridge_is_refused_for_the_commands_that_screen_no_network(argv, capsys):
    assert dispatch(["--allow-bridge", *argv]) == (1, [])
    assert "--allow-bridge is only supported for run, create, start, restart, audit and compose" \
        in capsys.readouterr().err


@pytest.mark.parametrize("argv, expected", [
    (["create", "-it", "img"], ["create", *DEFAULTS, "-it", "img"]),
    (["container", "create", "img"], ["create", *DEFAULTS, "img"]),  # the same command
    (["-l", "debug", "create", "img"], ["-l", "debug", "create", *DEFAULTS, "img"]),
])
def test_create_gets_the_hardening_defaults_and_nothing_else(argv, expected):
    assert dispatch(argv)[1] == [expected]


def test_create_resolves_as_and_keeps_everything_else(capsys):
    executed = dispatch(["create", "-it", "--as", "alice", "--name", "x", "img", "sh", "-c", "id"])[1]
    assert executed == [
        ["create", *DEFAULTS, "-it", "--user=4242:4343", "--name", "x", "img", "sh", "-c", "id"]]
    assert "Resolving user alice to uid 4242, gid 4343" in capsys.readouterr().err


@pytest.mark.parametrize("flags", [["--as", "ghost"], ["--user", "alice"]])
def test_create_with_a_user_that_cannot_be_used_is_refused(flags):
    assert dispatch(["create", *flags, "img"]) == (1, [])


def test_create_with_an_unreadable_command_line_is_left_to_docker():
    assert dispatch(["create", "--name"])[1] == [["create", *DEFAULTS, "--name"]]


def test_start_is_checked_then_passed_through():
    assert dispatch(["start", "-a", "c1"])[1] == [["start", "-a", "c1"]]
    assert dispatch(["container", "restart", "c1"], FakeDocker(image_user="")) == (1, [])


def test_start_ends_with_the_verdict_before_docker_runs(capsys):
    assert dispatch(["start", "c1"])[1] == [["start", "c1"]]
    assert capsys.readouterr().err == "[dockscreen] \u2714 audit passed\n"


def test_run_goes_through_the_gate():
    assert dispatch(["container", "run", "--rm", "img"]) == (42, [])


@pytest.mark.parametrize("env, argv", [
    ({"DOCKER_HOST": "tcp://10.0.0.1:2375"}, ["run", "img"]),
    ({"DOCKER_CONTEXT": "prod"}, ["run", "img"]),
    ({}, ["-H", "ssh://x", "run", "img"]),
    ({}, ["--context=prod", "start", "c"]),
])
def test_remote_daemons_are_refused(monkeypatch, env, argv, capsys):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    assert dispatch(argv)[0] == 1
    assert "not the default local one" in capsys.readouterr().err


def test_a_non_default_current_context_is_refused():
    assert dispatch(["run", "img"], FakeDocker(image_user="app", context="rootless"))[0] == 1


@pytest.mark.parametrize("env", [{}, {"DOCKER_CONTEXT": "rootless"}])
def test_a_context_with_a_unix_socket_is_this_hosts_daemon(monkeypatch, env):
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    docker = FakeDocker(image_user="app", context="rootless",
                        endpoints={"rootless": "unix:///run/user/1000/docker.sock"})
    assert dispatch(["run", "img"], docker)[0] == 42


def test_a_context_with_a_tcp_address_is_refused():
    docker = FakeDocker(image_user="app", context="prod", endpoints={"prod": "tcp://10.0.0.1:2376"})
    assert dispatch(["run", "img"], docker)[0] == 1


def test_local_unix_socket_is_fine(monkeypatch):
    monkeypatch.setenv("DOCKER_HOST", "unix:///var/run/docker.sock")
    assert dispatch(["run", "img"])[0] == 42


# --- audit -----------------------------------------------------------------

def test_docker_audit_is_routed_to_the_audit(capsys):
    assert dispatch(["audit", "img"]) == (0, [])
    assert "runs as uid 100000" in capsys.readouterr().out


def test_strict_screen_is_passed_to_the_audit():
    def privileged():  # a command line finding: it fails only a strict audit
        return FakeDocker(image_user="nobody", info_extra={"HostConfig": {"Privileged": True}})

    assert dispatch(["audit", "img"], privileged())[0] == 0
    assert dispatch(["--strict-screen", "audit", "img"], privileged())[0] == 1


def test_strict_screen_refuses_what_a_run_command_line_asks_for():
    def privileged():
        return FakeDocker(image_user="nobody", info_extra={"HostConfig": {"Privileged": True}})

    assert dispatch(["run", "img"], privileged())[0] == 42  # the command line is trusted
    assert dispatch(["--strict-screen", "run", "img"], privileged()) == (1, [])


def test_strict_screen_runs_as_a_local_account_that_the_config_file_allows():
    def as_daniel():  # fakes.Accounts: daniel is 1000:1000, a local account
        return FakeDocker(image_user="nobody", container_user="1000:1000")

    argv = ["--strict-screen", "run", "--user", "1000:1000", "img"]
    assert dispatch(argv, as_daniel())[0] == 1
    assert dispatch(argv, as_daniel(), settings=Config(allowed_users=((1000, 1000),)))[0] == 42


DOCKER_STRICT = "run, create, start, restart, audit, compose run and buildx bake"


@pytest.mark.parametrize("argv, supported", [
    (["--strict-screen", "exec", "c", "sh"], DOCKER_STRICT),
    (["--strict-screen", "ps"], DOCKER_STRICT),
    (["--strict-screen", "--debug"], DOCKER_STRICT),
    (["--strict-screen", "buildx", "ls"], DOCKER_STRICT),
    (["--strict-screen", "dockscreen", "version"], DOCKER_STRICT),
    (["--strict-screen", "compose", "up"], "compose run"),
])
def test_strict_screen_is_refused_where_it_is_not_supported(argv, supported, capsys):
    assert dispatch(argv) == (1, [])
    assert f"--strict-screen is only supported for {supported} so far" in capsys.readouterr().err


@pytest.mark.parametrize("argv, routed_argv", [
    (["--strict-screen", "exec", "--help"], ["exec", "--help"]),
    (["--strict-screen", "compose", "up", "--help"], ["compose", "up", "--help"]),
    (["--strict-screen"], []),
])
def test_help_is_given_under_strict_screen_too(argv, routed_argv, capsys):
    # help runs nothing, so there is nothing strict screening could refuse
    assert dispatch(argv)[1] == [routed_argv]
    assert "--strict-screen is only supported" not in capsys.readouterr().err


def test_docker_audit_without_an_image_prints_usage(capsys):
    assert dispatch(["audit"])[0] == 2
    assert "usage: dockscreen [--strict-screen] audit" in capsys.readouterr().err


def test_docker_audit_needs_a_local_daemon(monkeypatch, capsys):
    monkeypatch.setenv("DOCKER_HOST", "tcp://10.0.0.1:2375")
    assert dispatch(["audit", "img"])[0] == 1
    assert "not the default local one" in capsys.readouterr().err


def test_container_audit_is_not_a_thing():
    assert dispatch(["container", "audit"])[1] == [["container", "audit"]]


def test_strict_screen_reaches_compose_run_and_no_other_compose_subcommand(monkeypatch):
    seen = []
    run_entry = CommandEntry(lambda *args: seen.append(args) or 0, strict_names=("run",))
    monkeypatch.setattr(docker_compose, "COMMANDS", {**docker_compose.COMMANDS, "run": run_entry})

    assert dispatch(["--strict-screen", "compose", "run", "web"])[0] == 0
    assert seen[0][0].is_strict


# --- docker dockscreen: the handshake ---------------------------------------------

def test_dockscreen_version_says_that_dockscreen_wraps_docker_and_hands_nothing_on(capsys):
    assert dispatch(["dockscreen", "version"]) == (0, [])
    assert capsys.readouterr().out.startswith("dockscreen ")

    assert dispatch(["dockscreen", "version", "--json"]) == (0, [])
    said = json.loads(capsys.readouterr().out)
    assert said["name"] == "dockscreen" and said["version"]
    assert {"strict-screen", "allow-me", "allow-bridge", "image-repos"} <= set(said["features"])


@pytest.mark.parametrize("option", [["--format", "json"], ["--format=json"]])
def test_dockscreen_version_takes_format_json_as_the_audits_do(capsys, option):
    assert dispatch(["dockscreen", "version", *option]) == (0, [])
    assert json.loads(capsys.readouterr().out)["name"] == "dockscreen"


@pytest.mark.parametrize("argv, status", [
    (["dockscreen"], 2), (["dockscreen", "versions"], 2), (["dockscreen", "version", "--yaml"], 2),
    (["dockscreen", "version", "--format", "yaml"], 2), (["dockscreen", "version", "--json", "--json"], 2),
    (["dockscreen", "install", "a", "b"], 2), (["dockscreen", "uninstall", "--force"], 2),
    (["--strict-screen", "dockscreen", "version"], 1), (["--allow-me", "dockscreen", "version"], 1)])
def test_dockscreen_refuses_what_it_does_not_know(argv, status):
    assert dispatch(argv) == (status, [])


def direct_dispatch(argv, runtime):
    """Runs argv as dockscreen does when it is called as `dockscreen`; returns the exit status."""
    return DockerCommand(docker_line(*argv), runtime, is_direct=True).dispatch()


def test_install_is_dockscreens_own_when_called_as_dockscreen(tmp_path, capsys):
    (tmp_path / "dockscreen").write_text("#!/bin/sh\n")
    (tmp_path / "dockscreen").chmod(0o755)
    runtime = make_runtime(env={"PATH": str(tmp_path)})

    assert direct_dispatch(["install"], runtime) == 0
    assert os.path.islink(tmp_path / "docker")
    assert f"installed {tmp_path}/docker" in capsys.readouterr().out
    assert direct_dispatch(["uninstall"], runtime) == 0
    assert not os.path.lexists(tmp_path / "docker")


def test_install_needs_dockscreen_first_when_called_as_docker():
    assert dispatch(["install"])[1] == [["install"]]


def test_version_is_dockers_when_called_as_dockscreen():
    docker = FakeDocker(image_user="app")

    direct_dispatch(["version", "--format", "json"], make_runtime(docker=docker))
    assert docker.executed == [["version", "--format", "json"]]


def test_docker_version_starts_with_dockscreens_section(capsys):
    assert dispatch(["version"])[1] == [["version"]]
    out = capsys.readouterr().out
    assert out.startswith("Wrapper: dockscreen\n Version:           ")
    assert " Wraps:             docker\n\n" in out


@pytest.mark.parametrize("argv", [["version", "--format", "json"], ["version", "-f={{.Server.Version}}"]])
def test_docker_version_with_a_format_is_dockers_alone(capsys, argv):
    assert dispatch(argv)[1] == [argv]
    assert capsys.readouterr().out == ""


# --- a network of the current directory's compose project -------------------------

def project_network(name="proj_default", project="proj", key="default", internal=True):
    labels = {"com.docker.compose.project": project, "com.docker.compose.network": key}
    return {"Name": name, "Internal": internal, "Labels": labels}


@pytest.mark.parametrize("network, project_dirs, status, said", [
    (project_network(), {"proj": ["/work"]}, 42, None),
    (project_network(), {"proj": ["/work", "/elsewhere"]}, 1, "external network 'proj_default' may belong"),
    (project_network(), {}, 1, "external network 'proj_default' may belong"),  # no containers: no proof
    (project_network(name="proj_default", key="other"), {"proj": ["/work"]}, 1, "external network"),
    (project_network(internal=False), {"proj": ["/work"]}, 1,
     "network 'proj_default' of this directory's project is not internal"),
])
def test_a_strict_run_may_join_a_network_of_the_current_directorys_project(network, project_dirs, status,
                                                                           said, capsys):
    docker = FakeDocker(image_user="nobody", info_extra={"HostConfig": {"NetworkMode": "proj_default"}},
                        networks={"proj_default": network}, project_dirs=project_dirs)
    assert dispatch(["--strict-screen", "run", "img"], docker, cwd="/work")[0] == status
    if said:
        assert said in capsys.readouterr().err


def test_every_network_of_a_strict_run_is_judged_and_may_be_the_projects(capsys):
    def joined(*names):
        networks = {name: {} for name in names}
        info = {"HostConfig": {"NetworkMode": names[0]}, "NetworkSettings": {"Networks": networks}}
        return FakeDocker(image_user="nobody", info_extra=info, networks={"proj_default": project_network()},
                          project_dirs={"proj": ["/work"]})

    assert dispatch(["--strict-screen", "run", "img"], joined("none", "proj_default"), cwd="/work")[0] == 42
    assert dispatch(["--strict-screen", "run", "img"], joined("proj_default", "shared"), cwd="/work")[0] == 1
    assert "external network 'shared' may belong to another project" in capsys.readouterr().err


# --- files that docker reads on the host -------------------------------------------

@pytest.mark.parametrize("option", ["--env-file", "--label-file"])
def test_a_strict_run_refuses_a_file_outside_the_current_directory_that_docker_would_read(option, capsys):
    def isolated():
        return FakeDocker(image_user="nobody", info_extra={"HostConfig": {"NetworkMode": "none"}})

    key = option.removeprefix("--").replace("-", "_")
    assert dispatch(["--strict-screen", "run", option, "/home/me/.aws/credentials", "img"], isolated(),
                    cwd="/work") == (1, [])
    assert f"{key} '/home/me/.aws/credentials' is outside /work" in capsys.readouterr().err
    assert dispatch(["--strict-screen", "run", option, "app.env", "img"], isolated(), cwd="/work")[0] == 42
    assert dispatch(["run", option, "/home/me/.aws/credentials", "img"], isolated(), cwd="/work")[0] == 42


# --- the egress proxy ------------------------------------------------------------------

PROXY = Config(proxy=ProxySettings("egress", "http://proxy:3128"))
EGRESS = {"Name": "egress", "Internal": True}
OUTSIDE = {"Name": "outside", "Internal": False}


def created_args(docker):
    """The arguments of the first container that docker created."""
    return next(call[1] for call in docker.calls if call[0] == "create")


def test_a_container_on_the_proxy_network_gets_the_proxy_variables_before_its_own_options():
    docker = FakeDocker(image_user="nobody", networks={"egress": EGRESS})
    assert dispatch(["run", "--network", "egress", "-e", "HTTP_PROXY=mine", "img"], docker,
                    settings=PROXY)[0] == 42

    args = created_args(docker)
    assert args.index("--env=HTTP_PROXY=http://proxy:3128") < args.index("-e")  # the command line's own wins
    assert "--env=NO_PROXY=localhost,127.0.0.1,host.docker.internal" in args


@pytest.mark.parametrize("networks, argv", [
    ({"egress": EGRESS, "outside": OUTSIDE}, ["run", "--network", "egress", "--network=outside", "img"]),
    ({"egress": EGRESS}, ["run", "img"]),  # docker's default bridge: the proxy is not asked for
])
def test_a_container_with_another_way_out_gets_no_proxy_variables(networks, argv):
    docker = FakeDocker(image_user="nobody", networks=networks)
    assert dispatch(argv, docker, settings=PROXY)[0] == 42
    assert not any("PROXY" in arg for arg in created_args(docker))


@pytest.mark.parametrize("spec, url", [("egress.squid:3129", "http://squid:3129"),
                                       ("egress:3129", "http://egress:3129"),  # the network's name as host
                                       ("egress.squid", "http://squid:3128"),  # squid's usual port
                                       ("egress", "http://egress:3128")])
def test_proxy_puts_the_container_on_the_proxy_network_with_the_proxy_variables(spec, url):
    docker = FakeDocker(image_user="nobody", networks={"egress": EGRESS})
    assert dispatch(["--proxy", spec, "run", "img"], docker)[0] == 42

    args = created_args(docker)
    assert "--network=egress" in args and f"--env=HTTPS_PROXY={url}" in args


@pytest.mark.parametrize("argv", [
    ["--proxy", ".squid:3128", "run", "img"],  # no network
    ["--proxy", "egress:http", "run", "img"],
    ["--proxy", "egress:70000", "run", "img"],
    ["--proxy", "egress:3128", "ps"],  # runs no container
    # an untrusted command line chooses no way out
    ["--strict-screen", "--proxy", "egress:3128", "run", "img"],
])
def test_proxy_is_refused_with_another_value_before_another_command_or_under_strict_screen(capsys, argv):
    docker = FakeDocker(image_user="nobody", networks={"egress": EGRESS})
    assert dispatch(argv, docker)[0] == 1
    assert "--proxy takes NETWORK[.HOST][:PORT], only before run, create, audit and compose" in \
        capsys.readouterr().err


def test_a_proxy_network_that_is_not_there_is_a_warning_for_docker_run(capsys):
    docker = FakeDocker(image_user="nobody")
    assert dispatch(["run", "--network", "egress", "img"], docker, settings=PROXY)[0] == 42
    assert "proxy network 'egress' is not there: the container gets no proxy variables" in \
        capsys.readouterr().err

