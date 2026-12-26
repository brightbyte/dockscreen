import pytest
from fakes import compose_line, compose_project, docker_dispatch

from dockscreen.commands import docker_compose
from dockscreen.util import commandline


@pytest.mark.parametrize("argv, expected", [
    (["up", "-d"], 0),
    (["-f", "a.yml", "up"], 2),
    (["--file=a.yml", "up"], 1),
    (["-p", "up", "ps"], 2),  # "up" is the project name here
    (["--dry-run", "ps"], 1),
    (["--", "up"], None),
    ([], None),
    (["--help"], None),
])
def test_find_subcommand(argv, expected):
    assert commandline._find_subcommand(argv, docker_compose.GLOBAL_OPTS_WITH_VALUE) == expected


PROJECT = {"name": "proj", "services": {"web": {"image": "x:1", "user": "65534:65534"}}}


def test_unknown_args_are_forwarded_verbatim(runtime, forwarded):
    argv = ["-f", "a.yml", "logs", "-f", "--no-such-flag", "svc"]
    docker_dispatch(["compose", *argv], runtime)
    assert forwarded == [argv]


def test_our_own_command_gets_the_global_args_and_is_not_forwarded(tmp_path):
    runtime, recorder = compose_project(tmp_path, PROJECT)
    path = str(tmp_path / "compose.yaml")

    assert docker_dispatch(["compose", "-f", path, "audit"], runtime) == 0

    assert recorder.captured[0][2:4] == ["-f", path]  # the project audited is the one -f names
    assert runtime.docker.forwarded == []


def test_our_command_name_as_an_option_value_is_not_dispatched(runtime, forwarded):
    docker_dispatch(["compose", "-p", "audit", "ps"], runtime)
    assert forwarded == [["-p", "audit", "ps"]]


@pytest.mark.parametrize("argv, forwarded_argv", [
    ([], []),
    (["--help"], ["--help"]),
    (["-h"], ["-h"]),
    (["help"], ["--help"]),  # compose has no help command
    (["-f", "a.yml", "help"], ["-f", "a.yml", "--help"]),
])
def test_the_overview_precedes_composes_own_help(runtime, forwarded, capsys, argv, forwarded_argv):
    docker_dispatch(["compose", *argv], runtime)
    assert forwarded == [forwarded_argv]
    out = capsys.readouterr().out
    assert out.startswith("Usage:  dockscreen compose [OPTIONS] COMMAND")
    assert "Commands dockscreen audits:" in out and "  up " in out
    assert "Commands dockscreen adds:" in out and "  harden " in out
    assert out.rstrip().endswith("Docker Compose's own help follows:")


@pytest.mark.parametrize("argv, forwarded_argv", [
    (["up", "--help"], ["up", "--help"]),
    (["up", "-h"], ["up", "-h"]),
    (["-f", "a.yml", "help", "up"], ["-f", "a.yml", "up", "--help"]),
])
def test_a_command_compose_has_gets_our_help_then_composes(runtime, forwarded, capsys, argv, forwarded_argv):
    docker_dispatch(["compose", *argv], runtime)
    assert forwarded == [forwarded_argv]
    out = capsys.readouterr().out
    assert out.startswith("Usage:  dockscreen compose up [OPTIONS]")
    assert "dockscreen audits the project first" in out


@pytest.mark.parametrize("argv", [["help", "harden"], ["harden", "--help"], ["fix", "-h"], ["help", "fix"]])
def test_our_own_commands_get_only_our_help(runtime, forwarded, capsys, argv):
    assert docker_dispatch(["compose", *argv], runtime) == 0
    assert forwarded == []  # compose does not know harden
    out = capsys.readouterr().out
    assert out.startswith("Usage:  dockscreen compose harden")
    assert "Aliases:\n  dockscreen compose harden, dockscreen compose fix" in out


@pytest.mark.parametrize("argv", [["ps", "--help"], ["help", "ps"]])
def test_commands_dockscreen_leaves_alone_get_composes_help(runtime, forwarded, capsys, argv):
    docker_dispatch(["compose", *argv], runtime)
    assert forwarded == [["ps", "--help"]]
    assert capsys.readouterr().out == ""


def test_help_after_the_service_belongs_to_its_command(tmp_path):
    runtime, recorder = compose_project(tmp_path, PROJECT)
    assert docker_dispatch(["compose", "run", "web", "grep", "--help"],
                           runtime) == 0  # screened and run, not help
    assert recorder.children[-1][-4:] == ["run", "web", "grep", "--help"]


@pytest.mark.parametrize("subcommand", ["alpha", "create", "run", "scale", "up", "watch"])
def test_runtime_subcommands_run_from_the_checked_config(tmp_path, subcommand):
    runtime, recorder = compose_project(tmp_path, PROJECT)

    docker_dispatch(["compose", subcommand, "-d"], runtime)

    assert "config" in recorder.captured[0]  # the project was inspected
    assert runtime.docker.forwarded == []    # the gate runs compose itself, from the hardened config


@pytest.mark.parametrize("subcommand", ["bake", "build"])
def test_build_subcommands_get_the_build_rules_and_are_then_forwarded(tmp_path, subcommand):
    privileged = {"name": "proj", "services": {"web": {"image": "x:1", "privileged": True}}}
    runtime, _ = compose_project(tmp_path, privileged)  # refused to run, but it builds nothing wrong

    docker_dispatch(["compose", subcommand], runtime)

    assert runtime.docker.forwarded == [[subcommand]]


def test_build_with_problems_is_not_forwarded(tmp_path):
    outside = {"name": "proj", "services": {"web": {"image": "x:1", "build": {"context": "/etc"}}}}
    runtime, _ = compose_project(tmp_path, outside)
    assert docker_dispatch(["compose", "build"], runtime) == 1
    assert runtime.docker.forwarded == []


def test_unscreened_subcommand_is_not_inspected(tmp_path):
    runtime, recorder = compose_project(tmp_path, PROJECT)
    docker_dispatch(["compose", "ps"], runtime)
    assert recorder.captured == [] and runtime.docker.forwarded == [["ps"]]


@pytest.mark.parametrize("argv, help_for", [
    (["up"], None),
    (["run", "app", "ls", "-h"], None),
    (["run", "app", "grep", "-h", "foo"], None),
    (["run", "app", "--help"], None),
    (["run", "-e", "--help", "app"], None),  # a flag value, not a help request
    (["up", "-d", "--help"], None),
    (["up", "-h"], "up"),
    (["up", "--help"], "up"),
    (["run", "--help"], "run"),
    (["help", "watch"], "watch"),
    (["help"], ""),
    (["ps"], None),
    (["logs", "-f"], None),
    ([], ""),
])
def test_help_request(argv, help_for):
    assert docker_compose.ComposeCommand(compose_line(*argv), runtime=None)._help_request() == help_for


@pytest.mark.parametrize("argv, subcommand", [
    (["up"], "up"),
    (["run", "app", "ls", "-h"], "run"),
    (["ps"], "ps"),
    ([], None),
])
def test_the_subcommand_is_the_first_argument_after_the_options(argv, subcommand):
    assert compose_line(*argv).cmd == subcommand


# --- dockscreen's own options and the config file ------------------------------------

def test_allow_me_before_the_subcommand_reaches_the_checks_and_not_compose(tmp_path):
    mine = {"name": "proj", "services": {"web": {"image": "x:1", "user": "4242:4343"}}}  # fakes.ME
    runtime, recorder = compose_project(tmp_path, mine)
    assert docker_dispatch(["compose", "--allow-me", "up"], runtime) == 0  # without it, your ids are refused
    assert recorder.children[-1][-1] == "up" and runtime.docker.forwarded == []


@pytest.mark.parametrize("option, user", [
    (["--as", "daniel"], "1000:1000"),
    (["--as=daniel"], "1000:1000"),
    (["--as-me"], "4242:4343"),  # fakes.ME, without --allow-me: the command line chose it
])
def test_as_runs_the_services_that_choose_no_user_as_that_user(tmp_path, option, user):
    chosen = {"name": "proj", "services": {"web": {"image": "x:1", "user": "65534:65534"},  # nobody stays
                                           "db": {"image": "x:1"}}}  # instead of its image's user
    runtime, recorder = compose_project(tmp_path, chosen)

    assert docker_dispatch(["compose", *option, "up", "-d", "web"], runtime) == 0

    services = recorder.configs[-1]["services"]
    assert {name: service["user"] for name, service in services.items()} == {"web": "65534:65534", "db": user}


@pytest.mark.parametrize("service", [
    {"image": "x:1", "user": "1001:1001"},
    {"image": "x:1", "post_start": [{"command": ["true"], "user": "1001:1001"}]},
])
def test_as_refuses_a_service_that_chooses_another_user(tmp_path, capsys, service):
    runtime, recorder = compose_project(tmp_path, {"name": "proj", "services": {"web": service}})

    assert docker_dispatch(["compose", "--as", "daniel", "up"], runtime) == 1

    assert "service web:" in capsys.readouterr().err
    assert recorder.children == []


def test_as_passes_a_service_that_chooses_the_same_user_as_the_command_lines_choice(tmp_path):
    same = {"name": "proj", "services": {"web": {"image": "x:1", "user": "4242:4343"}}}  # ${UID}:${GID}
    runtime, recorder = compose_project(tmp_path, same)

    assert docker_dispatch(["compose", "--as-me", "up"], runtime) == 0  # no --allow-me needed
    assert recorder.configs[-1]["services"]["web"]["user"] == "4242:4343"


@pytest.mark.parametrize("argv, refusal", [
    (["compose", "--as", "ghost", "up"], "user 'ghost' does not exist on this host"),
    (["compose", "--as", "1000:1000", "up"], "--as takes the name of a local user"),
    (["compose", "--as", "daniel", "ps"], "--as takes the name of a local user, only before compose up,"),
    (["compose", "--as-me", "ps"], "--as-me goes only before compose up,"),
    (["compose", "--as-me", "--as", "daniel", "up"], "give --as or --as-me, not both"),
])
def test_as_is_refused_for_an_unknown_name_and_where_it_does_not_belong(tmp_path, capsys, argv, refusal):
    runtime, recorder = compose_project(tmp_path, {"name": "proj", "services": {"web": {"image": "x:1"}}})

    assert docker_dispatch(argv, runtime) == 1

    assert refusal in capsys.readouterr().err
    assert recorder.children == [] and runtime.docker.forwarded == []


def test_exec_as_me_reaches_compose_as_the_callers_ids(runtime, forwarded):
    assert docker_dispatch(["compose", "exec", "--as-me", "web", "sh"], runtime) is None
    assert forwarded == [["exec", "--user=4242:4343", "web", "sh"]]  # fakes.ME


@pytest.mark.parametrize("argv, code", [
    (["exec", "-u", "0:0", "web", "sh"], None), (["exec", "web", "sh"], None),
    (["exec", "-u", "postgres", "web", "sh"], 1), (["exec", "--user=1000", "web", "sh"], 1),
])
def test_exec_takes_numeric_users_only(runtime, forwarded, capsys, argv, code):
    assert docker_dispatch(["compose", *argv], runtime) == code
    assert forwarded == ([] if code else [argv])


def test_exec_as_a_local_user_reaches_compose_as_numeric_ids(runtime, forwarded, capsys):
    assert docker_dispatch(["compose", "exec", "--as", "alice", "web", "sh"], runtime) is None
    assert forwarded == [["exec", "--user=4242:4343", "web", "sh"]]
    assert "Resolving user alice to uid 4242, gid 4343" in capsys.readouterr().err
