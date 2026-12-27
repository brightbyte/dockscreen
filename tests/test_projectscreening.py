import os
import pathlib
import subprocess

import pytest
from fakes import (
    ME,
    FakeImages,
    compose_line,
    compose_project,
    docker_dispatch,
    make_runtime,
    make_screener,
    read_raw,
)

from dockscreen.commands import compose_run, compose_up, ownoptions
from dockscreen.host import config
from dockscreen.host.docker import Docker
from dockscreen.model.image import repository_pattern
from dockscreen.model.settings import Config, ConfigSection, ProxySettings
from dockscreen.policy.finding import Verdict
from dockscreen.policy.report import Report
from dockscreen.screen import projectscreening
from dockscreen.screen.screener import Screener
from dockscreen.util import commandline

UID, GID = ME
COMMAND = ["docker", "compose", "-f", "/gen/compose-0.yaml"]  # a generated file's, for the read-back


def project_config(**service):
    return {"name": "proj", "services": {"web": {"image": "x:1", "user": "65534:65534", **service}}}


def up(argv, idx, runtime, is_me_allowed=False):
    """Runs the compose subcommand at argv[idx], `up` or `run`, through its gate."""
    own = [commandline.ALLOW_ME_OPTION] if is_me_allowed else []
    line = commandline.CommandLine(argv[idx], argv[idx + 1:], argv[:idx], own, prefix=["compose"])
    # the dispatcher applies dockscreen's own options to the runtime before the gate runs
    gate = compose_run.gate if line.cmd == "run" else compose_up.gate
    return gate(line, ownoptions.apply(line, runtime))


def last(recorder):
    """The command that was run on the project, and the config behind it."""
    return recorder.children[-1], recorder.configs[-1]


def test_compose_runs_from_the_hardened_config_with_the_project_pinned(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, project_config(), FakeImages(users={"x:1": "app"}),
                                        codes={"up": 7})

    code = up(["-f", str(tmp_path / "compose.yaml"), "--profile", "x", "up", "-d", "web"], 4, runtime)

    assert code == 7  # compose's exit code
    cmd, config = last(recorder)
    path = cmd[cmd.index("-f") + 1]
    # our file, directory and name replace the user's; other global options and the subcommand are kept
    assert cmd[1:] == ["compose", "--profile", "x", "-f", path, "--project-directory", str(tmp_path),
                       "--project-name", "proj", "up", "-d", "web"]
    web = config["services"]["web"]
    assert web["cap_drop"] == ["ALL"] and web["security_opt"] == ["no-new-privileges:true"]
    assert ('added cap_drop: ["ALL"] and security_opt: ["no-new-privileges:true"] where '
            "missing, in services web") in capsys.readouterr().err


def test_a_build_is_judged_by_what_it_can_reach(tmp_path):
    runtime, _ = compose_project(tmp_path, project_config(build={"context": "."}))
    assert projectscreening.check_build([], runtime) == []

    runtime, _ = compose_project(tmp_path, project_config(build={"context": "/etc"}))
    [refusal] = projectscreening.check_build([], runtime)
    assert refusal.verdict is Verdict.REFUSED and "'/etc' is outside" in str(refusal)


def test_a_build_of_a_project_that_cannot_be_loaded_is_a_failure_not_left_to_compose(tmp_path):
    (tmp_path / "empty").mkdir()
    runtime = make_runtime(cwd=str(tmp_path / "empty"), home=str(tmp_path))
    [failure] = projectscreening.check_build([], runtime)
    assert failure.verdict is Verdict.FAILED and "no compose file" in str(failure)
    assert projectscreening.check_name([], runtime) == []  # which leaves it to compose


def test_every_generated_file_is_private_and_removed_afterwards(tmp_path):
    modes = []
    runtime, recorder = compose_project(
        tmp_path, project_config(), FakeImages(users={"x:1": "app"}),
        on_child=lambda cmd: modes.append(os.stat(cmd[cmd.index("-f") + 1]).st_mode & 0o777))

    up(["up"], 0, runtime)

    assert modes and set(modes) == {0o600}
    for cmd in recorder.children:
        path = cmd[cmd.index("-f") + 1]
        assert not os.path.exists(path) and not os.path.exists(os.path.dirname(path))


def test_a_config_with_problems_never_reaches_compose_and_nothing_is_pulled(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, project_config(privileged=True), FakeImages())

    assert up(["up"], 0, runtime) == 1

    assert "privileged is not allowed" in capsys.readouterr().err
    assert recorder.children == [] and not any("--services" in cmd for cmd in recorder.captured)


def test_what_is_checked_is_what_runs(tmp_path):
    runtime, recorder = compose_project(tmp_path, project_config(ports=["80:80"], labels={"a": "b"}),
                                        FakeImages(users={"x:1": "app"}))
    up(["up"], 0, runtime)
    web = last(recorder)[1]["services"]["web"]
    assert web["ports"] == ["80:80"] and web["labels"] == {"a": "b"} and last(recorder)[1]["name"] == "proj"


def test_inspection_failure_and_missing_project_name_are_refusals(tmp_path, capsys):
    (tmp_path / "empty").mkdir()
    assert up(["up"], 0, make_runtime(cwd=str(tmp_path / "empty"), home=str(tmp_path))) == 1
    assert "no compose file" in capsys.readouterr().err

    nameless = project_config()
    del nameless["name"]
    runtime, recorder = compose_project(tmp_path, nameless)
    assert up(["up"], 0, runtime) == 1
    assert "config has no project name" in capsys.readouterr().err
    assert recorder.children == []


def test_the_callers_own_ids_need_allow_me(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, project_config(user=f"{UID}:{GID}"),
                                        FakeImages(users={"x:1": "app"}))

    assert up(["up"], 0, runtime) == 1
    assert f"uid {UID} is yours; pass --allow-me to allow it" in capsys.readouterr().err
    assert recorder.children == []

    assert up(["up"], 0, runtime, is_me_allowed=True) == 0
    assert last(recorder)[1]["services"]["web"]["user"] == f"{UID}:{GID}"


def test_run_with_a_user_on_the_command_line_skips_deciding_that_services_image(
        tmp_path, capsys):
    config = no_user()
    runtime, recorder = compose_project(tmp_path, config,
                                        FakeImages(users={"x:1": "web"}))  # uid 1000: refused

    assert up(["run", "--rm", "-u", "1000:1000", "web", "sh"], 0, runtime) == 0
    assert last(recorder)[0][-6:] == ["run", "--rm", "-u", "1000:1000", "web", "sh"]


def test_run_as_a_local_user_reaches_compose_as_numeric_ids(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, no_user(),
                                        FakeImages(users={"x:1": "web"}))  # uid 1000: refused

    assert up(["run", "--as", "alice", "web", "sh"], 0, runtime) == 0
    assert last(recorder)[0][-4:] == ["run", "--user=4242:4343", "web", "sh"]
    assert "Resolving user alice to uid 4242, gid 4343" in capsys.readouterr().err


def test_run_as_me_reaches_compose_as_the_callers_ids(tmp_path):
    runtime, recorder = compose_project(tmp_path, no_user(), FakeImages(users={"x:1": "web"}))

    assert up(["run", "--as-me", "web", "sh"], 0, runtime) == 0
    assert last(recorder)[0][-4:] == ["run", f"--user={UID}:{GID}", "web", "sh"]


@pytest.mark.parametrize("args, message", [
    (["run", "-u", "postgres", "web"], "--user takes numeric ids as uid:gid, not 'postgres'"),
    (["run", "--user=1000", "web"], "give the group too"),
])
def test_run_takes_numeric_users_only(tmp_path, capsys, args, message):
    runtime, recorder = compose_project(tmp_path, no_user(), FakeImages(users={"x:1": "app"}))
    assert up(args, 0, runtime) == 1
    assert message in capsys.readouterr().err and recorder.children == []


def test_no_defaults_notice_when_nothing_was_added(tmp_path, capsys):
    hardened = project_config(cap_drop=["ALL"], security_opt=["no-new-privileges:true"])
    runtime, _ = compose_project(tmp_path, hardened, FakeImages(users={"x:1": "app"}))
    up(["up"], 0, runtime)
    assert capsys.readouterr().err == "[dockscreen] \u2714 audit passed\n"  # and nothing else


def test_the_verdict_is_the_last_word_before_compose_runs(tmp_path, capsys):
    seen = []
    runtime, _ = compose_project(
        tmp_path, project_config(), FakeImages(users={"x:1": "app"}),
        on_child=lambda cmd: seen.append(capsys.readouterr().err) if "up" in cmd else None)
    up(["up"], 0, runtime)
    assert seen[-1].splitlines()[-1] == "[dockscreen] \u2714 audit passed"


def test_a_refused_run_ends_with_the_verdict(tmp_path, capsys):
    runtime, _ = compose_project(tmp_path, project_config(privileged=True))
    assert up(["up"], 0, runtime) == 1
    assert capsys.readouterr().err.splitlines()[-2:] == [
        "[dockscreen] \u25cf refusing: service web: privileged is not allowed",
        "[dockscreen] \u2296 denied by audit"]


# --- services that set no user ---------------------------------------------------

def no_user(**fields):
    config = project_config(cap_drop=["ALL"], security_opt=["no-new-privileges:true"], **fields)
    del config["services"]["web"]["user"]
    return config


def test_a_root_image_runs_as_the_default_user_with_the_image_pinned_in_the_generated_file(
        tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, no_user(pull_policy="always"),
                                        FakeImages(users={"x:1": ""}), codes={"up": 3})

    assert up(["up", "-d"], 0, runtime) == 3

    web = last(recorder)[1]["services"]["web"]
    assert web["user"] == "65534:65534"
    # in the generated file only: the image that was checked is the one that runs
    assert web["pull_policy"] == "never"
    pulled = [cmd[-3:] for cmd in recorder.children if "pull" in cmd]
    assert pulled == [["pull", "--", "web"]]    # the project's policy (always) was applied first
    assert "service web: running as 65534:65534 instead of root" in capsys.readouterr().err


def test_images_are_acquired_from_a_config_that_still_has_the_projects_pull_policy(tmp_path):
    config = no_user(pull_policy="always")
    runtime, recorder = compose_project(tmp_path, config, FakeImages(users={"x:1": ""}))
    up(["up"], 0, runtime)
    # the config the images were acquired from still has the project's own policy
    assert recorder.configs[0]["services"]["web"]["pull_policy"] == "always"
    assert "user" not in recorder.configs[0]["services"]["web"]
    assert config["services"]["web"]["pull_policy"] == "always"


def test_an_acceptable_image_user_is_kept_but_pinned_as_numbers(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, no_user(), FakeImages(users={"x:1": "app"}))

    assert up(["up"], 0, runtime) == 0

    web = last(recorder)[1]["services"]["web"]
    assert web["user"] == "100000:100001" and web["pull_policy"] == "never"
    assert "default user" not in capsys.readouterr().err


def test_an_image_that_chose_a_low_user_is_refused_before_anything_runs(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, no_user(), FakeImages(users={"x:1": "web"}))

    assert up(["up"], 0, runtime) == 1

    assert "service web: image x:1: the image's uid 1000 exists on this host" in capsys.readouterr().err
    assert all("up" not in cmd for cmd in recorder.children)


def test_failing_to_pull_stops_the_run(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, no_user(),
                                        FakeImages(users={"x:1": "app"}, local=set()), codes={"pull": 1})
    assert up(["up"], 0, runtime) == 1
    assert "docker compose pull web failed" in capsys.readouterr().err
    assert [cmd[-3:] for cmd in recorder.children] == [["pull", "--", "web"]]


def test_a_service_that_is_not_started_gets_the_default_user_as_a_fail_safe(tmp_path):
    config = no_user()
    config["services"]["debug"] = {
        "image": "d:1", "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"]}
    runtime, recorder = compose_project(tmp_path, config,
                                        FakeImages(users={"x:1": "app", "d:1": ""}), active=("web",))

    up(["up", "web"], 0, runtime)

    services = last(recorder)[1]["services"]
    assert services["debug"]["user"] == "65534:65534" and "pull_policy" not in services["debug"]
    assert services["web"]["user"] == "100000:100001"


@pytest.mark.parametrize("args, kept", [
    (["-f", "a.yml", "-p", "n", "--project-directory", "d", "--profile", "x"], ["--profile", "x"]),
    (["--file=a.yml", "--project-name=n", "--project-directory=d"], []),
    (["-fa.yml", "-pn"], []),
    (["--env-file", "e", "--ansi", "never"], ["--env-file", "e", "--ansi", "never"]),
    ([], []),
])
def test_strip_options(args, kept):
    assert commandline.strip_options(args, projectscreening.REPLACED_OPTIONS) == kept


def test_run_child_exit_codes_and_signals():
    assert Docker("docker").run_child(["true"]) == 0
    assert Docker("docker").run_child(["sh", "-c", "exit 3"]) == 3
    assert Docker("docker").run_child(["sh", "-c", "kill -TERM $$"]) == 128 + 15
    assert Docker("docker").run_child(["/nonexistent/docker"]) == 127


def test_run_child_passes_termination_to_the_child_and_restores_handlers():
    import signal
    import threading
    before = signal.getsignal(signal.SIGTERM)
    timer = threading.Timer(0.3, lambda: os.kill(os.getpid(), signal.SIGTERM))
    timer.start()
    code = Docker("docker").run_child(["sh", "-c", "trap 'exit 9' TERM; while true; do sleep 0.1; done"])
    timer.cancel()
    assert code == 9
    assert signal.getsignal(signal.SIGTERM) == before


def test_dollars_are_written_as_compose_printed_them(tmp_path):
    # `config` prints a literal $ as $$, and compose reads $$ back as a literal $: escaping again
    # would make `$$` into `$$$$` and the config would no longer be the one that was checked
    raw = []
    runtime, _ = compose_project(tmp_path, project_config(pid="$${P:-host}", labels={"a": "$$x"}),
                                 FakeImages(users={"x:1": "app"}),
                                 on_child=lambda cmd: raw.append(read_raw(cmd)))

    assert up(["up"], 0, runtime) == 0

    assert all('"$${P:-host}"' in text and '"$$x"' in text for text in raw)


def test_a_config_compose_would_read_differently_is_refused_and_not_run(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, project_config(pid="${P:-host}"),
                                        FakeImages(users={"x:1": "app"}),
                                        reads=lambda c: {**c, "name": "other"})

    assert up(["up"], 0, runtime) == 1

    assert "reads the checked config differently at config.name" in capsys.readouterr().err
    assert recorder.children == []


def test_variables_taken_from_the_shell_are_announced_by_name_and_service_but_not_run_differently(
        monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("FROMSHELL", "secret")
    shell_and_own = project_config(environment={"FROMSHELL": "secret", "OWN": "x"})
    runtime, recorder = compose_project(tmp_path, shell_and_own, FakeImages(users={"x:1": "app"}))

    assert up(["up"], 0, runtime) == 0

    err = capsys.readouterr().err
    assert "service web: environment variables taken from your shell: FROMSHELL" in err
    assert "secret" not in err
    assert last(recorder)[1]["services"]["web"]["environment"] == {"FROMSHELL": "secret", "OWN": "x"}


@pytest.mark.parametrize("env", [
    {"DOCKER_HOST": "tcp://build-box:2375"}, {"DOCKER_HOST": "ssh://me@box"}, {"DOCKER_CONTEXT": "prod"}])
def test_a_remote_daemon_is_refused_because_paths_and_ids_mean_nothing_there(
        monkeypatch, tmp_path, capsys, env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    runtime, recorder = compose_project(tmp_path, project_config(), FakeImages(users={"x:1": "app"}))

    assert up(["up"], 0, runtime) == 1

    assert "the daemon is not the default local one" in capsys.readouterr().err
    assert recorder.children == [] and not any("--services" in cmd for cmd in recorder.captured)


def test_a_context_option_is_refused_too(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, project_config(), FakeImages(users={"x:1": "app"}))
    assert up(["--context", "prod", "up"], 2, runtime) == 1
    assert recorder.children == []


# --- image and project sections of the config file ---------------------------------

X_DIRS = Config(images={"docker.io/library/x": ConfigSection(mount_dirs=("/srv/x",))})
X_MOUNT = {"volumes": [{"type": "bind", "source": "/srv/x/data", "target": "/data"}]}


def test_an_image_section_allows_a_mount_once_the_image_proves_its_origin(tmp_path):
    runtime, recorder = compose_project(tmp_path, project_config(**X_MOUNT),
                                        FakeImages(users={"x:1": "app"}, digests={"x:1": ["x@sha256:a"]}),
                                        settings=X_DIRS)

    assert up(["up"], 0, runtime) == 0
    assert last(recorder)[1]["services"]["web"]["volumes"][0]["source"] == "/srv/x/data"


def test_an_image_section_that_its_image_does_not_prove_is_refused_before_anything_runs(
        tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, project_config(**X_MOUNT),
                                        FakeImages(users={"x:1": "app"}),  # tagged x:1 locally, no digest
                                        settings=X_DIRS)

    assert up(["up"], 0, runtime) == 1
    # the name was enough to get past the first check; the image itself is not
    assert "service web: bind mount '/srv/x/data' is outside" in capsys.readouterr().err
    assert not any("up" in cmd for cmd in recorder.children)


def test_a_project_section_applies_to_its_directory(tmp_path, capsys):
    settings = Config(projects={str(tmp_path): ConfigSection(mount_dirs=("/srv/x",))})
    runtime, _ = compose_project(tmp_path, project_config(**X_MOUNT),
                                 FakeImages(users={"x:1": "app"}), settings=settings)
    assert up(["up"], 0, runtime) == 0

    elsewhere = Config(projects={"/elsewhere": ConfigSection(mount_dirs=("/srv/x",))})
    runtime, _ = compose_project(tmp_path, project_config(**X_MOUNT), FakeImages(users={"x:1": "app"}),
                                 settings=elsewhere)
    assert up(["up"], 0, runtime) == 1


X_USER = Config(images={"docker.io/library/x": ConfigSection(user=(900, 900))})


def inside(project):
    """A bind mount of a directory inside the project."""
    return {"volumes": [{"type": "bind", "source": str(project / "data"), "target": "/data"}]}


def test_a_service_may_name_the_user_its_image_section_sets(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, project_config(user="900:900", **inside(tmp_path)),
                                        FakeImages(users={"x:1": "app"}, digests={"x:1": ["x@sha256:a"]}),
                                        settings=X_USER)

    assert up(["up"], 0, runtime) == 0
    assert last(recorder)[1]["services"]["web"]["user"] == "900:900"


def test_the_user_an_image_section_sets_needs_the_image_to_prove_it(tmp_path, capsys):
    runtime, _ = compose_project(tmp_path, project_config(user="900:900", **inside(tmp_path)),
                                 FakeImages(users={"x:1": "app"}),  # no digest: tagged locally
                                 settings=X_USER)

    assert up(["up"], 0, runtime) == 1
    assert "user '900:900': uid 900 is not in the nobody range" in capsys.readouterr().err


# --- compose must read back what was checked ----------------------------------------


def test_a_config_that_compose_reads_differently_is_named_where_it_differs():
    config = project_config(pid="${P:-host}")
    interpolated = {**config, "services": {"web": {**config["services"]["web"], "pid": "host"}}}
    screener, _ = make_screener(reads=lambda _: interpolated)

    assert projectscreening._read_back_problem(COMMAND, config, screener.docker) == (
        "docker compose reads the checked config differently at config.services.web.pid; not running it")


def test_a_config_that_compose_reads_back_unchanged_passes():
    config = project_config()
    screener, _ = make_screener(reads=lambda _: config)
    assert projectscreening._read_back_problem(COMMAND, config, screener.docker) is None


def test_a_config_that_cannot_be_read_back_is_refused():
    screener, _ = make_screener()
    screener.docker.capture = lambda cmd: subprocess.CompletedProcess(cmd, 1, "", "boom")
    assert projectscreening._read_back_problem(COMMAND, project_config(), screener.docker) == (
        "docker compose could not read back the config that was checked")


@pytest.mark.parametrize("expected, actual, where", [
    ({"a": [1, {"b": 2}]}, {"a": [1, {"b": 3}]}, "config.a[1].b"),
    ({"a": 1}, {"a": 1, "b": 2}, "config.b"),
    ({"a": [1]}, {"a": [1, 2]}, "config.a"),
    ({"a": 1}, {"a": True}, "config.a"),
    ({"a": [1, "x"]}, {"a": [1, "x"]}, None),
])
def test_first_difference_names_the_path(expected, actual, where):
    assert projectscreening._first_difference(expected, actual) == where


def test_strict_screening_judges_the_service_as_runs_options_change_it(tmp_path, capsys):
    def run(*args, strict):
        runtime, recorder = compose_project(tmp_path, project_config(), FakeImages(users={"x:1": "app"}))
        strict_option = [commandline.STRICT_SCREEN_OPTION] if strict else []
        code = compose_run.gate(compose_line("run", *args, "web", docker_options=strict_option), runtime)
        return code, recorder

    code, recorder = run("-v", "/etc:/e", strict=False)
    assert code == 0 and recorder.children  # the command line is trusted, as for docker run
    capsys.readouterr()

    code, recorder = run("-v", "/etc:/e", strict=True)
    assert code == 1 and not recorder.children
    assert "service web: bind mount '/etc' is outside" in capsys.readouterr().err

    code, recorder = run("-v", f"{tmp_path}/data:/d", strict=True)
    assert code == 0
    _, config = last(recorder)
    assert "volumes" not in config["services"]["web"]  # compose applies run's options itself


def test_a_project_the_checks_refuse_is_not_cleared_for_its_images(tmp_path):
    runtime, _ = compose_project(tmp_path, project_config(privileged=True), FakeImages(users={"x:1": "app"}))
    loaded = projectscreening.load_project([], runtime)

    found = projectscreening.check(loaded, Screener(runtime))

    assert isinstance(found, Report) and not found.has_passed


def test_host_gateway_on_an_internal_network_resolves_to_the_hosts_address_there(tmp_path):
    existing = {"Name": "proj_default", "Internal": True,
                "IPAM": {"Config": [{"Subnet": "172.31.9.0/24", "Gateway": "172.31.9.1"}]}}
    config = {**project_config(extra_hosts=["host.docker.internal=host-gateway"]),
              "networks": {"default": {"name": "proj_default"}}}
    images = FakeImages(users={"x:1": "app"}, networks={"proj_default": existing})
    runtime, _ = compose_project(tmp_path, config, images)

    loaded = projectscreening.load_project([], runtime)

    hardened = loaded.hardened_project.definition
    assert hardened["services"]["web"]["extra_hosts"] == ["host.docker.internal=172.31.9.1"]
    assert hardened["networks"]["default"]["ipam"] == {
        "config": [{"subnet": "172.31.9.0/24", "gateway": "172.31.9.1"}]}
    assert "network default: kept the subnet docker gave it, 172.31.9.0/24" in \
        "\n".join(str(n) for n in loaded.hardening.notices())


def test_the_daemons_networks_are_not_asked_for_without_host_gateway(tmp_path):
    images = FakeImages(users={"x:1": "app"})
    runtime, _ = compose_project(tmp_path, project_config(extra_hosts=["db=10.0.0.5"]), images)

    projectscreening.load_project([], runtime)

    assert ("network ls",) not in images.calls


# --- the egress proxy ------------------------------------------------------------------

PROXY = Config(proxy=ProxySettings("egress", "http://proxy:3128", ("intranet.example",)))


def requesting_proxy(runtime):
    """runtime, with the proxy of PROXY asked for, as --proxy asks for it."""
    return runtime.with_requested_proxy(PROXY.proxy)
INTERNAL_EGRESS = {"Name": "egress", "Internal": True}


def networked_project():
    """A project whose service web is on the project's default network, as compose config writes it."""
    return {"name": "proj", "networks": {"default": {"name": "proj_default"}},
            "services": {"web": {"image": "x:1", "user": "65534:65534", "networks": {"default": None}}}}


def test_with_proxy_services_on_a_network_made_internal_reach_outside_only_through_that_proxy(
        tmp_path, capsys):
    images = FakeImages(users={"x:1": "app"}, networks={"egress": INTERNAL_EGRESS})
    runtime, recorder = compose_project(tmp_path, networked_project(), images, settings=PROXY)

    assert up(["up"], 0, requesting_proxy(runtime)) == 0

    config = last(recorder)[1]
    web = config["services"]["web"]
    assert list(web["networks"]) == ["default", "dockscreen-proxy"]
    assert config["networks"]["dockscreen-proxy"] == {"name": "egress", "external": True}
    assert web["environment"]["HTTPS_PROXY"] == web["environment"]["http_proxy"] == "http://proxy:3128"
    assert web["environment"]["NO_PROXY"] == "localhost,127.0.0.1,host.docker.internal,web,intranet.example"
    assert ("services web reach outside the project only through the proxy at http://proxy:3128 (network "
            "egress)") in capsys.readouterr().err


@pytest.mark.parametrize("networks, reason", [
    ({}, "is not there"),
    ({"egress": {"Name": "egress", "Internal": False}}, "is not internal"),  # it would bypass the proxy
])
def test_a_proxy_that_is_missing_or_not_internal_is_a_warning_and_changes_nothing(
        tmp_path, capsys, networks, reason):
    images = FakeImages(users={"x:1": "app"}, networks=networks)
    runtime, recorder = compose_project(tmp_path, networked_project(), images, settings=PROXY)

    assert up(["up"], 0, requesting_proxy(runtime)) == 0

    assert list(last(recorder)[1]["services"]["web"]["networks"]) == ["default"]
    assert (f"proxy network 'egress' {reason}: services web reach nothing outside the project"
            in capsys.readouterr().err)


def test_no_proxy_is_looked_for_where_the_networks_stay_as_they_are(tmp_path):
    images = FakeImages(users={"x:1": "app"}, networks={"egress": INTERNAL_EGRESS})
    runtime, recorder = compose_project(tmp_path, networked_project(), images,
                                        settings=PROXY._replace(network_modes=("bridge",)))

    assert up(["up"], 0, requesting_proxy(runtime)) == 0

    assert list(last(recorder)[1]["services"]["web"]["networks"]) == ["default"]
    assert ("network inspect", "egress") not in images.calls


def test_ports_behind_the_proxy_go_through_the_forwarder_of_the_network_made_internal(tmp_path, capsys):
    project = networked_project()
    project["services"]["web"]["ports"] = [{"mode": "ingress", "target": 80, "published": "8080",
                                            "protocol": "tcp"}]
    images = FakeImages(users={"x:1": "app"}, networks={"egress": INTERNAL_EGRESS})
    runtime, recorder = compose_project(tmp_path, project, images, settings=PROXY)

    assert up(["up"], 0, requesting_proxy(runtime)) == 0

    assert "dockscreen-forwarder-default" in last(recorder)[1]["services"]
    assert "not published" not in capsys.readouterr().err


def project_on_the_proxy_network(**web):
    """A project whose service web is on its own network and on the proxy's network, as an external one."""
    return {"name": "proj", "networks": {"default": {"name": "proj_default"},
                                         "egress": {"name": "egress", "external": True}},
            "services": {"web": {"image": "x:1", "user": "65534:65534",
                                 "networks": {"default": None, "egress": None}, **web}}}


def test_a_service_that_the_project_puts_on_the_proxy_network_gets_the_proxy_variables(tmp_path):
    images = FakeImages(users={"x:1": "app"}, networks={"egress": INTERNAL_EGRESS})
    runtime, recorder = compose_project(tmp_path, project_on_the_proxy_network(), images, settings=PROXY)

    assert up(["up"], 0, runtime) == 0

    web = last(recorder)[1]["services"]["web"]
    assert list(web["networks"]) == ["default", "egress"]  # joins nothing more
    assert web["environment"]["HTTP_PROXY"] == "http://proxy:3128"


def test_the_proxy_itself_on_a_network_that_reaches_outside_gets_no_proxy_variables(tmp_path):
    images = FakeImages(users={"x:1": "app"}, networks={"egress": INTERNAL_EGRESS})
    runtime, recorder = compose_project(tmp_path, project_on_the_proxy_network(), images,
                                        settings=PROXY._replace(network_modes=("bridge",)))

    assert up(["up"], 0, runtime) == 0

    assert "environment" not in last(recorder)[1]["services"]["web"]



# --- the squids that dockscreen adds ----------------------------------------------------

def two_network_project(**networks):
    """A project with web on the networks default and back, and db on back only, as compose config writes it.
    networks adds to the declarations of the networks."""
    declared = {"default": {"name": "proj_default"}, "back": {"name": "proj_back"}}
    return {"name": "proj",
            "networks": {key: {**value, **networks.get(key, {})} for key, value in declared.items()},
            "services": {"web": {"image": "x:1", "user": "65534:65534",
                                 "networks": {"default": None, "back": None}},
                         "db": {"image": "x:1", "user": "65534:65534", "networks": {"back": None}}}}


@pytest.fixture
def usable_squid_config(monkeypatch, tmp_path):
    """The path of a squid config that passes config.squid_config_problem, which the tests' tmp_path would
    not: it lies below /tmp."""
    path = tmp_path / "squid.conf"
    path.write_text("http_port 3128\nhttp_access deny all\n")
    monkeypatch.setattr(config, "squid_config_problem", lambda path_, uid: None)
    return str(path)


def test_each_network_made_internal_gets_a_squid_of_its_own_as_the_services_way_out(
        tmp_path, capsys, usable_squid_config):
    images = FakeImages(users={"x:1": "app"})
    runtime, recorder = compose_project(tmp_path, two_network_project(), images,
                                        settings=Config(egress_filter=usable_squid_config))

    assert up(["up"], 0, runtime) == 0

    project = last(recorder)[1]
    services, networks = project["services"], project["networks"]
    squid = services["dockscreen-squid-back"]
    assert squid["networks"] == {"back": {"aliases": ["dockscreen-proxy"]}, "dockscreen-outside-back": None}
    assert squid["volumes"][0]["source"] == usable_squid_config and squid["user"] == "65534:65534"
    assert "dockscreen-squid-default" in services
    # a bridged network of its own: squids that shared one could relay between the networks
    assert networks["dockscreen-outside-back"] is None and networks["dockscreen-outside-default"] is None
    assert services["web"]["environment"]["HTTP_PROXY"] == "http://dockscreen-proxy:3128"
    assert set(services["web"]["depends_on"]) == {"dockscreen-squid-default", "dockscreen-squid-back"}
    assert services["db"]["depends_on"] == {"dockscreen-squid-back": {"condition": "service_healthy",
                                                                      "required": True}}
    assert (f"services web, db reach outside the project only through squid, with {usable_squid_config} "
            "(networks back, default)") in capsys.readouterr().err


def test_the_squids_are_not_judged_by_the_projects_policy(tmp_path, usable_squid_config):
    images = FakeImages(users={"x:1": "app"})
    # not ubuntu/squid
    settings = Config(egress_filter=usable_squid_config, image_repos=(repository_pattern("x"),))
    runtime, recorder = compose_project(tmp_path, two_network_project(), images, settings=settings)

    assert up(["up"], 0, runtime) == 0

    assert "dockscreen-squid-back" in last(recorder)[1]["services"]


def test_a_network_that_the_project_declares_internal_gets_no_squid(tmp_path, usable_squid_config):
    images = FakeImages(users={"x:1": "app"})
    project = two_network_project(back={"internal": True})  # it asked for no way out
    runtime, recorder = compose_project(tmp_path, project, images,
                                        settings=Config(egress_filter=usable_squid_config))

    assert up(["up"], 0, runtime) == 0

    services = last(recorder)[1]["services"]
    assert "dockscreen-squid-back" not in services
    assert "environment" not in services["db"]  # only on back
    assert set(services["web"]["depends_on"]) == {"dockscreen-squid-default"}


def test_the_egress_filter_replaces_the_squid_config_of_the_settings(tmp_path, usable_squid_config):
    images = FakeImages(users={"x:1": "app"})
    runtime, recorder = compose_project(tmp_path, two_network_project(), images,
                                        settings=Config(egress_filter="/etc/other.conf"))

    assert up(["up"], 0, runtime.with_egress_filter(usable_squid_config)) == 0

    squid = last(recorder)[1]["services"]["dockscreen-squid-back"]
    assert squid["volumes"][0]["source"] == usable_squid_config


def test_proxy_takes_the_place_of_the_squids(tmp_path, usable_squid_config):
    images = FakeImages(users={"x:1": "app"}, networks={"egress": INTERNAL_EGRESS})
    runtime, recorder = compose_project(tmp_path, networked_project(), images,
                                        settings=PROXY._replace(egress_filter=usable_squid_config))

    assert up(["up"], 0, requesting_proxy(runtime)) == 0

    services = last(recorder)[1]["services"]
    assert "dockscreen-squid-default" not in services
    assert services["web"]["environment"]["HTTP_PROXY"] == "http://proxy:3128"


def test_without_a_squid_config_the_networks_made_internal_are_said_to_have_no_proxy(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, networked_project(), FakeImages(users={"x:1": "app"}))

    assert up(["up"], 0, runtime) == 0

    assert "dockscreen-squid-default" not in last(recorder)[1]["services"]
    assert "networks default have no proxy: their services reach nothing outside the project" in \
        capsys.readouterr().err


def test_an_egress_filter_setting_that_cannot_be_used_is_refused(tmp_path, capsys):
    settings = Config(egress_filter=str(tmp_path / "missing.conf"))
    runtime, recorder = compose_project(tmp_path, networked_project(), FakeImages(users={"x:1": "app"}),
                                        settings=settings)

    assert up(["up"], 0, runtime) == 1

    assert "egress filter: squid config" in capsys.readouterr().err
    assert not recorder.children


@pytest.mark.parametrize("section, name", [("services", "dockscreen-squid-default"),
                                           ("networks", "dockscreen-outside-default")])
def test_a_project_may_not_use_the_names_of_the_squids(tmp_path, capsys, section, name):
    project = networked_project()
    project[section][name] = {"image": "x:1"} if section == "services" else None
    runtime, _ = compose_project(tmp_path, project, FakeImages(users={"x:1": "app"}))

    assert up(["up"], 0, runtime) == 1

    assert f"name {name!r} starts with" in capsys.readouterr().err


def test_the_services_reach_squid_on_the_port_of_the_squid_config(tmp_path, capsys, usable_squid_config):
    text = "# a comment\nhttp_port 0.0.0.0:3129 name=main\nhttp_port 3130\n"
    pathlib.Path(usable_squid_config).write_text(text)
    runtime, recorder = compose_project(tmp_path, networked_project(), FakeImages(users={"x:1": "app"}),
                                        settings=Config(egress_filter=usable_squid_config))

    assert up(["up"], 0, runtime) == 0

    assert last(recorder)[1]["services"]["web"]["environment"]["HTTP_PROXY"] == "http://dockscreen-proxy:3129"
    assert "http_port" not in capsys.readouterr().err


def test_a_squid_config_without_a_port_is_a_warning_and_the_services_use_3128(tmp_path, capsys,
                                                                              usable_squid_config):
    pathlib.Path(usable_squid_config).write_text("include /etc/squid/ports.conf\n")
    runtime, recorder = compose_project(tmp_path, networked_project(), FakeImages(users={"x:1": "app"}),
                                        settings=Config(egress_filter=usable_squid_config))

    assert up(["up"], 0, runtime) == 0

    assert last(recorder)[1]["services"]["web"]["environment"]["HTTP_PROXY"] == "http://dockscreen-proxy:3128"
    warning = f"squid config {usable_squid_config}: found no http_port line with a port"
    assert warning in capsys.readouterr().err


# --- the port forwarders that dockscreen adds -----------------------------------------------

def publishing_project(**networks):
    """two_network_project with web publishing 8080:80 and 53/udp, and db publishing 5432 with no host port.
    networks adds to the declarations of the networks."""
    project = two_network_project(**networks)
    project["services"]["web"]["ports"] = [
        {"mode": "ingress", "target": 80, "published": "8080", "protocol": "tcp"},
        {"mode": "ingress", "target": 53, "published": "5353", "protocol": "udp"}]
    project["services"]["db"]["ports"] = [{"mode": "ingress", "target": 5432, "protocol": "tcp"}]
    return project


def test_a_network_made_internal_gets_a_forwarder_that_publishes_its_tcp_ports_on_loopback(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, publishing_project(), FakeImages(users={"x:1": "app"}))

    assert up(["up"], 0, runtime) == 0

    project = last(recorder)[1]
    services = project["services"]
    forwarder = services["dockscreen-forwarder-default"]  # web's first network
    assert forwarder["ports"] == [{"target": 8080, "published": "8080", "host_ip": "127.0.0.1",
                                   "protocol": "tcp"}]
    # a bridged network of its own, which docker publishes the ports through
    assert forwarder["networks"] == {"default": None, "dockscreen-inbound-default": None}
    assert project["networks"]["dockscreen-inbound-default"] is None
    assert forwarder["configs"][0]["source"] == "dockscreen-forwarder-default"
    assert "server web web:80" in project["configs"]["dockscreen-forwarder-default"]["content"]
    assert "dockscreen-forwarder-back" not in services
    # docker would not publish them anyway; the UDP port and the one without a host port stay, unpublished
    assert [p["target"] for p in services["web"]["ports"]] == [53]
    assert len(services["db"]["ports"]) == 1
    err = capsys.readouterr().err
    assert "ports web 8080:80 are published through a forwarder (networks default)" in err
    assert "services web, db publish their ports on 127.0.0.1 only, where they name no address" in err
    assert "ports 5353:53/udp not published" in err


def test_the_forwarders_are_not_judged_by_the_projects_policy(tmp_path):
    settings = Config(image_repos=(repository_pattern("x"),))  # not haproxy
    runtime, recorder = compose_project(tmp_path, publishing_project(), FakeImages(users={"x:1": "app"}),
                                        settings=settings)

    assert up(["up"], 0, runtime) == 0

    assert "dockscreen-forwarder-default" in last(recorder)[1]["services"]


def test_a_network_that_the_project_declares_internal_gets_no_forwarder(tmp_path):
    project = publishing_project(default={"internal": True}, back={"internal": True})
    runtime, recorder = compose_project(tmp_path, project, FakeImages(users={"x:1": "app"}))

    assert up(["up"], 0, runtime) == 0

    services = last(recorder)[1]["services"]
    assert not any(name.startswith("dockscreen-forwarder-") for name in services)
    assert len(services["web"]["ports"]) == 2


@pytest.mark.parametrize("settings", [
    Config(forward_ports=False),
    Config(projects={"/": ConfigSection(forward_ports=False)}),
])
def test_the_config_can_turn_the_forwarders_off(tmp_path, capsys, settings):
    runtime, recorder = compose_project(tmp_path, publishing_project(), FakeImages(users={"x:1": "app"}),
                                        settings=settings)

    assert up(["up"], 0, runtime) == 0

    services = last(recorder)[1]["services"]
    assert "dockscreen-forwarder-default" not in services
    assert len(services["web"]["ports"]) == 2
    assert "ports 8080:80, 5353:53/udp not published" in capsys.readouterr().err


def test_with_bridge_allowed_docker_publishes_the_ports_itself(tmp_path):
    runtime, recorder = compose_project(tmp_path, publishing_project(), FakeImages(users={"x:1": "app"}),
                                        settings=Config(network_modes=("bridge",)))

    assert up(["up"], 0, runtime) == 0

    assert "dockscreen-forwarder-default" not in last(recorder)[1]["services"]


# --- --egress-filter -----------------------------------------------------------------------

def test_the_egress_filter_allows_no_bridge_whatever_the_config_allows(tmp_path, usable_squid_config):
    runtime, recorder = compose_project(tmp_path, two_network_project(), FakeImages(users={"x:1": "app"}),
                                        settings=Config(network_modes=("bridge", "host")))

    assert up(["up"], 0, runtime.with_egress_filter(usable_squid_config)) == 0

    project = last(recorder)[1]
    assert project["networks"]["default"]["internal"] is True  # made internal, as without bridge
    assert "dockscreen-squid-default" in project["services"]


def test_the_egress_filter_refuses_network_mode_host_that_the_config_allows(tmp_path, capsys,
                                                                           usable_squid_config):
    project = {"name": "proj", "services": {"web": {"image": "x:1", "user": "65534:65534",
                                                    "network_mode": "host"}}}
    runtime, recorder = compose_project(tmp_path, project, FakeImages(users={"x:1": "app"}),
                                        settings=Config(network_modes=("host",)))

    assert up(["up"], 0, runtime.with_egress_filter(usable_squid_config)) == 1

    assert "network_mode: host shares a namespace outside the project" in capsys.readouterr().err
    assert not recorder.children


@pytest.mark.parametrize("is_internal, status", [(False, 1), (True, 0)])
def test_the_egress_filter_refuses_an_external_network_that_is_not_internal(tmp_path, capsys,
                                                                            usable_squid_config,
                                                                            is_internal, status):
    project = {"name": "proj", "networks": {"shared": {"name": "shared", "external": True}},
               "services": {"web": {"image": "x:1", "user": "65534:65534", "networks": {"shared": None}}}}
    shared = {"Name": "shared", "Internal": is_internal}
    images = FakeImages(users={"x:1": "app"}, networks={"shared": shared})
    runtime, _ = compose_project(tmp_path, project, images, settings=Config(allowed_networks=("shared",)))

    assert up(["up"], 0, runtime.with_egress_filter(usable_squid_config)) == status

    refused = ("network 'shared' is external and not internal, so it could reach outside past the egress "
               "filter")
    assert (refused in capsys.readouterr().err) == (not is_internal)


@pytest.mark.parametrize("argv", [
    ["--egress-filter", "{path}", "--allow-bridge", "up"],
    ["--proxy", "egress", "--egress-filter", "{path}", "up"],
])
def test_the_egress_filter_is_refused_with_another_way_out(tmp_path, capsys, usable_squid_config, argv):
    runtime, recorder = compose_project(tmp_path, networked_project(), FakeImages(users={"x:1": "app"}))

    code = docker_dispatch(["compose", *(arg.format(path=usable_squid_config) for arg in argv)], runtime)

    assert code == 1 and "leave out --allow-bridge and --proxy" in capsys.readouterr().err
    assert not recorder.children


# --- egress_filter in the config file ---------------------------------------------------------

def test_the_egress_filter_setting_allows_no_bridge_whatever_else_the_config_allows(tmp_path,
                                                                                   usable_squid_config):
    settings = Config(egress_filter=usable_squid_config, network_modes=("bridge",))
    runtime, recorder = compose_project(tmp_path, two_network_project(), FakeImages(users={"x:1": "app"}),
                                        settings=settings)

    assert up(["up"], 0, runtime) == 0

    project = last(recorder)[1]
    assert project["networks"]["default"]["internal"] is True
    assert "dockscreen-squid-default" in project["services"]


def test_the_egress_filter_setting_refuses_an_external_network_that_is_not_internal(tmp_path, capsys,
                                                                                    usable_squid_config):
    project = {"name": "proj", "networks": {"shared": {"name": "shared", "external": True}},
               "services": {"web": {"image": "x:1", "user": "65534:65534", "networks": {"shared": None}}}}
    images = FakeImages(users={"x:1": "app"}, networks={"shared": {"Name": "shared", "Internal": False}})
    settings = Config(egress_filter=usable_squid_config, allowed_networks=("shared",))
    runtime, _ = compose_project(tmp_path, project, images, settings=settings)

    assert up(["up"], 0, runtime) == 1

    assert "network 'shared' is external and not internal" in capsys.readouterr().err


def test_allow_bridge_on_the_command_line_sets_the_egress_filter_setting_aside(tmp_path, usable_squid_config):
    runtime, recorder = compose_project(tmp_path, two_network_project(), FakeImages(users={"x:1": "app"}),
                                        settings=Config(egress_filter=usable_squid_config))

    assert docker_dispatch(["compose", "--allow-bridge", "up"], runtime) == 0

    project = last(recorder)[1]
    assert "internal" not in project["networks"]["default"]
    assert "dockscreen-squid-default" not in project["services"]


def test_allow_bridge_sets_aside_an_egress_filter_setting_that_cannot_be_used(tmp_path):
    runtime, _ = compose_project(tmp_path, networked_project(), FakeImages(users={"x:1": "app"}),
                                 settings=Config(egress_filter=str(tmp_path / "missing.conf")))

    assert docker_dispatch(["compose", "--allow-bridge", "up"], runtime) == 0


def test_the_egress_filter_is_refused_with_a_squid_config_that_cannot_be_used(tmp_path, capsys):
    runtime, recorder = compose_project(tmp_path, networked_project(), FakeImages(users={"x:1": "app"}))

    # below /tmp, which others can write to: whoever can change it would choose what passes
    code = docker_dispatch(["compose", "--egress-filter", str(tmp_path / "squid.conf"), "up"], runtime)

    assert code == 1 and "--egress-filter takes the path of a squid config" in capsys.readouterr().err
    assert not recorder.children


# --- --allowed-networks -----------------------------------------------------------------------

def two_external_network_project():
    """A project whose service web joins the external networks shared and other."""
    return {"name": "proj",
            "networks": {"shared": {"name": "shared", "external": True},
                         "other": {"name": "other", "external": True}},
            "services": {"web": {"image": "x:1", "user": "65534:65534",
                                 "networks": {"shared": None, "other": None}}}}


@pytest.mark.parametrize("argv, status", [
    (["up"], 1),
    (["--allowed-networks", "other", "up"], 0),
    (["--allowed-networks", "shared,other", "up"], 0),
    (["--allowed-networks", "oth*", "up"], 0),
    (["--allowed-networks", "*", "up"], 0),
    (["--allowed-networks", "othe", "up"], 1),
])
def test_allowed_networks_option_adds_to_the_allowed_networks_of_the_config(tmp_path, capsys, argv, status):
    runtime, _ = compose_project(tmp_path, two_external_network_project(), FakeImages(users={"x:1": "app"}),
                                 settings=Config(allowed_networks=("shared",)))

    assert docker_dispatch(["compose", *argv], runtime) == status

    refused = ("external network 'other' may belong to another project; to allow it, pass "
               "--allowed-networks other")
    assert (refused in capsys.readouterr().err) == (status == 1)


@pytest.mark.parametrize("argv", [
    ["--allowed-networks", "shared,,other", "up"],
    ["--allowed-networks", "", "up"],
    ["--allowed-networks", "o*r", "up"],
    ["--allowed-networks", "other", "down"],
    ["--allowed-networks", "other", "harden"],
])
def test_allowed_networks_option_is_refused_without_names_or_where_nothing_runs(tmp_path, capsys, argv):
    runtime, recorder = compose_project(tmp_path, two_external_network_project(),
                                        FakeImages(users={"x:1": "app"}))

    assert docker_dispatch(["compose", *argv], runtime) == 1

    assert '--allowed-networks takes network names, or prefixes that end in "*"' in capsys.readouterr().err
    assert not recorder.children


# --- an external network that the project in the same directory made ---------------------------------

def sidecar_project():
    """A second project, sidecar, whose service joins the app project's network as an external network."""
    return {"name": "sidecar", "networks": {"app": {"name": "app_default", "external": True}},
            "services": {"web": {"image": "x:1", "user": "65534:65534", "networks": {"app": None}}}}


def app_network(internal=True):
    """The network app_default as docker shows it, made by the compose project app."""
    labels = {"com.docker.compose.project": "app", "com.docker.compose.network": "default"}
    return {"Name": "app_default", "Internal": internal, "Labels": labels}


@pytest.mark.parametrize("internal, made_here, status, said", [
    (True, True, 0, None),
    (True, False, 1, "external network 'app_default' may belong to another project"),
    (False, True, 1, "network 'app_default' of this directory's project is not internal"),
])
def test_a_project_may_join_an_internal_network_of_the_project_in_its_directory(tmp_path, capsys, internal,
                                                                                made_here, status, said):
    images = FakeImages(users={"x:1": "app"}, networks={"app_default": app_network(internal)})
    images.project_dirs = [str(tmp_path) if made_here else "/elsewhere"]
    runtime, recorder = compose_project(tmp_path, sidecar_project(), images)

    assert up(["up"], 0, runtime) == status

    assert said is None or said in capsys.readouterr().err
    assert bool(recorder.children) == (status == 0)


def test_the_network_of_a_project_without_containers_is_judged_as_made_outside(tmp_path, capsys):
    images = FakeImages(users={"x:1": "app"}, networks={"app_default": app_network()})
    runtime, _ = compose_project(tmp_path, sidecar_project(), images)

    assert up(["up"], 0, runtime) == 1

    assert "external network 'app_default' may belong to another project" in capsys.readouterr().err


def test_a_network_of_another_project_in_the_directory_may_reach_outside_where_bridge_is_allowed(tmp_path):
    images = FakeImages(users={"x:1": "app"}, networks={"app_default": app_network(internal=False)})
    images.project_dirs = [str(tmp_path)]
    runtime, _ = compose_project(tmp_path, sidecar_project(), images,
                                 settings=Config(network_modes=("bridge",)))

    assert up(["up"], 0, runtime) == 0
