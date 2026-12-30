"""`audit` pulls as `up` would, builds nothing, then says what happens to services without a user."""

import json

from fakes import ME, FakeImages, compose_line, compose_project, make_runtime

from dockscreen.commands import compose_audit, compose_harden
from dockscreen.util import messages
from dockscreen.util.messages import BAD, GOOD

UID, GID = ME

ROOT_FALLBACK = "running as 65534:65534 instead of root"
PIN = "user, image id and pull_policy: never fixed to what was checked, in the generated file only"


def project(**services):
    """Services set up to pass everything except what the test is about; none sets a user by default."""
    hardened = {"cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"]}
    return {"name": "proj", "services": {
        name: {"image": f"{name}:1", **hardened, **fields} for name, fields in services.items()}}


def setup(tmp_path, config, images, **kwargs):
    """(runtime, recorder) for the project config in tmp_path (compose_project takes kwargs)."""
    return compose_project(tmp_path, config, images, **kwargs)


def report(out):
    """The report lines, each of which comes after a tab."""
    lines = out.splitlines()
    assert all(line.startswith("\t") for line in lines)
    return [line[1:] for line in lines]


def pulls(recorder):
    return [cmd[-3:] for cmd in recorder.children if "pull" in cmd]


# --- audit ----------------------------------------------------------------------

def test_audit_pulls_and_says_what_happens_to_each_service_without_a_user(capsys, tmp_path):
    config = project(web={}, db={}, cache={"user": "65534:65534"})
    images = FakeImages(users={"web:1": "", "db:1": "app", "cache:1": ""}, local={"db:1"})
    runtime, recorder = setup(tmp_path, config, images, active=("web", "db", "cache"))

    assert compose_audit.audit(compose_line("audit"), runtime) == 0

    captured = capsys.readouterr()
    assert "audit passed" in captured.err
    # said before the pulling starts, on stderr so that the report on stdout stays clean
    assert captured.err.index("pulling or building the images") < captured.err.index("audit passed")
    assert "pulling or building" not in captured.out
    assert report(captured.out) == [
        (f"{GOOD} service db: no user set; image db:1 runs as uid 100000 (no local user), "
         "gid 100001 (no local group); accepted"),
        (f"{messages.WARN} service web: no user set; image web:1 would run as uid 0 (local user root), "
         f"gid 0 (local group root); {ROOT_FALLBACK}"),
        f"{messages.ROUTINE} services db, web: {PIN}",
    ]
    assert [cmd[-4:] for cmd in recorder.children] == [["pull", "--", "cache", "web"]]  # db is already local


def test_audit_refuses_an_image_that_chose_a_low_user(capsys, tmp_path):
    config = project(web={})
    runtime, _ = setup(tmp_path, config, FakeImages(users={"web:1": "web"}))

    assert compose_audit.audit(compose_line("audit"), runtime) == 1

    assert "service web: image web:1: the image's uid 1000 exists on this host" in capsys.readouterr().err


def test_audit_does_not_pull_or_build_a_project_that_fails_the_static_checks(capsys, tmp_path):
    config = project(web={"privileged": True})
    runtime, recorder = setup(tmp_path, config, FakeImages(users={"web:1": ""}))

    assert compose_audit.audit(compose_line("audit"), runtime) == 1

    captured = capsys.readouterr()
    assert "privileged is not allowed" in captured.err
    assert "nothing was pulled or built" in captured.out
    assert recorder.children == [] and not any("--services" in cmd for cmd in recorder.captured)


def test_a_failed_pull_fails_the_audit_rather_than_refusing(capsys, tmp_path):
    config = project(web={})
    runtime, _ = setup(tmp_path, config, FakeImages(users={}, local=set()), codes={"pull": 1})
    assert compose_audit.audit(compose_line("audit"), runtime) == 3
    assert capsys.readouterr().err.splitlines()[-2:] == [
        f"[dockscreen] {BAD} docker compose pull web failed", "[dockscreen] \u2718 audit failed"]


def test_a_config_compose_cannot_read_fails_the_audit(capsys, tmp_path):
    runtime, _ = setup(tmp_path, project(web={}), FakeImages())
    (tmp_path / "compose.yaml").write_text("services: [")
    assert compose_audit.audit(compose_line("audit", "--brief"), runtime) == 3
    assert capsys.readouterr().out == "\u2718 audit failed: docker compose config failed: bad yaml\n"


def test_a_config_compose_reads_back_differently_fails_the_audit_before_anything_is_pulled(capsys, tmp_path):
    runtime, recorder = setup(tmp_path, project(web={}), FakeImages(users={"web:1": "app"}),
                              reads=lambda c: {**c, "name": "other"})
    assert compose_audit.audit(compose_line("audit", "--brief"), runtime) == 3
    assert "reads the checked config differently at config.name" in capsys.readouterr().out
    assert recorder.children == []


def test_what_compose_says_about_a_config_it_cannot_read_follows_the_reason(capsys, tmp_path):
    runtime, _ = setup(tmp_path, project(web={}), FakeImages())
    (tmp_path / "compose.yaml").write_text("services: [")
    assert compose_audit.audit(compose_line("audit"), runtime) == 3
    assert capsys.readouterr().err.splitlines()[:2] == [
        f"[dockscreen] {messages.BAD} docker compose config failed", f"{messages.OUTPUT_INDENT}bad yaml"]


def test_a_project_refused_before_inspection_is_refused_not_failed(capsys, tmp_path):
    runtime, _ = setup(tmp_path, project(web={}), FakeImages())
    # the project directory holds the home directory
    runtime = make_runtime(docker=runtime.docker, cwd=runtime.cwd, home=str(tmp_path / "home"))
    assert compose_audit.audit(compose_line("audit"), runtime) == 1
    err = capsys.readouterr().err
    assert f"[dockscreen] {BAD} refusing: the project directory {tmp_path} contains" in err


def test_brief_prints_only_the_verdict(capsys, tmp_path):
    config = project(web={}, db={})
    runtime, _ = setup(tmp_path, config, FakeImages(users={"web:1": "app", "db:1": "web"}),
          active=("web", "db"))
    assert compose_audit.audit(compose_line("audit", "--brief"), runtime) == 1
    captured = capsys.readouterr()
    assert captured.out == ("\u2296 denied by audit: service db: image db:1: the image's uid 1000 exists "
                            "on this host (local user daniel); the image's gid 1000 exists on this host "
                            "(local group daniel)\n")
    assert captured.err == ""


def test_brief_says_passed(capsys, tmp_path):
    runtime, _ = setup(tmp_path, project(web={}), FakeImages(users={"web:1": "app"}))
    assert compose_audit.audit(compose_line("audit", "--brief"), runtime) == 0
    assert capsys.readouterr().out == "\u2714 audit passed\n"


def test_audit_takes_only_brief_or_json(capsys):
    assert compose_audit.audit(compose_line("audit", "--remote"), make_runtime()) == 2
    usage = "usage: dockscreen compose [compose options] audit [--brief | --format json]"
    assert usage in capsys.readouterr().err


def test_audit_does_not_announce_pulling_when_the_static_checks_fail(capsys, tmp_path):
    runtime, _ = setup(tmp_path, project(web={"privileged": True}), FakeImages())
    compose_audit.audit(compose_line("audit"), runtime)
    assert "pulling or building" not in capsys.readouterr().err


def test_audit_lists_the_variables_taken_from_the_shell(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("FROMSHELL", "secret")
    config = project(web={"user": f"{UID}:{GID}", "environment": {"FROMSHELL": "secret"}})
    runtime, _ = setup(tmp_path, config, FakeImages(users={"web:1": ""}))

    compose_audit.audit(compose_line("audit"), runtime)

    out = capsys.readouterr().out
    assert "service web: environment variables taken from your shell: FROMSHELL" in out
    assert "secret" not in out


def test_a_remote_daemon_is_refused_before_anything_is_pulled(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("DOCKER_HOST", "tcp://build-box:2375")
    runtime, recorder = setup(tmp_path, project(web={}), FakeImages(users={"web:1": ""}))

    assert compose_audit.audit(compose_line("audit"), runtime) == 1
    assert compose_harden.harden(compose_line("harden"), runtime) == 1

    assert "the daemon is not the default local one" in capsys.readouterr().err
    assert recorder.children == []


# --- --format json ------------------------------------------------------------------

def json_audit(capsys, runtime, option=("--format", "json")):
    """(exit status, the JSON that audit printed on stdout)."""
    status = compose_audit.audit(compose_line("audit", *option), runtime)
    return status, json.loads(capsys.readouterr().out)


def test_json_lists_each_check_with_its_code_level_and_alerts(capsys, tmp_path):
    config = project(web={"privileged": True})
    runtime, recorder = setup(tmp_path, config, FakeImages(users={"web:1": ""}))

    status, output = json_audit(capsys, runtime)

    assert status == 1 and recorder.children == []
    assert (output["project"], output["verdict"]) == ("proj", "refused")
    assert {"code": "DKS-SVC-PRIVILEGED", "title": "Do not use privileged", "level": "FATAL",
            "alerts": ["service web: privileged is not allowed"]} in output["details"]
    assert output["summary"]["fatal"] == 1 and output["summary"]["pass"] > 0


def test_json_reports_the_changes_as_notices_when_the_audit_passes(capsys, tmp_path):
    runtime, _ = setup(tmp_path, project(web={}), FakeImages(users={"web:1": ""}), active=("web",))

    status, output = json_audit(capsys, runtime, ("--format=json",))

    assert (status, output["verdict"]) == (0, "passed")
    reported = {(detail["code"], detail["level"]) for detail in output["details"]}
    # the default user in place of the image's root, and pinning the user that was checked
    assert {("DKS-HRD-USER", "WARN"), ("DKS-HRD-USER", "INFO")} <= reported
    assert output["summary"]["fatal"] == 0


def test_json_reports_a_failure_to_look(capsys, tmp_path):
    runtime, _ = setup(tmp_path, project(web={}), FakeImages())
    (tmp_path / "compose.yaml").write_text("services: [")

    status, output = json_audit(capsys, runtime)

    assert (status, output["verdict"]) == (3, "failed")
    assert output["details"][0]["code"] == "DKS-FAIL-DOCKER"
