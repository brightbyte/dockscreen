import json

import pytest
from fakes import FakeDocker, make_runtime

from dockscreen import docker_cli
from dockscreen.policy import reportfile


@pytest.fixture
def report(tmp_path, monkeypatch):
    """The path of the report file, with dockscreen run in a runtime whose image runs as uid 100000."""
    docker = FakeDocker(image_user="app")
    monkeypatch.setattr(docker_cli, "load_runtime", lambda: make_runtime(docker=docker))
    monkeypatch.delenv(reportfile.ENV_VARIABLE, raising=False)
    return tmp_path / "report.json"


def read(path):
    return json.loads(path.read_text())


def test_a_command_that_dockscreen_does_not_screen_leaves_the_stub(report):
    docker_cli.main(["--report-file", str(report), "ps"])

    assert read(report) == {"verdict": "unscreened"}


def test_a_refusal_is_in_the_file_with_its_code(report, monkeypatch):
    refusing = FakeDocker(image_user="web")
    monkeypatch.setattr(docker_cli, "load_runtime", lambda: make_runtime(docker=refusing))

    assert docker_cli.main([f"--report-file={report}", "run", "img"]) == 1

    output = read(report)
    assert output["verdict"] == "refused"
    # the refusal, and the defaults that dockscreen added before it judged the container
    assert [detail["code"] for detail in output["details"]] == ["DKS-IMG-USER", "DKS-HRD-DEFAULTS"]


def test_a_command_that_passes_is_in_the_file_with_what_dockscreen_changed(report):
    docker_cli.main(["--report-file", str(report), "run", "img"])

    output = read(report)
    assert output["verdict"] == "passed" and output["summary"]["fatal"] == 0


def test_the_environment_names_the_file_too(report, monkeypatch):
    monkeypatch.setenv(reportfile.ENV_VARIABLE, str(report))

    docker_cli.main(["ps"])

    assert read(report) == {"verdict": "unscreened"}


def test_the_option_goes_with_every_command_also_under_strict_screen(report, capsys):
    docker_cli.main(["--report-file", str(report), "--strict-screen", "run", "img"])

    assert "--report-file" not in capsys.readouterr().err


def test_a_file_that_cannot_be_written_stops_the_command_before_anything_runs(report, tmp_path, capsys):
    status = docker_cli.main(["--report-file", str(tmp_path / "missing" / "report.json"), "ps"])

    assert status == 2
    assert "cannot write the report file" in capsys.readouterr().err
