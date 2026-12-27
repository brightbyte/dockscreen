import pytest
from fakes import FakeImages, compose_line, compose_project, docker_dispatch, id_facts

from dockscreen.commands import compose_up
from dockscreen.host import config
from dockscreen.host.docker import DockerError
from dockscreen.model.settings import Config
from dockscreen.policy import policy
from dockscreen.policy.finding import Verdict
from dockscreen.screen import inspect


def test_the_containers_of_a_project_are_found_by_its_label_and_say_where_they_were_made():
    asked = []

    class Labels:
        def label_values(self, label, value, wanted):
            asked.append((label, value, wanted))
            return []

    inspect.name_conflicts(policy.Policy(id_facts()), "proj", "/p", Labels())
    assert asked == [("com.docker.compose.project", "proj", "com.docker.compose.project.working_dir")]


def conflicts(found, directory="/p"):
    docker = FakeImages()
    docker.project_dirs = found
    return inspect.name_conflicts(policy.Policy(id_facts()), "proj", directory, docker)


def test_a_name_is_free_when_no_container_or_only_ones_of_this_directory_have_it(tmp_path):
    assert conflicts([]) == []
    assert conflicts([str(tmp_path), str(tmp_path / ".")], str(tmp_path)) == []


def test_a_name_used_from_another_directory_is_refused_with_the_way_out(tmp_path):
    problems = conflicts([str(tmp_path / "victim"), str(tmp_path)], str(tmp_path))

    assert len(problems) == 1
    assert f"project name 'proj' is used by containers made from '{tmp_path / 'victim'}'" in str(problems[0])
    assert "-p NAME" in problems[0].help


def test_containers_without_a_directory_label_count_as_another_project():
    assert "an unknown directory" in str(conflicts([""])[0])


def test_not_being_able_to_ask_is_a_failure_to_look():
    class Broken:
        def label_values(self, label, value, wanted):
            raise DockerError("daemon down")

    [failure] = inspect.name_conflicts(policy.Policy(id_facts()), "proj", "/p", Broken())
    assert str(failure) == "cannot tell whether another project is called 'proj': daemon down"
    assert failure.verdict is Verdict.FAILED


@pytest.mark.parametrize("args, env, chosen", [
    ([], {}, False),
    (["-p", "x"], {}, True),
    (["--project-name=x"], {}, True),
    ([], {"COMPOSE_PROJECT_NAME": "x"}, True),
    ([], {"COMPOSE_PROJECT_NAME": ""}, False),
    (["-f", "-p"], {}, False),
])
def test_the_person_chooses_the_name_with_p_or_the_environment(args, env, chosen):
    assert inspect.names_project(args, env) is chosen


PROJECT = {"name": "proj", "services": {"web": {"image": "x:1", "user": "65534:65534"}}}


def test_up_refuses_a_name_that_other_containers_have_and_runs_nothing(tmp_path, capsys):
    images = FakeImages(users={"x:1": "app"})
    images.project_dirs = ["/victim"]
    runtime, recorder = compose_project(tmp_path, PROJECT, images)

    assert compose_up.gate(compose_line("up"), runtime) == 1

    assert "project name 'proj' is used by containers made from '/victim'" in capsys.readouterr().err
    assert recorder.children == []


@pytest.mark.parametrize("argv, idx", [(["up"], 0), (["-p", "proj", "up"], 2)])
def test_up_runs_in_the_directory_that_made_the_containers_or_when_p_names_the_project(tmp_path, argv, idx):
    images = FakeImages(users={"x:1": "app"})
    images.project_dirs = [str(tmp_path)] if argv == ["up"] else ["/victim"]
    runtime, recorder = compose_project(tmp_path, PROJECT, images)

    compose_up.gate(compose_line(*argv[:idx], argv[idx], *argv[idx + 1:]), runtime)

    assert recorder.children  # compose ran


@pytest.mark.parametrize("sub", ["down", "rm", "stop", "kill", "restart", "start", "pause", "unpause"])
def test_commands_that_remove_or_stop_are_refused_for_a_name_that_is_not_the_projects(tmp_path, capsys, sub):
    images = FakeImages()
    images.project_dirs = ["/victim"]
    runtime, _ = compose_project(tmp_path, PROJECT, images)

    code = docker_dispatch(["compose", sub, "-v"] if sub == "down" else ["compose", sub], runtime)

    assert code == 1 and images.forwarded == []
    assert "project name 'proj' is used by containers made from '/victim'" in capsys.readouterr().err


def test_down_goes_on_for_the_projects_own_name_with_p_and_for_a_project_that_cannot_be_read(tmp_path,
                                                                                             capsys):
    images = FakeImages()
    images.project_dirs = ["/victim"]
    runtime, recorder = compose_project(tmp_path, PROJECT, images)

    docker_dispatch(["compose", "-p", "mine", "down"], runtime)
    images.project_dirs = [str(tmp_path)]
    docker_dispatch(["compose", "down", "-v"], runtime)

    (tmp_path / "compose.yaml").write_text("services: [")  # compose cannot read it
    images.project_dirs = ["/victim"]
    docker_dispatch(["compose", "down"], runtime)

    # from the generated file, which has the services that dockscreen adds; compose itself says what is wrong
    # with a project that cannot be read, after a warning that those services are left alone
    assert [child[child.index("down"):] for child in recorder.children] == [["down"], ["down", "-v"]]
    assert all("-f" in child for child in recorder.children)
    assert images.forwarded == [["down"]]
    assert "the project does not load: compose runs with its own files" in capsys.readouterr().err


def test_down_goes_with_the_squids_that_dockscreen_added(tmp_path, monkeypatch):
    squid_config = tmp_path / "squid.conf"
    squid_config.write_text("http_port 3128\n")
    monkeypatch.setattr(config, "squid_config_problem", lambda path, uid: None)
    project = {"name": "proj", "networks": {"default": {"name": "proj_default"}},
               "services": {"web": {"image": "x:1", "user": "65534:65534", "networks": {"default": None}}}}
    images = FakeImages()
    images.project_dirs = [str(tmp_path)]
    runtime, recorder = compose_project(tmp_path, project, images,
                                        settings=Config(egress_filter=str(squid_config)))

    docker_dispatch(["compose", "down"], runtime)

    down_project = recorder.configs[-1]
    assert "dockscreen-squid-default" in down_project["services"]
    assert "dockscreen-outside-default" in down_project["networks"]


def test_down_goes_with_the_forwarders_that_dockscreen_added(tmp_path):
    project = {"name": "proj", "networks": {"default": {"name": "proj_default"}},
               "services": {"web": {"image": "x:1", "user": "65534:65534", "networks": {"default": None},
                                    "ports": [{"target": 80, "published": "8080", "protocol": "tcp"}]}}}
    images = FakeImages()
    images.project_dirs = [str(tmp_path)]
    runtime, recorder = compose_project(tmp_path, project, images)

    docker_dispatch(["compose", "down"], runtime)

    down_project = recorder.configs[-1]
    assert "dockscreen-forwarder-default" in down_project["services"]
    assert "dockscreen-inbound-default" in down_project["networks"]
