import pytest
from fakes import Accounts

from dockscreen.host import hostusers
from dockscreen.host.docker import Docker
from dockscreen.host.idmapping import IdMapping

ME = (4242, 4343)


def test_rootful_docker_maps_every_id_to_itself():
    mapping = IdMapping.new_for_testing(ME)

    assert not mapping.is_rootless
    assert mapping.to_host("uid", 0) == 0 and mapping.to_host("gid", 1234) == 1234
    assert mapping.to_host_user((1000, 1001)) == (1000, 1001)
    assert mapping.me_in_container() == ME


def test_rootless_docker_maps_root_to_me_and_the_rest_to_the_subordinate_ranges():
    mapping = IdMapping.new_for_testing(ME, is_rootless=True, uid_ranges=[(100000, 3), (300000, 2)],
                                        gid_ranges=[(200000, 65536)])

    assert mapping.to_host("uid", 0) == 4242 and mapping.to_host("gid", 0) == 4343
    assert [mapping.to_host("uid", i) for i in range(1, 7)] == [100000, 100001, 100002, 300000, 300001, None]
    assert mapping.to_host("gid", 65534) == 200000 + 65533
    assert mapping.to_host_user((1, 0)) == (100000, 4343)
    assert mapping.to_host_user((1, 70000)) is None
    assert mapping.me_in_container() == (0, 0)


def test_the_ranges_are_those_of_the_invoking_user_by_name_or_uid(tmp_path, monkeypatch):
    (tmp_path / "subuid").write_text("alice:100000:10\nbob:200000:10\n4242:300000:5\nalice:x:1\n")
    (tmp_path / "subgid").write_text("bob:200000:10\n")
    monkeypatch.setattr(hostusers, "SUBUID_FILE", str(tmp_path / "subuid"))
    monkeypatch.setattr(hostusers, "SUBGID_FILE", str(tmp_path / "subgid"))
    accounts = Accounts()
    accounts.user_name = lambda uid: "alice" if uid == 4242 else None
    mapping = IdMapping(Docker.new_for_testing(lambda *a, **k: None), ME, accounts)
    mapping._is_rootless = True

    assert mapping.to_host("uid", 1) == 100000
    assert mapping.to_host("uid", 11) == 300000
    assert mapping.to_host("uid", 16) is None
    assert mapping.to_host("gid", 1) is None


def test_rootlessness_is_asked_once_and_only_when_needed():
    asked = []

    def run(cmd, **kwargs):
        import subprocess
        asked.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, '["name=seccomp,profile=builtin","name=rootless"]', "")

    mapping = IdMapping(Docker.new_for_testing(run), ME, Accounts())
    assert asked == []

    assert mapping.is_rootless and mapping.is_rootless
    assert asked == [["docker", "info", "--format", "{{json .SecurityOptions}}"]]


@pytest.mark.parametrize("out, code, expected", [
    ('["name=seccomp,profile=builtin","name=rootless","name=cgroupns"]', 0, True),
    ('["name=seccomp,profile=builtin","name=cgroupns"]', 0, False),
    ('["name=rootlessish"]', 0, False),
    ("null", 0, False),
    ("not json", 0, False),
    ("", 1, False),
])
def test_docker_info_tells_whether_the_daemon_is_rootless(out, code, expected):
    import subprocess
    docker = Docker.new_for_testing(lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, code, out, ""))

    assert docker.is_rootless() is expected


@pytest.mark.parametrize("out, code, expected", [
    ("unix:///run/user/1000/docker.sock\n", 0, "unix:///run/user/1000/docker.sock"),
    ("\n", 0, None),
    ("", 1, None),
])
def test_a_contexts_endpoint_is_the_address_docker_gives(out, code, expected):
    import subprocess
    docker = Docker.new_for_testing(lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, code, out, ""))

    assert docker.context_endpoint("rootless") == expected
