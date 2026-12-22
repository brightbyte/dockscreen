import pytest
from fakes import id_facts

from dockscreen.host import hostusers
from dockscreen.model.settings import Config
from dockscreen.policy.policy import Policy
from dockscreen.policy.rules import idrules


def policy_with(settings=None, **facts):
    """The policy for settings, the default config if None, with the id facts of fakes.id_facts for facts."""
    return Policy.for_settings(settings or Config(), id_facts(**facts))


class Accounts:
    def __init__(self, uids=(), gids=()):
        self.uids, self.gids = dict(uids), dict(gids)

    def user_name(self, uid):
        return self.uids.get(uid)

    def group_name(self, gid):
        return self.gids.get(gid)


@pytest.mark.parametrize("uid, gid, supplementary", [
    (100000, 100001, (100002,)),
    (65532, 65532, ()),     # distroless nonroot
    (999, 998, (997,)),     # postgres, mariadb: low, but this host has no such account
    (1, 1, ()),
])
def test_ids_that_are_not_root_and_unknown_to_the_host_are_accepted_without_mounts(uid, gid, supplementary):
    assert policy_with(local=Accounts()).id_problems(uid, gid, supplementary) == []


@pytest.mark.parametrize("mounts", [False, True])
@pytest.mark.parametrize("value", [2**31, 2**32, 2**32 + 1000, 10**20])
def test_ids_above_the_largest_docker_accepts_are_refused_with_or_without_mounts(value, mounts):
    reason = f"{value} is above 2147483647, the largest id docker accepts"
    problems = policy_with(local=Accounts()).id_problems(value, 65534, (value,), has_mounts=mounts)
    assert [p for p in problems if "supplementary" not in p] == [f"uid {reason}"]
    assert problems[1] == f"supplementary gid {reason}"
    assert policy_with(local=Accounts()).id_problems(65534, value, has_mounts=mounts) == [f"gid {reason}"]


def test_the_largest_id_docker_accepts_is_not_refused_for_its_size():
    assert policy_with(local=Accounts()).id_problems(2**31 - 1, 2**31 - 1) == []


@pytest.mark.parametrize("uid, gid, supplementary, reason", [
    (0, 100001, (), "uid 0 is root"),
    (100000, 0, (), "gid 0 is root"),
    (100000, 100001, (0,), "supplementary gid 0 is root"),
    (65535, 100001, (), 'uid 65535 means "no id" to many tools'),
    (4294967295, 100001, (), 'uid 4294967295 means "no id" to many tools'),
])
def test_root_and_no_id_are_refused_in_every_position(uid, gid, supplementary, reason):
    assert policy_with(local=Accounts()).id_problems(uid, gid, supplementary) == [reason]


def test_ids_that_exist_on_this_host_are_refused_with_the_local_account_named():
    local = Accounts(uids={1000: "daniel"}, gids={100001: "staff", 999: "docker"})
    assert policy_with(local=local).id_problems(1000, 100001, (999,)) == [
        "uid 1000 exists on this host (local user daniel)",
        "gid 100001 exists on this host (local group staff)",
        "supplementary gid 999 exists on this host (local group docker)",
    ]


def test_the_nobody_range_and_the_default_user_are_allowed_even_where_they_exist_locally():
    local = Accounts(uids={65534: "nobody", 4000: "svc"}, gids={65534: "nogroup", 4001: "svc"})
    settings = Config(default_user=(4000, 4001))
    policy = policy_with(local=local, settings=settings)
    assert policy.id_problems(65534, 65534, (65534,), has_mounts=True) == []
    assert policy.id_problems(4000, 4001, has_mounts=True) == []


def test_the_allowed_users_of_the_config_file_are_allowed_even_where_they_exist_locally():
    local = Accounts(uids={1002: "agent", 1003: "other"}, gids={1000: "daniel"})
    policy = policy_with(local=local, settings=Config(allowed_users=((1002, 1000),)))
    assert policy.id_problems(1002, 1000, (1000,), has_mounts=True) == []
    assert policy.id_problems(1003, 1000) == ["uid 1003 exists on this host (local user other)"]


def test_the_callers_ids_are_refused_with_a_pointer_to_allow_me_and_allowed_with_it():
    assert policy_with(me=(1000, 1000), local=Accounts()).id_problems(1000, 1000) == [
        "uid 1000 is yours; pass --allow-me to allow it",
        "gid 1000 is yours; pass --allow-me to allow it"]
    allowed = policy_with(me=(1000, 1000), is_me_allowed=True, local=Accounts())
    assert allowed.id_problems(1000, 1000, has_mounts=True) == []


@pytest.mark.parametrize("hint, said", [
    (idrules.ALLOW_ME_HINT, "uid 1000 is yours; pass --allow-me to allow it"),
    ("", "uid 1000 is yours"),  # a command that has no way to allow them
])
def test_what_the_refusal_of_the_callers_ids_says_depends_on_the_command(hint, said):
    found = id_facts(me=(1000, 1000), local=Accounts())._replace(own_ids_hint=hint)

    assert Policy(found).id_problems(1000, None) == [said]


def test_with_mounts_only_allowed_ids_pass():
    settings = Config(nobody_range=(70000, 70010))
    assert policy_with(local=Accounts(), settings=settings).id_problems(70005, 70010, has_mounts=True) == []
    assert policy_with(local=Accounts(), settings=settings).id_problems(5000, 70010, has_mounts=True) == [
        "uid 5000 is not in the nobody range 70000-70010, and there are host mounts"]


def test_extra_ids_are_allowed_for_one_check():
    policy = policy_with(local=Accounts())
    assert policy.id_problems(5000, 5001, has_mounts=True, allowed_pairs=[(5000, 5001)]) == []


def test_subordinate_ranges_are_read_from_subuid_and_subgid(tmp_path):
    (tmp_path / "subuid").write_text("alice:100000:65536\nbob:200000:10\nbroken\n1001:300000:x\n")
    (tmp_path / "subgid").write_text("alice:100000:65536\n")
    subordinate = hostusers.SubordinateRanges.new_for_testing(
        str(tmp_path / "subuid"), str(tmp_path / "subgid"))

    assert subordinate.contains("uid", 100000) and subordinate.contains("uid", 165535)
    assert not subordinate.contains("uid", 165536)
    assert subordinate.contains("uid", 200009) and not subordinate.contains("uid", 200010)
    assert subordinate.contains("gid", 100000) and not subordinate.contains("gid", 200000)
    assert policy_with(local=Accounts(), subordinate=subordinate).id_problems(100000, 5000) == [
        "uid 100000 is in a subordinate id range of this host (rootless containers)"]


def rootless(uid_ranges=((100000, 65536),), gid_ranges=((100000, 65536),)):
    from dockscreen.host.idmapping import IdMapping
    return IdMapping.new_for_testing((4242, 4343), is_rootless=True, uid_ranges=uid_ranges,
                                     gid_ranges=gid_ranges)


def test_with_rootless_docker_accounts_and_subordinate_ranges_of_the_host_do_not_matter(tmp_path):
    (tmp_path / "subuid").write_text("alice:40000:65536\n")
    subordinate = hostusers.SubordinateRanges.new_for_testing(str(tmp_path / "subuid"), str(tmp_path / "x"))
    accounts = Accounts(uids={1000: "daniel"}, gids={1000: "daniel"})
    policy = policy_with(local=accounts, subordinate=subordinate, mapping=rootless())

    assert policy.id_problems(1000, 1000) == []
    assert policy.id_problems(50000, 5000) == []


def test_with_rootless_docker_root_is_the_invoking_user():
    policy = policy_with(me=(0, 0), mapping=rootless())

    assert policy.id_problems(0, 0) == [
        "uid 0 is you, because rootless docker maps container root to your ids; pass --allow-me to allow it",
        "gid 0 is you, because rootless docker maps container root to your ids; pass --allow-me to allow it"]
    assert policy_with(me=(0, 0), is_me_allowed=True, mapping=rootless()).id_problems(0, 0) == []


def test_with_rootless_docker_an_id_that_the_subordinate_ranges_do_not_cover_is_refused():
    policy = policy_with(mapping=rootless(uid_ranges=[(100000, 1000)]))

    assert policy.id_problems(1000, 1) == []
    assert policy.id_problems(1001, 1) == [
        "uid 1001 is not mapped for the invoking user: /etc/subuid and /etc/subgid give too few ids"]
    assert policy.id_problems(65534, 65534)[0].startswith("uid 65534 is not mapped")


def test_with_rootless_docker_mounts_still_leave_only_the_nobody_range():
    policy = policy_with(mapping=rootless())

    assert policy.id_problems(65534, 65534, has_mounts=True) == []
    assert policy.id_problems(1000, 1000, has_mounts=True) == [
        "uid 1000 is not in the nobody range 65530-65534, and there are host mounts",
        "gid 1000 is not in the nobody range 65530-65534, and there are host mounts"]


def test_a_user_relates_to_the_invoking_user_by_uid_and_then_by_group():
    facts = id_facts(groups={4343, 27})  # the invoking user is fakes.ME, 4242:4343

    assert facts.relation_to((4242, 65534)) is idrules.UserRelation.SAME_USER
    assert facts.relation_to((65534, 27)) is idrules.UserRelation.SHARED_GROUP
    assert facts.relation_to((65534, 4343)) is idrules.UserRelation.SHARED_GROUP
    assert facts.relation_to((65534, 65534)) is idrules.UserRelation.UNRELATED
