import pytest
from fakes import Accounts, compose_line, compose_project, id_facts, marked, project_of, texts

from dockscreen.commands import compose_audit, compose_harden, docker_compose
from dockscreen.model.origin import Origin
from dockscreen.policy import hardening, policy
from dockscreen.policy.policy import Policy
from dockscreen.util import messages

NOBODY = "65534:65534"


def harden(config, accounts):
    """(config hardened, the substitutions that hardened it)."""
    found = hardening.changes(project_of(config), Policy(id_facts(local=accounts)))
    return found.apply_to_definition(config), found


def config(**service):
    return {"name": "p", "services": {"web": {"user": NOBODY, **service}}}


def test_missing_defaults_are_added_and_described():
    hardened, changes = harden(config(), Accounts())

    web = hardened["services"]["web"]
    assert web["cap_drop"] == ["ALL"] and web["security_opt"] == ["no-new-privileges:true"]
    assert marked(changes.notices()) == [
        (f'{messages.ROUTINE} added cap_drop: ["ALL"] and security_opt: ["no-new-privileges:true"] where '
         "missing, in services web"),
    ]


def test_the_networks_the_project_makes_become_internal_unless_bridge_is_allowed():
    networks = {"default": {"name": "p_default"}, "back": None, "lan": {"internal": True},
                "shared": {"name": "shared", "external": True}}
    original = {**config(), "networks": networks}
    hardened, changes = harden(original, Accounts())

    assert hardened["networks"] == {"default": {"name": "p_default", "internal": True},
                                    "back": {"internal": True}, "lan": {"internal": True},
                                    "shared": {"name": "shared", "external": True}}
    assert any(line.startswith(f"{messages.ROUTINE} made networks default, back internal")
               for line in marked(changes.notices()))
    assert hardening.INTERNAL_NETWORKS.help == (
        "nothing outside the project can be reached, and ports are published only through dockscreen's "
        "forwarders: to allow that, pass "
        '--allow-bridge for this run, or add "bridge" to network_modes in the project\'s section of the '
        "config file")
    bridged = hardening.changes(project_of(original),
                                Policy(id_facts(local=Accounts()), network_modes=("bridge",)))
    assert bridged.apply_to_definition(original)["networks"] == networks


def test_ports_that_name_no_address_are_published_on_loopback_even_with_bridge_allowed():
    ports = [{"target": 80, "published": "8080"}, {"target": 443, "published": "8443", "host_ip": "::1"}]
    original = config(ports=ports)
    bridged = Policy(id_facts(local=Accounts()), network_modes=("bridge",))

    changes = hardening.changes(project_of(original), bridged)

    assert changes.apply_to_definition(original)["services"]["web"]["ports"] == [
        {"target": 80, "published": "8080", "host_ip": "127.0.0.1"}, ports[1]]
    assert (f"{messages.ROUTINE} services web publish their ports on 127.0.0.1 only, where they name no "
            "address") in marked(changes.notices())
    named, _ = harden(config(ports=[ports[1]]), Accounts())
    assert named["services"]["web"]["ports"] == [ports[1]]  # nothing to change


def test_a_built_image_loses_pull_policy_build_so_that_compose_does_not_rebuild_it():
    built = {"build": {"context": "/p"}}
    hardened, changes = harden(config(**built, pull_policy="build"), Accounts())

    assert hardened["services"]["web"]["pull_policy"] == "missing"
    assert any(line.endswith("service web: pull_policy: build followed only with --build, since a build runs "
                             "the project's Dockerfile, which dockscreen does not check")
               for line in marked(changes.notices()))
    for kept in (config(**built, pull_policy="always"), config(pull_policy="build")):
        hardened, _ = harden(kept, Accounts())
        assert hardened["services"]["web"]["pull_policy"] == kept["services"]["web"]["pull_policy"]


def test_a_default_that_overrides_what_the_project_set_is_marked_check_this():
    original = config(cap_drop=["NET_RAW"])
    _, changes = harden(original, Accounts())

    lines = changes.notices()

    assert marked(lines)[0] == f'{messages.WARN} service web: cap_drop lacks ALL; added ["ALL"]'
    assert marked(lines)[1].startswith(f"{messages.ROUTINE} added cap_drop")  # security_opt: unset


def test_existing_entries_are_kept_and_only_the_missing_one_is_added():
    original = config(cap_drop=["NET_RAW"], security_opt=["seccomp=unconfined"])
    hardened, changes = harden(original, Accounts())

    web = hardened["services"]["web"]
    assert web["cap_drop"] == ["NET_RAW", "ALL"]
    assert web["security_opt"] == ["seccomp=unconfined", "no-new-privileges:true"]
    assert [(a.key, a.notice.text) for a in changes] == [
        ("cap_drop", 'cap_drop lacks ALL; added ["ALL"]'),
        ("security_opt", 'security_opt lacks no-new-privileges; added ["no-new-privileges:true"]'),
    ]


def test_a_default_alone_is_dockscreens_and_one_added_to_the_projects_list_stays_the_projects():
    _, changes = harden(config(security_opt=["seccomp=unconfined"]), Accounts())

    # the project's own seccomp=unconfined is still in the list, and is judged as the project's
    assert changes.origins() == {"web": {"cap_drop": Origin.DOCKSCREEN}}


def test_a_compliant_service_is_left_alone_and_the_input_is_not_modified():
    original = config(cap_drop=["all"], security_opt=["no-new-privileges"])
    hardened, changes = harden(original, Accounts())
    assert hardened == original and not changes

    bare = config()
    harden(bare, Accounts())
    assert "cap_drop" not in bare["services"]["web"]


def test_a_project_cannot_weaken_the_defaults():
    # Appending true does not undo false: the policy still refuses the config.
    original = config(security_opt=["no-new-privileges:false"], cap_add=["SYS_ADMIN"])
    hardened, _ = harden(original, Accounts())
    problems = texts(policy.Policy(id_facts()).check_project(project_of(hardened)))
    assert "service web: security_opt 'no-new-privileges:false' is not allowed" in problems
    assert "service web: cap_add is not allowed" in problems


def test_a_config_without_the_keys_passes_the_policy_once_hardened():
    hardened, _ = harden(config(), Accounts())
    assert policy.Policy(id_facts()).check_project(project_of(hardened)) == []
    assert policy.Policy(id_facts()).check_project(project_of(config()))  # but not as it stands


def test_audit_reports_the_additions_and_hints_at_harden(capsys, tmp_path):
    runtime, _ = compose_project(tmp_path, config())

    assert compose_audit.audit(compose_line("audit"), runtime) == 0

    captured = capsys.readouterr()
    assert "audit passed" in captured.err
    assert 'added cap_drop: ["ALL"] and security_opt' in captured.out
    assert "the harden subcommand prints a compose override" in captured.out


def test_audit_of_a_clean_project_has_no_hint(capsys, tmp_path):
    clean = config(cap_drop=["ALL"], security_opt=["no-new-privileges:true"])
    runtime, _ = compose_project(tmp_path, clean)
    assert compose_audit.audit(compose_line("audit"), runtime) == 0
    assert "harden" not in capsys.readouterr().out


def two_services(**web):
    return {"name": "p", "services": {
        "web": {"user": NOBODY, **web},
        "db": {"user": NOBODY},
    }}


def test_harden_leaves_out_what_dockscreen_adds_and_says_so_once(capsys, tmp_path):
    runtime, _ = compose_project(tmp_path, two_services())

    assert compose_harden.harden(compose_line("harden"), runtime) == 0

    out = capsys.readouterr().out
    assert "cap_drop:" not in out.replace("# note", "").split("services:")[-1]
    assert "security_opt:" not in out.split("services:")[-1]
    assert out.splitlines()[-1] == "services: {}"  # nothing else was needed to pass the audit
    notes = [line for line in out.splitlines() if "also adds cap_drop" in line]
    assert len(notes) == 1  # once, however many services there are
    assert 'cap_drop: ["ALL"]' in notes[0] and 'security_opt: ["no-new-privileges:true"]' in notes[0]


def test_harden_writes_only_what_is_needed_on_top_of_the_defaults(capsys, tmp_path):
    # user and a disallowed security option cannot be fixed by the defaults: appending
    # no-new-privileges leaves seccomp=unconfined in place, so the list has to be replaced.
    config = two_services(user="0:0", security_opt=["seccomp=unconfined"], cap_drop=["NET_RAW"])
    runtime, _ = compose_project(tmp_path, config)

    compose_harden.harden(compose_line("harden"), runtime)

    body = capsys.readouterr().out.split("services:", 1)[1]
    assert '    user: "${UID}:${GID}"' in body
    assert '    security_opt: !override ["no-new-privileges:true"]' in body
    assert "cap_drop" not in body  # [NET_RAW, ALL] after the default: already fine
    assert '"db"' not in body       # a service with nothing to fix is not mentioned


def test_the_audit_names_every_service_that_gets_the_defaults_in_one_line(capsys, tmp_path):
    runtime, _ = compose_project(tmp_path, two_services())

    compose_audit.audit(compose_line("audit"), runtime)

    lines = [line for line in capsys.readouterr().out.splitlines() if "cap_drop" in line]
    assert len(lines) == 1 and lines[0].endswith("where missing, in services web, db")


def test_fix_is_an_alias_of_harden_and_is_listed_once_in_the_help():
    assert docker_compose.COMMANDS["fix"].gate is docker_compose.COMMANDS["harden"].gate
    assert docker_compose.COMMANDS["fix"].alias_of == "harden"


# --- names in `user:`, hook users and group_add -------------------------------------

@pytest.mark.parametrize("spec, resolved", [
    ("nobody", "65534:65534"),
    ("nobody:nogroup", "65534:65534"),
    ("root", "0:0"),
    ("root:root", "0:0"),
    ("1000:nogroup", "1000:65534"),
    ("nobody:1000", "65534:1000"),
    ("1000:root", "1000:0"),
    ("alice", "4242:4343"),          # a name brings its primary group
    ("alice:docker", "4242:999"),
])
def test_names_are_resolved_on_this_host(spec, resolved):
    original = config(user=spec)

    hardened, changes = harden(original, Accounts())

    assert hardened["services"]["web"]["user"] == resolved
    assert original["services"]["web"]["user"] == spec  # the input is left alone
    # the first line: the same service also lacks the other defaults
    assert marked(changes.notices())[0] == (
        f'{messages.ROUTINE} service web: user "{spec}" resolved to "{resolved}" on this host')


@pytest.mark.parametrize("spec", ["1000:1000", "65534:65534", "app", "app:app", "1000", "1000:staff"])
def test_numbers_and_unknown_names_are_left_for_the_policy(spec):
    hardened, changes = harden(config(user=spec), Accounts())
    assert hardened["services"]["web"]["user"] == spec
    assert not any(a.key == "user" for a in changes)


def test_names_unknown_on_this_host_are_refused_even_if_the_image_defines_them():
    policy = Policy(id_facts())
    keep = {"cap_drop": ["ALL"], "security_opt": ["no-new-privileges"]}
    for spec, part in (("app", "user 'app'"), ("app:app", "user 'app'"), ("1000:staff", "group 'staff'")):
        hardened, _ = harden(config(user=spec, **keep), Accounts())
        problems = texts(policy.check_project(project_of(hardened)))
        assert any(f"{part} does not exist on this host" in p for p in problems), spec


def test_nobody_passes_and_root_is_refused_once_resolved():
    policy = Policy(id_facts())
    keep = {"cap_drop": ["ALL"], "security_opt": ["no-new-privileges"]}
    nobody, _ = harden(config(user="nobody", **keep), Accounts())
    root, _ = harden(config(user="root", **keep), Accounts())
    assert policy.check_project(project_of(nobody)) == []
    assert texts(policy.check_project(project_of(root))) == ["service web: user '0:0': uid 0 is root",
                                                             "service web: user '0:0': gid 0 is root"]


def test_hook_users_are_resolved_too():
    original = config(post_start=[{"command": "x", "user": "alice"}])

    hardened, changes = harden(original, Accounts())

    web = hardened["services"]["web"]
    assert web["post_start"] == [{"command": "x", "user": "4242:4343"}]
    assert {a.key for a in changes} >= {"post_start"}


def test_the_audit_reports_the_resolution_and_harden_does_not_repeat_it(capsys, tmp_path):
    runtime, _ = compose_project(tmp_path, config(user="nobody"))

    compose_audit.audit(compose_line("audit"), runtime)
    audit_out = capsys.readouterr().out
    compose_harden.harden(compose_line("harden"), runtime)
    harden_out = capsys.readouterr().out

    assert 'service web: user "nobody" resolved to "65534:65534" on this host' in audit_out
    assert harden_out.splitlines()[-1] == "services: {}"  # automatic, like the other defaults
    assert "resolves user and group names to ids on this host" in harden_out
