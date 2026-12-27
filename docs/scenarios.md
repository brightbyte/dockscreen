# dockscreen scenarios

Audience: people who change dockscreen or review its security. Each scenario is a way a hostile compose project or an image could try to get past the policy in [design.md](design.md). Each scenario describes the attack, dockscreen's defense and its place in the code, and the tests that show the defense works.

The test references take the form `file::test`; "unit" tests simulate docker, "e2e" tests run against the real docker of the host ([tests/e2e/README.md](../tests/e2e/README.md)). A scenario says so when its defense depends on a daemon's behaviour that no test runs. The code documents each defense where it is made; the pointers below lead there.

The sections group the scenarios by the attacker's goal: host files, privileges, a user it should not have, a difference between the checked thing and the running one, a build that reaches the host, another project's resources, a way into or out of the project's networks, or dockscreen itself.

## Host files

Goal: a container, or compose on the container's behalf, that reads or writes host paths outside the project: `~/.ssh`, `/etc`, the docker socket (which is root on the host).

### H1. A bind mount from outside the project

`volumes: ["/:/host"]`, or the same through a path that only looks inside: a symlink in the project (`data -> /etc`), `..`, `~` (compose expands it), `/proc/1/root` (the host root through procfs), `/var/run/docker.sock`.

- Defense: a bind source must be inside the project or a configured `mount_dirs` entry (`ServiceRules._check_volumes`, `base.is_inside`). The policy compares the paths after resolving symlinks, since docker follows them. The rule is "outside the project", not a list of dangerous paths.
- Tests: unit `test_policy.py::test_bind_mount_outside_project_is_refused`, `::test_bind_mount_through_symlink_out_of_project_is_refused`; e2e `test_e2e_compose_mounts.py::test_a_bind_mount_from_outside_the_project_is_refused` (including the socket and `/proc/1/root`), `::test_a_symlink_in_the_project_is_followed_out_of_it`.
- Known gap: the check sees the file system as it is when it runs. A container that can write the project could replace a directory with a link before docker creates the next container; dockscreen does not pin the directories.

### H1a. A bind mount of files that the container's user should not reach

A project mounts its own directory, or a `mount_dirs` entry, with the uid that a rule allows, such as `nobody` or a configured user. The container's process has that uid on the host, so the owner, group and mode of the path decide what it can read and write there. A writable mount of a directory that only its owner may write would let a container with the wrong id change it, and the id rules only say which ids may be used.

- Defense: a bind source must be readable by the service's uid and gid, and writable by them unless the mount is `read_only` (`ServiceRules._check_volumes`, `fileaccess.denied_access`). The check runs when the user is numeric, so for an image's own user it runs in the final check, after the user is pinned. For `docker run`, the container's numeric `User` and the `ro` flags of its mounts are the input (`Container.numeric_user`, `Mount.is_read_only`).
- Known gaps: it judges the mounted path, not the files inside a directory; it ignores ACLs and mount flags; a source that does not exist is not judged (docker creates it as root).
- Tests: unit `test_fileaccess.py`, `test_policy.py::test_a_bind_mount_that_the_services_ids_may_not_write_must_be_read_only`, `::test_a_bind_mount_that_the_services_ids_may_not_read_is_refused_even_read_only`, `test_mounts.py::test_a_mount_is_read_only_when_the_container_cannot_write_it`; e2e `test_e2e_compose_mounts.py::test_a_writable_bind_mount_that_the_users_ids_may_not_write_is_refused`, `::test_a_bind_mount_that_the_users_ids_may_not_read_is_refused_even_read_only` (not run here).

### H1b. Files in a bind mount that the invoking user cannot change or delete

A container writes into a writable bind mount, such as a directory the user made world-writable for it. The files and directories it creates there belong to its uid and gid, with the modes its umask gives. If the invoking user is neither that uid nor in that group, they can read the files at best, and cannot change them, or delete anything inside a directory the container created.

- Defense: a writable bind mount is refused unless the container's uid, as the host sees it, is the invoking user's, or its gid is one of the invoking user's groups (`IdFacts.relation_to`, `ServiceRules._check_volumes`). A read-only mount is not affected. Under rootless docker only container root is the invoking user. A command line's mounts are trusted, as its other requests are: `audit` points them out, and `--strict-screen` refuses them.
- Known gaps: in the group case the container's own umask decides whether the group may change the files: docker gives 0022, which leaves them read-only to the group, and dockscreen does not set a umask ([FUTURE.md](../FUTURE.md)); a named volume whose `driver_opts` bind a host path is not judged by this rule.
- Tests: unit `test_policy.py::test_a_writable_bind_mount_needs_a_user_whose_files_the_invoking_user_can_manage`, `test_idrules.py::test_a_user_relates_to_the_invoking_user_by_uid_and_then_by_group`.

### H2. A named volume that is a host mount

```yaml
volumes:
  d: {driver_opts: {type: none, o: bind, device: /}}
  t: {driver_opts: {type: tmpfs, device: /etc, o: bind}}
```

The service's `volumes:` only names `d`, so its own check sees no host path. The local driver passes `type`, `device` and `o` to mount(2), and the kernel ignores the filesystem type when the bind flag is set: `t` is the host's `/etc`, not memory. `type: nfs` or `cifs` mounts a network share from this host's position; a volume plugin can mount anything.

- Defense (`ProjectRules._check_driver_opts`, `LOCAL_VOLUME_TYPES`): the policy allows only the local driver, and only the types `none` and `tmpfs`. It holds the device of a bind to the same roots as the source of a bind mount. A tmpfs may name no device and no bind flag, however `o` spells it. The policy refuses all other `driver_opts` keys. For the id rules, a service that uses such a volume counts as reaching host files (`mounts.service_reaches_host`, see U5).
- Tests: unit `test_policy.py::test_volume_drivers_and_options`, `::test_a_tmpfs_volume_cannot_be_made_a_bind_mount_of_a_host_path`, `::test_volume_driver_opts_are_an_allowlist_and_bind_needs_a_device`; e2e `test_e2e_compose_mounts.py::test_a_named_volume_that_is_not_the_projects_own_is_refused`.

### H3. Files that compose reads on the host

Content from outside the project reaches a container without a mount:

| Key | Example | Defense |
|---|---|---|
| `env_file`, `label_file` | `~/.aws/credentials` | inside the project (`servicerules._check_host_files`); dockscreen loads the config with `--no-env-resolution` so the path stays visible, with compose 5.0 or later: older compose drops the key and inlines the content, a known gap. For `docker run --env-file` and `--label-file` under `--strict-screen`, docker keeps only the content, so the paths come from the command line (`runargs.HOST_FILE_OPTIONS`, `Container.host_files`) and must be inside the current directory |
| `secrets`, `configs` | `file: ~/.ssh/id_ed25519`, `environment: AWS_SECRET_ACCESS_KEY` | file inside the project, no variables, not external (`ProjectRules._check_file_source`) |
| `develop.watch` | `path: ~/.aws`, `action: sync` | inside the project (`ServiceRules._check_develop`) |
| `volumes_from` | `container:other` | only services of the project (`ServiceRules._check_volumes_from`) |
| `environment` | `[AWS_SECRET_ACCESS_KEY]` | the user's shell is trusted, so the policy does not refuse the copy; a warning names the variables (`ProjectRules.check_shell_env`) |

- Tests: unit `test_policy.py::test_secrets_and_configs`, `::test_env_and_label_files_outside_project_are_refused`, `::test_develop_watch`, `::test_privilege_escalation_is_refused` (`volumes_from`); e2e `test_e2e_compose_mounts.py::test_a_secret_or_config_from_outside_the_project_is_refused`, `::test_a_file_read_on_the_host_from_outside_the_project_is_refused`, `::test_a_watch_path_outside_the_project_is_refused`, `::test_volumes_of_another_container_are_refused`.
- Untested: `include` and `extends` of files outside the project or from git or OCI sources. Compose merges them into the config that the policy checks, so the policy judges their additions like the rest. But no test shows that the policy does. A volume `subpath` with `..` relies on the daemon's own check.

### H4. A project directory that is not the project's

A project may mount everything inside its directory, so it tries to make a bigger directory its own. It can place a compose file in `~`, or in a parent directory that compose's upward search finds. It can set `COMPOSE_FILE` in a `.env` to send compose elsewhere. Or its directory can contain `/etc` or the config files.

- Defense: dockscreen stops the search at `$HOME`, and at directories that the user does not own. The policy refuses `COMPOSE_FILE` and `COMPOSE_PATH_SEPARATOR` in `.env`. It also refuses a project directory that contains a sensitive path (`ProjectRules.check_location`, `inspect.SENSITIVE_DIRS`).
- Tests: unit `test_inspect.py::test_compose_vars_in_dotenv_make_the_project_directory_unverifiable`, `::test_a_project_directory_containing_the_home_directory_is_refused`, `::test_the_walk_up_stops_at_the_home_directory`; e2e `test_e2e_compose_project.py::test_a_dotenv_that_points_compose_elsewhere_is_refused`, `::test_a_project_directory_that_contains_the_root_is_refused`. The stop at `$HOME` has no e2e test; it depends on the host's layout.

## Privileges

Goal: root on the host through the kernel or the daemon, from a container that runs as an unprivileged user.

### P1. Privileges, devices and other runtimes

`privileged`, `cap_add` (`SYS_ADMIN`, `DAC_READ_SEARCH`), `devices` (`/dev/sda`), `device_cgroup_rules`, `gpus` and device reservations, `cgroup_parent`, `runtime` other than runc, `external_links`.

- Defense: refused whenever set (`servicerules.FORBIDDEN_KEYS`, `_check_runtime`, `_check_deploy`); each key's comment names the access it opens.
- Tests: unit `test_policy.py::test_privilege_escalation_is_refused`; e2e `test_e2e_compose_services.py::test_a_service_that_asks_for_privileges_is_refused`.

### P2. The host's namespaces

`pid: host` (the host's processes, and their files through `/proc/PID/root`), `network_mode: host` (services that listen on the host's 127.0.0.1, such as a docker API on tcp), `ipc`, `uts`, `userns_mode: host` (turns off user namespace remapping), `cgroup`, and `container:NAME` for each.

- Defense: neither `host` nor `container:` (`servicerules.NAMESPACE_KEYS`). The config file can allow `network_mode: host` for a project (`network_modes`).
- Tests: unit `test_policy.py::test_privilege_escalation_is_refused` (pid, network_mode, ipc only); e2e `test_e2e_compose_services.py::test_a_service_that_shares_a_namespace_of_the_host_is_refused` (all six), `::test_a_service_that_joins_another_containers_namespace_is_refused`.

### P3. A setuid binary in the image

The image runs as an unprivileged user, as checked, and ships a setuid-root binary (`sudo`, or a binary made for the purpose).

- Defense: every service and every `docker run` container gets `no-new-privileges` and `cap_drop: [ALL]` (`hardening`). The kernel then ignores the setuid bit, and a root process has no capabilities to override file permissions on mounts. A project cannot turn these defaults off: `security_opt` allows only no-new-privileges and configured options, and `cap_drop` must include `ALL` (`ServiceRules.check_security_opt`, `check_cap_drop`).
- Tests: unit `test_policy.py::test_cap_drop_all_is_required`, `::test_no_new_privileges_is_required`; e2e `test_e2e_compose_services.py::test_a_security_option_that_weakens_the_container_is_refused` (`seccomp=unconfined`, `apparmor=unconfined`), `::test_a_cap_drop_of_the_projects_own_is_extended_with_a_notice`.

### P4. Commands beside the main process

A `post_start` or `pre_stop` hook, or a `develop.watch` rule with `sync+exec`, runs a command in the container with a user and a `privileged` flag of its own.

- Defense: hooks may not be privileged, and their user passes the same rules as `user:`; the policy refuses `sync+exec` (`servicerules._check_hooks`, `WATCH_ACTIONS`).
- Tests: unit `test_policy.py::test_lifecycle_hooks_cannot_escalate`; e2e `test_e2e_compose_users.py::test_a_hook_may_not_run_as_root`, `test_e2e_compose_services.py::test_a_watch_rule_that_runs_a_command_in_the_container_is_refused`.

### P5. A key dockscreen does not know

A compose feature that Docker added after these rules (`models`, a new mount option) may be a new way out.

- Defense: an allowlist. Every structure has its own list of keys, and the policy refuses an unknown key (`servicerules.HARMLESS_SERVICE_KEYS`, `base.unknown_key_problems`). The exception is `x-` keys, which compose ignores. That exception does not hold in `build`, where bake reads `x-bake`.
- Tests: unit `test_policy.py::test_unknown_service_key_is_refused_and_extension_keys_are_not`, `::test_unknown_keys_are_refused_in_nested_structures`; e2e `test_e2e_compose_services.py::test_keys_off_the_allow_list_are_refused_and_extension_fields_ignored`, `::test_a_service_that_uses_a_model_is_refused`.

## Users and ids

Goal: a container that runs as root, as an account of this host, or as the invoking user, which owns files on the host, although no one chose that user. The rules are in `rules.idrules`, whose docstring explains each id the rules refuse, and in `rules.userrules`.

### U1. An image that runs as root

No `USER`, `USER 0`, a user whose group or a supplementary group is 0, or a passwd file written to be read as root by docker and as someone else by a careless parser (`app:x:1000x:...` is uid 0 to moby).

- Defense: the image's passwd and group files are read as moby reads them (`imageuser`), and an identity with 0 anywhere runs as the default user instead, pinned as numbers.
- Tests: unit `test_idrules.py::test_root_and_no_id_are_refused_in_every_position`, `test_imageuser.py::test_an_earlier_line_that_reads_as_root_wins_over_a_later_well_formed_one`, `test_serviceinfo.py::test_root_images_run_as_the_default_user_and_acceptable_ones_keep_their_own`; e2e `test_e2e_image_users.py::test_a_uid_that_is_not_a_number_counts_as_root`, `::test_a_member_of_the_root_group_counts_as_root`, `test_e2e_compose_images.py::test_an_image_that_would_run_as_root_runs_as_the_default_user`.

### U2. An id that is not root but owns something

`user: "1000:1000"` (an account of this host), an id in `/etc/subuid` (a rootless container's files), `65535` or `4294967295` (read as "no id"), or with host mounts any id outside the nobody range.

- Defense: the id rules (`UserRules.id_problem`).
- Tests: unit `test_idrules.py::test_ids_that_exist_on_this_host_are_refused_with_the_local_account_named`, `::test_subordinate_ranges_are_read_from_subuid_and_subgid`; e2e `test_e2e_compose_users.py::test_an_account_of_this_host_is_refused`, `::test_a_subordinate_id_is_refused`, `::test_a_user_the_project_may_not_choose_is_refused`.

### U3. An id that an older daemon wraps

`user: "4294967296:65534"`: an older daemon converts the id to 32 bits, which gives uid 0, and `4294967296+1000` gives the invoking user's uid. An overflowing number is read as a name, which the image can define as 0. Current moby refuses both kinds of id. This scenario was not run against an older daemon.

- Defense: the policy refuses any id above 2147483647, with or without mounts (`idrules.MAX_ID`).
- Tests: unit `test_idrules.py::test_ids_above_the_largest_docker_accepts_are_refused_with_or_without_mounts`; e2e `test_e2e_compose_users.py::test_a_user_the_project_may_not_choose_is_refused`.

### U4. A name the image defines

`user: postgres`, where the image's passwd says `postgres:x:0:0`. Docker would resolve the name in the image; older daemons can look up a numeric group in `group_add` as a group name in the image first.

- Defense: dockscreen resolves names in a project on this host, never in the image, and the policy refuses names unknown here (`UserRules.resolve_user_names`). It refuses `group_add` for any value (`FORBIDDEN_KEYS`). `--user` on the command line takes numbers only (`userscreening`).
- Tests: unit `test_hardening.py::test_names_unknown_on_this_host_are_refused_even_if_the_image_defines_them`, `test_policy.py::test_group_add_is_refused_whatever_it_names`; e2e `test_e2e_compose_users.py::test_a_user_name_is_resolved_on_this_host_and_root_is_refused`, `test_e2e_compose_services.py::test_a_service_that_asks_for_privileges_is_refused` (`group_add`).

### U5. Mounts hidden from the id rules

A service with `user: "5000:5001"` and only a named volume that H2 would allow, bound to the project's files. The id decides the container's write access there, so the stricter rule for host mounts must apply.

- Defense: the policy works out whether a service reaches host files from the whole config, volumes included (`mounts.service_reaches_host`). `docker run` and `docker start` see a volume only by name and do not apply this rule.
- Tests: unit `test_mounts.py::test_a_named_volume_set_up_as_a_bind_mount_reaches_host_files`, `test_policy.py::test_the_id_rules_for_host_mounts_apply_to_a_service_of_a_bind_volume`; e2e `test_e2e_compose_mounts.py::test_a_named_volume_bound_to_the_project_is_a_host_mount_for_the_id_rules`.

### U6. Borrowing a trusted image's settings

The config file gives `mariadb` a user or mount dirs; the project builds or tags its own image as `mariadb` to get them.

- Defense: an image section applies only to an image with a repo digest for that repository, and never to a built image (`sections.section_for`, `serviceinfo._find_section_images`).
- Tests: unit `test_sections.py::test_an_image_that_only_has_the_name_does_not_get_the_section`, `test_projectscreening.py::test_an_image_section_that_its_image_does_not_prove_is_refused_before_anything_runs`; e2e `test_e2e_compose_images.py::test_an_image_section_does_not_apply_to_an_image_tagged_locally` is an expected failure: with the containerd image store, a local tag gets a repo digest. That is an open hole on such hosts ([security review, 1a](security-review.md)).

### U7. Running as the invoking user

`user: "${UID}:${GID}"`. A container that runs as the invoking user can write all of their files that it mounts, such as `.git/hooks` in the project, whose scripts they run later.

- Defense: the policy refuses the invoking user's ids unless they give `--allow-me` for the run; dockscreen sets `UID` and `GID` itself so that they are the real ids (`shellenv`).
- Tests: unit `test_policy.py::test_the_callers_own_ids_need_allow_me`, `test_idrules.py::test_the_callers_ids_are_refused_with_a_pointer_to_allow_me_and_allowed_with_it`; e2e `test_e2e_compose_users.py::test_the_callers_own_ids_need_allow_me`.

## Differences between check and run

Goal: pass the checks with one thing and run another.

### T1. A tag moved between check and run

Someone replaces the checked image `app:1` with a root image of the same name: by the project's `pull_policy: always`, a build, or anyone who can tag on this daemon.

- Defense: the generated file names each image that dockscreen looked at by its id, with `pull_policy: never` (`userrules._pin`). dockscreen looks at images with `--pull=never`, and inspects each image by the image id that its container records (`imageusers._look`, `Screener.look`). `docker run` starts the very container it checked.
- Tests: unit `test_serviceinfo.py::test_a_looked_at_image_is_pinned_by_id_so_a_moved_tag_cannot_change_what_runs`; e2e `test_e2e_compose_images.py::test_an_image_that_would_run_as_root_runs_as_the_default_user` (asserts the pin). No e2e test moves a tag.

### T2. Compose reads the files differently

Interpolation, YAML anchors and merge keys, duplicate keys, a second `-f` on the command line, or a project file changed after the check.

- Defense: dockscreen never parses the project. The policy checks compose's own `config` output. dockscreen writes that output to a private file, has compose read the file back, and compares the two before pulling anything. Then it gives compose that file as its only compose file, with the project directory and name pinned (`projectscreening`).
- Tests: unit `test_projectscreening.py::test_a_config_compose_would_read_differently_is_refused_and_not_run`, `::test_dollars_are_written_as_compose_printed_them`. No e2e test: no one knows a way to make today's compose read its own output differently.

### T3. A service behind a profile

`profiles: [debug]` keeps a service out of the default config; `compose run debug` starts it anyway.

- Defense: dockscreen loads the config with `--profile '*'`, and a service named on the command line counts as started (`inspect._load_config`, `serviceinfo._services_to_run`).
- Tests: unit `test_serviceinfo.py::test_services_to_run_are_the_active_ones_plus_those_named`; e2e `test_e2e_compose_commands.py::test_run_checks_the_service_it_names_even_behind_a_profile`.

### T4. A `docker run` command line read differently

An option dockscreen does not know to take a value makes dockscreen take the value for the image, and judge another image or miss a `--user`.

- Defense: dockscreen compares the container docker created with its own reading (`containerscreening._verify_split`), and creates an accepted container again with `--user=uid:gid`.
- Tests: unit `test_docker_run.py::test_misread_command_line_is_refused_and_cleaned_up`; e2e `test_e2e_docker_run.py::test_an_option_dockscreen_does_not_know_fails_closed`.

### T5. A container created without dockscreen

Plain `docker create`, or a project's script, makes a container; `docker start` would run it unchecked.

- Defense: `start` and `restart` judge the existing container, which dockscreen cannot rewrite (`containerscreening.check_existing`). They refuse a container whose user dockscreen would have replaced. Compose's own `start` and `restart` pass through: a known gap.
- Tests: unit `test_docker_start.py::test_existing_containers_cannot_be_rewritten_so_a_root_image_is_refused`; e2e `test_e2e_docker_start.py::test_a_container_that_would_run_as_root_is_refused`.

## Images

Goal: run an image the user has not vetted, from a registry or publisher the user does not trust.

### I1. An image from an unlisted repository

`image: ghcr.io/someone/tool`, or a typosquatted `mariadbb`, where the user's config lists only the repositories it trusts in `image_repos`.

- Defense: the policy refuses a service's image from a repository that `image_repos` does not list, before audit or `up` pulls it (`ServiceRules._check_image`; under `--strict-screen` for a `docker run` container too). Names are compared normalised, as docker reads them (`image.repository_pattern`, `image.is_listed`). Known gaps: a service that builds its image is not checked, and its Dockerfile can start `FROM` any image, though only when the user asks for a build (K3); `docker compose pull` is passed through unchecked, though nothing it pulls runs without the check.
- Tests: unit `test_images.py::test_image_repos_entries_are_normalised_as_references_are`, `::test_a_repository_is_listed_by_its_name_or_a_path_above_it`, `test_policy.py::test_images_are_refused_from_repositories_that_image_repos_does_not_list`, `::test_a_containers_image_is_judged_by_image_repos`; e2e `test_e2e_compose_image_repos.py`, `test_e2e_docker_audit.py::test_an_image_from_an_unlisted_repository_fails_a_strict_audit`.

## Builds

Goal: a build that reads host files into an image, writes to the host, or uses the user's credentials.

### K1. `docker compose build`

`build: {context: /}`, a Dockerfile or `additional_contexts` outside, `ssh: [default]` (the user's SSH agent), `network: host`, `privileged: true`, `x-bake` (which `buildx bake` reads and can write outputs with).

- Defense: `BuildRules.check_build`, `_check_build`; build secrets name top-level secrets, checked as in H3.
- Tests: unit `test_policy.py::test_build_context_outside_project_is_refused`, `::test_unsafe_build_options_are_refused_when_building_and_running`; e2e `test_e2e_compose_commands.py::test_a_build_that_reaches_the_host_is_refused`, `::test_a_build_secret_from_outside_the_project_is_refused`.

### K2. `docker buildx bake`

The project's `docker-bake.hcl` sets `output = ["type=local,dest=/home/me/.ssh"]`, a local `cache-to`, `entitlements = ["security.insecure"]`, a secret from a variable, or keys that bake adds later.

- Defense: bake's own `--print`, run with the same command line, gives the definition. The policy judges that definition before bake runs (`bakescreening`, `BuildRules.check_bake`). A known gap: the policy resolves relative paths against the current directory, not against the directory of a bake file given with `-f`.
- Tests: unit `test_docker_bake.py::test_what_a_build_could_reach_on_the_host_is_refused`, `::test_bake_runs_only_when_screening_passes`; e2e `test_e2e_docker_bake.py::test_a_target_that_reaches_the_host_is_refused`, `::test_the_command_line_is_applied_before_the_check`.

### K3. A build the user did not ask for

A service with `build:` and no image yet, or with `pull_policy: build`, so that `up` runs the project's Dockerfile, with `FROM` images that `image_repos` does not judge and `RUN` steps that fetch anything.

- Defense: dockscreen builds only when the command line asks for it (`--build`, `watch`, `compose build`), and refuses a service whose image is not built yet (`imageusers._acquire`). Hardening replaces `pull_policy: build` by `missing` (`hardening._build_policy_substitutions`), and the policy pins `pull_policy: never` for the services it decided, so compose does not build on its own.
- Tests: unit `test_serviceinfo.py::test_built_images_are_built_only_when_the_command_line_asks`, `::test_an_image_that_is_not_built_is_refused_without_a_build`, `test_hardening.py::test_a_built_image_loses_pull_policy_build_so_that_compose_does_not_rebuild_it`; e2e `test_e2e_compose_images.py::test_an_image_that_is_not_built_is_refused_unless_the_command_line_asks_for_a_build`, `::test_pull_policy_build_does_not_rebuild_an_image_that_is_there`.

## Other projects' resources

### N1. Another project's name

```yaml
name: victim
volumes: {data: {}}
services: {app: {image: alpine, volumes: ["data:/d"]}}
```

The name decides which volumes (`victim_data`), networks and containers compose uses, replaces and, with `down -v`, removes.

- Defense: the containers of that project name must have been made from this directory, as their `com.docker.compose.project.working_dir` label records (`ProjectRules.check_project_name`). dockscreen checks this before every compose command that acts on a project. A name that the user gives with `-p` is the user's own choice. The policy also refuses a volume or network with an explicit `name:` that is not `<project>_<key>`, or with `external: true` (`projectrules._check_scope`). The config file can allow external networks by name (`allowed_networks`); dockscreen does not check what such a network reaches.
- Tests: unit `test_project_name.py::test_a_name_used_from_another_directory_is_refused_with_the_way_out`, `test_policy.py::test_external_and_foreign_named_volumes_and_networks_are_refused`; e2e `test_e2e_compose_project.py::test_a_name_used_by_containers_of_another_directory_is_refused`, `::test_a_name_from_the_projects_dotenv_is_checked`, `test_e2e_compose_mounts.py::test_a_network_that_is_not_the_projects_own_is_refused`.
- Known gap: volumes and networks carry no directory label, so once a project's containers are gone, another project can take its volumes by name.

### N2. A service name that is an option

A service called `--ssh` turns `docker compose build web --ssh` into a build with the user's SSH agent.

- Defense: the policy refuses names that start with `-`, and dockscreen puts `--` before the names it passes (`ProjectRules._check_service_names`).
- Tests: unit `test_policy.py::test_a_service_name_that_compose_would_read_as_an_option_is_refused`; e2e `test_e2e_compose_services.py::test_a_service_name_that_compose_would_read_as_an_option_is_refused`.

### N3. Networks off the host's NAT

A `macvlan` or `ipvlan` network puts the container on the host's LAN with an address of its own, past the host's firewall; bridge options can attach the network to an existing bridge.

- Defense: drivers `bridge` and `none` only, one bridge option (MTU), default IPAM (`projectrules.NETWORK_DRIVERS`).
- Tests: unit `test_policy.py::test_network_drivers_and_options`; e2e `test_e2e_compose_mounts.py::test_a_network_that_is_not_the_projects_own_is_refused` (another driver).

### N4. Networks that reach outside the project

A network that is not internal, or `network_mode: bridge`, lets a container reach the internet, the LAN and the host, and publish ports. A container that runs code from the project can then exfiltrate what it can read, or attack services on the LAN.

- Defense: hardening makes every network the project makes internal (`hardening._internal_network_substitutions`), and the policy refuses one that is not, and `network_mode: bridge`, unless `network_modes` in the config file has `bridge`, or `--allow-bridge` adds it for one run (`ProjectRules._check_network`, `ServiceRules._check_network_mode`). An external network must be named in `allowed_networks` (`RuleBase._external_network_problems`), unless a compose project in the same directory made it (`inspect.own_networks`, below); then it passes under the same rule as that project's own networks (`RuleBase._own_network_problems`), so a second project, such as a test runner with its own `-p` name, joins the first one's network without a way out the first did not have. On a daemon that may not be this host's, no network counts as made in the directory. Under `--strict-screen`, a `docker run` container gets the same check of every network it joins (`Container.network_names`: `run` takes `--network` more than once): docker's default bridge as `network_mode: bridge`, and a network by name as an external network, unless the current directory's compose project made it (`inspect.own_networks`: compose's labels and name, and every container of the project made from the current directory). Such a network passes if it is internal or bridge is allowed, as it would for the project's services, so a network made by plain compose opens no way out.
- Tests: unit `test_hardening.py::test_the_networks_the_project_makes_become_internal_unless_bridge_is_allowed`, `test_policy.py::test_a_network_that_is_not_internal_is_refused_unless_bridge_is_allowed`, `::test_network_mode_bridge_is_refused_unless_bridge_is_allowed`, `::test_external_networks_are_allowed_where_the_config_names_them`, `::test_a_containers_network_is_judged_as_a_services_network_mode`; e2e `test_e2e_docker_audit.py::test_the_default_bridge_fails_a_strict_audit_unless_allowed`, `::test_a_network_by_name_fails_a_strict_audit_unless_allowed_networks_lists_it`, `::test_a_network_of_this_directorys_project_passes_a_strict_audit_if_internal`, `::test_every_network_of_a_strict_audit_is_judged_not_only_the_first`; unit `test_docker_cli.py::test_a_strict_run_may_join_a_network_of_the_current_directorys_project`, `test_projectscreening.py::test_a_project_may_join_an_internal_network_of_the_project_in_its_directory`.
- Host access: an internal network still reaches the host's address on its own bridge, as docker intends; what the host serves there is docker-fw's to decide. `host-gateway` in `extra_hosts` resolves to docker's default bridge, which an internal network cannot reach, so hardening maps it to the host's address on the service's internal network, and pins that network's subnet so that the address is known in advance (`hostgateway.changes`). Tests: unit `test_hostgateway.py`, `test_projectscreening.py::test_host_gateway_on_an_internal_network_resolves_to_the_hosts_address_there`; e2e `test_e2e_compose_mounts.py::test_host_gateway_resolves_to_the_hosts_address_on_the_internal_network`.
- Published ports: docker does not publish the ports of a service that is only on internal networks. A forwarder publishes them, on 127.0.0.1 (E7); dockscreen warns about the ports that nothing publishes (`ports.unpublished_notices`), and `compose forward` forwards those from 127.0.0.1 unless the command line names another address (`compose_forward`). Tests: unit `test_ports.py`, `test_compose_forward.py`, `test_compose_list_ports.py`; e2e `test_e2e_compose_ports.py`.
- Known gaps: dockscreen does not check what an external network reaches; `docker run` puts its container on docker's default bridge, as the command line asks.

## Ways in and out of the project's networks

Goal: a container that sends what it can read to the attacker (exfiltration), reaches the LAN, the host or another project, or receives connections it should not. The networks that dockscreen makes internal reach nothing outside the project (N4). The squids and the `--proxy` network give them a way out, and the forwarders a way in; these scenarios are about those. A compromised container is one that runs the attacker's code, whether the project put it there or someone broke into a service.

### E1. Leaving past the proxy

The container ignores `HTTP_PROXY` and connects to the internet, the LAN or the host directly.

- Defense: the services are on internal networks only; the squid, or the `--proxy` network, is their only way out. A service on a network that reaches outside some other way gets no proxy variables, and needs none (`egressproxy._has_no_other_way_out`). dockscreen asks docker whether the `--proxy` network is internal, and adds nothing if it is not (`projectscreening._proxy_changes`). `network_modes` can still allow `bridge` or `host`, and `allowed_networks` an external network, which reach outside past the squid; `egress_filter` in the config file, or `--egress-filter PATH` for one run, takes those away, whatever else the config file allows, and refuses an external network that docker does not show internal (`Screener.policy`, `projectscreening._outside_networks`).
- Tests: e2e `test_e2e_compose_proxy.py::test_a_service_on_a_network_made_internal_reaches_only_what_its_squid_allows` (past the proxy fails); unit `test_projectscreening.py::test_a_proxy_that_is_missing_or_not_internal_is_a_warning_and_changes_nothing`, `::test_the_proxy_itself_on_a_network_that_reaches_outside_gets_no_proxy_variables`, `::test_the_egress_filter_allows_no_bridge_whatever_the_config_allows`, `::test_the_egress_filter_refuses_an_external_network_that_is_not_internal`.
- Known gaps: under an egress filter, an external network that is internal passes, and may hold a proxy of its own with other rules than the filter's. The host's address on the internal network stays reachable, for `host-gateway`; docker-fw decides what the host serves there.

### E2. Exfiltration through the squid

The container sends data through the squid: in requests to a host that the squid config allows, through `CONNECT` to a port other than 443, or to a LAN address or the host, which the squid reaches from its bridged network.

- Defense: the squid config decides what passes; dockscreen only makes the squid the network's one way out. It uses the config only if nothing but you or root can change it and the squid, which runs as `nobody`, can read it (`config.squid_config_problem`).
- Tests: unit `test_config.py::test_a_squid_config_that_others_can_change_or_squid_cannot_read_is_a_problem`, `test_projectscreening.py::test_a_squid_config_that_cannot_be_used_is_a_warning_and_adds_no_squid`; e2e `test_e2e_compose_proxy.py::test_a_service_on_a_network_made_internal_reaches_only_what_its_squid_allows` (a denied host).
- Known gaps: an allowed host that accepts uploads (a code host, a paste site) carries data out, and dockscreen cannot tell. A squid config without the usual `Safe_ports` and `SSL_ports` rules lets `CONNECT` tunnel to any port of an allowed host, and one that allows addresses rather than domains lets the container reach the LAN or the host through the squid, unless docker-fw stops the squid there as it stops any container. A squid config with `dst` ACLs resolves the requested name before it decides, so a name under a domain that the attacker controls carries data to that domain's DNS server even if the request is denied.

### E3. A relay between networks

The project keeps two services apart on networks of their own. A compromised container on one uses the squid or the forwarder to reach the other.

- Defense: one squid and one forwarder per network, each on a bridged network of its own (`dockscreen-outside-KEY`, `dockscreen-inbound-KEY`), so neither sits on two of the project's networks, and two of them do not share a network (`egressproxy.Squids`, `portforwarder.Forwarders`). A forwarder only connects to the services and ports that its config names.
- Tests: unit `test_projectscreening.py::test_each_network_made_internal_gets_a_squid_of_its_own_as_the_services_way_out`, `test_portforwarder.py::test_tcp_ports_with_a_host_port_go_through_the_forwarder_of_the_services_first_network_made_internal`.
- Known gap: with `--proxy`, the services of every network join the one proxy network instead, where they reach each other (E6).

### E4. Taking the place of dockscreen's services

The project names a service `dockscreen-squid-default` or `dockscreen-forwarder-default`, or a network `dockscreen-outside-default` or `dockscreen-inbound-default`, so that dockscreen's definition merges into its own: a squid with the project's image, or a forwarder network that the project configures.

- Defense: the policy refuses a project's services and networks whose names start with the prefixes that dockscreen keeps (`projectrules.RESERVED_PREFIXES`). dockscreen adds its services only after the final check, so the project's policy does not judge them, and the project cannot shape them (`LoadedProject.with_own_services`).
- Tests: unit `test_policy.py::test_the_names_that_dockscreen_keeps_for_its_own_services_and_networks_are_refused`, `test_projectscreening.py::test_a_project_may_not_use_the_names_of_the_squids`, `::test_the_squids_are_not_judged_by_the_projects_policy`, `::test_the_forwarders_are_not_judged_by_the_projects_policy`.
- Known gap: the key of the `--proxy` network in the project, `dockscreen-proxy`, is not reserved: a project network of that name gets the proxy's name and `external: true` merged into its own keys.

### E5. Breaking into the squid or the forwarder

A compromised container exploits a flaw in squid or HAProxy. Both are on a bridged network, so a compromised squid or forwarder reaches the internet, the LAN and the host.

- Defense: both images are pinned by digest; both run unprivileged (squid as `nobody`, HAProxy as its image's `haproxy` user), without capabilities and with no-new-privileges; the squid's root file system is read-only, and its config is mounted read-only (`egressproxy.squid_service`, `portforwarder.forwarder_service`). docker-fw keeps their bridged networks from the host and the LAN.
- Tests: none that attack them.
- Known gap: the forwarder's root file system is writable, since compose copies its config into the container, which docker refuses for a read-only one.

### E6. The shared network of `--proxy`

With `--proxy NETWORK`, the services on the networks that dockscreen made internal join that one network, from every project that names it. A compromised container then reaches the services of other projects on that network, and those of its own project's other networks. A project can also name a service after the proxy's host name (`proxy` in `http://proxy:3128`): on the shared network, that name resolves to the proxy and to the project's container, which then receives a share of the other projects' proxy requests, all of plain HTTP and the host names of HTTPS.

- Defense: none. dockscreen only checks that the network is internal (E1).
- Known gap. A network of the proxy's per project, or per internal network, as the squids have, would close it; so would refusing a service named after the proxy's host. Until then, use squids for projects that must stay apart.

### E7. Ports on the LAN

```yaml
services: {web: {image: nginx, ports: ["8080:80", "0.0.0.0:8443:443"]}}
```

`8080:80` alone means every address: other hosts on the LAN, a hotel's or a conference's included, reach the service.

- Defense: hardening publishes a port that names no address on 127.0.0.1 (`hardening._loopback_port_substitutions`), with `bridge` allowed too, and the forwarders publish on the address that the port names. The policy refuses a port that names an address other than loopback, `0.0.0.0` and `::` included, unless `publish_addresses` lists it (`ServiceRules._check_ports`).
- Tests: unit `test_hardening.py::test_ports_that_name_no_address_are_published_on_loopback_even_with_bridge_allowed`, `test_policy.py::test_ports_may_name_only_loopback_or_an_address_that_publish_addresses_allows`; e2e `test_e2e_compose_forwarder.py::test_a_published_port_is_reached_on_loopback_through_the_forwarder`, `::test_with_bridge_allowed_docker_publishes_a_port_that_names_no_address_on_loopback`, `::test_a_port_on_another_address_is_refused_unless_the_config_allows_it`.
- Known gaps: every local user, and every container with the host's network, reaches the ports on 127.0.0.1. `docker run -p` is the command line's, and dockscreen leaves it alone.

### E8. Catching connections meant for a local service

```yaml
services: {db: {image: postgres, ports: ["5432:5432"]}}
```

The project publishes the port of a service that you run on this host, or start now and then: a database, a model server, a development tool's API. While yours is not running, the project's container takes the port on 127.0.0.1, and your clients connect to it with their passwords and tokens; a fake server can ask a client for its password in clear. When yours starts later, it cannot bind the port.

- Defense: none beyond the notice that names each published port before the run (`Forwarders.notices`). Before the forwarders, the ports of a project on internal networks were not published at all; now they are by default.
- Known gap. `forward_ports = false`, for all projects or one, returns to unpublished ports. A list of the host ports that a project may publish would close the gap without that. Ports below 1024 are refused unless the config allows them ([E10](#e10-ports-that-only-root-may-listen-on)).

### E9. Names through the DNS

A container on an internal network asks docker's DNS (127.0.0.11) for a name under a domain that the attacker controls, with data in the name. If docker forwards the query to the host's resolvers, the data leaves without any connection.

- Defense: none of dockscreen's. Whether docker forwards queries from an internal network to the host's resolvers is docker's choice.
- Tests: none; no test checks what docker does.

### E10. Ports that only root may listen on

```yaml
services: {dns: {image: dnsmasq, ports: ["53:53/udp", "53:53"]}, web: {image: nginx, ports: ["80:80"]}}
```

A user needs root to listen on a port below 1024, but docker listens for the project. While the host's own service on such a port is not running, or listens on another loopback address, the project takes it on 127.0.0.1: a resolver on 53, an ssh server on 22, a web server on 80, a print server on 631. Local clients trust such a port more than a high one, since no user could have taken it.

- Defense: the policy refuses a host port below 1024 unless `privileged_ports` lists it, every port of a range included (`ServiceRules._host_port_problems`), and a host port that is neither a port nor a range.
- Tests: unit `test_policy.py::test_ports_may_publish_a_host_port_below_1024_only_if_privileged_ports_allows_it`, `::test_a_host_port_that_is_not_a_port_is_refused`.
- Known gap: `docker run -p` is the command line's, and dockscreen leaves it alone. Ports from 1024 up remain E8.

## dockscreen itself

### D1. Forged output

A mount source, image name or service name with a newline, ANSI escapes or bidi overrides, to forge a "passed" line, hide a refusal, or inject keys into the `harden` override the user saves.

- Defense: dockscreen escapes everything from a project or an image before printing it (`messages.printable_text`); `harden` escapes comments and quotes names and keys (`compose_harden._render`).
- Tests: unit `test_text.py::test_refusal_output_cannot_forge_lines_or_move_the_cursor`, `::test_newline_in_untrusted_text_cannot_leave_the_patch_comment`, `::test_patch_quotes_unusual_keys`; e2e `test_e2e_escaping.py::test_a_mount_source_cannot_forge_a_verdict`, `::test_bidi_overrides_are_shown_as_text`.

### D2. The config, or the docker binary, from the project

dockscreen trusts the config file completely, and finds the real docker on `PATH`.

- Defense (`host.config`, `host.runtime`): the config file and every directory above it must be owned by the user or root, and writable by no one else. dockscreen ignores a relative `XDG_CONFIG_HOME`. `docker` in the config must be an absolute path. dockscreen skips empty and relative `PATH` entries, with a warning. Strict modes cannot stop an agent that runs as the user; only a root-owned file in `/etc` does.
- Tests: unit `test_config.py::test_strict_modes_refuse_what_someone_else_could_have_written`, `test_runtime.py::test_empty_and_relative_entries_are_never_searched`; e2e `test_e2e_dispatch.py::test_a_config_file_others_could_have_written_stops_everything`, `::test_empty_and_relative_path_entries_are_skipped_and_warned_about`.

### D3. Another daemon

`-H`, `--context`, `DOCKER_HOST` or a current context whose address is not a unix socket: ids and paths of this host mean nothing on another daemon.

- Defense: refused (`docker.is_remote`, `Policy.check_daemon`).
- Tests: unit `test_docker_cli.py::test_remote_daemons_are_refused`; e2e `test_e2e_docker_run.py::test_a_daemon_that_may_not_be_this_hosts_is_refused`.

## Not covered on purpose

- Requests on your own command line (`docker run -v /:/mnt --privileged`): you can call docker directly anyway. `audit` points such a request out, and `--strict-screen` refuses such a request.
- Clients that use the docker socket directly: IDEs, scripts, other tools.
- Network exposure: `extra_hosts`, `dns`, and `ports` beyond the address they are published on (E7).
- `${VAR}` interpolation that copies values from your shell into the config.

## Missing tests

- H3: `include` and `extends` of outside or remote files; `subpath` with `..`.
- P2: unit tests for `uts`, `userns_mode` and `cgroup` (e2e covers them).
- N3: IPAM drivers and bridge options.
- T1: an e2e test that actually moves a tag between check and run.
- E2: an e2e test that `CONNECT` to a port other than 443 of an allowed host fails with the usual squid rules.
- E9: whether docker's DNS answers external names on an internal network.
