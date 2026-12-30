# dockscreen design

Audience: people who change dockscreen or review its security. Users want the README.

## Purpose

`docker compose up` on a project you just cloned gives that project the docker daemon's access: in effect root on the host. The same goes for `docker run` on an image you just pulled. dockscreen is a wrapper for `docker`, and can be installed as `docker`. It refuses a project or an image that would reach outside its own directory or run with privileges, and adds hardening defaults to the rest. It passes everything it does not need to look at to the real docker unchanged.

## Threat model

| Party | Trusted | Reason |
|---|---|---|
| Compose project: compose files, `.env`, env files, `include` and `extends` fragments, build contexts | no | it is the code you just cloned |
| Images, including their `/etc/passwd` and `/etc/group` | no | anyone can publish one |
| Your command line | yes | anyone who controls it can call `docker` directly |
| Your shell environment | yes | same reason; it does not configure dockscreen, though |
| The config files, `/etc/dockscreen/config.toml` and `~/.config/dockscreen/config.toml` | yes, if only you or root can write them | they are the only place that widens the policy |
| The squid config that `egress_filter` or `--egress-filter` names | yes, if only you or root can write it | it decides what leaves the project's networks |
| The squid and HAProxy images that dockscreen adds | yes, pinned by digest | they stand between the project and the outside; a pull cannot replace them |
| The docker daemon and the real `docker` binary | yes | they are the protected system |

Who a container runs as is the core of the policy; see [Users and groups](#users-and-groups).

Out of scope:

- Network exposure (`extra_hosts`, `dns`), and `ports` beyond the host address they are published on.
- Anything chosen on the command line (`run -v`, `exec --privileged`).
- `${VAR}` interpolation copying values from your shell into a container.
- Clients that talk to the docker socket directly: scripts, IDEs, other tools. dockscreen is a wrapper, not a daemon plugin.

## Approach

1. Let docker parse its own input. dockscreen never parses compose files or mirrors `docker run`'s option handling to decide safety. It takes the real tool's own reading (`docker compose config`, `docker create` then `docker inspect`) and checks the result.
2. Check exactly the thing that runs. For compose, dockscreen writes the checked config to a file and hands it to compose as its only input. For `docker run`, it checks the container docker created before starting it.
3. Allowlist, fail closed. dockscreen refuses a compose key that is not on its lists, so a new Compose feature stays denied until someone reviews it. Any error while inspecting counts as a refusal.
4. Decide users by ids, never by names. Docker resolves names in the image's own `/etc/passwd`, which the image controls; dockscreen resolves names on the host and hands docker numbers.
5. Fix the problems that have a safe fix, refuse the rest. dockscreen adds missing hardening, runs an image that would run as root as the default user, and refuses everything else with a message that names the way forward.
6. The config file is trusted completely, so dockscreen reads it only when no one but its owner or root can have written it.

## Users and groups

Who a container runs as is the decision dockscreen spends most of its effort on. Root is rare and strictly opt-in. Running as the invoking user ("me") is common and easy, but never automatic. Every substitution is visible.

### Sources of ids

| Source | Trusted | Checked |
|---|---|---|
| Command line: `--user`/`-u`, `--as`, `--as-me`, `--allow-me` | yes | form only (see [Forms](#forms)) |
| Config file: `user`, `default_user`, `default_home`, `nobody_range`, at the top level and in image and project sections | yes | the file's ownership and permissions (see [Configuration](#configuration-and-options-config)) |
| Compose file: `user:`, hook `user:`, including values from `.env` | no | all rules |
| Image: its `USER`, `/etc/passwd` and `/etc/group` | no | all rules |

### Terms

- **the invoking user**: the user who runs dockscreen, whose command line and shell it trusts. Elsewhere "the user"; this name keeps them apart from the user a container runs as.
- **me**: the invoking user's real uid and gid.
- **nobody range**: ids any project or image may use, mounts or not. `nobody_range`, 65530–65534 by default.
- **default user**: the replacement for an image's root user. `default_user`, 65534:65534 by default. It also gets `HOME` set to `default_home`, which is `/tmp` by default, because the image's own `HOME` is root's. This does not happen when the default user is root, or when `default_home` is `""`. A `HOME` that the command line, an env file or the service sets stays. For `docker run`, a `HOME` in the created container that differs from the image's `ENV` counts as set by the invoking user. The image's own user and a configured user keep the home that docker finds in passwd.
- **configured user**: a `uid:gid` that `user` sets in the config file, at the top level or in the image's or project's section.
- **allowed ids**: the nobody range, the default user, the uids and gids of `allowed_users`, the uid and the gid of the configured user that applies to the service, and me when `--allow-me` was given. Each id is allowed on its own: with a configured `900:900`, `900:65534` passes too. A top-level `user` makes its ids allowed for every service of every project.
- **host mounts**: bind mounts, devices, `volumes_from`, secrets and configs, and a named volume whose `driver_opts` mount a device or a host path (`mounts.service_reaches_host`, `mounts.container_reaches_host`). Other named volumes and tmpfs are not host mounts.

### Forms

| Form | `--user`, `-u` | `--as` | `user:`, hook `user:` | Meaning |
|---|---|---|---|---|
| `uid:gid` | yes | no | yes | as given |
| `uid` alone | no | no | no | refused: docker would take the group and supplementary groups from the image; deriving them here would change the value's meaning |
| `name` | no | yes | yes | an account on this host, with its primary group |
| `name:group` | no | no | yes | account and group on this host |
| `${UID}:${GID}` and other variables | | | yes | interpolated by compose first, then read as the resulting form |

`--user` and `-u` take numbers only, so that a value dockscreen accepts means the same to docker. Docker resolves a name in the image, or for `exec` in the running container's `/etc/passwd`, which the container may have rewritten; resolving it on this host instead would quietly give `--user` a meaning docker does not have. dockscreen refuses a name, with a pointer to `--as`.

dockscreen resolves names in `--as` and `user:` on this host, through NSS, and refuses a name unknown here, even if the image defines it (`user: node`, `user: postgres`). Docker never sees a name: dockscreen pins every user that runs as numeric `uid:gid`, and with a numeric group docker adds no supplementary groups from the image.

### Ids the project and the image may not choose

These rules apply to the uid, the gid and every supplementary gid, from `user:`, hooks and the image. Allowed ids are exempt.

| Id | Reason |
|---|---|
| 0 | root is never the project's or the image's choice |
| a user or group on this host (NSS) | the container would share that account's kernel limits (processes, inotify watches), and would own that account's files in anything it mounts |
| in `/etc/subuid` or `/etc/subgid`, any owner | files with these ids belong to rootless containers on this host |
| 65535 or 4294967295 | `(uid_t)-1`: many tools read it as "no id" |
| anything else, with host mounts | the id decides which host files the container can write, so it must be an allowed id |

With rootless docker, the ids in a container are not ids of this host. Container uid 0 is the invoking user, and uid N (N >= 1) is the Nth id of the user's lines in `/etc/subuid` (gids: `/etc/subgid`), in file order. `host.idmapping.IdMapping` holds this translation; it asks the daemon (`docker info`, `name=rootless` in the security options) the first time a rule needs it. The rules then change:

- the account and subordinate-range rows do not apply, because those ids name nothing on this host;
- 0 is refused as the invoking user's own id ("you"), and `--allow-me` allows it. The ids that stand for the invoking user inside a container (`Runtime.container_me`) are then 0:0, for `--as-me`, `--allow-me` and the `UID` and `GID` that compose gets;
- an id beyond the user's subordinate ranges is refused, because docker cannot start a process with it;
- the access check for a bind mount (`util.fileaccess`) judges the mapped ids. A container user that is not root is a subordinate id that owns nothing, so it reads and writes only what the mode gives to "other".

### Deciding the user

Compose services:

1. **The service sets `user:`.** dockscreen resolves it (see [Forms](#forms)) and the rules check it. If they refuse it, dockscreen refuses the run: the project asked for this id, so there is no fallback.
2. **No `user:`, and a configured image user applies** (see below): that user, root included, without a notice.
3. **No `user:` otherwise:** the image's own user.
   - root in any position (uid, gid or a supplementary gid): the default user, with a notice;
   - anything else: the rules check it with the service's mounts, and a refusal stops the run.

Hook users follow step 1. Services that will not start get the default user, so a mistake about which services start fails safe.

`docker run`, and `docker compose run` for the service it names: docker gets a user from the command line as given. Otherwise, steps 2 and 3 apply.

`docker start` and `restart`: an existing container cannot be rewritten. So dockscreen refuses a container whose user steps 2 and 3 would replace or refuse. Docker does not record where it created a container, and the container's labels prove nothing, since its image can set them. So the policy judges the container without a directory: no project section of the config file applies, and under `--strict-screen` only the configured `mount_dirs` allow its bind mounts. Compose `start` and `restart` take no user, and dockscreen does not check them: they start containers that `up` or `create` made.

`exec` (`docker exec`, `compose exec`): docker gets a user from the command line as given. Without one, the process runs as the container's own user. If dockscreen started the container, it checked that user then.

### Image and project sections

An image section (`[images."REPOSITORY"]`) names a repository: it trusts the image's maintainer, not one image. An image section applies when all of these conditions hold:

- The repository is the same after normalisation: dockscreen fills in registry and namespace as docker does, so `mariadb` means `docker.io/library/mariadb` and does not match `evil.example/mariadb` or `someone/mariadb`. The tag plays no part.
- Docker pulled the image from that repository: the image's `RepoDigests` contain an entry for that repository. A project, or an earlier run, can build or tag a local image under any name, and such an image has no repo digest for the repository.
- The service has no `build:`.

`audit` gives the reason when a section for the repository exists but did not apply.

The policy checks run before the images are pulled, so they apply the section that the image name points to (`sections.repository_for_name`). Once the images are there, three things happen:

- `serviceinfo._find_section_images` records where each image was pulled from (`project.ServiceImages`).
- From that record, the policy for the project takes the section that each image proves (`Screener.project_policy`, `Screener.section_for`).
- The check of the config that will run (with `Decisions.policy`) applies only those sections. So dockscreen refuses a service that passed on the name alone, if its image does not prove the section.

A project section (`[projects."DIRECTORY"]`) applies when the project directory is that directory or below it. For `docker run` and `audit`, the current directory takes the place of the project directory. dockscreen compares the directories after resolving symlinks.

`sections.effective_settings` applies the top level, then the image section, then the project sections, outermost first. A single value replaces the one before; a list is added to the one before. The settings depend on two things. The first is the scope in which a command screens its targets (`Screener`: the invoking user, this host and `--allow-me`). The second is where the target is: a project's directory, or the current directory for a container that a command line runs. `Screener.policy(directory, section)` is the one way to get a policy with those settings. The method `Screener.project_policy(project)` also returns one policy per service (`Policy.per_service`).

### Command-line options

| Option | Where | Effect |
|---|---|---|
| `--user uid:gid`, `-u uid:gid` | `docker run`, `create`, `exec`, `audit`; compose `run`, `exec` | that user, as given |
| `--as NAME` | the same | `--user=uid:gid` of that account on this host |
| `--as-me` | the same | `--user=` my `uid:gid` |
| `--allow-me` | before `compose` or between `compose` and its subcommand, or before `run`, `create`, `start`, `restart` and `audit`; `exec` and the other docker commands refuse it | me becomes an allowed id: in `user:` (literal, name or `${UID}`), and as an image's own user |
| `--proxy NETWORK[.HOST][:PORT]` | before `run`, `create` and `audit`, or between `compose` and its subcommand (`compose --proxy NETWORK up`), for `up`, `create`, `run`, `audit` (and `watch`, `scale`); the host defaults to the network's name, the port to 3128 | a running proxy on an internal network of its own: the container joins its network, and the services on the networks that dockscreen makes internal join it instead of getting squids; all get the proxy variables (`egressproxy.parse_address`, `Runtime.with_requested_proxy`) |
| `--egress-filter PATH` | between `compose` and its subcommand (`compose --egress-filter PATH up`), for `up`, `create`, `run`, `audit` (and `watch`, `scale`) | the squid config of the squids that dockscreen adds, instead of the `egress_filter` setting, as the projects' only way out (`Runtime.egress_filter_for`): `network_modes` is empty for the run, whatever the config file allows, so no `bridge` or `host` (`Screener.policy`); an external network must be internal as docker shows it (`projectscreening._outside_networks`); the config must pass strict modes and be readable by `nobody`, or the command is refused before anything runs; refused with `--allow-bridge` or `--proxy` (`ownoptions.value_refusal`). The host's address on the internal networks stays reachable, for `host-gateway`: what the host serves there is docker-fw's to decide. An external network that is internal may hold a proxy with other rules |
| `--allowed-networks NAME[,NAME...]` (or `PREFIX*`) | between `compose` and its subcommand (`compose --allowed-networks NAME up`), for `up`, `create`, `run`, `audit` (and `watch`, `scale`) | the names are added to the top-level `allowed_networks` for the run (`Runtime.with_allowed_networks`), so the project may join those networks as if the config file listed them; under an egress filter, docker must still show them internal (`projectscreening._outside_networks`) |
| `--as NAME`, `--as-me` | after `compose` and before its subcommand (`compose --as NAME up`), for `up`, `create`, `audit` (and `watch`, `scale`); every other subcommand refuses them, and refuses both together | the services that choose no `user:` run as that user, instead of as their images choose; a service or hook whose user is another one outside the nobody range is refused (`runoptions.project_user_patch`); a service that chooses the same user gets it from the command line too. A user from the command line, which the policy trusts: what the id rules object to in it, such as a local account, is a warning, and `allowed_users` accepts it |

`--as`, `--as-me` and `--allow-me` are dockscreen's own: docker and compose never see them. The user options go after the subcommand and before the image, service or container.

Before a compose subcommand, `--as` and `--as-me` choose the user of the services that leave it to their images. A service's own `user:` is the project's choice for this deployment, such as who owns its volumes, while an image's user is a default for any deployment: so `--as` replaces the image's user, and refuses a service that chooses another. A project can also say which services run as the invoking user with `user: "${UID}:${GID}"`; dockscreen passes `UID` and `GID` to compose as the real ids, overriding any values already set, and the rules refuse these ids unless `--allow-me` or `--as-me` was given.

### Notices

dockscreen announces every change it makes to the things it runs, as a notice (`notice.Notice`). The notice's severity sets the mark of its line: cyan for info, yellow for a warning (check this). A reason to stop a command is a finding (`finding.Finding`), marked red; its kind is refused or failed. The mark is a coloured `●`. Without colour (in a pipe, or with `NO_COLOR`) the two marks look alike, so the words alone must name the outcome.

For compose, each change to a key of a service is a `projectpatch.Substitution`. Two sources make substitutions: hardening (`hardening.changes`, with names resolved by `Policy.resolve_user_names`, and then `hostgateway.changes`), and the users and pins of the images (`Policy.user_changes`, kept in `decisions.Decisions.changes`). The definition that runs is the resolved one, with all of these substitutions made in that order: `projectscreening.finish` joins the patches and applies them in one step (`projectpatch.ProjectPatch`). Info notices of the same kind share one line, which names their services (`projectpatch.SubstitutionGroup`).

A message has two parts: the facts, and an optional help part that suggests a next step. dockscreen shows the help part after ` - ` only in helpful mode: with `--helpful` or `--verbose` before the subcommand, or for the `audit` commands. dockscreen does not point at `--helpful` in its messages: other tools forward them where the option means nothing. The help of `dockscreen` and of `dockscreen compose` lists it. `--verbose` is dockscreen's own there, because passing it on would make docker and compose noisy. Refusal reasons carry their help the same way (`finding.Finding`). So do messages that stop nothing (`notice.Notice`); both also name their subject. Some reasons built inside the policy checks (the SELinux label, `--allow-me` for your own id) still have their hint in the text.

- **routine** (cyan): a default added where nothing was set (`cap_drop`, `security_opt`, `--cap-drop`, `--security-opt`), a name resolved to ids, a checked image user passed on as numbers, an image pinned by id with `pull_policy: never`. These rarely change the thing's behaviour. The defaults can still break a program that needs a capability or a setuid binary, and the line says so.
- **check this** (yellow): a change that can alter behaviour: an image's root user replaced by the default user, a service that is not started getting the default user regardless of its image's choice, a `cap_drop` or `security_opt` the project set itself that dockscreen extends.

- The default user replaced an image's root user: one line per service, on every run.
- The configured default user is root: one line on every run.
- A configured image user, root included: a routine line per run, `audit` lists it too.
- A name resolved on this host (`--as`, `user:`): one line naming the ids.

## Mechanisms

The code is in layers, one package each, and each package imports only its own modules and the packages before it (`tests/test_layering.py` checks this). The docstring of each package (its `__init__.py`) lists its modules by purpose, the work it leaves to other packages, the constraints on its modules, and the exceptions to them.

In this context, the term "screening" refers to the process of checking one target (a compose project, a container, a bake definition) before dockscreen hands it to docker. It involves gathering the target's facts through docker and having the policy judge them. Each `*screening` module in `screen` screens one kind of target, and a command has its targets screened before it runs anything.

Layer overview:

1. `util`: the shared vocabulary: ids, command lines and dockscreen's own options in them, and `messages`, the one place that writes to the terminal.
2. `model`: the targets that the policy judges (projects, containers, images, builds), the host paths that their mounts reach, and the origins of their values (`origin`). These are built from data given to them, without reaching the host or docker. What is known about the thing being checked belongs to it, not to the policy: its location, its daemon, the origins of its values, its reach into host files.
3. `host`: this host, the user and the config file, and the one way to reach docker. It raises a failure (`DockerError`) and leaves judging it to the policy.
4. `policy`: the rules, grouped by subject in `rules`, behind one facade (`Policy`); the decisions and verdicts they give; the changes that the policy works out for a target, held as patches (`hardening`, `projectpatch`, `commandlinepatch`); and the fixes `harden` writes out (`projectfixes`). It never calls docker.
5. `screen`: gathers docker's view of a target and the command line's view of it, and has the policy judge them, in the stages each kind of target needs (`projectscreening`, `containerscreening`, `bakescreening`, `userscreening`). It returns its findings, for the command to print.
6. `commands`: one module per command that dockscreen gates, named after the command. Each command module has its targets screened, prints the findings, and then hands over to docker or stops. Also here: the dispatchers that choose among the commands (`docker` for `docker`, `docker_compose` for `docker compose`); `projectrun`, which compose `up`, `create` and `run` share; and `helptext`.
7. The entry point, at the top of the package: `docker_cli`, which reads the command line, loads the runtime and hands both to `DockerCommand`.

dockscreen reads a command line one level at a time (`commandline.CommandLine`). Each level has the options before the command (`lead_args`), the command (`cmd`) and the arguments after it (`args`). dockscreen's own options before the command are taken out (`own_args`). The function `main_commandline` reads docker's level. The method `CommandLine.subcommand` reads the level of a command that has commands of its own, such as `compose -f a.yml up` or `buildx --builder b bake`. It keeps the dockscreen options given before the subcommand, and records the docker command line before it (`prefix`), so that the whole command line can be handed on (`full_argv`).

The `docker` and `docker compose` dispatchers are built alike. A command object (`commands.docker.DockerCommand`, `commands.docker_compose.ComposeCommand`) holds a command line and the runtime. It gives help (`_help_request`, `show_help`) before anything else, also under `--strict-screen`. Then it hands the command to its module in `commands`, and hands everything it does not screen to the real docker. Each dispatcher has one table, `COMMANDS`, with an entry per command (`commandentry.CommandEntry`): its gate, its help, whether it supports `--strict-screen`, whether it judges containers and so takes `--allow-me` and `--allow-bridge`, whether it needs arguments, and whether `docker container` has it too. A command not in the table goes to docker or compose unchanged through `commandentry.PASSTHROUGH`, as does a help request after dockscreen's own help. Dispatch, the refusals of those options and the help lists all come from the table. Both dispatchers apply `--allow-me` and `--allow-bridge` to the runtime they hand on (`ownoptions.apply`), so every policy the command builds sees them; a gate called without the dispatcher must apply them itself. The dispatcher reads `docker container run` and the other gated commands after `container` as their short form (`commands.docker._short_form`). `docker dockscreen version` is dockscreen's own (`docker_dockscreen`): a probe that the real docker refuses, so a tool can find out whether dockscreen wraps the docker it calls, and which features it has (`docker_dockscreen.FEATURES`), before it passes dockscreen's own options. `docker dockscreen install` and `uninstall` create and remove the `docker` symlink (`host.wrapperinstall`). When dockscreen is called by its own name (`docker_cli.main` tells from `argv[0]`), the dispatcher reads a word that an entry claims (`CommandEntry.direct_commands`) as that entry's first argument (`commands.docker._direct_form`), so `dockscreen install` needs no second `dockscreen`; only words docker has no command for are claimed. `docker version` is gated too (`docker_dockscreen.docker_version`), to print dockscreen's own section before docker's, unless `--format` asks for output that scripts read.

A command's module has these functions:

- `gate(cli, runtime)` takes the command line, with the command as its `cmd`. It checks, and then runs the checked target, without reading its input a second time.
- `check`, where the check stands on its own, returns the checked target and the reasons it may not run.
- `audit`, where dockscreen has an audit of the command, checks and reports.
- `help(name)` returns the help of each command that the module implements (`helptext.HelpTopic`). The dispatcher's `COMMANDS` names these help functions. dockscreen's own compose commands take their help from their function's docstring, up to its `Parameters:` list (`helptext.command_topic`).

The dispatcher refuses `--strict-screen` for a command whose entry does not support it, and for everything it does not screen. `runargs` and `userargs` read the arguments of `run`, `create` and `exec`. The commands use `docker.is_remote` to refuse a daemon that is not this host's. They use `userscreening.screen_user_options` to have the policy judge and resolve the users that the command line gives, in one step.

### Sequences

The diagrams below show the calls that three commands make, from the user's command line to the real docker. The lanes are the layers: the command module (`command`), the screening code in `screen`, the `Policy`, and the real docker binary (`docker`), which stands for the daemon too. Each call names the function that makes it. A report that stops screening goes back to the user with exit status 1; the diagrams show it only where it is the outcome of a step. The dispatchers (`docker_cli`, `DockerCommand`, `ComposeCommand`) come first in every command, and the diagrams leave them out.

`docker compose up`, with the stages of `projectscreening` (see [Compose](#compose-commandsdocker_compose-composecommand-commandscompose_-inspect-hardening-policy-serviceinfo-imageusers-projectscreening)). The command is `compose_up` with `projectrun`; `create` and `run` take the same path through `projectrun.check_and_run`. The screening code is `projectscreening`, `inspect`, `serviceinfo`, `imageusers` and `Screener`. FILE is the generated config, in a private temporary directory.

```mermaid
sequenceDiagram
    actor User
    participant Cmd as command
    participant Screen as screen
    participant Policy
    participant Docker as docker

    User->>Cmd: compose up
    Cmd->>Screen: load_project
    Screen->>Policy: check_location
    Screen->>Docker: compose config (inspect.project)
    Docker-->>Screen: the definition
    Screen->>Docker: context show (is_remote)
    Screen->>Policy: hardening.changes
    Cmd->>Screen: check
    Screen->>Policy: check_project, check_daemon
    opt the project and the daemon passed
        Screen->>Docker: ps (working_directories)
        Note over Screen,Docker: the containers labelled with the project's name
        Screen->>Policy: check_project_name
    end
    Note over Cmd,Docker: A refusal stops here, before anything is pulled or built.
    Cmd->>Screen: decide
    Screen->>Docker: compose -f FILE config
    Docker-->>Screen: the config as compose reads FILE
    Note over Screen: A difference from the checked config fails the run (_read_back_problem).
    Screen->>Docker: config --services (prepare)
    Screen->>Docker: pull, build (_acquire)
    Note over Screen,Docker: by the project's pull_policy
    loop each started service that sets no user
        Screen->>Docker: create --pull=never (_look)
        Screen->>Docker: container inspect, image inspect
        opt needs_user_files
            Screen->>Docker: cp /etc/passwd, /etc/group
        end
        Screen->>Docker: rm
    end
    Screen->>Policy: decide_image_user (Screener.decide)
    Cmd->>Screen: finish
    Screen->>Policy: user_changes, check_project
    Cmd->>Docker: compose -f FILE up (run_child)
    Note over Cmd,Docker: with --project-directory and --project-name pinned
    Docker-->>User: exit status
```

`docker run` (`docker_run.gate`). The screening code is `runargs`, `userscreening`, `containerscreening` and `Screener`. dockscreen has the daemon create the container, so that the daemon reads the command line, and judges the container before anything starts it.

```mermaid
sequenceDiagram
    actor User
    participant Cmd as command
    participant Screen as screen
    participant Policy
    participant Docker as docker

    User->>Cmd: run IMAGE
    Cmd->>Docker: context show (is_remote)
    Cmd->>Policy: check_daemon
    Cmd->>Screen: runargs.parse
    Note over Screen: looks up the account that --as names
    Cmd->>Screen: screen_user_options
    Screen->>Policy: check_user_options, resolve_user_options
    Cmd->>Screen: create
    Screen->>Docker: create
    Note over Screen,Docker: with --cap-drop=ALL and no-new-privileges before the user's options
    Docker-->>Screen: container id
    Screen->>Docker: container inspect
    Note over Screen: _verify_split compares the image and command with the reading of runargs.
    Screen->>Docker: image inspect (look)
    opt needs_user_files
        Screen->>Docker: cp /etc/passwd, /etc/group
    end
    Screen->>Policy: decide_image_user (assess)
    alt the policy refuses the user
        Cmd->>Docker: rm
        Cmd-->>User: refusal, exit status 1
    end
    opt --strict-screen
        Cmd->>Policy: check_container
    end
    opt the decision pins a user
        Cmd->>Docker: rm
        Cmd->>Policy: user_amendments
        Cmd->>Screen: create
        Screen->>Docker: create --user=uid:gid
        Screen->>Docker: container inspect
        Note over Screen: _verify_split again. The policy keeps the first decision.
    end
    Cmd->>Docker: start
    Docker-->>User: exit status
```

`docker exec` (`docker_exec.gate`). The screening code is `userscreening`. The command line is trusted, and dockscreen checked the container when it started it. So exec only replaces `--as` and `--as-me` by ids, after the policy has judged the form of the users. Then the real docker replaces the dockscreen process.

```mermaid
sequenceDiagram
    actor User
    participant Cmd as command
    participant Screen as screen
    participant Policy
    participant Docker as docker

    User->>Cmd: exec CONTAINER COMMAND
    opt --strict-screen
        Cmd-->>User: refusal, exit status 1
    end
    Cmd->>Screen: resolve_user_args
    Note over Screen: looks up the account that --as names
    Screen->>Policy: check_user_options, resolve_user_options
    alt the policy refuses a user
        Cmd-->>User: refusal, exit status 1
    end
    Cmd->>Docker: exec --user=uid:gid (execvp)
    Note over Cmd,Docker: The real docker replaces the dockscreen process.
    Docker-->>User: exit status
```

### Compose (`commands.docker_compose`, `ComposeCommand`, `commands.compose_*`, `inspect`, `hardening`, `policy`, `serviceinfo`, `imageusers`, `projectscreening`)

For `up`, `create`, `run`, `watch`, `scale` and `alpha`, dockscreen screens the project (`project.Project`) in stages (`projectscreening`). Each stage runs only once the one before it has passed. Each stage is a function that takes the previous stage's result, and returns either the next stage's input or the report that stops screening; it judges its findings with a check of its own. `load_project` returns a `LoadedProject`, `check` clears it (`ClearedProject`), `decide` takes only a cleared project, and `finish` makes the runnable project (`RunnableProject`). The types say which stage may follow which: dockscreen pulls or builds nothing for a project the policy did not clear, and runs nothing it did not check last.

1. `inspect.project` runs `docker compose config --format json --no-env-resolution --profile '*'`. It includes all profiles so that the policy checks a service named on the command line too. Without env resolution, compose 5.0 and later leave `env_file` and `label_file` paths visible to the policy instead of inlining their content; older compose drops them (Known gaps). dockscreen works out the project directory the way compose does (`inspect.locate`), and the policy judges it before dockscreen reads the config (`Policy.check_location`). The policy refuses a `.env` that sets `COMPOSE_FILE`, because it could send compose to a different directory than the one checked.
2. `hardening.changes` adds `cap_drop: [ALL]` and `no-new-privileges:true` where they are missing, and has the policy resolve names in `user:` and hook users to ids on this host (`Policy.resolve_user_names`, with `hostusers.HostAccounts`); a name unknown here stays a name, which the policy refuses. It publishes the ports that name no host address on 127.0.0.1, not on every address as docker would, the LAN included, with `bridge` allowed too; the policy refuses other addresses unless `publish_addresses` allows them. It makes the project's networks internal unless `network_modes` has `bridge`. Then `hostgateway.changes` maps `host-gateway` in a service's `extra_hosts` to the host's address on the service's internal network, and pins that network's subnet (`ipam`), choosing a free one from `subnet_pool` if docker does not have the network yet. Only for such a service does `load_project` ask docker for its networks (`Docker.networks`) and read this host's routes (`routes.ipv4_routes`, skipped for another host's daemon). Then the networks that hardening made internal get a way out through a proxy (`egressproxy`), in one of two kinds. Networks that the project declares internal asked for no way out, and get none; neither do services with a `network_mode`. A service gets a proxy only if every other network of it is internal, so that the proxy is its only way out, and it gets `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`, in both cases, over the project's own values. NO_PROXY holds localhost and the project's services.
   - Squids that dockscreen adds, with the squid config that `--egress-filter` or `egress_filter` names: one squid service for each such network that has services to proxy (`egressproxy.Squids`), on that network under the name `dockscreen-proxy` and on a bridged network of its own (`dockscreen-outside-KEY`). That network is the internal network's way out, filtered by the squid config: a filtered bridge. One squid per network keeps squid from relaying between networks that the project keeps apart, which a squid on several of them, or squids sharing a bridged network, could. The squid is abox's: a pinned `ubuntu/squid` image, run as `nobody`, with no capabilities, read-only, its config mounted read-only. The services reach squid on the port of the squid config's first `http_port` line, or on 3128, with a warning, if dockscreen finds none there; it does not follow `include` (`config.squid_http_port`). The squid config must pass strict modes, as the config file does, since whoever can change it chooses what squid lets through, and `nobody` must be able to read it; otherwise the project is refused (`projectscreening._unusable_filter`, `config.squid_config_problem`). The squids are dockscreen's own services, not the project's: they are added to the project that will run after the final check (`finish`), with the services depending on them, healthy, so that compose starts them first, and the project's policy (`image_repos`, `mount_dirs`, `network_modes`) does not judge them. The policy refuses a project's own services and networks whose names start with the squids' prefixes. Without a squid config, an info notice says that the networks have no proxy.
   - A proxy on a network of its own, which runs outside the project, which `--proxy NETWORK[.HOST][:PORT]` names: the services on the networks that hardening made internal join its network instead of getting squids. The `[proxy]` of the config file names such a proxy too, for services that the project puts on its network itself, as an external network, and for `docker run` and `create` containers on its network (`--network`), which get the variables as defaults, before the command line's own options (`containerscreening.proxy_patch`). `docker run --proxy` puts the container on the proxy's network as well. dockscreen asks docker for the proxy's network first; if it is missing or not internal, which would bypass the proxy, the services or the container get nothing and the user a warning (`LoadedProject.notices`). The proxy's own service or container, on a network that reaches outside as well, gets no variables.

   The networks that hardening made internal also get a way in, for the ports that their services publish, which docker would not publish (`portforwarder`), unless `forward_ports` is false for the project. Each such network whose services publish TCP ports with a fixed host port gets a forwarder of its own (`portforwarder.Forwarders`): an HAProxy service, on that network and on a bridged network of its own (`dockscreen-inbound-KEY`), through which docker publishes the ports, on the address that each names, which is 127.0.0.1 unless `publish_addresses` allows another. It listens on the host port, which is unique on the host, and passes each connection on to the service by name, resolved through docker's DNS when it connects, so that it follows a recreated container: an inbound filtered bridge, the counterpart of the squid. One forwarder per network, and a bridged network per forwarder, for the reasons the squids have them: a forwarder on two networks would be a relay between them. A service gets a forwarder only if all its networks are internal and one of them was made internal by hardening, and its ports go through the forwarder of the first such network. Networks that the project declares internal get none, nor do UDP ports and ports without a fixed host port: those keep the warning that they are not published (`ports.unpublished_notices`). HAProxy is Docker Hub's official image, pinned by digest, run as its unprivileged `haproxy` user, with no capabilities; dockscreen writes its config from the project's ports, inline in the generated file (a top-level `configs:` entry with `content:`, which needs compose 2.23 or newer). Its root file system is not read-only, since compose copies such a config into the container, which docker refuses for a read-only one. The services lose the ports that the forwarders publish. The forwarders are dockscreen's own services, added after the final check with the squids (`LoadedProject.with_own_services`), and the policy refuses a project's own services and networks whose names start with their prefixes. The services see the forwarder as their client, not the real peer, and `docker compose port` and `ps` show the ports on the forwarder; `list-ports` maps them back to their services.
3. `Policy.check_project` applies the allowlist (below), and applies the id rules (`Policy.id_problems`) to every id the project gives, and `Policy.check_daemon` refuses a daemon that may not be this host's. Services that set no `user:` are exempt for now: their user comes from the image (`origin.Origin.IMAGE`), which decides it.
   Once that passes, the policy also checks the project's name (`inspect.name_conflicts`, which calls `Policy.check_project_name` with the directories that `inspect.working_directories` gets from docker). If dockscreen cannot ask docker, that is a failure, not a refusal. The name is the project's choice (`name:`, or `COMPOSE_PROJECT_NAME` in its `.env`). It decides which volumes, networks and containers compose uses, replaces and removes. So the policy refuses a name that containers of other projects already have. The containers of a project, running or not, record the directory they were made from in their `com.docker.compose.project.working_dir` label. A container made from another directory, or one without the label, is a conflict. `-p` and `COMPOSE_PROJECT_NAME` in the environment are the user's choice, and dockscreen does not check them. `down`, `rm`, `stop`, `kill`, `restart`, `start`, `pause` and `unpause` get only this check, before compose runs. compose runs them from the generated file, with the hardening and the squids and forwarders that dockscreen adds (`LoadedProject.hardened_project_with_own_services`), so that they and their networks stop, start and go with the project's services; the project's own files lack them. For a project that cannot be loaded, compose gets the project's own files and says what is wrong with them, after a warning that dockscreen's services and networks are left alone (`compose_lifecycle.UNLOADED_NOTICE`).
4. `serviceinfo.prepare`, with `imageusers` for the images:
   - asks compose which services will start (`config --services`);
   - pulls their images by the project's own `pull_policy`, so automatic updates keep working;
   - builds the images of services with `build:` only when the command line asks for it (`--build`, `watch`), and otherwise refuses a service whose image is not built yet. Hardening replaces `pull_policy: build` by `missing`, so compose does not rebuild behind dockscreen's back either. A build runs the project's Dockerfile, which no rule reads;
   - for each service without `user:`, creates a container with `--pull=never` and looks at its image as far as the policy needs (`Screener.look`, which gives `project.ServiceImages`). The policy decides from these facts once, as for `docker run` (below). The decisions are the project's `Decisions` (`Screener.decide`);
   - skips the service that `run -u uid:gid` names: the command line chose its user.
5. `projectscreening.finish`, which makes the substitutions of `decisions.Decisions.changes` (`Policy.user_changes`):
   - it pins every decided user as numeric `user: "uid:gid"`, so the runtime resolves nothing in the image;
   - services that fall back, and services that will not start, get the default user, so a mistake about which services start fails safe;
   - services whose image was looked at get `pull_policy: never` and, unless built, `image:` set to the checked image id, so neither a pull nor a moved tag changes the image that runs;
   - the policy runs again on the result. It judges each value that dockscreen set by where the value came from (`project.Project.origins`, recorded by the substitutions):
     - an image's own user was already checked when the policy decided it;
     - a user from the config file (a configured user, or the default user that the file sets) is trusted, so the policy points out its objections instead of refusing;
     - dockscreen's own choices (its own default user, the defaults, the pinned image) are checked like the project's values.
6. Before anything is pulled or built (`projectscreening.acquire_and_decide`, ahead of step 4), dockscreen asks compose for the config of the generated file, and refuses the run unless it equals the config the policy checked: compose interpolates the files it reads.
7. `projectrun.check_and_run` writes the final config to a mode 0600 file in a private temporary directory. It runs `docker compose -f FILE --project-directory DIR --project-name NAME SUBCOMMAND …` as a child process, then removes the file.

`build` and `bake` get only `Policy.check_project_build` (`projectscreening.check_build`, `bakescreening.check`), with no runtime checks. A service's `build:` is an `imagebuild.ImageBuild`, and so is a bake target; the rules they share are in `Policy.check_build`. Each build knows the directory that its paths are relative to: its project's directory, or the directory that bake ran in. The policy judges the build's inputs against that directory:

- build contexts, Dockerfiles and secret files must be inside the project;
- no `ssh`, no host network, no `privileged`;
- no `x-` keys in `build`, because `buildx bake` reads `x-bake` and can write to the host.

`audit` (`compose_audit`) runs the same stages and reports, ending with a verdict (`report.Report.verdict`):

- passed;
- refused: the policy says no;
- failed: the config could not be read (`docker.DockerError`), or an image could not be pulled, built or looked at (`decisions.Decisions.report`).

`forward` (`compose_forward`) forwards the TCP ports that the services publish (`ports.published_ports`) from this host to their containers, for ports that docker does not publish because the services are only on internal networks, and that no forwarder publishes either (`portforwarder`); `up`, `create`, `run` and `audit` warn about those (`ports.unpublished_notices`). With the forwarders, it serves for ports without a fixed host port, for projects with `forward_ports = false`, and for other addresses than loopback. It listens on 127.0.0.1 unless `--address` names another address, binds every port before it forwards any, and stops if one cannot be bound. It looks up a service's running container by compose's labels when a connection comes, and again when connecting fails, and connects to the container's own address, which the host reaches through the bridge. It refuses rootless docker and another host's daemon, whose container addresses the host cannot reach. It does not screen the project: it starts nothing, and the host ports are only bound on the address the user chooses.

`list-ports` (`compose_list_ports`) lists, for each port the services publish and each running container, where this host reaches it, as docker has it now (`docker container inspect`): the address and port docker bound, for the service's container or for the forwarder that publishes the port for it (`portforwarder`), marked when that is all addresses, or else the container's own address and port, unless the daemon is rootless or another host's.

`harden` (`compose_harden`) prints a compose override. The override fixes the problems that have a mechanical fix, and lists the rest as comments. harden takes the project through the stages that `up` takes it through, name check included, with the policy's fixes added (`projectfixes.fixes`), which `up` refuses instead; a fix removes or replaces a value only where the policy objects to it. Then harden sets a user on each service whose image chose a user that is not acceptable (`projectfixes.image_user_fixes`). Each change says where harden writes it (`projectpatch.Persistence`): the defaults and the fixes hold for the project wherever it runs, and every override holds them. The changes that follow from the config file, the command line or this host (internal networks, the proxy variables, resolved user names, the default user, `host-gateway` addresses), and the squids and port forwarders with their networks and configs, are only in the override of `--standalone`, which is for plain docker compose: in the project, they would freeze a choice of this host or this config. dockscreen refuses a project with that override, since the names of its services are its own. No override holds the pins of the checked images, nor `pull_policy`.

### Origins and trust (`origin`, `findings`)

Findings come only from `policy`. The policy and the image decision judge, and the policy turns a failure to look into a finding (`finding.failure_of`). The host layer only raises errors, with docker's output (`DockerError.output`). Every rule is a method of `policy.Policy`. The Policy holds the settings that the rules apply, whether a rule reads them or not. The rules for the users that the command line gives (`Policy.check_user_options`), for the daemon (`Policy.check_daemon`) and for the project name are policy rules like the others. The reading of the command line (`userargs.GivenUsers`) only records the users given; the command then has the policy judge and resolve them.

Every value that the policy judges has an origin (`Origin`): the command line, the config file, the project, the image, or dockscreen itself. When the policy finds a problem in a value from a trusted origin (`origin.TRUSTED_ORIGINS`: the command line and the config file), the finding is a warning notice, not a refusal (`finding.judge`). `--strict-screen` drops the command line from the trusted origins.

The origins are as coarse as docker's view. Everything in `compose config` comes from the project. Everything in a container that `docker run` created comes from the command line, except a user that equals the image's own. A key that dockscreen sets takes the origin that its substitution names (`projectpatch.Substitution.origin`):

- the config file, for a configured user or a default user that the file sets;
- the image, for the image's own user pinned as numbers;
- dockscreen, for its own default user, and for the defaults and pins it chose.

`docker run` re-creates the container with the decided user, and gives that user the same origin. A substitution that only adds to the project's list, or respells its value (a user name resolved to ids), names no origin; the key stays the project's.

Every finding and notice names the check it comes from (`checks.Check`, in `checks.CATALOG`): a stable code and a title, for callers that read the outcome by code rather than by text, such as the JSON output of an audit (`jsonreport`, in Dockle's structure). The check is given where a rule's problems become findings, so a rule returns plain texts and its caller names the check: `Policy.check_service` names the check of the service key, `finding.judge` and `finding.refusals` take it. A check does not count for the equality of findings and notices. [docs/checks.md](checks.md) lists the codes.

### The policy (`policy`, `rules`)

Every structure has its own key list, in the rules that judge it (`servicerules`, `projectrules`, `buildrules`): service, mount, build, volume, network, secret, deploy, develop, hooks and top level. A key is either harmless, so any value passes, or has a check function in `servicerules.SERVICE_CHECKS`.

The policy's names say what a function returns. A rule's `_check_KEY` method and a `*_problems` function return problems, plain sentences about one value. `Policy.check_*` returns findings: refusals, warnings and failures, which `finding.judge` makes from problems by the origin of the value and the trust of the policy. `decide_*` returns a decision about a user (`UserDecision`, `Decisions`), which carries its findings. Screening is what `screen` does around this: it gathers the facts, has the policy decide and check, and applies the patches that result.

| Area | Rule |
|---|---|
| `user`, hook `user` | `uid:gid` after names are resolved (a uid alone is refused); each id passes the id rules below, with the service's mounts |
| privileges | `privileged`, `cap_add`, `devices`, `gpus`, `cgroup_parent`, device reservations: refused; `group_add`: refused, because older daemons resolve a number as a group name from the image first; `cap_drop` must include `ALL`; `security_opt` must be exactly no-new-privileges; `runtime` only `runc` |
| namespaces | `pid`, `ipc`, `uts`, `userns_mode`, `cgroup`, `network_mode`: no `host`, no `container:`; `network_mode: host` if `network_modes` has `host`, `network_mode: bridge` only if it has `bridge` |
| mounts | bind sources, after `realpath`, inside the project or the configured `mount_dirs`, and readable by the service's uid and gid, and writable by them unless the mount is read-only (`fileaccess.denied_access`: owner, group and other mode bits, no ACLs, no supplementary groups); a writable one only for a uid that is the invoking user's or a gid that is one of the invoking user's groups, so that the invoking user owns what the container writes there or shares its group (`IdFacts.relation_to`); whether that group may change the files is up to the container's umask, which dockscreen leaves alone; types `volume`, `tmpfs` and `image` allowed |
| files read on the host | `env_file`, `label_file`, secret and config `file`, build contexts, `develop.watch` paths: inside the project |
| volumes and networks | named `<project>_<key>`, not `external` (a network may be, if `allowed_networks` names it); volumes use the local driver, and `driver_opts` may not turn one into a bind or network mount; networks use `bridge` or `none`, and are internal unless `network_modes` has `bridge` (hardening makes them so) |
| `ports` | a host address only if it is loopback or `publish_addresses` allows it, however it is spelled; a port that names none gets 127.0.0.1 from hardening, not docker's every address; a host port below 1024 only if `privileged_ports` lists it |
| `develop.watch` | no `sync+exec`, which runs a command in the container |
| `x-` keys | ignored, as compose does, except in `build` |
| service names | no leading `-`, because names go to compose as arguments; `pull` and `build` of the images get `--` before them |

### Users (`rules.userrules`, `rules.idrules`, `rules.useroptionrules`, `hostusers`, `image`, `imageuser`)

`Policy.id_problems` (`rules.idrules`) implements [the id rules](#ids-the-project-and-the-image-may-not-choose), with their facts in `idrules.IdFacts` (which include the `IdMapping`). It reads `/etc/subuid` and `/etc/subgid` when it checks, and looks up local accounts through NSS, so LDAP and sssd accounts count.

`Screener.decide_container_user` implements [steps 2 and 3](#deciding-the-user) for compose and `docker run` alike. It works in two parts:

- `Screener.look` reads the image as far as the policy needs (`image.ImageInspection`): where the image was pulled from, its own user, and the container's user. It reads the image's passwd and group files only if the decision needs them (`Policy.needs_user_files`).
- `Policy.decide_image_user` (`rules.userrules`) decides from those facts alone.

`sections.section_for` decides which image section applies, and `sections.effective_settings` decides whether a `user` is configured. If no user is configured, dockscreen resolves the image's identity from its `/etc/passwd` and `/etc/group`, the way moby does. It copies these files out of a container that is created but never started (`docker cp`, capped at 1 MiB). The result is pinned as numbers, so docker reads neither file at run time. A difference between this reading and docker's can therefore at worst refuse a good image.

The `UserDecision` records:

- where the user comes from, as an `Origin` like any other value's: the command line, the config file, the image, or dockscreen for its own default user. An image that could not be looked at has no origin.
- whether the user is the default user instead of the image's root (`replaces_root`);
- the image (`image.Image`: the name, and the id that is pinned);
- the findings: refusals, failures to look, and a notable finding for an image section that does not apply.

### The `docker` wrapper (`docker_cli`, `commands.docker`, `runargs`, `commands`, `hostusers`)

- `run` becomes `create`, `inspect`, check, `start`:
  - The daemon parses the command line. `runargs` reads only far enough to find the image and the `run`-only flags.
  - `containerscreening.create` refuses if that reading disagrees with the daemon's container (`_verify_split`).
  - For a container that the policy accepts, dockscreen removes the container and creates it again with `--user=uid:gid` as numbers: the default user, the configured image user, or the image's own ids.
- `create` (`docker_create`) gets the defaults and user resolution. dockscreen checks the container that `create` made when something starts that container through dockscreen.
- `start` and `restart` (`docker_start`, `containerscreening.check_existing`) check existing containers. dockscreen cannot rewrite existing containers, so it refuses a container whose user it would replace (by the default or a configured user).
- `exec` (`docker_exec`) checks only the form of the user (see [Forms](#forms)).
- `buildx bake` runs `docker buildx bake --print` with the same command line, including docker's and buildx's options. `--print` builds nothing, and gives the definition with the command line applied. The policy judges that definition (`Policy.check_bake`, each target an `imagebuild.ImageBuild`, with the rules that `Policy.check_build` shares with compose's builds). It requires build sources and secret files inside the current directory, and refuses a host network, `entitlements`, the SSH agent, an `output` or `cache-to` that writes files, a secret copied from a variable, and any target key it does not know. `--print` and `--help` pass through. dockscreen does not screen `buildx build` and `docker build`: their Dockerfile cannot reach the host without options, and the command line is trusted.
- `audit` (`docker_run.audit`) takes a `run` command line. It creates the container as `run` would (pulling the image if `run` would), reports what `run` would do, and removes the container. An image that could not be looked at gets a decision whose findings are failures (`UserDecision.failure`): `run` refuses such an image as it refuses a refused one, and the audit reports the image as failed. `Policy.check_container` judges the inspected container as a service, with the current directory as the project. It reads the container back into compose service keys (`container.Container.definition`) and checks them with `Policy.check_service`. So audit reports each command-line request that a project could not make, and refuses such a request under `--strict-screen`.
- Every `create` gets `--cap-drop=ALL --security-opt=no-new-privileges:true` placed before the user's arguments, so the command line can override them.
- Users chosen on the command line: see [Command-line options](#command-line-options).
- dockscreen refuses a daemon that is not on this host (`-H`, `--context`, a non-unix `DOCKER_HOST`, a current context whose address is not a unix socket): host ids and paths mean nothing there. A non-default context with a unix socket, such as the `rootless` context that rootless docker's installer makes, counts as this host's.
- `compose` goes to `docker_compose` (see [Compose](#compose-commandsdocker_compose-composecommand-commandscompose_-inspect-hardening-policy-serviceinfo-imageusers-projectscreening)). dockscreen execs everything else to the real docker unchanged. The real docker is the configured `docker`, or else the next `docker` on `PATH` that is not the wrapper. dockscreen skips empty and relative `PATH` entries, and warns about them, so the current directory cannot supply the real docker. Without a real docker, dockscreen stops with an error.

### Configuration and options (`config`)

The config files are TOML, which dockscreen reads with `tomllib`. The user's file overrides `/etc` key by key, and sections by name. Unknown keys are an error. dockscreen creates a missing user file from `config.template.toml`, mode 0600 in a 0700 directory, with every setting commented out: active defaults there would override `/etc`.

| Key | Default | Effect |
|---|---|---|
| `default_user` | `65534:65534` | replaces an image's root user; a notice on every run if it is root |
| `default_home` | `/tmp` | `HOME` of the default user, which has none of its own; `""` leaves `HOME` alone |
| `nobody_range` | `[65530, 65534]` | ids any project or image may use, mounts or not; may not include 65535 |
| `allowed_users` | none | further `uid:gid` pairs whose ids any project or image may use, mounts or not, and a command line under `--strict-screen` too, such as an agent's account; each id on its own; not in image sections |
| `mount_dirs` | none | absolute directories, besides the project, that bind mounts may come from |
| `user` | none | the user every image runs as when the service or command line chooses none |
| `security_opts` | none | security options allowed besides no-new-privileges |
| `network_modes` | none | network access besides internal networks: `bridge` (networks that reach outside, `network_mode: bridge`), `host` (`network_mode: host`); not in image sections |
| `allowed_networks` | none | networks made outside a project that it may join with `external: true`, by name or by a prefix that ends in `*` (`networking.matches_network_pattern`); `--allowed-networks` adds to them for one run; not in image sections |
| `image_repos` | none (any) | repositories a compose service may pull its image from: `REPOSITORY`, `PATH/*` or `*`, normalised as docker reads references (`image.repository_pattern`); a built image and its `FROM` are not checked; not in image sections |
| `publish_addresses` | none | host addresses besides loopback that a service may publish ports on (`servicerules._check_ports`); `0.0.0.0` allows every address; not in image sections |
| `privileged_ports` | none | host ports below 1024 that a service may publish (`servicerules._check_ports`), which a user could not listen on without root; not in image sections |
| `docker` | the next `docker` on `PATH` | absolute path of the real docker; top level only |
| `subnet_pool` | `172.31.0.0/16` | the IPv4 range a project's internal network gets a /24 subnet from when a service maps a name to `host-gateway` (`hostgateway`); top level only |
| `egress_filter` | none | a squid config, relative to the config file that names it, for the squids that dockscreen adds to the networks it makes internal (`egressproxy.Squids`), as the projects' only way out, like `--egress-filter`: `network_modes` is ignored, an external network that docker does not show internal is refused, and so is a squid config that cannot be used (`Runtime.egress_filter_for`). `--allow-bridge` or `--proxy` on the command line sets it aside, as the escape hatch. Without one, those networks have no way out; not in image sections |
| `forward_ports` | `true` | publish the TCP ports of services on the networks that dockscreen makes internal through a forwarder of dockscreen's own per network (`portforwarder.Forwarders`); `false` leaves them unpublished; not in image sections |
| `[proxy]` | none | `network`, `url`, `no_proxy`: an egress proxy on an internal network of its own, for services and `docker run` containers on its network, where it is their only way out (`egressproxy`); top level only |
| `[images."REPOSITORY"]` | none | the settings above, for images pulled from the repository (no tag) |
| `[projects."DIRECTORY"]` | none | the settings above, for a project directory and below |

Strict modes, as ssh does it: the file and every directory above it must be owned by the user or root and not writable by group or others, or dockscreen refuses to run. Strict modes cannot stop an agent that runs as the user; only a root-owned file in `/etc` does. They do not cover the `docker` binary the file names either.

dockscreen checks mount dirs and the project directory against sensitive paths (system directories, `$HOME`, the config files, the docker socket), after resolving symlinks: a mount dir that contains a sensitive path gets a warning on every run, and the policy refuses a project directory that contains a sensitive path. The upward search for a compose file stops at `$HOME` and at the first directory that the user does not own.

| Option, before the docker command | Effect |
|---|---|
| `--allow-me` | the invoking user's own ids become allowed ids, for this run (`Runtime.is_me_allowed`), for compose and for the docker commands that judge a user |
| `--allow-bridge` | `bridge` joins the top-level `network_modes` for this run (`Runtime.with_network_mode`), so hardening leaves the networks as they are and the policy allows them, and docker's default bridge for a container under `--strict-screen`; refused by the docker commands that judge no network |
| `--strict-screen` | the command line is untrusted too (`origin.STRICT_ORIGINS`). `audit`, `run`, `start` and `restart` refuse the command line's requests that a project could not make (`Policy.check_container`). These are the checks of a compose service, key by key, the image and the network included (`servicerules.SERVICE_CHECKS`), so the two cannot drift apart. The facts that only docker has come in beforehand: the networks of the current directory's compose project that the container joins (`inspect.own_networks`, `Policy.own_networks`), proven by compose's labels and the working directories of the project's containers. So does `compose run`, which judges the service as `run`'s options change it (`runoptions`, substitutions with the command line as their origin). `create` and `buildx bake` accept the option: create's container is judged when it starts, and bake judges its whole definition anyway. Every other subcommand refuses it until it is supported there. Help is given either way. |
| `--skip-screening` | no checks, no defaults, and a warning on every use |

dockscreen escapes text from the project or the image (`messages.printable_text`) before it prints it or writes it into a `harden` patch, so it cannot forge output lines or send terminal control sequences.

## Direction: one step from rule to change

This section is for developers changing dockscreen's modifications to the things it runs.

Every change that dockscreen makes comes from a rule, and dockscreen applies it in one step. A rule judges, and states its results as findings, notices and changes. The command applies the changes to the thing it runs, and reports them from the same objects. Reading the command line changes nothing.

- For compose, the thing to run is the project's definition, and the changes are a `projectpatch.ProjectPatch`, whose `Substitution`s each set a key of a service. `hardening` and the user rules (`Policy.resolve_user_names`, `Policy.user_changes`) give patches, `projectscreening.finish` joins them and applies the result (`ProjectPatch.apply_to`), and the patch reports itself (`notices`).
- For `docker run` and `create`, the thing to run is the arguments (`runargs.RunArgs.create_args`), and the changes are a `commandlinepatch.CommandLinePatch`, whose `Amendment`s each put arguments before the user's own, so that the user's later options override them. `hardening.container_defaults` and the user rules (`Policy.user_amendments`) give patches, and `CommandLinePatch.apply_to` applies them. The two kinds of change apply differently, hence the two types; both carry the notice that reports them.
- `--as` and `--as-me` stay in the arguments as their `UserOption`, as they were read. The rules judge them (`Policy.check_user_options`) and resolve them (`Policy.resolve_user_options`). Then `with_users_resolved` replaces them in place, because their order relative to `--user` decides which user docker uses. The commands do all of this in one call (`userscreening.screen_user_options`). An argument list that still holds one of them cannot be resolved, so it cannot reach docker. The reader looks the account up while reading the command line, just as `Screener.look` reads an image: that is looking, not changing.

The user rules decide which user a service or an image may have (`rules.userrules`, with the id rules of `rules.idrules`), and which user a command line may give (`rules.useroptionrules`). The user rules also work out the changes that follow, for compose and for `docker run` alike. `UserDecision` is the result of deciding. The rules turn it into the changes for each kind of thing to run (`Policy.user_changes`, `Policy.user_amendments`).

The point is less to keep in mind: one way from a rule to the running thing. A change in this direction that adds more code or concepts than it takes away is to be reconsidered, not finished.

## Tradeoffs and decisions

| Decision | Alternative rejected | Cost accepted |
|---|---|---|
| Allowlist of keys | denylist of known-bad keys | false refusals until a new key is reviewed and listed |
| Run compose from the generated config | re-run compose on the project's own files | compose runs as a child, not via `exec`, and shows a temporary file as its config |
| Ask docker (`config`, `create` + `inspect`) | parse compose files and run options ourselves | an extra daemon round trip per image; depends on compose's output format |
| The default user (`nobody`) for root images | refuse | images that start as root and drop privileges (postgres, redis) fail on their data directories until a user is configured or chosen |
| With mounts, only allowed ids | accept any non-root image user | more images are refused; a `user` in the image's section and `--user` are the way out |
| Names resolved on the host, never in the image | let docker resolve them | `user: postgres` means the host's postgres, or is refused, unlike plain compose |
| A uid without a group is refused | derive the gid | a silent change in behaviour would be confusing |
| Image sections by repository, checked by repo digest | by name only; by digest | trusts the maintainer, not one image; locally built images get no image section |
| One config file, trusted completely | environment variables | the file needs strict ownership; an agent running as the invoking user can still edit it |
| `pull_policy: never` only in the generated file | pin in the project or in `harden` output | none; pinning in the project would silently stop its updates |
| Pull and build before deciding | decide only on images already present | `up`, `audit` and `harden` can pull, but only after the static checks pass; they build only when the command line asks |
| Wrapper on `PATH` | daemon authorization plugin | anything that talks to the socket directly is not covered |
| Remote daemons refused | check anyway | dockscreen does not work with remote contexts |

## Known gaps

- The project name check looks at containers only: volumes and networks carry no directory label. Once a project's containers are all removed, another project can take over its name and its remaining volumes. dockscreen never checks a `-p` that the user gives.
- `start` and `restart` trust a container whose user differs from its image's, just as `run --user` is trusted: dockscreen cannot tell a container made on a command line from one that a project's script made. They do not examine `HostConfig` (privileged, binds, devices). When the user is the image's own, the daemon resolves it at start, from the container's files. So the safety rests on `imageuser` reading ids as the daemon does. `restart` has a window: after the check, a running container with a writable `/etc/passwd` can still change the result.
- `bake` resolves relative paths in its definition against the current directory, not against the directory of a bake file given with `-f`; a bake file elsewhere is checked against the wrong base. Other plugin commands that start containers (`docker sandbox run`, `docker model run`) and swarm `service create` and `stack deploy` are passed through.
- dockscreen passes compose `start` and `restart` through unchecked, so they can start a container that plain `docker compose create` made, without dockscreen.
- The access check of bind mounts judges the mounted path itself by its mode bits, not the files inside a directory, and not ACLs or mount flags. A source that does not exist yet is not judged, and docker creates it as root. It runs once the user is known as numbers: a service whose image chooses the user is judged after dockscreen pins that user.
- The policy checks bind mount sources as the file system is when the check runs. A container that can write the project could replace a directory in it with a symlink before the next container is created. Docker would follow that symlink.
- With docker's containerd image store, a locally tagged or built image has a repo digest for its name, so an image section applies to it as if it had been pulled from the repository ([security review, 1a](security-review.md)).
- Compose before 5.0 reads `env_file` and `label_file` into `environment` and `labels` and drops the keys, even with `--no-env-resolution` (`cmd/compose/config.go` always loads with `cli.WithDiscardEnvFile`; compose 5.0 passes `WithoutEnvironmentResolution` to the loader). On those versions the policy never sees the paths, so a project's `env_file: ~/.aws/credentials` is not refused, and the file's content ends up in the generated config. Use compose 5.0 or later; refusing older versions would close the gap.
- Image sections cannot apply to a locally built image; pinning by digest is a [future idea](../FUTURE.md).
- `harden` writes `user: "${UID}:${GID}"` where an image's user is refused, and a project with that user needs `--allow-me` to run.
- With `--proxy`, the services of every project that names the proxy, and of every network of a project that dockscreen made internal, share the proxy's network, where they reach each other; a service named after the proxy's host name receives a share of the others' proxy requests ([scenarios E6](scenarios.md#e6-the-shared-network-of---proxy)). The key `dockscreen-proxy` is not reserved.
- A project's published ports are published by default, on 127.0.0.1: a project can take the port of a service that you run on this host now and then, and receive your clients' connections while yours is not running ([scenarios E8](scenarios.md#e8-catching-connections-meant-for-a-local-service)).
- What passes the squid is the squid config's to decide, data to allowed hosts included; dockscreen does not check the config's rules ([scenarios E2](scenarios.md#e2-exfiltration-through-the-squid)).
- The forwarder's root file system is writable, since compose copies its config into it.

## Maintaining

- A legitimate key is refused: check that it can't reach the host, then add it to the matching list in `policy/rules`, or give it a check function. Never switch to refusing only known-bad keys.
- Compose adds a global option that takes a value: add it to `docker_compose.GLOBAL_OPTS_WITH_VALUE`, or the subcommand is misread. For `docker`, the list is `commands.docker.DOCKER_OPTS_WITH_VALUE`, and for `run`/`create` it is `runargs.LONG_VALUE_FLAGS`.
