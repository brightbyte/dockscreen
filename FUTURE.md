# Ideas for later

Audience: people who change dockscreen. These are not planned work: they are ideas worth doing once there is a need for them. Each idea says what it would add, and why it is not done yet. The gaps that dockscreen has today are in [design.md](docs/design.md#known-gaps).

## Strict screening for the remaining commands, and as a setting

`--strict-screen` treats the command line as untrusted. `audit`, `run`, `start` and `restart` then refuse each request that a compose project or an image may not make, and so does `compose run` for its options. `create` and `buildx bake` accept the option. Every other subcommand refuses it, so that no one gets lenient screening while asking for strict.

Two things are missing:

- **The other commands.** `exec --privileged` (for docker and for compose) and `docker cp` into a container can reach the host, and both refuse `--strict-screen` today. Each of them needs its own decision, or strict mode promises more than it does.
- **A config setting.** A script does not pass `--strict-screen` itself. To protect the user against an untrusted script, strict screening would have to be a setting in the config file (`strict_screen = true`), with the option only for one-off use.

Why it is not done yet: the threat model trusts the command line, because whoever controls it can call docker directly. Strict screening only adds protection where the command line comes from somewhere less trusted than the user (a README, a project's Makefile or scripts, an agent), and where dockscreen is installed as `docker`, so that those commands reach it. So far, no one has needed it beyond the commands that support it.

## Image sections pinned by digest

An image section could name a digest as well as a repository. dockscreen would then refuse an image that matches the repository but not the digest, and would not run it with the section's settings. Whoever wrote the section trusted that content, and a different image under the same name is not that content. A section without a digest keeps matching any image that docker pulled from the repository.

A pinned section would also close a known gap for that image: with docker's containerd image store, a locally tagged or built image has a repo digest for its name, so today an image section applies to it as if docker had pulled it from the repository ([security review, 1a](docs/security-review.md)). A local image under the same name has a different digest, so a pinned section would not apply to it.

Why it is not done yet: an image's digest changes with every release, so the user would have to update a pinned section on each upgrade. That cost is worth paying for a few trusted images, but it needs a way to update the pin that does not invite pinning whatever is there.

## Image sections with and without a tag

Two sections could match one image: one for the repository (`mariadb`) and one for a tag of the repository (`mariadb:11`). dockscreen would apply the tagged section after the repository section. Settings for every version and settings for one version could then live side by side.

Why it is not done yet: the idea needs a rule for an image that docker pulled under several tags, and no one has needed version-specific settings yet.

## A umask that leaves files in host mounts to the user

A container writes into a writable bind mount with its own uid and gid, and the modes its umask gives. If its gid is one of the invoking user's groups (an agent's account with the user's group, say), the user can manage those files only if the umask leaves the group able to write. Docker gives every process 0022, and an exec'd process gets 0022 from runc whatever the container's first process has. dockscreen could choose the umask from how the container's user relates to the invoking user: 0002 where its gid is one of theirs and the container has a writable host mount, none where the uid is theirs. A `umask` setting could override it, with a warning where the override leaves the files out of the user's reach.

Docker has no way to set a umask, so dockscreen would have to run each command under a program that sets it: `/bin/sh -c 'umask 0002 && exec "$@"'` in front of the entrypoint and command of `run`, `create` and compose services, and in front of the command of `docker exec` and `compose exec`. An image without `/bin/sh` would need a static helper that dockscreen mounts into the container. The branch `umask-exec-abandoned` has a working version for `docker exec`.

Why it is not done yet: it rewrites what runs in every container with such a mount, works only where the image has a shell, and goes against docker, which leaves the umask to the image. A default ACL on the host directory (`setfacl -d -m u:$USER:rwX`) gives the user access to new files whatever the container's umask, without touching the container.

## A doctor command

`dockscreen doctor` could report dockscreen's setup on this host:

- which docker dockscreen runs (`runtime._real_docker_path`), and whether the wrapper comes first on `PATH`;
- which config files dockscreen read, and which it refused as untrusted;
- whether the daemon counts as remote (`docker.is_remote`);
- which mount dirs contain sensitive paths (`inspect.sensitive_mount_dirs`, `Policy.check_mount_dirs`).

Why it is not done yet: no one has needed it. Each of these facts already shows up, as a refusal or a warning, when it matters for a command.

## A proxy network per project

With `--proxy`, the services of every project that names the proxy join its one network, and reach each other there; a service named after the proxy's host name receives a share of the others' requests ([scenarios E6](docs/scenarios.md#e6-the-shared-network-of---proxy)). dockscreen could refuse a service named after the proxy's host, which closes the second part cheaply. The first needs a network per project, or per internal network as the squids have, between the services and the proxy: either the proxy joins each such network, which needs access to the proxy's container, or dockscreen adds a relay of its own per network, which is a squid in all but its config.

Why it is not done yet: the squids already give each network a way out of its own; `--proxy` is for a proxy that the user runs and trusts, usually for one project at a time.

## Host ports that a project may publish

The forwarders publish a project's ports on 127.0.0.1 by default. A project that publishes the port of a service you run on this host now and then (a database, a model server, a tool's API) receives your clients' connections while yours is not running ([scenarios E8](docs/scenarios.md#e8-catching-connections-meant-for-a-local-service)). A setting such as `publish_ports = ["8000-8999"]` could list the host ports a project may publish, refusing others as `publish_addresses` refuses addresses; an empty list could mean any port, as today. Ports below 1024 are already refused unless `privileged_ports` allows them ([scenarios E10](docs/scenarios.md#e10-ports-that-only-root-may-listen-on)).

Why it is not done yet: it adds a setting that most projects need, since most publish some port, and the user would maintain it for each project. `forward_ports = false` closes the gap for a project meanwhile.
