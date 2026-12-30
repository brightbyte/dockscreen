# dockscreen

A drop-in for `docker`. `dockscreen compose` refuses compose projects that would reach outside the project directory or run with privileges, and `dockscreen run` refuses images that would do the same. It also adds `cap_drop: [ALL]` and `no-new-privileges` to what it lets through. Everything else goes to the real docker unchanged.

It protects you from the things you download: the compose project and its images. It does not protect you from your own command line. For how it works and why, see [docs/design.md](docs/design.md).

## Installing

dockscreen needs Python 3.11 or newer, and nothing beyond its standard library. Install it with pipx, or with pip in a virtual environment of its own:

    pipx install git+https://github.com/brightbyte/dockscreen
    dockscreen compose up -d

To install a newer version, run the same command with `--force`. To screen every `docker` command, install dockscreen as `docker` (see [Wrapping `docker`](#wrapping-docker)):

    dockscreen install

To work on dockscreen, install the checkout as editable, with the test tools:

    pip install -e '.[dev]'

## Refusals

For `dockscreen compose`: `up`, `create`, `run`, `watch`, `scale` and `alpha` refuse a project that:

- mounts or reads files outside the project directory, or outside the configured `mount_dirs`;
- bind mounts a path that the container's uid and gid may not read, or may not write when the mount is not read-only (the mode of the path decides, see [Users](#users));
- runs as a user the project may not choose (see [Users](#users));
- asks for privileges: `privileged`, `cap_add`, devices, host namespaces;
- uses volumes or networks that are external or belong to another project;
- uses a compose key that dockscreen doesn't know yet. The policy is an allowlist.

`build` and `bake` only check what building can reach: no SSH agent, no host network or privileged builds, and contexts and secrets inside the project. `docker buildx bake` gets the same check, run on the definition that `docker buildx bake --print` gives, and also refuses outputs and cache exports that write files. `docker buildx build` and `docker build` are not screened.

Every command dockscreen screens ends its output with the verdict, right before docker or compose takes over: ✔ audit passed, ⊖ denied by audit, or ✘ audit failed when it could not look (the image did not pull, the config did not parse). If `up` or `run` does not show that line, dockscreen was not in the path. Commands it passes on unchecked (`ps`, `logs`, `exec` …) print nothing.

Messages state the facts. With `--helpful` (or `--verbose`, or in `audit`), they continue with advice on the next step; without it, dockscreen says so once when a message had advice that it left out. dockscreen reports every change it makes. A cyan mark means the change rarely matters: defaults added, names resolved to ids, images pinned. A yellow mark means the change can alter the behaviour: an image's root user replaced by the default user, or a `cap_drop` or `security_opt` of your own extended.

When refusing, dockscreen says why. `dockscreen compose harden` prints a compose override file with the fixes dockscreen can make.

## Users

Containers don't run as root or as you unless you say so.

- An image that would run as root runs as the `nobody` user (the configured `default_user`) instead, with a notice. dockscreen sets its `HOME` to `/tmp` (the configured `default_home`), unless you or the service set a `HOME`. The `nobody` user can write to `/tmp`, but not to the home of the `root` user. A user that comes from the image or the config file keeps the home that docker gives it, and a `default_user` of root gets no `HOME` from dockscreen.
- A project or an image may not pick root, an id of a local account, an id from `/etc/subuid` or `/etc/subgid`, or 65535 and 4294967295. This rule applies to the uid, the gid and the supplementary groups.
- With host mounts (bind mounts, devices, `volumes_from`, secrets, configs), the id must be in the nobody range (65530–65534 unless configured), the default user, a user configured for the image, or you with `--allow-me`.
- The container's process has its uid and gid on the host, so the owner, group and mode of a bind-mounted path decide what it can do with it. dockscreen refuses a bind mount that this uid and gid may not read, and one that they may not write unless the mount is read-only (`:ro`). With the default user, `nobody`, that means most of your own files are mountable only read-only. It judges the mounted path itself, not the files inside a directory, and it ignores ACLs.
- To run services as yourself: `dockscreen --allow-me compose up`, with `user: "${UID}:${GID}"` on those services. dockscreen sets `UID` and `GID` to your real ids.
- To give an image a user of its own, such as mariadb's 999, set `user` in its section of the config file, `[images."mariadb"]`. A service of that image may then also name 999 in `user:` itself, with mounts too. A `user` at the top level of the config file does the same for every service of every project: with your own ids there, that is `--allow-me` everywhere.
- With rootless docker, container root is you, and every other container id is a subordinate id that owns nothing on the host. Then `--allow-me` and `--as-me` mean uid 0 and gid 0 (and `UID` and `GID` are 0 for compose), the rule about local accounts and `/etc/subuid` ids does not apply, and an id that your `/etc/subuid` and `/etc/subgid` lines do not cover is refused. The mount check judges the ids the host sees. dockscreen accepts the `rootless` context. It does not yet know the rootless socket (`$XDG_RUNTIME_DIR/docker.sock`) as a sensitive path.
- dockscreen resolves names in `user:` and `--as` on this host, not in the image. It refuses a name unknown here, and it refuses a uid without a group.

The full rules are in [docs/design.md](docs/design.md#users-and-groups).

## Services without `user:`

Before starting anything, dockscreen pulls each image as `up` would, and decides its user as described under [Users](#users).

An image that the project builds is built only when you ask for it: `docker compose build`, or `--build` on `up`, `create` or `run`, or `watch`. Without that, a service whose image is not built yet is refused, with the command that builds it once you have reviewed the Dockerfile (`--helpful` says what to look for: `FROM` images, `RUN` steps that download and run code, `ADD` from URLs), and `pull_policy: build` does not rebuild an image that is there. A build runs whatever the project's Dockerfile says, including `FROM` images that `image_repos` does not judge, so you choose when one runs.

dockscreen passes an accepted image user on as numbers (`user: "uid:gid"`, `docker run --user uid:gid`), never as the image's name for it. The runtime then reads nothing from the image's `/etc/passwd` or `/etc/group`, so a difference between how dockscreen and docker parse those files cannot give the container another identity. The price: docker does not apply the image's supplementary groups.

A service whose image dockscreen looked at also gets `pull_policy: never` and, unless it is built from a Dockerfile, `image:` set to the checked image's id, in the generated file only. Something else retagging the image between the check and the run cannot change what starts. `docker compose ps` therefore shows the id instead of the name.

Compose interpolates the files it reads, so dockscreen writes the generated file as `docker compose config` printed it (a literal `$` is `$$`, which reads back as a literal `$`). Before anything is pulled or built, dockscreen asks compose for the config of that file, and refuses the run unless that config equals the config it checked.

## Variables from your shell

`environment: [FOO]` takes FOO from your shell. dockscreen does not refuse such a copy, but `audit` and every run that starts containers say which services get which variables (names only, never values). The resolved config does not record where a value came from. So dockscreen recognises a pass-through by its value: the value is your shell's own, under the same name. As a result, `X: ${FOO}` is not noticed, and `FOO: bar` is reported if your shell has `FOO=bar`. `UID` and `GID` are left out.

## Network

A compose project's networks are internal: dockscreen makes every network the project makes internal, so its
containers reach each other and the host's address on the network, nothing else. `--allow-bridge` before the
subcommand lets its networks reach outside for one run, and `network_mode: bridge` too; `network_modes =
["bridge"]` in the project's section of the config file does the same for every run;
`["host"]` allows `network_mode: host`. A project may join a network made outside it (`external: true`) only
if `allowed_networks` in its section names that network, or a prefix of its name that ends in `*`
(`"shared_*"`), or `--allowed-networks NAME[,NAME...]` between `compose` and its subcommand allows it for one
run. Without either, it may join a network that another compose project in the same directory made, such
as a second project with its own `-p` name that runs tests against the first: under the same rule as that
project's own services, so internal unless bridge is allowed. That project must have containers, running or
stopped, all made from the directory. `docker run` is left alone: the command line is
yours.

A way out: `egress_filter` in the config file names a squid config. Each network that dockscreen makes
internal then gets a squid of its own, which is its only way out, and lets through what the squid config
allows. The filter is the only way out, whatever else the config file allows: no `bridge`, no `host`, no
external network that docker does not show internal, and a squid config that cannot be used stops the
command. `--egress-filter PATH` between `compose` and its subcommand
(`dockscreen compose --egress-filter PATH up`) names another squid config for one run.
`--allow-bridge` or `--proxy` on the command line runs without the filter of the config file; together with
`--egress-filter` they are refused.
The services get `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`. Only you or root may be able to change the squid
config. `--proxy NETWORK[.HOST][:PORT]` instead puts the services on the network of a proxy that runs
outside the project; every project that uses it shares that network (see
[scenarios E6](docs/scenarios.md#e6-the-shared-network-of---proxy)). Without either, those networks reach
nothing outside the project.

A way in: docker publishes no port of a container that is only on internal networks. So each such network
gets a forwarder of its own (HAProxy), through which docker publishes the TCP ports with a fixed host port
that its services publish. `forward_ports = false` turns that off, at the top level or for a project.
`docker compose list-ports` shows where each port is reached, and `compose forward` forwards the ports that
no forwarder publishes, such as those without a host port.

Published ports stay on this host: a port that names no address is published on 127.0.0.1, with `bridge`
allowed too, not on every address as docker would. dockscreen refuses a port that names another address,
`0.0.0.0` included, unless `publish_addresses` in the config file allows it. Other local users can still
reach the ports on 127.0.0.1.

A service that maps a name to `host-gateway` in `extra_hosts`, such as `host.docker.internal` for Xdebug,
cannot reach that address from an internal network. dockscreen maps the name to the host's address on the
service's internal network instead, and pins the network's subnet in its `ipam` config so that the address is
known before compose makes the network: the subnet docker gave an existing network, or else a free /24 from
`subnet_pool` (default `172.31.0.0/16`), chosen apart from docker's other networks and this host's routes. Both
changes are reported. A host service is then reachable from the containers if it listens on that address or
on all addresses, and docker-fw lets it.

dockscreen does not filter what a network that reaches outside can reach: a container on one can reach the
internet, and with Docker's defaults also the host and the local network. Code running in the container should not be trusted, and neither should a local network
(a hotel, a train, a conference), so on a host with rootful Docker and UFW, install
[docker-fw](https://github.com/brightbyte/docker-fw). Its rules keep containers from reaching the host and the
private address ranges of the LAN, stop Docker from bypassing UFW for published ports, and still let containers
use DNS, talk to each other and reach the public internet. 

The restrictions imposed by docker-fw can be bypassed using `--network host`, or by adding an appropriate `ufw` rule.

## Commands

| Command | |
|---|---|
| `dockscreen compose audit [--brief \| --format json]` | run the checks and report, without starting anything (it pulls, but builds nothing) |
| `dockscreen compose forward [--address ADDRESS] [SERVICE...]` | forward the TCP ports the services publish from 127.0.0.1 (or ADDRESS) to their containers, until interrupted; for ports that internal networks do not publish |
| `dockscreen compose list-ports [SERVICE...]` | list where this host reaches the ports the services publish, as docker has them now: the address docker bound for the service or for the forwarder that publishes it, or the container's own address for a port that nothing publishes |
| `dockscreen compose harden [--standalone]` (also `fix`) | print a compose override with the defaults that hold wherever the project runs and the fixes for the problems that have a safe fix; the rest is listed as comments. With `--standalone`, the override is for plain docker compose: it also holds what follows from the config file and this host, and the squids and forwarders |
| `dockscreen audit [--brief \| --format json] [run options] IMAGE [COMMAND]` | report the outcome of `dockscreen run` with the same arguments, without starting anything (see [Images](#images)) |
| `dockscreen install [DIRECTORY]`, `dockscreen uninstall [DIRECTORY]` | create, or remove, a symlink named `docker` to dockscreen, so that `docker` runs dockscreen (see [Wrapping `docker`](#wrapping-docker)). Through that link they are `docker dockscreen install` and `docker dockscreen uninstall` |
| `dockscreen dockscreen version [--format json \| --json]` | print dockscreen's version, and with `--format json` (or `--json`) the features it supports (`strict-screen`, `allow-me`, `allow-bridge`, `image-repos`, ...). The real docker refuses this command, so a tool can run `docker dockscreen version` to find out whether dockscreen wraps its docker before it passes dockscreen's own options |

## Configuration

dockscreen reads `/etc/dockscreen/config.toml` and then `~/.config/dockscreen/config.toml` (or `$XDG_CONFIG_HOME/dockscreen/config.toml`), which overrides it key by key. If your file doesn't exist, dockscreen creates it with every setting commented out, showing the defaults. Environment variables and the project's `.env` do not configure it. dockscreen trusts the files completely. So it reads a file only if the file and every directory above it are owned by you or root, and writable by no one else. Otherwise dockscreen refuses to run. Unknown keys are an error.

```toml
default_user = "65534:65534"       # replaces an image's root user
default_home = "/tmp"             # its HOME; "" leaves HOME alone
nobody_range = [65530, 65534]      # ids any project or image may use, mounts or not
mount_dirs = ["/srv/shared-data"]  # where bind mounts may come from, besides the project
security_opts = []                 # security options allowed besides no-new-privileges
image_repos = ["library/*"]        # where services may pull images from; empty: anywhere
egress_filter = "squid.conf"       # each network made internal gets a squid with this config as its only way out
forward_ports = true               # publish the ports of services on internal networks through forwarders
publish_addresses = []             # addresses besides loopback that ports may be published on
privileged_ports = []              # host ports below 1024 that ports may be published on
user = "1000:1000"                 # the user every image runs as, unless the service or you choose one
docker = "/usr/bin/docker"         # the real docker, if not the next one on PATH

[images."mariadb"]                 # for every image pulled from this repository
user = "999:999"

[projects."/home/me/src/shop"]     # for this project directory and everything below it
mount_dirs = ["/srv/shop-uploads"]
network_modes = ["bridge"]         # its networks may reach outside; "host" allows network_mode: host
allowed_networks = ["shop_proxy"]  # networks made elsewhere that it may join with external: true; "shop_*" for a prefix
```

Every setting except `docker`, `subnet_pool` and `[proxy]` can also go in a project section, and every one except those and `network_modes`, `allowed_networks`, `image_repos`, `allowed_users`, `egress_filter`, `forward_ports`, `publish_addresses` and `privileged_ports` in an image section. They apply in that order, after the top level. A single value (`user`, `default_user`, `default_home`, `nobody_range`, `egress_filter`, `forward_ports`) replaces the one before; a list (`mount_dirs`, `security_opts`, `network_modes`, `allowed_networks`, `image_repos`, `allowed_users`, `publish_addresses`, `privileged_ports`) is added to the one before.

`image_repos` lists the repositories that a project's services may pull their images from: a repository (`mariadb` is Docker Hub's `docker.io/library/mariadb`), every repository below a path (`library/*`, `ghcr.io/*`), or `*` for any. While it is empty, any repository is allowed. dockscreen refuses an image from an unlisted repository before it pulls anything. It does not check the images that a service's Dockerfile builds `FROM`. The image of a `docker run` command line is yours, so `audit` only points it out, and `--strict-screen` refuses it. Nothing stops a section from allowing too much: that is your call.

When dockscreen refuses something the config file could allow (a bind mount outside the project, an image's own user), the message names the setting and your config file.

An image section names a repository, without tag: it trusts the image's maintainer. Anyone can tag an image locally under any name. So the section applies only to an image that docker records as pulled from that repository, and never to a service that builds its image. Before an image is pulled, its name is enough to pass the first checks. The check right before the run needs the proof. It refuses a service that passed only because of a section that its image does not prove.

A `mount_dirs` entry that contains your home directory, a system directory, the config file or the docker socket gets a warning on every run. dockscreen refuses a project directory that contains one of them, and stops the search for a compose file at your home directory and at the first directory that is not yours.

## Options

Before the docker command, such as `dockscreen --allow-me compose up`. For compose, `--allow-bridge`, `--allow-me`, `--helpful`, `--verbose` and `--skip-screening` may also go between `compose` and its subcommand, and `--as`, `--as-me` and `--allowed-networks` go only there:

| Option | |
|---|---|
| `--allow-bridge` | the project's networks may reach outside it, and `network_mode: bridge` is allowed, as `network_modes = ["bridge"]` in the config file does. For `run`, `create`, `start`, `restart` and `audit`, it allows docker's default bridge under `--strict-screen`; the other docker commands refuse it |
| `--as NAME`, `--as-me` | after `compose` and before `up`, `create` or `audit`, such as `dockscreen compose --as-me up`: the services that choose no `user:` run as that local user, or as you, instead of as their images choose. A service or hook that chooses another user outside the nobody range is refused: the project chose it for a reason, such as who owns the files in its volumes. One that chooses the same user passes without `--allow-me` |
| `--allowed-networks NAME[,NAME...]` | after `compose` and before `up`, `create`, `run` or `audit`, such as `dockscreen compose --allowed-networks shared up`: the project may join these external networks, or those whose names start with a prefix that ends in `*` (`shared_*`), besides those that `allowed_networks` lists. Under an egress filter, docker must still show them internal |
| `--allow-me` | containers may run as you: in `user:`, as an image's own user, and, under `--strict-screen`, as the user that the command line of `run`, `create`, `start`, `restart` or `audit` chooses. `exec` and the other docker commands refuse it |
| `--helpful`, `--verbose` | add advice on the next step to each message. The `audit` commands do this anyway. dockscreen takes `--verbose` and does not pass it on, so docker and compose stay quiet |
| `--strict-screen` | also refuse the command line's requests that a project or an image may not make. For `audit` and `run`, dockscreen judges the container that the command line creates. For `start` and `restart`, it judges the container as it was created; that container also needs the hardening defaults, since it cannot be rewritten. For `compose run` (`dockscreen --strict-screen compose run …`), it judges the service as `run`'s `--user`, `-v`, `--cap-add`, `--cap-drop` and `--env-from-file` change it. `create` and `buildx bake` accept the option: the policy judges create's container when it starts, and judges bake's whole definition anyway. dockscreen refuses it before any other subcommand |
| `--skip-screening` | turns off all checks and defaults, and prints a warning each time |
| `--report-file PATH` | writes the outcome of screening to PATH as JSON, for any command; also as the environment variable `DOCKSCREEN_REPORT_FILE`. Only before the docker command, not after `compose` |

With `--report-file`, dockscreen writes the file first with `{"verdict": "unscreened"}`, which is what it stays for a command that dockscreen hands to docker unscreened, such as `ps`, or under `--skip-screening`. Screening replaces it with the outcome, in the JSON of `audit --format json` ([docs/checks.md](docs/checks.md)): the verdict, the refusals, and the changes that dockscreen made. So a caller can tell a refusal by dockscreen (`refused` or `failed`) from a failure of docker or compose after it (`passed`), which the exit status alone does not tell. The file holds the last report before docker takes over; what docker does then is not in it. dockscreen replaces the file whole each time, and refuses to start, with status 2, if it cannot write it.

After `run` or `exec` (compose or docker, and `create` and `audit`), before the service, image or container:

| Option | |
|---|---|
| `--user UID:GID` / `-u UID:GID` | numeric ids only |
| `--as NAME` | a local user, resolved on this host |
| `--as-me` | yourself |

For `up`, give `--as` or `--as-me` between `compose` and `up` instead: `dockscreen compose --as NAME up`.

## Images

- `dockscreen run` checks the image's user like this:
  - docker creates the container, dockscreen checks it, then docker starts it;
  - an image that would run as root runs as the default user unless you choose a user;
  - dockscreen refuses an image user that the [rules](#users) refuse, with the container's mounts;
  - a user the config file sets for the image's repository applies, as for compose;
  - dockscreen passes an accepted image user to docker as `--user uid:gid` (dockscreen creates the container a second time with that user).
- `start` and `restart` refuse existing containers that would fail that check.
- `create` gets the hardening defaults.
- dockscreen refuses remote daemons, here and for `dockscreen compose`.

Choosing a user (see [Options](#options)) skips the image check. To run an image that runs as you, choose the user with `--as-me`, or allow your ids with `--allow-me` before `run`.

`dockscreen audit` takes the arguments of `dockscreen run` and reports the outcome of `run` with them, without starting anything. It creates the container as `run` would, pulling the image if `run` would. It judges the image's user with the mounts you gave, and then removes the container. It exits with 1 if `run` would refuse.

It also points out the command line's requests that a compose project or an image may not make: `--privileged`, `--cap-add`, devices, host namespaces, `--security-opt` other than no-new-privileges, bind mounts outside the current directory and the configured `mount_dirs`, a `--user` that the [rules](#users) would refuse from an image, an `--env-file` or `--label-file` outside the current directory, an image from a repository that `image_repos` does not list, docker's default bridge (unless `network_modes` allows `bridge`), and a network by name that `allowed_networks` does not list. A network that the compose project of the current directory made passes as it does for that project's services: if it is internal, or `bridge` is allowed. dockscreen takes a network as the project's if compose labelled it so and every container of the project was made from the current directory; a project without containers proves nothing. `run` allows these, because the command line is trusted. `dockscreen --strict-screen audit …` fails the audit for them too. Without the option, the audit answers "will it run"; with it, the audit answers "is it safe".

### Audit results

Both audits, `dockscreen audit` and `dockscreen compose audit`, end with one of three verdicts, which is also the exit status:

| Exit status | Verdict | |
|---|---|---|
| 0 | passed | it would run (with `--strict-screen`: and the command line asks for nothing a project could not) |
| 1 | refused | the policy says no |
| 3 | failed | the audit could not get far enough to judge: no docker, the image could not be pulled or created, the compose config could not be read, a pull or build failed |

Exit status 2 means the audit was called wrongly. The report ends with the verdict: ✔ audit passed, ⊖ denied by audit or ✘ audit failed. Each item in the report starts with a dot, ●. The dot is green when the item is accepted as it is, yellow when it is allowed but changed by dockscreen or worth a look, and red when it is refused or not checked. ⓘ marks a hint. The colours come from the terminal, as in docker's own output, so they show in any font. Piped output and `NO_COLOR` get the symbols without colour.

`--brief` prints only the verdict, in one line, such as `✔ audit passed` or `⊖ denied by audit: privileged is not allowed (+2 more)`. Output from docker itself, such as pull progress, still appears.

`--format json` prints the findings and notices as JSON, in the structure of [Dockle](https://github.com/goodwithtech/dockle)'s JSON output, and nothing else on stdout. Each finding and notice has a stable code, such as `DKS-SVC-PRIVILEGED`; [docs/checks.md](docs/checks.md) lists them and describes the output.

Images that start as root and drop privileges themselves, such as postgres or redis, usually need `--user`, `user:` or a `user` in their image section of the config file.

## Wrapping `docker`

To screen every `docker` command you type, put a symlink named `docker` to `dockscreen` ahead of the real docker on your `PATH`, or, in a checkout that is not installed, `bin/docker`. dockscreen skips itself when it looks for the real docker. The installed package has no `docker` command of its own: it would take the place of the real docker wherever its directory is on the `PATH`, such as in a virtual environment, without anyone choosing that.

`dockscreen install` creates that symlink, by default next to the `dockscreen` on your `PATH` (`~/.local/bin` with pipx), or in the directory you name. It refuses if that directory is not on your `PATH`, if another `docker` comes before it there, or if the directory has a `docker` that is not dockscreen. `dockscreen uninstall` removes the symlink, and only a symlink to dockscreen. A shell that has run `docker` before may remember the real one: run `hash -r`, or open a new shell. Programs that run with another `PATH`, such as `sudo`, cron, systemd units and IDEs, still run the real docker.

`install` and `uninstall` are `dockscreen dockscreen install` and `uninstall`, which need no second `dockscreen` when you call dockscreen by its own name. Through the `docker` link, they are `docker dockscreen install` and `uninstall`. Called as dockscreen, every other command is docker's: `dockscreen version` is `docker version`.

`docker version`, without `--format`, starts with a section of dockscreen's own: its version, and the docker it wraps. With `--format`, the output is docker's alone, for scripts that read it.

dockscreen checks only commands that go through the wrapper. Scripts, IDEs and anything else that talks to the docker socket directly bypass it.

### Tools that need the real docker

Some tools run containers that are meant to be privileged or to run as root, and dockscreen refuses to start them. minikube's docker driver is one: its node container runs systemd as root with `--privileged`, so `docker start minikube` ends in `cannot change the user of an existing container`, and recreating it as a non-root user would break it. Docker cannot change the user of an existing container, so there is nothing for dockscreen to adjust.

Give such a tool the real docker, for that command only, by putting the directory of the real docker ahead of dockscreen's on its `PATH`:

```sh
PATH=/usr/bin:$PATH minikube start      # if /usr/bin/docker is the real docker
```

or wrap it once, in a function or a script that is not on your `PATH` as `docker`:

```sh
minikube() { PATH=/usr/bin:$PATH command minikube "$@"; }
```

A config entry that skips screening for an image or a container name is deliberately not offered: it would stay in effect unnoticed, and a compose project can choose its image and container names. Use `--skip-screening` before the subcommand for a single command you type yourself.

## Tests

`pytest` runs the unit tests. `pytest -m e2e` runs the end-to-end tests in `tests/e2e` (see [its README](tests/e2e/README.md)): audits of small example projects and images against the real docker of your host. They pull a few small images and build the example app image. They start containers only where only a running one shows that something works: an unprivileged nginx for `compose forward` and `compose list-ports`, and the generated project, with plain compose, for the squids and the forwarders. Each test first checks the host for the things it needs: a local daemon, a registry it can pull from, your ids, accounts or subordinate ranges. If something is missing, the test is skipped with a warning; `-rs` lists the reasons.
