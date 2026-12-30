# dockscreen's checks

This page is for tools and people that read dockscreen's findings and notices by their code, such as the JSON output of `audit --format json`. The codes are stable; the messages are not.

A code names a check, not a message: one check can say different things, as a rule refuses a value for different reasons. The codes follow Dockle's checkpoints in form (`DKL-DI-0001`), with names in place of numbers. The middle part says what the check is about:

- `SVC`: a key of a compose service, or the same request on a `docker run` command line; the name is the key's
- `PRJ`: the project besides its services: top-level keys, names, volumes, networks, its location
- `IMG`, `BLD`: images and the users they run as, and builds
- `CLI`: dockscreen's own command line and config file
- `HRD`: the changes that dockscreen makes, reported as notices
- `FAIL`: screening could not get far enough to judge

## Levels

In the JSON output, a finding is `FATAL`: it stops the command, as a refusal or as a failure to look. A notice is `WARN` if it is worth a look, and `INFO` if it is routine. One check can report at more than one level: a request that the policy refuses from a project is a warning when it comes from your own command line, and dockscreen reports some changes as routine and others as worth a look.

## JSON output

`dockscreen audit --format json` and `dockscreen compose audit --format json` print the outcome in the structure of Dockle's `-f json`:

```json
{
  "project": "proj",
  "verdict": "refused",
  "summary": {"fatal": 1, "warn": 0, "info": 2, "skip": 0, "pass": 54},
  "details": [
    {
      "code": "DKS-SVC-PRIVILEGED",
      "title": "Do not use privileged",
      "level": "FATAL",
      "alerts": ["service web: privileged is not allowed"]
    }
  ]
}
```

- `image` (for `audit`, as Dockle names it) or `project` (for `compose audit`): what was audited
- `verdict`: `passed`, `refused` or `failed`; the exit status is 0, 1 or 3. Dockle has no such field
- `summary`: like Dockle's, it counts checks, not alerts: a check counts once for each level it reported at, and every check that reported nothing counts as passed. `skip` is always 0
- `details`: one entry for each check and level that reported anything, in the order of the table below, with each alert once

The lines that say how each service's user was decided are not in the JSON: their findings and notices are.

`--report-file PATH`, or `DOCKSCREEN_REPORT_FILE`, writes the same JSON to PATH for any command, without `image` or `project`. Its `verdict` can also be `unscreened`, with no other fields: dockscreen handed the command to docker without screening it.

## Codes

| Code | Title |
|---|---|
| `DKS-SVC-USER` | Run as a user that the policy allows |
| `DKS-SVC-CAP-DROP` | Drop all capabilities |
| `DKS-SVC-SECURITY-OPT` | Keep no-new-privileges, and only the security options the config allows |
| `DKS-SVC-PRIVILEGED` | Do not use privileged |
| `DKS-SVC-CAP-ADD` | Do not use cap_add |
| `DKS-SVC-DEVICES` | Do not use devices |
| `DKS-SVC-DEVICE-CGROUP-RULES` | Do not use device_cgroup_rules |
| `DKS-SVC-GPUS` | Do not use gpus |
| `DKS-SVC-CGROUP-PARENT` | Do not use cgroup_parent |
| `DKS-SVC-EXTERNAL-LINKS` | Do not use external_links |
| `DKS-SVC-GROUP-ADD` | Do not use group_add |
| `DKS-SVC-RUNTIME` | Use the default runtime, runc |
| `DKS-SVC-PID` | Do not share the host's or another container's pid namespace |
| `DKS-SVC-IPC` | Do not share the host's or another container's ipc namespace |
| `DKS-SVC-UTS` | Do not share the host's or another container's uts namespace |
| `DKS-SVC-USERNS-MODE` | Do not share the host's or another container's userns namespace |
| `DKS-SVC-CGROUP` | Do not share the host's or another container's cgroup namespace |
| `DKS-SVC-NETWORK-MODE` | Use only the network modes the config allows |
| `DKS-SVC-IMAGE` | Pull images only from the repositories the config allows |
| `DKS-SVC-PORTS` | Publish ports only on the addresses and ports the config allows |
| `DKS-SVC-VOLUMES` | Mount only what the container's user may use, from the allowed directories |
| `DKS-SVC-VOLUMES-FROM` | Do not take volumes from containers outside the project |
| `DKS-SVC-BUILD` | Build only from what the project may reach |
| `DKS-SVC-ENV-FILE` | Read env files only from inside the project |
| `DKS-SVC-LABEL-FILE` | Read label files only from inside the project |
| `DKS-SVC-DEVELOP` | Watch only paths inside the project |
| `DKS-SVC-DEPLOY` | Reserve no host devices |
| `DKS-SVC-POST-START` | Run hooks without privileges, as an allowed user |
| `DKS-SVC-PRE-STOP` | Run hooks without privileges, as an allowed user |
| `DKS-SVC-UNKNOWN-KEY` | Use only service keys that dockscreen has reviewed |
| `DKS-PRJ-TOP-LEVEL-KEY` | Use only top-level keys that dockscreen has reviewed |
| `DKS-PRJ-SERVICE-NAMES` | Give services names that dockscreen can tell apart |
| `DKS-PRJ-RESERVED-NAMES` | Do not use the names of the services dockscreen adds |
| `DKS-PRJ-NAME` | Use a project name of this directory's own |
| `DKS-PRJ-VOLUME` | Declare volumes that stay within the project |
| `DKS-PRJ-NETWORK` | Join only networks the project made, or that the config allows |
| `DKS-PRJ-FILE-SOURCE` | Take secrets and configs only from the allowed directories |
| `DKS-PRJ-LOCATION` | Keep the project out of your home directory and its settings out of the project |
| `DKS-PRJ-DAEMON` | Screen only against the local docker daemon |
| `DKS-PRJ-EGRESS-FILTER` | Give the egress filter a usable squid config, and no other way out |
| `DKS-PRJ-MOUNT-DIRS` | Configure mount dirs that do not contain sensitive paths |
| `DKS-PRJ-SHELL-ENV` | Know which of your shell's variables the project takes |
| `DKS-IMG-USER` | Run images as a user that the policy allows |
| `DKS-IMG-BUILD` | Review what the images' builds do |
| `DKS-BLD-BAKE` | Build only from what the bake file may reach |
| `DKS-CLI-USER` | Name users on the command line as dockscreen can resolve them |
| `DKS-CLI-USAGE` | Use dockscreen's options where they apply |
| `DKS-CLI-CONFIG-FILE` | Keep the config file where only you can change it |
| `DKS-HRD-DEFAULTS` | Drop capabilities and privileges by default |
| `DKS-HRD-USER` | Run as the user that dockscreen decided |
| `DKS-HRD-INTERNAL-NETWORKS` | Make the project's networks internal |
| `DKS-HRD-LOOPBACK-PORTS` | Publish ports on loopback where they name no address |
| `DKS-HRD-PORT-FORWARDING` | Publish the ports of internal networks through a forwarder |
| `DKS-HRD-HOST-GATEWAY` | Name the host as the containers reach it |
| `DKS-HRD-EGRESS-PROXY` | Give internal networks the egress filter's proxy |
| `DKS-FAIL-DOCKER` | Docker answers what screening asks |
| `DKS-FAIL-READ` | The project, the image or the command line can be read |
| `DKS-REFUSED` | Other refusals |
| `DKS-FAILED` | Other failures to look |
| `DKS-NOTICE` | Other notices |

The last three are for findings and notices that have no check of their own; there should be none.
