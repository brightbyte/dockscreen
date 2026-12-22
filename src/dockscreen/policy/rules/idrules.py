"""This module defines the IdRules class, the group of the policy's rules for the uids and gids that
containers run as, and the record of the facts these rules judge ids by (IdFacts).

The rules check every id that comes from an untrusted source: `user:` and hook users in a compose file, and
the user an image runs as. Ids from the command line and the config file are trusted, and these rules do
not check them. The rules never accept these, unless they are allowed ids (below):
- 0, root;
- an id that exists on this host: the container would share that account's kernel limits (processes,
  inotify watches), and it would own that account's files in anything it mounts;
- an id in a subordinate range (/etc/subuid, /etc/subgid, any owner): files with these ids belong to
  rootless containers on this host;
- 65535 and 4294967295, which tools read as "no id";
- an id above 2147483647, which docker refuses and older daemons wrap or clamp.

With host mounts (bind mounts, devices, volumes_from, secrets, configs), the id must be an allowed id,
because the id decides which host files the container can write.

With rootless docker the ids in a container are not ids of this host (host/idmapping.py): container root is
the invoking user, and the other ids are subordinate ids that own nothing. So the rules about accounts and
subordinate ranges do not apply there. Root is refused as the invoking user's own id instead, and an id
that the user's subordinate ranges do not cover is refused because docker cannot start it.

The invoking user's own ids are ids on this host too, and they are the most useful ones to a project. A
container that runs as the invoking user can write all of their files that it mounts, such as the
project's .git/hooks; the user later runs those scripts outside any container. A project gets these ids
only with --allow-me, and only for that run.

Allowed ids are:
- the nobody range and the default user, from the config file;
- the ids that the calling code adds for one check (a configured image user);
- the invoking user's own ids, when they gave --allow-me (compose only).
"""

from collections.abc import Collection, Iterable
from enum import Enum
from typing import NamedTuple

from dockscreen.host import hostusers, idmapping
from dockscreen.policy.rules.base import RuleBase
from dockscreen.util import commandline, ids

# Current docker refuses larger ids. Older daemons wrap or clamp them, which can give uid 0 or the
# invoking user's own uid, so the rules refuse them here with or without host mounts.
MAX_ID = 2**31 - 1

# The hint that comes with a refusal of an id of the invoking user's: the way to allow it.
ALLOW_ME_HINT = f"pass {commandline.ALLOW_ME_OPTION} to allow it"


class IdKind(Enum):
    """Enum of the kinds of id a container runs with, for judging each (IdRules.id_problem).

    Attributes:
    - label: how the problems name it
    - base: "uid" or "gid", as the host's id mappings and subordinate ranges take it
    - index: its place in a (uid, gid) pair
    - account: what an account with the id is on this host: "user" or "group"
    """
    UID = ("uid", "uid", 0, "user")
    GID = ("gid", "gid", 1, "group")
    SUPPLEMENTARY_GID = ("supplementary gid", "gid", 1, "group")

    def __init__(self, label: str, base: str, index: int, account: str) -> None:
        self.label = label
        self.base = base
        self.index = index
        self.account = account


class UserRelation(Enum):
    """Enum of how the user of a container relates to the invoking user, which decides whether the invoking
    user can manage the files that the container writes into host mounts (IdFacts.relation_to).
    """
    SAME_USER = "same user"  # the invoking user owns the files
    SHARED_GROUP = "shared group"  # the files' group is one of the invoking user's groups
    UNRELATED = "unrelated"  # only the mode bits for others apply to the invoking user


class IdFacts(NamedTuple):
    """Value object for the facts that the id rules (IdRules.id_problems) judge uids and gids by, besides
    the settings of the config file, which the policy holds. The facts are the invoking user's ids and whether
    they are allowed, this host's accounts and subordinate ranges, and the command's hint for allowing the
    invoking user's ids.

    Instances come from Screener.ids, which takes them from the Runtime of the command.

    Attributes:
    - me: the (uid, gid) that stands for the invoking user inside a container (Runtime.container_me)
    - is_me_allowed: whether the invoking user's ids are allowed (--allow-me)
    - local_accounts: the accounts on this host (HostAccounts)
    - subordinate: the ranges in /etc/subuid and /etc/subgid (SubordinateRanges)
    - mapping: the translation of container ids to host ids on the daemon (IdMapping)
    - groups: the invoking user's groups on this host, the primary gid included (Runtime.groups)
    - own_ids_hint: the command's way to allow the invoking user's ids, given after refusing them; empty if
      the command has no way
    """
    me: tuple
    is_me_allowed: bool
    local_accounts: hostusers.HostAccounts
    subordinate: hostusers.SubordinateRanges
    mapping: idmapping.IdMapping
    groups: frozenset[int]
    own_ids_hint: str = ALLOW_ME_HINT

    def relation_to(self, host_user: tuple[int, int]) -> UserRelation:
        """Returns how a process with host_user, a (uid, gid) as this host sees it, relates to the invoking
        user, by the files it creates: they are the invoking user's own, or of one of the invoking user's
        groups, or neither.
        """
        if host_user[0] == self.mapping.me[0]:
            return UserRelation.SAME_USER
        return UserRelation.SHARED_GROUP if host_user[1] in self.groups else UserRelation.UNRELATED


class IdRules(RuleBase):
    """Mixin of Policy with the rules for the uids and gids that containers run as. It is not used on its
    own. UserRules applies these rules to the users of services and images.
    """

    def _is_allowed_id(self, kind: IdKind, value: int, allowed_pairs: Iterable[tuple[int, int]] = ()
                       ) -> bool:
        """Tells whether value is an allowed id of kind.

        Allowed are the nobody range, and the ids of the default user, of the configured allowed_users, of
        the pairs in allowed_pairs, and of the invoking user if is_me_allowed is set.
        """
        low, high = self.nobody_range
        pairs = [self.default_user, *self.allowed_users, *allowed_pairs,
                 *([self.ids.me] if self.ids.is_me_allowed else [])]
        return low <= value <= high or any(pair[kind.index] == value for pair in pairs)

    def id_problem(self, kind: IdKind, value: int, has_mounts: bool,
                   allowed_pairs: Iterable[tuple[int, int]] = ()) -> str | None:
        """Returns the reason that value may not be used as an id of kind, or None if it may.

        Parameters:
        - kind: the kind of id
        - value: the id
        - has_mounts: the container has host mounts, which leaves only allowed ids
        - allowed_pairs: further allowed (uid, gid) pairs
        """
        subject = f"{kind.label} {value}"
        if self.ids.mapping.to_host(kind.base, value) is None:
            return (f"{subject} is not mapped for the invoking user: /etc/subuid and /etc/subgid give too "
                    "few ids")
        # first: allowed ids such as the nobody user's usually exist on this host too
        if self._is_allowed_id(kind, value, allowed_pairs):
            return None
        is_rootless = self.ids.mapping.is_rootless
        if value == 0 and is_rootless:
            return self._with_own_ids_hint(f"{subject} is you, because rootless docker maps container root "
                                           "to your ids")
        if value == 0:
            return f"{subject} is root"
        if value in ids.NO_ID:
            return f"{subject} means \"no id\" to many tools"
        if value > MAX_ID:
            return f"{subject} is above {MAX_ID}, the largest id docker accepts"
        # before the account lookup, which finds the invoking user too, but cannot give the --allow-me hint
        if value == self.ids.me[kind.index]:
            return self._with_own_ids_hint(f"{subject} is yours")
        # container ids are not host ids with rootless docker, so neither accounts nor subordinate ranges
        # of this host say anything about them
        if not is_rootless and (host_problem := self._host_id_problem(kind, subject, value)):
            return host_problem
        if has_mounts:
            low, high = self.nobody_range
            return f"{subject} is not in the nobody range {low}-{high}, and there are host mounts"
        return None

    def _host_id_problem(self, kind: IdKind, subject: str, value: int) -> str | None:
        """Returns the reason that value may not be used as an id of kind because of what this host has: an
        account with the id, or a subordinate range that holds it; None if it has neither. subject names the
        id in the reason.
        """
        accounts = self.ids.local_accounts
        name = accounts.user_name(value) if kind is IdKind.UID else accounts.group_name(value)
        if name is not None:
            return f"{subject} exists on this host (local {kind.account} {name})"
        if self.ids.subordinate.contains(kind.base, value):
            return f"{subject} is in a subordinate id range of this host (rootless containers)"
        return None

    def _with_own_ids_hint(self, problem: str) -> str:
        """Returns problem, about one of the invoking user's own ids, with the way to allow them, if any."""
        hint = self.ids.own_ids_hint
        return f"{problem}; {hint}" if hint else problem

    def id_problems(self, uid: int | None, gid: int | None, supplementary: Iterable[int] = (),
                    has_mounts: bool = False, allowed_pairs: Collection[tuple[int, int]] = ()) -> list[str]:
        """Returns the problems with running as uid, gid and the supplementary gids; empty if there are none.

        Parameters:
        - uid, gid: the ids; None for an id that is not checked
        - supplementary: the supplementary gids
        - has_mounts, allowed_pairs: as id_problem takes them
        """
        checks = [(IdKind.UID, uid), (IdKind.GID, gid),
                  *((IdKind.SUPPLEMENTARY_GID, extra_gid) for extra_gid in supplementary)]
        problems = [self.id_problem(kind, value, has_mounts, allowed_pairs) for kind,
                    value in checks if value is not None]
        return [p for p in problems if p]
