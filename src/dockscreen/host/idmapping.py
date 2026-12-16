"""This module defines the IdMapping class, which translates the uids and gids that a container's process
has into the ids that the host's kernel sees.

With rootful docker the two are the same numbers. With rootless docker the container lives in a user
namespace: its uid 0 is the invoking user, and its uid N (N >= 1) is the Nth id of the user's subordinate
ranges in /etc/subuid (gids: /etc/subgid), in file order. An id beyond these ranges is unmapped, and docker
cannot start a process with it.
"""

from collections.abc import Sequence
from typing import Self

from dockscreen.host import hostusers
from dockscreen.host.docker import Docker

Ranges = Sequence[tuple[int, int]]


class IdMapping:
    """Translator between container ids and host ids for the daemon dockscreen talks to. It asks the daemon
    whether it is rootless the first time it needs to know, and keeps the answer.

    Tests get an instance from new_for_testing, which needs no daemon and no files.
    """

    def __init__(self, docker: Docker, me: tuple[int, int], accounts: hostusers.HostAccounts) -> None:
        """Builds the mapping for the daemon of docker, for the invoking user.

        Parameters:
        - docker: the docker whose daemon is asked
        - me: the invoking user's real (uid, gid)
        - accounts: the accounts of this host, to find the user's lines in /etc/subuid and /etc/subgid
        """
        self._docker, self._accounts = docker, accounts
        self.me = me
        self._is_rootless: bool | None = None
        self._ranges: dict[str, Ranges] | None = None

    @classmethod
    def new_for_testing(cls, me: tuple[int, int], is_rootless: bool = False, uid_ranges: Ranges = (),
                        gid_ranges: Ranges = ()) -> Self:
        """Returns a mapping of the given kind, for the invoking user me. The ranges are the user's
        subordinate (start, count) ranges, and matter only if is_rootless is true.
        """
        mapping = cls.__new__(cls)
        mapping.me = me
        mapping._is_rootless = is_rootless
        mapping._ranges = {"uid": list(uid_ranges), "gid": list(gid_ranges)}
        return mapping

    @property
    def is_rootless(self) -> bool:
        """Tells whether the daemon is rootless, so that container ids are not host ids."""
        if self._is_rootless is None:
            self._is_rootless = self._docker.is_rootless()
        return self._is_rootless

    def to_host(self, kind: str, container_id: int) -> int | None:
        """Returns the id that the host sees for container_id, or None if the container's user namespace
        does not map it.

        Parameters:
        - kind: "uid" or "gid"
        - container_id: the id inside the container
        """
        if not self.is_rootless:
            return container_id
        if container_id == 0:
            return self.me[0 if kind == "uid" else 1]
        offset = container_id - 1
        for start, count in self._subordinate_ranges()[kind]:
            if offset < count:
                return start + offset
            offset -= count
        return None

    def to_host_user(self, user: tuple[int, int]) -> tuple[int, int] | None:
        """Returns the (uid, gid) that the host sees for the container's user, or None if either id is
        unmapped.

        Parameters:
        - user: the container's (uid, gid)
        """
        uid, gid = self.to_host("uid", user[0]), self.to_host("gid", user[1])
        return None if uid is None or gid is None else (uid, gid)

    def me_in_container(self) -> tuple[int, int]:
        """Returns the (uid, gid) inside the container that stands for the invoking user: their own ids with
        rootful docker, and (0, 0) with rootless docker, where container root is the invoking user.
        """
        return (0, 0) if self.is_rootless else self.me

    def _subordinate_ranges(self) -> dict[str, Ranges]:
        """Returns the invoking user's ranges, as the lines of /etc/subuid and /etc/subgid name them (by
        user name or by uid), read on first use.
        """
        if self._ranges is None:
            owners = {str(self.me[0])}
            name = self._accounts.user_name(self.me[0])
            if name is not None:
                owners.add(name)
            self._ranges = {"uid": hostusers.read_ranges(hostusers.SUBUID_FILE, owners),
                            "gid": hostusers.read_ranges(hostusers.SUBGID_FILE, owners)}
        return self._ranges
