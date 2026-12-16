"""This module provides a function for telling what a uid and gid may do with a file on this host, by the
file's owner, group and mode.

A bind mount puts the host's file into a container as it is, with its owner, group and mode. The kernel
then judges the container's process by its uid and gid as the host sees them: the same numbers as in the
container, unless the container has a user namespace (rootless docker, see host/idmapping.py), in which case
the caller passes the mapped ids. So the container can do to the mounted file what the mode gives that uid
and gid, and `os.access` does not tell that: it asks for the calling process's ids.

The function leaves out what the mode bits do not show: ACLs, mount flags such as `ro`, and a capability
that overrides permissions (dockscreen drops all capabilities, so a root process has none). It judges the
mounted file itself and not the files in a mounted directory, which have modes of their own.
"""

import os
import stat


def denied_access(path: str, uid: int, gid: int, is_write_needed: bool) -> str | None:
    """Returns what the owner, group and mode of path deny to a process with uid and gid, or None if they
    allow what is needed. The reply is "read" if the process cannot read it, and "write" if it can read it
    but cannot write it, for a caller that needs to write it. A path that does not exist, or that cannot be
    looked at, is not denied.

    Reading a directory needs the bits to list it and to open what is in it (r and x), and writing in a
    directory needs the bits to change what is in it (w and x). This follows symlinks, as docker does when
    it mounts the path.

    Parameters:
    - path: the host path that is mounted
    - uid, gid: the host's ids for the container's process; it has no supplementary groups (the policy refuses
      group_add and pins the user as numbers)
    - is_write_needed: whether the mount is writable, so that the process needs to write it as well
    """
    try:
        info = os.stat(path)
    except OSError:
        return None
    if uid == info.st_uid:
        bits = (info.st_mode >> 6) & 0o7
    elif gid == info.st_gid:
        bits = (info.st_mode >> 3) & 0o7
    else:
        bits = info.st_mode & 0o7
    can_traverse = bool(bits & 0o1) or not stat.S_ISDIR(info.st_mode)
    if not (bits & 0o4 and can_traverse):
        return "read"
    if is_write_needed and not (bits & 0o2 and can_traverse):
        return "write"
    return None
