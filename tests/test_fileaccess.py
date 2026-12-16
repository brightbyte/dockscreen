import os

import pytest

from dockscreen.util import fileaccess

# ids that match no file here, so that each test picks the role of the ids by the file's owner and group
ME = (os.getuid() + 1000, os.getgid() + 1000)  # ids that own nothing here


def made(tmp_path, kind, mode):
    path = tmp_path / kind
    path.mkdir() if kind == "dir" else path.write_text("x")
    path.chmod(mode)
    return str(path)


def ids_of(path, role):
    info = os.stat(path)
    return {"owner": (info.st_uid, ME[1]), "group": (ME[0], info.st_gid), "other": ME}[role]


@pytest.mark.parametrize("role, mode, needs_write, denied", [
    ("owner", 0o600, True, None),
    ("owner", 0o400, True, "write"),
    ("owner", 0o044, False, "read"),  # the owner bits win: the other bits do not help the owner
    ("group", 0o060, True, None),
    ("group", 0o604, False, "read"),  # the group bits win over the other bits
    ("group", 0o640, True, "write"),
    ("other", 0o006, True, None),
    ("other", 0o660, False, "read"),
    ("other", 0o004, True, "write"),
])
def test_a_file_is_judged_by_the_bits_of_the_role_of_the_ids(tmp_path, role, mode, needs_write, denied):
    path = made(tmp_path, "file", mode)

    assert fileaccess.denied_access(path, *ids_of(path, role), needs_write) == denied


@pytest.mark.parametrize("mode, needs_write, denied", [
    (0o755, False, None),
    (0o755, True, "write"),
    (0o757, True, None),
    (0o754, False, "read"),   # listing a directory is not enough, its files cannot be opened without x
    (0o746, False, "read"),
    (0o752, True, "read"),
    (0o751, False, "read"),
])
def test_a_directory_needs_search_permission_as_well(tmp_path, mode, needs_write, denied):
    path = made(tmp_path, "dir", mode)

    assert fileaccess.denied_access(path, *ME, needs_write) == denied


def test_a_symlink_is_followed(tmp_path):
    target = made(tmp_path, "dir", 0o700)
    link = tmp_path / "link"
    link.symlink_to(target)

    assert fileaccess.denied_access(str(link), *ME, False) == "read"


def test_a_missing_path_is_not_denied(tmp_path):
    assert fileaccess.denied_access(str(tmp_path / "none"), *ME, True) is None
