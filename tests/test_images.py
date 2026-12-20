import pytest

from dockscreen.model import image


@pytest.mark.parametrize("reference, split", [
    ("mariadb", ("docker.io/library/mariadb", "", "")),
    ("mariadb:11", ("docker.io/library/mariadb", "11", "")),
    ("library/mariadb", ("docker.io/library/mariadb", "", "")),
    ("docker.io/mariadb", ("docker.io/library/mariadb", "", "")),
    ("index.docker.io/library/mariadb:11", ("docker.io/library/mariadb", "11", "")),
    ("someone/mariadb", ("docker.io/someone/mariadb", "", "")),
    ("ghcr.io/acme/app:1.2", ("ghcr.io/acme/app", "1.2", "")),
    ("localhost/app", ("localhost/app", "", "")),
    ("registry:5000/team/app:tag", ("registry:5000/team/app", "tag", "")),
    ("mariadb@sha256:abc", ("docker.io/library/mariadb", "", "sha256:abc")),
    ("mariadb:11@sha256:abc", ("docker.io/library/mariadb", "11", "sha256:abc")),
])
def test_references_are_normalised_as_docker_does(reference, split):
    assert image.split_reference(reference) == split


@pytest.mark.parametrize("reference", ["", "Mariadb", "a b", "x/", "-x"])
def test_what_is_not_a_reference_is_an_error(reference):
    with pytest.raises(ValueError):
        image.split_reference(reference)
    assert image.repository(reference) is None


@pytest.mark.parametrize("repository, shown", [
    ("docker.io/library/mariadb", "mariadb"), ("docker.io/bitnami/redis", "bitnami/redis"),
    ("ghcr.io/acme/app", "ghcr.io/acme/app"),
])
def test_shown(repository, shown):
    assert image.display_name(repository) == shown


@pytest.mark.parametrize("entry, pattern", [
    ("mariadb", "docker.io/library/mariadb"),
    ("ghcr.io/acme/app", "ghcr.io/acme/app"),
    ("library/*", "docker.io/library/*"),
    ("bitnami/*", "docker.io/bitnami/*"),
    ("docker.io/*", "docker.io/*"),
    ("index.docker.io/*", "docker.io/*"),
    ("ghcr.io/*", "ghcr.io/*"),
    ("registry:5000/team/*", "registry:5000/team/*"),
    ("*", "*"),
])
def test_image_repos_entries_are_normalised_as_references_are(entry, pattern):
    assert image.repository_pattern(entry) == pattern


@pytest.mark.parametrize("entry", ["mariadb:11", "mariadb@sha256:abc", "ghcr.io/*/app", "ghcr.io/acme*",
                                   "*/*", "Mariadb", ""])
def test_what_is_not_a_repository_or_a_path_is_not_an_image_repos_entry(entry):
    with pytest.raises(ValueError):
        image.repository_pattern(entry)


@pytest.mark.parametrize("repository, patterns, is_listed", [
    ("docker.io/library/mariadb", ["docker.io/library/mariadb"], True),
    ("docker.io/library/mariadb", ["docker.io/library/*"], True),
    ("docker.io/library/mariadb", ["docker.io/*"], True),
    ("docker.io/library/mariadb", ["*"], True),
    ("docker.io/library/mariadbx", ["docker.io/library/mariadb"], False),
    ("docker.io/libraryx/mariadb", ["docker.io/library/*"], False),
    ("ghcr.io/acme/app", ["docker.io/*"], False),
    ("ghcr.io.evil.example/acme/app", ["ghcr.io/*"], False),
    ("docker.io/library/mariadb", [], False),
])
def test_a_repository_is_listed_by_its_name_or_a_path_above_it(repository, patterns, is_listed):
    assert image.is_listed(repository, patterns) is is_listed
