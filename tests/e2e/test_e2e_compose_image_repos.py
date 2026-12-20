"""Feature: a service pulls its image only from a repository that the config file lists in image_repos

Rules (rules.projectrules, ProjectRules._check_service_image):
- with image_repos empty, any repository is allowed;
- a listed repository, or a path above it (`library/*`), allows the image, whatever its tag or digest;
- a project section adds to the top-level list;
- an image from another repository is refused before anything is pulled;
- a service that builds its image is not checked: its Dockerfile's FROM is not read.
"""

import pytest
from realdocker import ALPINE
from steps import (
    given_config,
    given_image,
    given_project_section,
    given_service,
    then_nothing_acquired,
    then_nothing_handed_off,
    then_passed,
    then_refused,
    when_dockscreen,
)

pytestmark = pytest.mark.e2e

# No such image exists: a pull of it would fail, so a refusal for any other reason would show.
UNLISTED = "ghcr.io/dockscreen-e2e/unlisted:1"


def test_an_image_from_an_unlisted_repository_is_refused_before_it_is_pulled(world):
    given_config(world, 'image_repos = ["library/*"]')
    given_service(world, "app", image=UNLISTED)
    when_dockscreen(world, "compose", "up")
    then_refused(world, f"service app: image '{UNLISTED}' is from ghcr.io/dockscreen-e2e/unlisted, which "
                        "image_repos does not list")
    then_nothing_acquired(world)
    then_nothing_handed_off(world)


def test_an_image_from_a_listed_path_runs(world):
    given_image(world, ALPINE)
    given_config(world, 'image_repos = ["library/*"]')
    given_service(world, "app")
    when_dockscreen(world, "compose", "up")
    then_passed(world)


def test_a_project_section_adds_to_the_listed_repositories(world):
    given_image(world, ALPINE)
    given_config(world, 'image_repos = ["ghcr.io/*"]')
    given_project_section(world, 'image_repos = ["alpine"]')
    given_service(world, "app")
    when_dockscreen(world, "compose", "up")
    then_passed(world)
