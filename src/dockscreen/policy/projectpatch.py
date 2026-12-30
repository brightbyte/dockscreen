"""This module defines the ProjectPatch class and the Substitution records it consists of. A ProjectPatch is a
set of changes that dockscreen makes to a compose project before running it; the classes apply the changes
and report them. They do not decide what to change.

Each change sets one key of one service, or of one top-level network. dockscreen reports every change it
makes to the things it runs. A change that alters the project's choice is a warning, and the others are info.
dockscreen reports routine changes of the same kind together, in one line that names their services or
networks (SubstitutionGroup), because the line would be the same for each. A change with no notice and no
group belongs to another change that is reported, such as the HOME that comes with the default user.

A change that sets a value someone else chose names the origin of that value (origins), so that the policy
judges the value as that origin's. A change that only adds to the project's choice, or respells it, names no
origin.

`harden` writes the changes out for the user to keep (Persistence): those that hold for the project
wherever it runs, and with --standalone also those that follow from this host, the config file or the
command line. The pins of the checked images stay in the file that runs.
"""

import copy
import enum
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, replace
from typing import Any, NamedTuple, Self


class Persistence(enum.Enum):
    """Enumeration of where `harden` writes a change, besides the generated file that runs.

    Members:
    - PROJECT: into every override that harden writes: the change holds for the project wherever it runs,
      such as a default or a fix
    - STANDALONE: only into the override of `harden --standalone`, for running without dockscreen: the change
      follows from the config file, the command line or this host, such as internal networks or user names
      resolved to this host's ids, and would freeze that choice into the project
    - RUN: nowhere: the change only makes the run what was checked, such as the pin of a checked image, which
      would stop the project's images from being updated
    """
    PROJECT = "project"
    STANDALONE = "standalone"
    RUN = "run"


# The value of a substitution that removes its key
REMOVED = object()

from dockscreen.model.origin import Origin
from dockscreen.model.project import Project
from dockscreen.policy.checks import Check
from dockscreen.policy.notice import Notice, NoticeSeverity


class SubstitutionGroup(NamedTuple):
    """Record of a kind of routine change that dockscreen reports once, for all the services it changes. It
    holds the line and the advice on the next step.

    Attributes:
    - text: the line, with `{names}` where the names of the services or networks go
    - help: the advice on the next step, or None
    - check: the check that the change comes from (checks.CATALOG), or None
    """
    text: str
    help: str | None = None
    check: Check | None = None


class Substitution(NamedTuple):
    """Record of one change that dockscreen makes to a key of a compose service, or of a top-level network,
    before running it. It serves to apply the change to the definition and to report it. It holds the key,
    its new value, the notice that reports it, and the origin of the value.

    Instances come from the functions that work out changes (hardening, the user rules, runoptions), in a
    ProjectPatch.

    Attributes:
    - name: the name of the service, or of the network for the section networks
    - key: the service key that is set
    - value: the new value of the key, or REMOVED to remove the key; it must not be changed in place, and
      ProjectPatch copies it into the definition
    - notice: the notice that reports the change on a line of its own, or None if the change has no line of
      its own. The notice is a warning if the change alters the project's choice, and info otherwise. It has
      no subject, because its subject is the change's service or network
    - group: the group that dockscreen reports the change with, or None
    - origin: the origin of the value; None to keep the origin of the key's previous value. Only services
      record origins
    - section: the top-level key of the definition that holds name: "services" or "networks"
    - persistence: where harden writes the change (Persistence); a change that names none follows from
      something besides the project
    """
    name: str
    key: str
    value: Any
    notice: Notice | None = None
    group: SubstitutionGroup | None = None
    origin: Origin | None = None
    section: str = "services"
    persistence: Persistence = Persistence.STANDALONE


@dataclass(frozen=True)
class ProjectPatch:
    """Value object for a set of changes to the services and networks of a compose project. The changes are
    made together (apply_to) and reported together (notices). It holds the substitutions in the order they
    are made: of two substitutions that set the same key, the later substitution wins.

    Instances come from the functions that work out changes (hardening.changes, Policy.user_changes,
    runoptions.substitutions). The classmethod ProjectPatch.of makes a patch from substitutions, and
    `a + b` makes a patch with the substitutions of b after those of a. Iterating over a patch gives its
    substitutions.

    Attributes:
    - substitutions: the substitutions, in their order
    """
    substitutions: tuple[Substitution, ...] = ()

    @classmethod
    def of(cls, substitutions: Iterable[Substitution]) -> Self:
        """Returns the patch of substitutions, in their order."""
        return cls(tuple(substitutions))

    def __add__(self, other: "ProjectPatch") -> "ProjectPatch":
        return ProjectPatch((*self.substitutions, *other.substitutions))

    def __iter__(self) -> Iterator[Substitution]:
        return iter(self.substitutions)

    def __len__(self) -> int:
        return len(self.substitutions)

    def written(self, persistences: Collection[Persistence]) -> "ProjectPatch":
        """Returns the patch of the substitutions that harden writes where persistences hold, in their
        order.
        """
        return ProjectPatch(tuple(s for s in self.substitutions if s.persistence in persistences))

    def apply_to(self, project: Project) -> Project:
        """Returns project with the substitutions made in its definition (apply_to_definition), and with the
        origins that they name (origins).
        """
        definition = self.apply_to_definition(project.definition)
        return project.with_definition(definition).with_origins(self.origins())

    def apply_to_definition(self, definition: dict[str, Any]) -> dict[str, Any]:
        """Returns a copy of the compose definition with the substitutions made, in their order. A
        substitution for a network that the definition does not have adds the network.
        """
        changed_definition = copy.deepcopy(definition)
        for s in self.substitutions:
            section = changed_definition.setdefault(s.section, {})
            # compose writes a network or service that sets nothing as null
            item = section.get(s.name) or {}
            item[s.key] = copy.deepcopy(s.value)
            if s.value is REMOVED:
                del item[s.key]
            section[s.name] = item
        return changed_definition

    def origins(self) -> dict[str, dict[str, Origin]]:
        """Returns the origins of the values that the substitutions set, by service and key. A key gets the
        origin that its last substitution with an origin names. Keys without such a substitution are
        left out.
        """
        origins: dict[str, dict[str, Origin]] = {}
        for s in self.substitutions:
            if s.origin is not None and s.section == "services":
                origins.setdefault(s.name, {})[s.key] = s.origin
        return origins

    def notices(self) -> list[Notice]:
        """Returns the notices that report the substitutions, for an audit or a run. First comes one notice
        for each substitution with a line of its own, about its service or network, in their order. Then comes
        one notice for each group (group_notices).
        """
        own_notices = [replace(s.notice, subject=f"{_SUBJECT_KINDS[s.section]} {s.name}")
                       for s in self.substitutions if s.notice]
        return [*own_notices, *self.group_notices()]

    def group_notices(self) -> list[Notice]:
        """Returns one notice for each group of the substitutions, naming its services or networks, in the
        order in which the groups first appear.
        """
        names_by_group: dict[SubstitutionGroup, list[str]] = {}
        for s in self.substitutions:
            if s.group:
                names_by_group.setdefault(s.group, []).append(s.name)
        return [Notice(group.text.format(names=", ".join(dict.fromkeys(names))), NoticeSeverity.INFO,
                       help=group.help, check=group.check)
                for group, names in names_by_group.items()]


# The word for an item of each section, in the subject of a notice.
_SUBJECT_KINDS = {"services": "service", "networks": "network"}
