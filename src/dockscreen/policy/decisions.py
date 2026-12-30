"""This module defines the Decisions class, a record of a policy's decisions on the users of a compose
project's services. The policy makes them once dockscreen has looked at the services' images. The record also
holds the substitutions that follow from the decisions (Policy.user_changes), and it can describe both.
"""

from collections.abc import Mapping, Sequence
from typing import NamedTuple, Self

from dockscreen.host import hostusers
from dockscreen.model.image import ImageInspection, UnseenImage
from dockscreen.model.project import Project
from dockscreen.policy import checks, userdecisionview
from dockscreen.policy.finding import Finding
from dockscreen.policy.notice import Notice, NoticeSeverity
from dockscreen.policy.policy import Policy
from dockscreen.policy.projectpatch import ProjectPatch
from dockscreen.policy.report import Report
from dockscreen.policy.rules.userrules import USER_HELP
from dockscreen.policy.userdecision import UserDecision
from dockscreen.util import ids, messages


class Decisions(NamedTuple):
    """Record of a policy's decisions on the users of a compose project's services, made after dockscreen
    looked at their images. It holds the project and the policy, the decision about each service, the report,
    and the substitutions that follow.

    Instances come from Screener.decide.

    Attributes:
    - project: the project decided about
    - policy: the policy that decided, with image sections only where the images proved them
    - by_service: by service, the UserDecision of each started service that sets no user; a dict that must not
      be changed in place
    - report: the failures to acquire the images, and the services whose image must not run
    - changes: the patch that makes the project the one to run
    - local_accounts: this host's accounts, for naming the users in describe
    """
    project: Project
    policy: Policy
    local_accounts: hostusers.HostAccounts
    by_service: dict[str, UserDecision]
    report: Report
    changes: ProjectPatch

    @classmethod
    def of(cls, project: Project, project_policy: Policy, local_accounts: hostusers.HostAccounts,
           inspections: Mapping[str,
                                ImageInspection | UnseenImage], failures: Sequence[Finding] = ()) -> Self:
        """Returns the decisions of project_policy on project, based on the inspections of its services'
        images. The record also holds the failures to acquire the images.

        Parameters:
        - project: the project
        - project_policy: the policy that decides, with the image sections the images proved
        - local_accounts: this host's accounts, for naming the users
        - inspections: by service, what was seen of the images that decide the users
        - failures: the failures to pull, build or list the project's services
        """
        decisions = project_policy.decide_image_users(inspections)
        report = Report.of([*failures, *project_policy.check_images(inspections)])
        return cls(project, project_policy, local_accounts, decisions, report,
                   project_policy.user_changes(project, decisions))

    def describe(self) -> list[messages.HasMark]:
        """Describes dockscreen's handling of each service that sets no user, in one line per service."""
        lines: list[messages.HasMark] = []
        decisions = self.by_service
        for name in sorted(self.project.services_without_user):
            decision = decisions.get(name)
            if decision is None:
                default_user = ids.format_user(self.policy.default_user)
                text = (f"no user set and not started by default; dockscreen runs it as the default user "
                        f"({default_user}) if it is started")
                lines.append(Notice(text, NoticeSeverity.WARNING, f"service {name}", USER_HELP,
                                    checks.HARDENED_USER))
                continue
            outcome = userdecisionview.outcome(decision, self.local_accounts)
            text = f"no user set; image {decision.image.reference} {outcome}"
            if decision.is_accepted:
                lines.append(messages.Message(userdecisionview.dot(decision), f"service {name}: {text}"))
            elif decision.replaces_root and not decision.forbids_running:
                lines.append(Notice(text, NoticeSeverity.WARNING, f"service {name}", USER_HELP,
                                    checks.HARDENED_USER))
            for note in decision.notices:
                lines.append(Notice(f"note: {note}", NoticeSeverity.WARNING, f"service {name}",
                                    check=checks.IMAGE_USER))
        return [*lines, *self.changes.group_notices()]

    def notices(self) -> list[Notice]:
        """Lists, as notices, the changes that a run makes beyond the project's requests."""
        return self.changes.notices()


