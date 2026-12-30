"""This module renders the outcome of an audit as JSON, in the structure of Dockle's JSON output: a summary of
the checks by level, and the details of each check that reported anything, with its code, title, level and
alerts. A tool that reads Dockle's output reads this.

Beyond Dockle's fields, the output names what was audited (image or project) and the verdict (passed, refused
or failed), which is the exit status of the audit.

Levels follow Dockle's: FATAL for a finding, which stops the command (a refusal, or a failure to look), WARN
for a notice worth a look, INFO for a routine notice. Like Dockle, the summary counts the checks, not the
alerts: a check counts once for each level it reported at, and every check of the catalog that reported
nothing counts as passed.
"""

import json
from collections.abc import Iterable

from dockscreen.policy import checks
from dockscreen.policy.checks import Check
from dockscreen.policy.finding import Finding, ReportEntry, Verdict
from dockscreen.policy.notice import NoticeSeverity

FATAL, WARN, INFO = "FATAL", "WARN", "INFO"
LEVEL_ORDER = (FATAL, WARN, INFO)
VERDICT_NAMES = {Verdict.PASSED: "passed", Verdict.REFUSED: "refused", Verdict.FAILED: "failed"}


def render(entries: Iterable[ReportEntry], verdict: Verdict, target_key: str, target: str | None) -> str:
    """Returns the audit's findings and notices as JSON.

    Parameters:
    - entries: the findings and notices, in the order they were reported
    - verdict: the verdict of the audit
    - target_key: what was audited, as the name of its field: "image" (as Dockle names it) or "project"
    - target: the image or the project's name; None if it is not known
    """
    alerts_by_check: dict[tuple[Check, str], list[str]] = {}
    for entry in entries:
        alerts = alerts_by_check.setdefault((_check_of(entry), _level_of(entry)), [])
        if str(entry) not in alerts:
            alerts.append(str(entry))
    order = {check: index for index, check in enumerate(checks.CATALOG)}
    keys = sorted(alerts_by_check, key=lambda key: (order.get(key[0], len(order)), LEVEL_ORDER.index(key[1])))
    summary = {level.lower(): sum(1 for _, key_level in keys if key_level == level) for level in LEVEL_ORDER}
    reported = {check for check, _ in keys}
    summary.update(skip=0, pass_=sum(1 for check in checks.CATALOG if check not in reported))
    output = {
        **({target_key: target} if target else {}),
        "verdict": VERDICT_NAMES[verdict],
        "summary": {name.rstrip("_"): count for name, count in summary.items()},
        "details": [{"code": check.code, "title": check.title, "level": level,
                     "alerts": alerts_by_check[(check, level)]}
                    for check, level in keys],
    }
    return json.dumps(output, indent=2)


def _check_of(entry: ReportEntry) -> Check:
    """Returns the check of entry, or the check for entries of its kind without one."""
    if entry.check is not None:
        return entry.check
    if isinstance(entry, Finding):
        return checks.UNCODED_FAILURE if entry.verdict is Verdict.FAILED else checks.UNCODED_REFUSAL
    return checks.UNCODED_NOTICE


def _level_of(entry: ReportEntry) -> str:
    """Returns the level of entry, as Dockle names levels."""
    if isinstance(entry, Finding):
        return FATAL
    return WARN if entry.severity is NoticeSeverity.WARNING else INFO
