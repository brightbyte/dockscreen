"""This package holds the policy: the rules that judge the facts screening gathers, and the decisions and
verdicts they give.

Contents:
- policy: the Policy, the one facade over the rules, with the settings they apply with
- rules: the rules themselves, grouped by what they judge (see its package)
- userdecision, imageuser, userdecisionview: deciding the user an image would run as, and describing it
- hardening, projectpatch, commandlinepatch, decisions: what screening changes in a project or a command line
  (the defaults, the user decided), held as patches to apply
- sections: which sections of the config files apply to an image and a project, and the settings
  that result
- projectfixes: the fixes `harden` writes out for a project, for the user to adopt
- egressproxy: the configured proxy for the services whose networks hardening makes internal
- portforwarder: the forwarders that publish the ports of services on the networks hardening makes internal
- finding, notice, report: what the rules find, and the verdict of a whole screening

Names of what the policy returns:
- problems: plain sentences, list[str]. The rules' `_check_KEY` methods (rules.servicerules.SERVICE_CHECKS)
  and the `*_problems` functions return them, for one key or one value.
- findings: refusals, warnings and failures (finding.Finding), with notices beside them (ReportEntry).
  Policy's public `check_*` methods return them; finding.judge turns problems into findings by the origin of
  the value and the trust of the policy.
- decisions: what the policy decides about a user (userdecision.UserDecision, decisions.Decisions), with
  the findings that the decision gives. The `decide_*` methods return them.
- patches: changes to make to a project or a command line (projectpatch, commandlinepatch).

Not here: getting the facts. A Policy judges what it is given; screen gets those facts through docker and
builds the Policy for each target (Screener). Not here either: what to do with a verdict (run, stop, which
exit status), which is the command's (commands).

Constraints:
- No module here calls docker. It imports nothing from host.docker but DockerError, because a failure to
  look is one of the facts. It imports nothing from host.runtime, which holds the docker (test_layering).
- The host is reached only through what is passed in: the settings, HostAccounts, SubordinateRanges.
- Nothing here prints.

Exceptions:
- report prints a verdict when the calling code asks a report to show itself (Report.show). Only the
  commands should print.
- Some code resolves paths with os.path.realpath, which reads the file system itself instead of facts that
  screen gathered: the rules on paths (rules.base.is_inside, and projectrules where it compares the
  directories of containers), and sections.effective_settings where it matches project sections.

Dependencies: util, model, and from host only hostusers and DockerError. Not screen or commands.
"""
