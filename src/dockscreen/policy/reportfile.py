"""This module writes the report file: the outcome of screening, as JSON (jsonreport), to the path that
--report-file or DOCKSCREEN_REPORT_FILE names, so that a caller can tell a refusal by dockscreen from a
failure of docker or compose after it, and read the changes that dockscreen made.

The file is written at once, with the verdict "unscreened", which is what it stays for a command that
dockscreen hands to docker unscreened. Each report that dockscreen shows replaces it (write), with the notices
shown so far: so the file holds the last report before docker takes over, or the refusal. Writing replaces
the file whole, so a reader never sees half of it.

The file is one per process: start sets it up, and the functions after it do nothing without it.
"""

import json
import os
import tempfile
from collections.abc import Iterable

from dockscreen.policy import jsonreport
from dockscreen.policy.finding import ReportEntry, Verdict
from dockscreen.policy.notice import Notice
from dockscreen.util import messages

UNSCREENED = "unscreened"
ENV_VARIABLE = "DOCKSCREEN_REPORT_FILE"


class ReportFileError(Exception):
    """Exception raised when the report file cannot be written."""


class _ReportFile:
    """Private record of the report file of this process: its path, and the notices shown so far."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.notices: list[Notice] = []

    def record(self, line: object) -> None:
        """Keeps line if it is a notice (messages.add_observer). Findings come with their report."""
        if isinstance(line, Notice):
            self.notices.append(line)


_current: _ReportFile | None = None


def start(path: str) -> None:
    """Sets up the report file at path for this process, and writes it with the verdict "unscreened".
    Raises ReportFileError if it cannot be written.
    """
    global _current
    report_file = _ReportFile(os.path.abspath(path))
    _replace(report_file.path, json.dumps({"verdict": UNSCREENED}, indent=2))
    _current = report_file
    messages.add_observer(report_file.record)


def write(entries: Iterable[ReportEntry], verdict: Verdict) -> None:
    """Writes the report file, if there is one, with the notices shown so far, then entries, and verdict.
    Warns if it cannot be written: the command has been screened by then, and goes on.

    Parameters:
    - entries: the findings and notices of the report that is shown
    - verdict: its verdict
    """
    if _current is None:
        return
    try:
        _replace(_current.path, jsonreport.render([*_current.notices, *entries], verdict, "image", None))
    except ReportFileError as e:
        messages.print_warning(str(e))


def stop() -> None:
    """Ends the report file of this process: nothing more is written to it."""
    global _current
    if _current is not None:
        messages.remove_observer(_current.record)
    _current = None


def _replace(path: str, text: str) -> None:
    """Replaces the file at path with text, through a file next to it, so that a reader sees the old file
    or the new one. Raises ReportFileError if it cannot.
    """
    directory = os.path.dirname(path)
    try:
        fd, temporary = tempfile.mkstemp(prefix=".dockscreen-report-", dir=directory)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(text + "\n")
            os.replace(temporary, path)
        except BaseException:
            os.unlink(temporary)
            raise
    except OSError as e:
        raise ReportFileError(f"cannot write the report file {path}: {e.strerror}") from e
