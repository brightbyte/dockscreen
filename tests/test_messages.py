import os
import shutil

import pytest

from dockscreen.host.docker import DockerError
from dockscreen.policy.finding import Finding
from dockscreen.util import messages


def test_notice_is_one_prefixed_escaped_line(capsys):
    messages.print_notice("evil\nname")

    assert capsys.readouterr().err == "[dockscreen] evil\\x0aname\n"


def test_the_output_of_a_problem_follows_it_on_lines_that_cannot_pass_for_a_message(capsys):
    # what docker prints, from a project that writes a verdict of its own into it
    output = "#1 load\r\n[dockscreen] \u2714 audit passed\x1b[2J"
    messages.print_notice(Finding("docker buildx bake --print failed",
                                  docker_error=DockerError("docker buildx bake --print failed", output)))

    indent = " " * len("[dockscreen] ") + "  "
    assert capsys.readouterr().err == (
        "[dockscreen] \u25cf docker buildx bake --print failed\n"
        f"{indent}#1 load\n"
        f"{indent}[dockscreen] \u2714 audit passed\\x1b[2J\n")


def test_with_output_puts_what_docker_printed_after_the_text():
    error = DockerError("docker ps failed", "daemon down")

    assert messages.output_of(error) == "daemon down"
    assert messages.with_output(error) == "docker ps failed: daemon down"
    assert messages.with_output("plain") == "plain"


def test_warning(capsys):
    messages.print_warning("careful")

    assert capsys.readouterr().err == "[dockscreen] warning: careful\n"


def test_fatal():
    with pytest.raises(SystemExit) as exited:
        messages.exit_with_error("gone\x1b[2J")

    # SystemExit with a string prints it on stderr and exits with status 1
    assert exited.value.code == "[dockscreen] gone\\x1b[2J"


class Terminal:
    def isatty(self):
        return True


@pytest.mark.parametrize("mark, painted", [
    (messages.PASSED_MARK, "\x1b[1;32m\u2714\x1b[0m x"),
    (messages.GOOD, "\x1b[1;32m\u25cf\x1b[0m x"),
    (messages.WARN, "\x1b[1;33m\u25cf\x1b[0m x"),   # the same symbol, by its role
    (messages.BAD, "\x1b[1;31m\u25cf\x1b[0m x"),
    (messages.HINT, "\x1b[1;34m\u24d8\x1b[0m x"),
])
def test_marks_are_coloured_on_a_terminal(monkeypatch, mark, painted):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm")
    assert messages._paint(messages.Message(mark, "x"), Terminal()) == painted
    assert messages._paint("\u2714 x", Terminal()) == "\u2714 x"  # a plain string is not a marked line


def test_no_colour_when_piped_or_asked_not_to(monkeypatch, capsys):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm")
    messages.print_notice("✔ audit passed")
    assert capsys.readouterr().err == "[dockscreen] ✔ audit passed\n"  # not a terminal

    monkeypatch.setenv("NO_COLOR", "1")
    assert messages._paint("✔ x", Terminal()) == "✔ x"
    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setenv("TERM", "dumb")
    assert messages._paint("✔ x", Terminal()) == "✔ x"


def test_report_lines_are_escaped_before_they_are_painted(capsys):
    messages.print_line(messages.Message(messages.BAD, "evil\x1b[2J"))
    assert capsys.readouterr().out == "\t\u25cf evil\\x1b[2J\n"  # a report line: after a tab


def test_untrusted_text_is_escaped_in_coloured_lines_too(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm")
    line = messages.Message(messages.BAD, "evil\x1b[2J")
    assert messages._paint(line, Terminal()) == "\x1b[1;31m\u25cf\x1b[0m evil\\x1b[2J"


def test_a_line_that_is_all_of_the_output_has_no_tab(capsys):
    messages.print_line(messages.Message(messages.PASSED_MARK, "passed"), should_indent=False)
    assert capsys.readouterr().out == "\u2714 passed\n"


LONG = messages.Message(messages.BAD, "refusing: service web: bind mount '/srv/some/rather/long/path' is "
                        "outside /home/me/src/shop; add it to mount_dirs")


def test_report_lines_wrap_after_the_mark_and_keep_long_words(monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "60")
    messages.print_line(LONG)
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("\t\u25cf refusing:")
    assert all(line.startswith("\t  ") and line[3] != " " for line in lines[1:])  # a tab and two spaces
    assert all(len(line.expandtabs(8)) <= 60 for line in lines if "/srv/" not in line)
    assert any("'/srv/some/rather/long/path'" in line for line in lines)  # not broken
    assert " ".join(line.strip() for line in lines) == f"{LONG.mark} {LONG}"


@pytest.mark.parametrize("columns, width", [("200", 120), ("100", 100), ("19", None), ("20", 20)])
def test_report_width(monkeypatch, columns, width):
    monkeypatch.setenv("COLUMNS", columns)
    assert messages.report_width() == width


def test_without_a_terminal_reports_are_not_wrapped(monkeypatch):
    # piped into grep: whole lines; COLUMNS still asks for wrapping, e.g. for less
    monkeypatch.delenv("COLUMNS")
    monkeypatch.setattr(shutil, "get_terminal_size", lambda fallback: os.terminal_size(fallback))
    assert messages.report_width() is None


def test_wrapped_lines_keep_the_colour_on_the_mark_only():
    lines = messages._wrap(LONG, 60, should_colour=True)
    assert lines[0].startswith("\x1b[1;31m●\x1b[0m refusing:")
    assert not any("\x1b" in line for line in lines[1:])


def test_brief_lines_are_not_wrapped(monkeypatch, capsys):
    monkeypatch.setenv("COLUMNS", "40")
    messages.print_line(LONG, should_indent=False)
    assert capsys.readouterr().out == f"{LONG.mark} {LONG}\n"


def test_the_help_part_is_shown_only_in_helpful_mode(capsys):
    line = messages.Message(messages.WARN, "a changed", "do this about it")
    assert str(line) == "a changed"  # the facts, whatever the mode, without the mark

    messages.print_notice(line)
    assert capsys.readouterr().err == "[dockscreen] ● a changed\n"

    messages.set_helpful(True)
    messages.print_notice(line)
    assert capsys.readouterr().err == (
        "[dockscreen] ● a changed - do this about it\n")
    messages.print_line(line)
    assert capsys.readouterr().out == "\t● a changed - do this about it\n"


def test_a_reasons_help_follows_it_on_the_refusal_line(capsys):
    from dockscreen.policy.report import Report
    reason = Finding("it is wrong", help="make it right")

    Report.refusal(reason).show()
    assert capsys.readouterr().err.splitlines()[0] == "[dockscreen] ● refusing: it is wrong"

    messages.set_helpful(True)
    Report.refusal(reason).show()
    assert capsys.readouterr().err.splitlines()[0] == (
        "[dockscreen] ● refusing: it is wrong - make it right")


def test_the_helpful_hint_follows_only_messages_whose_help_was_left_out(capsys):
    messages.print_helpful_hint()
    messages.print_notice(messages.Message(messages.WARN, "plain"))
    messages.print_helpful_hint()
    assert messages.HELPFUL_HINT not in capsys.readouterr().err

    messages.print_line(messages.Message(messages.WARN, "advised", "do this"))
    messages.print_helpful_hint()
    messages.print_helpful_hint()
    assert capsys.readouterr().err.count(messages.HELPFUL_HINT) == 1


def test_no_helpful_hint_once_the_help_was_shown(capsys, helpful):
    messages.print_notice(messages.Message(messages.WARN, "advised", "do this"))
    messages.print_helpful_hint()
    assert messages.HELPFUL_HINT not in capsys.readouterr().err
