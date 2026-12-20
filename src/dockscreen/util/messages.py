"""This module provides functions for printing messages to the user, on stderr, and for escaping the
untrusted text they quote, so that it cannot pass for anything else.

Every message is one line that starts with PREFIX, so the user can tell it apart from the output of
docker and compose. The function printable_text escapes the text, because much of the text quotes the
untrusted project or image.
Only docker's output about a failure (a reason's output) keeps its line breaks. That output follows the
message on lines indented past PREFIX, each line escaped, so that none of the lines can pass for a
message.
Command output that is meant as data (audit reports, harden patches, help) goes to stdout and is not
a message.

A line can start with a mark (Message, or anything else that HasMark): a plain text symbol, coloured as
docker colours its own marks when the line goes to a terminal and NO_COLOR is not set. The line keeps its
mark as an attribute, so the same symbol can stand for different things in different colours.
"""

import os
import shutil
import sys
import textwrap
from typing import NoReturn, Protocol, Self, TextIO, runtime_checkable

PREFIX = "[dockscreen]"
DOCKER_NOT_FOUND_MESSAGE = "'docker' not found in PATH"


class Mark(str):
    """Value object for a symbol that starts a line, with the ANSI colour a terminal shows it in, bold. It is
    the symbol as a string, and holds the colour.

    The str base does not protect the colour, so nothing changes it after construction.

    Attributes:
    - colour: the ANSI colour code
    """

    colour: str

    def __new__(cls, glyph: str, colour: str) -> Self:
        mark = super().__new__(cls, glyph)
        mark.colour = colour
        return mark


class Message(str):
    """Value object for a message line that starts with a mark. The mark is kept apart from the text, for
    colouring. Its string value is the text without the mark, which only printing adds; the line only states
    the facts. It holds the mark, the text, and the help, which advises on the next step.

    The str base does not protect these attributes, so nothing changes them after construction.

    Attributes:
    - mark: the Mark
    - text: the text
    - help: the advice on the next step, shown only in helpful mode (set_helpful), or None
    """

    mark: Mark
    text: str
    help: str | None

    def __new__(cls, mark: Mark, text: str, help: str | None = None) -> Self:
        line = super().__new__(cls, text)
        line.mark, line.text, line.help = mark, text, help
        return line

    @property
    def display_text(self) -> str:
        """Returns the text, followed by the help if there is one and helpful mode is on (with_help)."""
        return with_help(self.text, self.help)


@runtime_checkable
class HasMark(Protocol):
    """Protocol for an object that prints as a line starting with a mark, such as a Message, a Finding or a
    Notice.

    Attributes:
    - mark: the Mark
    - display_text: the text, followed by its help if there is one and helpful mode is on (with_help)
    """

    @property
    def mark(self) -> Mark: ...

    @property
    def display_text(self) -> str: ...


def with_help(text: str, help: str | None) -> str:
    """Returns text followed by help, if there is help and helpful mode is on (set_helpful)."""
    return f"{text} - {help}" if help and _is_helpful else text


def help_of(text: object) -> str | None:
    """Returns the help that comes with text (a Message line, or a finding), or None for a plain string."""
    return getattr(text, "help", None)


@runtime_checkable
class HasOutput(Protocol):
    """Protocol for an object that carries docker's output about a failure, such as a DockerError or a
    Finding that reports one.

    Attributes:
    - output: docker's output, which may span lines; None or "" if docker printed nothing
    """

    output: str | None


def output_of(text: object) -> str | None:
    """Returns docker's output that comes with text (anything that HasOutput, such as an error), or None if
    text carries none, as a plain string does not.
    """
    return text.output or None if isinstance(text, HasOutput) else None


def with_output(text: object) -> str:
    """Returns text followed by its output (output_of), as one text, for places where the text has to fit
    on one line."""
    output = output_of(text)
    return f"{text}: {output}" if output else str(text)


_is_helpful = False
_has_hidden_help = False
HELPFUL_HINT = "--helpful adds advice to these messages"


def set_helpful(is_helpful: bool) -> None:
    """Turns helpful mode on or off: whether messages show their help (--helpful, --verbose, audit)."""
    global _is_helpful
    _is_helpful = is_helpful


GREEN, YELLOW, RED, BLUE, CYAN = "32", "33", "31", "34", "36"
GOOD = Mark("\u25cf", GREEN)    # ● accepted as it is
WARN = Mark("\u25cf", YELLOW)   # ● allowed, but worth a look; also a change that can alter behaviour
BAD = Mark("\u25cf", RED)       # ● refused, or could not be checked
HINT = Mark("\u24d8", BLUE)     # ⓘ how to get past something
ROUTINE = Mark("\u25cf", CYAN)  # ● changed by dockscreen, rarely matters
PASSED_MARK = Mark("\u2714", GREEN)  # ✔
REFUSED_MARK = Mark("\u2296", RED)   # ⊖
FAILED_MARK = Mark("\u2718", RED)    # ✘ could not look, as docker marks errors


# Report lines are wrapped to the terminal, but never wider than MAX_WIDTH, and not at all on a
# terminal narrower than MIN_WIDTH, or without one. A tab is TAB_WIDTH columns; continued lines line
# up with the text after the mark.
MAX_WIDTH, MIN_WIDTH, TAB_WIDTH = 120, 20, 8
CONTINUATION = "  "
# Where the lines of a message's output start: past PREFIX and a mark, so that no line of the output
# starts like a message.
OUTPUT_INDENT = " " * (len(PREFIX) + 1) + "  "


def print_notice(text: object) -> None:
    """Prints text to stderr as one dockscreen message: prefixed, escaped and with its mark painted.

    Docker's output about text (output_of) follows, each of its lines escaped and indented by
    OUTPUT_INDENT.
    """
    print(f"{PREFIX} {_paint(text, sys.stderr)}", file=sys.stderr)
    for line in (output_of(text) or "").splitlines():
        print(f"{OUTPUT_INDENT}{printable_text(line)}", file=sys.stderr)


def print_line(text: str | HasMark, should_indent: bool = True) -> None:
    """Prints a line of a report to stdout, escaped and with its mark coloured.

    Parameters:
    - text: the line, which may start with a mark (HasMark)
    - should_indent: print the line after a tab, which sets the report apart from the [dockscreen] messages
      on stderr, and wrap it to report_width(), with the text lined up after the mark. Without it, the line
      is printed as it is, for output that is all one line (--brief)
    """
    if not should_indent:
        print(_paint(text, sys.stdout))
        return
    for line in _wrap(text, report_width(), _wants_colour(sys.stdout)):
        print(f"\t{line}")


def report_width(fallback: int = 0) -> int | None:
    """Returns the width to wrap report lines at: COLUMNS or the terminal's, at most MAX_WIDTH, or None
    (no wrapping) below MIN_WIDTH.

    Parameters:
    - fallback: the width when neither is known, as when the output goes to grep or less; 0 for no wrapping
    """
    columns = shutil.get_terminal_size((fallback, 24)).columns
    return None if columns < MIN_WIDTH else min(columns, MAX_WIDTH)


def _wrap(text: str | HasMark, width: int | None, should_colour: bool) -> list[str]:
    """Splits text into escaped lines that fit width columns after a tab, never breaking a word.

    Continued lines line up under the text after the mark. A width of None gives one line; should_colour
    tells whether to colour the mark.
    """
    if isinstance(text, HasMark):
        _note_hidden_help(text)
        lead, body = f"{text.mark} ", printable_text(text.display_text)
    else:
        lead, body = "", printable_text(text)
    if width is None:
        lines = [lead + body]
    else:
        lines = textwrap.wrap(lead + body, width=width - TAB_WIDTH, subsequent_indent=CONTINUATION,
                              break_long_words=False, break_on_hyphens=False) or [""]
    # coloured after wrapping, so that the escape codes take up no width
    if isinstance(text, HasMark) and should_colour:
        lines[0] = _colour(text.mark) + lines[0][len(text.mark):]
    return lines


def _paint(line: object, stream: TextIO) -> str:
    """Returns line escaped (printable_text), with its mark coloured if stream is a terminal that wants
    colour.
    """
    if not isinstance(line, HasMark):
        return printable_text(line)
    _note_hidden_help(line)
    mark = _colour(line.mark) if _wants_colour(stream) else line.mark
    return f"{mark} {printable_text(line.display_text)}"


def _note_hidden_help(line: object) -> None:
    """Records that a line was printed without its help, because helpful mode is off (print_helpful_hint)."""
    global _has_hidden_help
    if help_of(line) and not _is_helpful:
        _has_hidden_help = True


def print_helpful_hint() -> None:
    """Prints a hint at --helpful if a message since the last hint was printed without its help, so that the
    hint shows only where it would add something. Callers print it before docker takes over the terminal,
    and when dockscreen ends.
    """
    global _has_hidden_help
    if _has_hidden_help:
        _has_hidden_help = False
        print_notice(Message(HINT, HELPFUL_HINT))


def _colour(mark: Mark) -> str:
    """Returns mark wrapped in the terminal escapes for its colour, bold."""
    return f"\x1b[1;{mark.colour}m{mark}\x1b[0m"  # bold, for all alike


def _wants_colour(stream: TextIO) -> bool:
    """Tells whether to colour the text written to stream: only for a terminal, without NO_COLOR or
    TERM=dumb.
    """
    if "NO_COLOR" in os.environ or os.environ.get("TERM") == "dumb":
        return False
    try:
        return stream.isatty()
    except (AttributeError, ValueError):
        return False


def print_warning(text: str) -> None:
    """Prints text as a warning message, in the way print_notice prints a message."""
    print_notice(f"warning: {text}")


def printable_text(text: object) -> str:
    """Returns str(text) as one line, with every character that is not printable escaped.

    Stops a config from forging output lines (newlines), rewriting the terminal
    (escape sequences) or reordering text (bidi overrides).
    """
    return "".join(c if c.isprintable() else _escape(c) for c in str(text))


def _escape(char: str) -> str:
    """Returns char as a backslash escape: \\xNN, \\uNNNN or \\UNNNNNNNN, by its code point."""
    code = ord(char)
    if code < 0x100:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def exit_with_error(text: object) -> NoReturn:
    """Exits with status 1, printing text (escaped) as a dockscreen message."""
    sys.exit(f"{PREFIX} {printable_text(text)}")
