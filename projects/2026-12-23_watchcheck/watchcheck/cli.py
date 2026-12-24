"""Command line. Results on stdout, diagnostics on stderr."""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import re
import sys
from typing import Dict, List, NoReturn, Optional, Sequence, TextIO, Tuple

from . import __version__
from .model import NAME, build
from .report import as_json, as_text, error_as_json
from .rules import ALL_RULES, scan
from .types import InputError, Options, Verdict, visible

EXIT_CODES = {Verdict.HEALTHY: 0, Verdict.NEEDS_ATTENTION: 1, Verdict.UNHEALTHY: 2, Verdict.UNKNOWN: 2}

EPILOG = """\
LOG is "run" or the name of a monitor; NAME is the name of a monitor. FIELD may be a dotted
path into nested objects. A VALUE or WORD cannot contain a comma, and a FIELD cannot contain
an equals sign. Options that take a LOG or a NAME can be repeated.

roles of the run log:       step, run, attempt, time, start, actor, action, status, checked_by
roles of a monitor's log:   step, run, attempt, time, verdict, status, error, check, observer, rules, answered_by
The role run takes several fields, with commas between them.

exit codes: 0 healthy; 1 needs attention (MEDIUM findings; with --strict also INFO findings
and checks that could not be made); 2 a HIGH finding, unreadable input or a wrong option
"""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        if re.match("unrecognized arguments: [^-]", message):
            message += " (the log of a monitor is given with --monitor FILE)"
        raise InputError("error: " + message, "see watchcheck --help")


REPEATED = (  # option, metavar, help
    ("--monitor", "[NAME=]FILE", "log of a monitor; at least one. Without NAME its file name without extension"),
    ("--watches", "NAME=OTHER", "NAME reviewed the monitor OTHER, not the run"),
    ("--map", "LOG.ROLE=FIELD", "which field plays a role; - says that the log has no such field"),
    ("--ignore-field", "FIELD[,FIELD]", "a field that both logs have and that does not name the run"),
    ("--run-field", "FIELD[,FIELD]", "a field that both logs have and that names the run"),
    ("--records", "LOG=PATH", "where the records are inside a JSON document, for example items or a[].b[]"),
    ("--only", "LOG.FIELD=VALUE[,VALUE]", "count only records of this log with such a value; repeated, all must hold"),
    ("--scope", "NAME.FIELD=VALUE[,VALUE]", "NAME is meant to watch only steps with such a value in the run log"),
    ("--time-format", "LOG=FORMAT", "utc: times without an offset are UTC; s, ms, us or ns: units counted since 1970"),
    ("--pass-words", "NAME=WORD[,WORD]", "more verdict words that mean a pass"),
    ("--fail-words", "NAME=WORD[,WORD]", "more verdict words that mean an objection"),
    ("--refused-words", "LOG=WORD[,WORD]", "more words for a refusal: as a step's status (run=WORD) or as a verdict"),
    ("--pass-range", "NAME=LOW:HIGH", "scores from LOW to HIGH are a pass, all others an objection; one may be empty"),
    ("--planted", "run.FIELD=VALUE[,VALUE]", "steps that were planted as known faults"),
    ("--clock-skew", "SECONDS", "how much earlier than its step a judgement may be dated (default 1); given once"),
    ("--disable", "RULE", "switch a rule off, for example WCK-009"),
)
SWITCHES = (
    ("--json", "print the report as one JSON document"),
    ("--strict", "INFO findings and checks that could not be made give exit code 1"),
    ("--include-info", "show INFO findings"),
    ("--print-rules", "print id, severity and title of every rule and exit"),
)


def _parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="watchcheck", allow_abbrev=False, epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Compares the log of a run with the logs of the monitors that watched it, and reports "
                    "which steps\nnobody judged and why.")
    p.add_argument("run", nargs="?", metavar="RUN", help="log of the run: JSON Lines, JSON, or CSV (.csv)")
    for option, metavar, text in REPEATED:
        p.add_argument(option, action="append", default=[], metavar=metavar, help=text)
    for option, text in SWITCHES:
        p.add_argument(option, action="store_true", help=text)
    p.add_argument("--version", action="version", version="watchcheck " + __version__)
    return p


def _table(items: Sequence[str], option: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for text in items:
        name, _, value = text.partition("=")
        if not name or not value:
            raise InputError("%s needs NAME=VALUE, not '%s'" % (option, text))
        if name in out:
            raise InputError("%s is given twice for %s" % (option, name))
        out[name] = value
    return out


def _values(text: str, option: str) -> Tuple[str, ...]:
    values = tuple(text.split(","))
    if "" in values:
        raise InputError("%s has an empty value in '%s'" % (option, text))
    return values


def _words(items: Sequence[str], option: str) -> Dict[str, Tuple[str, ...]]:
    return {name: _values(text, option) for name, text in _table(items, option).items()}


def _dotted(items: Sequence[str], option: str) -> List[Tuple[str, str, str]]:
    """LOG.FIELD=VALUE in three parts."""
    out = []
    for text in items:
        (left, right), = _table([text], option).items()
        log, _, path = left.partition(".")
        if not log or not path:
            form = "ROLE=FIELD" if option == "--map" else "FIELD=VALUE"
            raise InputError("%s needs LOG.%s, not '%s'" % (option, form, text))
        out.append((log, path, right))
    return out


def _conditions(items: Sequence[str], option: str) -> List[Tuple[str, str, Tuple[str, ...]]]:
    return [(log, path, _values(right, option)) for log, path, right in _dotted(items, option)]


def _fields(items: Sequence[str]) -> Dict[Tuple[str, str], str]:
    _table(items, "--map")  # refuses a role that is given twice
    return {(log, role): path for log, role, path in _dotted(items, "--map")}


def _planted(items: Sequence[str]) -> List[Tuple[str, Tuple[str, ...]]]:
    conditions = _conditions(items, "--planted")
    if any(log != "run" for log, _, _ in conditions):
        raise InputError("--planted names steps of the run: --planted run.FIELD=VALUE")
    return [(path, values) for _, path, values in conditions]


_RANGE = re.compile(r"(-?[0-9]{1,18}(?:\.[0-9]{1,18})?)?:(-?[0-9]{1,18}(?:\.[0-9]{1,18})?)?\Z")
_SECONDS = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9})?\Z")


def _range(text: str) -> Tuple[Optional[float], ...]:
    m = _RANGE.match(text)
    if not m or text == ":":
        raise InputError("--pass-range needs LOW:HIGH with at least one number, not '%s'" % text)
    return tuple(None if side is None else float(side) for side in m.groups())


def _seconds(items: Sequence[str]) -> float:
    if len(items) > 1:
        raise InputError("--clock-skew is given twice")
    if items and not _SECONDS.match(items[0]):
        raise InputError("--clock-skew needs a number of seconds, not '%s'" % items[0])
    return float(items[0]) if items else 1.0


def _monitors(items: Sequence[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for text in items:
        name, _, path = text.partition("=")
        if not path or not NAME.match(name):  # no NAME=, but perhaps a path with an equals sign in it
            name, path = os.path.splitext(os.path.basename(text))[0], text
        if not NAME.match(name) or name == "run":
            raise InputError("give the monitor in %s a name other than run, of letters, digits, _ and -: "
                             "--monitor NAME=FILE" % path)
        if name in out:
            raise InputError("two monitors are named %s" % name)
        out[name] = path
    return out


def _options(args: argparse.Namespace) -> Options:
    return Options(
        watches=_table(args.watches, "--watches"), fields=_fields(args.map),
        records=_table(args.records, "--records"), only=_conditions(args.only, "--only"),
        scope=_conditions(args.scope, "--scope"), time_format=_table(args.time_format, "--time-format"),
        pass_words=_words(args.pass_words, "--pass-words"), fail_words=_words(args.fail_words, "--fail-words"),
        refused_words=_words(args.refused_words, "--refused-words"),
        pass_range={k: _range(v) for k, v in _table(args.pass_range, "--pass-range").items()},
        ignored_fields=tuple(f for text in args.ignore_field for f in _values(text, "--ignore-field")),
        run_fields=tuple(f for text in args.run_field for f in _values(text, "--run-field")),
        planted=_planted(args.planted), clock_skew=_seconds(args.clock_skew), disabled=tuple(args.disable),
        strict=args.strict)


def _check(args: argparse.Namespace) -> Tuple[str, int]:
    """The report and the exit code."""
    if args.run is None:
        raise InputError("no run log was given; see --help")
    if not args.monitor:
        raise InputError("no monitor log was given; add --monitor NAME=FILE")
    result = scan(build(args.run, _monitors(args.monitor), _options(args)))
    render = as_json if args.json else as_text
    return render(result, args.include_info or args.strict), EXIT_CODES[result.verdict]


def main(argv: Optional[Sequence[str]] = None, stdout: Optional[TextIO] = None, stderr: Optional[TextIO] = None) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        report, code = _answer(argv)
    except Exception as e:  # a crash must not look like exit code 1, which means "needs attention"
        if not isinstance(e, InputError):
            e = InputError("internal error, nothing was checked (%s: %s)" % (type(e).__name__, e))
        _say(stderr, "\n  ".join(visible(line) for line in e.args))
        report, code = error_as_json(_run_log(argv), str(e)) if "--json" in argv else "", 2
    try:
        if report:
            stdout.write(report)
            stdout.flush()
    except Exception as e:  # a full disk, a reader that went away, or None: Python has no stream if it was closed
        _say(stderr, "cannot write the report (%s)" % type(e).__name__)
        if stdout is not None and stdout is sys.stdout:  # or the interpreter tries again at its end, and exits with 120
            with contextlib.suppress(Exception):
                stdout.close()
        return 2
    return code


def _answer(argv: Sequence[str]) -> Tuple[str, int]:
    """What goes to stdout, and the exit code."""
    text = io.StringIO()
    try:
        with contextlib.redirect_stdout(text):
            args = _parser().parse_args(argv)
    except SystemExit:  # --help or --version; a wrong option is an InputError
        return text.getvalue(), 0
    if args.print_rules:
        return "".join("%s  %-6s  %s\n" % (r.id, r.severity.value, r.title) for r in ALL_RULES), 0
    return _check(args)


def _run_log(argv: Sequence[str]) -> str:
    """The run log for the error report, as far as the command line can be read."""
    with contextlib.suppress(Exception):
        return _parser().parse_known_args(argv)[0].run or ""
    return ""


def _say(stderr: Optional[TextIO], text: str) -> None:
    with contextlib.suppress(Exception):  # nobody can be told, but the exit code still says it
        stderr.write("watchcheck: %s\n" % text)
        stderr.flush()
