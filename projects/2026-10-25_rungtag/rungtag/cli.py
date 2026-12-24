"""CLI entry point for rungtag.

Conforms to the lab's CLI contract:
- ``python -m rungtag PATH``       check a text stream
- ``--help``                        returns 0
- ``--version``                     returns 0
- An unknown flag                   returns 2
- Results on stdout, diagnostics on stderr
- Return codes: 0 clean; 1 non-blocking (LOW/MEDIUM); 2 any HIGH,
  unreadable input, a usage error or an internal error
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional, TextIO

from . import __version__
from .io_utils import load_path
from .rules import ALL_RULES, DEFAULT_SUBSTANTIVE, DEFAULT_TRIVIAL, scan
from .types import Severity, Verdict, ascii_safe


def main(
    argv: Optional[List[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    """Run the command. A crash exits with 2; 1 means "warnings only"."""
    try:
        code = _main(argv, stdout, stderr)
        if stdout is None and sys.stdout is not None:
            # A small report is still in the buffer.
            sys.stdout.flush()
    except Exception as exc:
        code = 2
        try:
            text = ascii(str(exc))[1:-1]
        except Exception:
            text = "(no message)"
        err = stderr if stderr is not None else sys.stderr
        try:
            err.write(f"rungtag: internal error: {type(exc).__name__}: {text}\n")
        except Exception:
            pass  # stderr is closed or full; the exit code still counts.
    if stdout is None:
        _drop_if_unwritable("stdout")
    if stderr is None:
        _drop_if_unwritable("stderr")
    return code


def _drop_if_unwritable(name: str) -> None:
    """Set sys.stdout or sys.stderr to None if it cannot be flushed.

    Python flushes both again at exit; a failure there would replace the
    exit code with 120.
    """
    try:
        getattr(sys, name).flush()
    except Exception:
        setattr(sys, name, None)


def _main(
    argv: Optional[List[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    argv = list(sys.argv[1:] if argv is None else argv)

    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        code = e.code
        if isinstance(code, int):
            return code
        return 2

    known = {r.id for r in ALL_RULES}
    unknown = [r for r in args.disable if r not in known]
    if unknown:
        stderr.write("rungtag: unknown rule id in --disable: "
                     f"{ascii_safe(', '.join(unknown))}\n")
        return 2

    if args.print_rules:
        return _print_rules(stdout)

    if args.path is None:
        stderr.write("rungtag: no input path given; "
                     "run `rungtag --help`\n")
        return 2

    return _check(args, stdout, stderr)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rungtag",
        description=(
            "Reasoning-depth-tag linter: presence and consistency "
            "checks over text streams."),
    )
    p.add_argument("--version", action="version",
                   version=f"rungtag {__version__}")
    p.add_argument("path", nargs="?", default=None,
                   help="Path to a text or markdown file.")
    p.add_argument("--json", action="store_true",
                   help="Emit a JSON report on stdout.")
    p.add_argument("--strict", action="store_true",
                   help="Report INFO findings too, and let them "
                        "return rc 1.")
    p.add_argument("--include-info", action="store_true",
                   help="Include INFO-severity findings in report.")
    p.add_argument("--disable", action="append", default=[],
                   metavar="RULE",
                   help="Rule id to disable (may repeat).")
    p.add_argument("--substantive", type=int, default=DEFAULT_SUBSTANTIVE,
                   metavar="N",
                   help=f"Word count above which a block is considered "
                        f"substantive (default {DEFAULT_SUBSTANTIVE}).")
    p.add_argument("--trivial", type=int, default=DEFAULT_TRIVIAL,
                   metavar="N",
                   help=f"Word count below which a reasoning/iterated "
                        f"tag is an overclaim (default {DEFAULT_TRIVIAL}).")
    p.add_argument("--print-rules", action="store_true",
                   help="Print the rule registry and exit.")
    return p


def _check(args, stdout: TextIO, stderr: TextIO) -> int:
    path = args.path
    as_json = args.json
    strict = args.strict
    include_info = args.include_info or strict
    disabled = set(args.disable or [])

    if not os.path.isfile(path):
        stderr.write(f"rungtag: cannot read {path!r}\n")
        return 2

    try:
        text = load_path(path)
    except OSError as e:
        stderr.write(f"rungtag: cannot read {path!r} "
                     f"({e.__class__.__name__})\n")
        return 2
    except UnicodeDecodeError as e:
        stderr.write(f"rungtag: {path} is not valid UTF-8 ({e.reason})\n")
        return 2

    result = scan(text, substantive=args.substantive, trivial=args.trivial)

    filtered = []
    for f in result.findings:
        if f.rule_id in disabled:
            continue
        if f.severity == Severity.INFO and not include_info:
            continue
        filtered.append(f)

    if as_json:
        report = {
            "path": path,
            "version": __version__,
            "findings": [f.to_dict() for f in filtered],
            "verdict": _verdict_name(filtered, strict),
        }
        stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        _write_text_report(path, filtered, strict, stdout)

    if any(f.severity == Severity.HIGH for f in filtered):
        return 2
    if any(f.severity != Severity.INFO for f in filtered):
        return 1
    if strict and filtered:
        return 1
    return 0


def _print_rules(stdout: TextIO) -> int:
    for r in ALL_RULES:
        stdout.write(f"{r.id}  [{r.severity.value}]  {r.title}\n")
    return 0


def _verdict_name(findings, strict) -> str:
    hi = any(f.severity == Severity.HIGH for f in findings)
    med = any(f.severity == Severity.MEDIUM for f in findings)
    low = any(f.severity == Severity.LOW for f in findings)
    if hi:
        return Verdict.UNHEALTHY.value
    if med or low or (strict and findings):
        return Verdict.NEEDS_ATTENTION.value
    return Verdict.HEALTHY.value


def _write_text_report(path, findings, strict, stdout) -> None:
    stdout.write(f"rungtag {__version__}\n")
    stdout.write(f"path: {ascii_safe(path)}\n")
    stdout.write(f"findings: {len(findings)}\n")
    for f in findings:
        where = f" @ {ascii_safe(f.where)}" if f.where else ""
        stdout.write(
            f"  {f.rule_id}  [{f.severity.value}]"
            f"{where}: {ascii_safe(f.message)}\n"
        )
    stdout.write(f"verdict: {_verdict_name(findings, strict)}\n")
