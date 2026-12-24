"""CLI entry point for envelope.

Conforms to the lab's CLI contract:
- ``python -m envelope PATH``   validate an envelope file
- ``--help``                     returns 0
- ``--version``                  returns 0
- An unknown flag                returns 2
- Results on stdout, diagnostics on stderr
- Return codes: 0 clean; 1 non-blocking (LOW/MEDIUM) findings, or an
  INFO finding under ``--strict``; 2 HIGH findings or structural failure
  or unreadable input or an unknown rule id or an internal error
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional, TextIO

from . import __version__
from .io_utils import load
from .rules import ALL_RULES, scan
from .structural import validate
from .types import Severity, ValidationError, Verdict, ascii_safe


def main(
    argv: Optional[List[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    """Run the command. A crash exits with 2, because 1 means "warnings only"."""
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
            err.write(f"envelope: internal error: {type(exc).__name__}: {text}\n")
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
    argv: Optional[List[str]],
    stdout: Optional[TextIO],
    stderr: Optional[TextIO],
) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    argv = list(sys.argv[1:] if argv is None else argv)

    parser = _parser()

    # argparse exits the process on error; capture that to return a code.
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
        stderr.write("envelope: unknown rule id in --disable: "
                     f"{ascii_safe(', '.join(unknown))}\n")
        return 2

    if args.print_rules:
        return _print_rules(stdout)
    if args.print_schema:
        return _print_schema(stdout)

    if args.path is None:
        stderr.write("envelope: no envelope path given; "
                     "run `envelope --help`\n")
        return 2

    return _check(args, stdout, stderr)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="envelope",
        description=(
            "Worker output envelope: validate shape and run "
            "cross-field discipline rules."),
    )
    p.add_argument("--version", action="version",
                   version=f"envelope {__version__}")
    p.add_argument("path", nargs="?", default=None,
                   help="Path to envelope JSON.")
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
    p.add_argument("--print-rules", action="store_true",
                   help="Print the rule registry and exit.")
    p.add_argument("--print-schema", action="store_true",
                   help="Print the JSON Schema and exit.")
    return p


def _check(args, stdout: TextIO, stderr: TextIO) -> int:
    path = args.path
    as_json = args.json
    strict = args.strict
    include_info = args.include_info or strict
    disabled = set(args.disable or [])

    if not os.path.isfile(path):
        stderr.write(f"envelope: cannot read {path!r}\n")
        return 2

    structural_errors = []
    result = None
    try:
        env_doc = load(path)
    except ValidationError as e:
        structural_errors = list(e.errors)
    except json.JSONDecodeError as e:
        stderr.write(f"envelope: {path} is not valid JSON ({e.msg} "
                     f"at line {e.lineno} col {e.colno})\n")
        return 2
    except (OSError, ValueError, RecursionError) as e:
        stderr.write(f"envelope: cannot read {path!r} as UTF-8 JSON "
                     f"({ascii_safe(e)})\n")
        return 2
    else:
        try:
            validate(env_doc)
        except ValidationError as e:
            structural_errors = list(e.errors)
        result = scan(env_doc)

    filtered = []
    if result is not None:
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
            "structural_errors": [
                {"pointer": ptr, "message": msg}
                for ptr, msg in structural_errors
            ],
            "findings": [f.to_dict() for f in filtered],
            "verdict": _verdict_name(filtered, structural_errors, strict),
        }
        stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    else:
        _write_text_report(
            path, structural_errors, filtered, strict, stdout)

    if structural_errors:
        return 2
    if any(f.severity == Severity.HIGH for f in filtered):
        return 2
    if any(f.severity != Severity.INFO for f in filtered):
        return 1
    if strict and filtered:
        return 1
    return 0


def _print_rules(stdout: TextIO) -> int:
    for r in ALL_RULES:
        stdout.write(
            f"{r.id}  [{r.severity.value}]  {r.title}\n"
        )
    return 0


def _print_schema(stdout: TextIO) -> int:
    from .schema import SCHEMA
    stdout.write(json.dumps(SCHEMA, indent=2, sort_keys=True) + "\n")
    return 0


def _verdict_name(findings, structural_errors, strict) -> str:
    if structural_errors:
        return Verdict.UNHEALTHY.value
    hi = any(f.severity == Severity.HIGH for f in findings)
    med = any(f.severity == Severity.MEDIUM for f in findings)
    low = any(f.severity == Severity.LOW for f in findings)
    if hi:
        return Verdict.UNHEALTHY.value
    if med or low or (strict and findings):
        return Verdict.NEEDS_ATTENTION.value
    return Verdict.HEALTHY.value


def _write_text_report(
    path: str,
    structural_errors,
    findings,
    strict: bool,
    stdout: TextIO,
) -> None:
    stdout.write(f"envelope {__version__}\n")
    stdout.write(f"path: {ascii_safe(path)}\n")

    if structural_errors:
        stdout.write(
            f"structural errors: {len(structural_errors)}\n"
        )
        for ptr, msg in structural_errors:
            # A repeated key is reported without a pointer.
            where = f"{ascii_safe(ptr)}: " if ptr else ""
            stdout.write(f"  {where}{ascii_safe(msg)}\n")
    else:
        stdout.write("structural errors: 0\n")

    stdout.write(f"findings: {len(findings)}\n")
    for f in findings:
        where = f" @ {ascii_safe(f.where)}" if f.where else ""
        stdout.write(
            f"  {f.rule_id}  [{f.severity.value}]"
            f"{where}: {ascii_safe(f.message)}\n"
        )

    verdict = _verdict_name(findings, structural_errors, strict)
    stdout.write(f"verdict: {verdict}\n")
