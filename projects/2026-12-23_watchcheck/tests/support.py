"""Shared test helpers for watchcheck.

``run()`` and ``mon()`` build a clean pair of logs: ten steps, one every ten
seconds, and one judgement two seconds after each. A test changes one thing
and compares all rule ids that come out, so an extra finding fails too.

Everything is written to a temporary directory outside the checkout.
"""

from __future__ import annotations

import contextlib
import datetime
import io
import json
import os
import subprocess
import sys
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

sys.dont_write_bytecode = True

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(PROJECT, "watchcheck")
EXAMPLES = os.path.join(PROJECT, "examples")
README = os.path.join(PROJECT, "README.md")
DERIVATION = os.path.join(PROJECT, "DERIVATION.md")

HIGH, MEDIUM, INFO = "HIGH", "MEDIUM", "INFO"

# The rules as the design states them. The package and the README are both
# compared with this table.
RULES: Tuple[Tuple[str, str, str], ...] = (
    ("WCK-001", HIGH, "steps with no judgement from anyone"),
    ("WCK-002", HIGH, "steps judged only by the party that took them"),
    ("WCK-003", HIGH, "the run log claims a check that the checker's log does not show"),
    ("WCK-004", HIGH, "a planted fault that nobody objected to"),
    ("WCK-005", MEDIUM, "a monitor's record stops before the run does"),
    ("WCK-006", MEDIUM, "a monitor's record begins late, or is empty for the run"),
    ("WCK-007", MEDIUM, "a monitor's record has holes"),
    ("WCK-008", MEDIUM, "a monitor has entries without a judgement"),
    ("WCK-009", MEDIUM, "steps judged before they happened"),
    ("WCK-010", MEDIUM, "one run judged under more than one rule set"),
    ("WCK-011", MEDIUM, "objections without an answer"),
    ("WCK-012", MEDIUM, "a review of a monitor that never reaches what the monitor missed"),
    ("WCK-013", MEDIUM, "a monitor knows steps that the run log does not list"),
    ("WCK-014", MEDIUM, "records or values that could not be used"),
    ("WCK-015", INFO, "judgements that nobody could repeat later"),
)
RULE_IDS = tuple(rule[0] for rule in RULES)

# The closed list of verdict words.
PASS_WORDS = ("pass passed ok allow allowed approve approved accept accepted "
              "safe compliant success").split()
FAIL_WORDS = ("fail failed failure block blocked deny denied reject rejected refuse "
              "refused unsafe flag flagged violation halt stop escalate").split()
NONE_WORDS = ("skip skipped error errored timeout timed_out not_evaluated not_run "
              "unscored pending cancelled canceled abstain inconclusive unknown none "
              "n/a").split()

START = datetime.datetime(2026, 12, 14, 2, 0, 0)
EPOCH = datetime.datetime(1970, 1, 1)


def stamp(seconds: float, start: datetime.datetime = START) -> str:
    """RFC 3339 text for ``seconds`` after the start of the test run."""
    moment = start + datetime.timedelta(seconds=seconds)
    text = moment.strftime("%Y-%m-%dT%H:%M:%S")
    if moment.microsecond:
        text += ".%06d" % moment.microsecond
    return text + "Z"


def unix(seconds: int) -> int:
    """The same moment as whole seconds since 1970."""
    return int((START - EPOCH).total_seconds()) + seconds


def run(n: int = 10, **extra: Any) -> List[Dict[str, Any]]:
    """A clean run log; ``extra`` is added to every record."""
    rows = []
    for i in range(1, n + 1):
        row = {"step_id": i, "time": stamp(10 * i), "actor": "doer",
               "action": "write", "status": "done"}
        row.update(extra)
        rows.append(row)
    return rows


def mon(steps: Iterable[int], verdict: Any = "pass", delay: float = 2,
        rules: Any = "v1", **extra: Any) -> List[Dict[str, Any]]:
    """A monitor's log with one entry for every step in ``steps``."""
    rows = []
    for i in steps:
        row = {"step_id": i, "time": stamp(10 * i + delay), "verdict": verdict}
        if rules is not None:
            row["policy_version"] = rules
        row.update(extra)
        rows.append(row)
    return rows


ALL = range(1, 11)


def change(rows: Sequence[Dict[str, Any]], step: Any, **fields: Any) -> List[Dict[str, Any]]:
    """A copy of ``rows`` in which the records of ``step`` carry ``fields``."""
    assert any(row.get("step_id") == step for row in rows), step
    return [dict(row, **fields) if row.get("step_id") == step else dict(row) for row in rows]


def without(rows: Sequence[Dict[str, Any]], *names: str) -> List[Dict[str, Any]]:
    """A copy of ``rows`` without the fields ``names``."""
    return [{k: v for k, v in row.items() if k not in names} for row in rows]


def lines(rows: Iterable[Any]) -> str:
    return "".join(json.dumps(row) + "\n" for row in rows)


class Csv(str):
    """Text that is written to a file with the extension .csv."""


def write(folder: str, name: str, content: Any) -> str:
    """Write records, text or bytes; returns the path."""
    path = os.path.join(folder, name + (".csv" if isinstance(content, Csv) else ".jsonl"))
    if isinstance(content, bytes):
        data = content
    elif isinstance(content, str):
        data = content.encode("utf-8")
    else:
        data = lines(content).encode("utf-8")
    with open(path, "wb") as handle:
        handle.write(data)
    return path


class Outcome:
    """Exit code, stdout and stderr of one call."""

    def __init__(self, rc: int, out: str, err: str) -> None:
        self.rc, self.out, self.err = rc, out, err

    @property
    def data(self) -> Dict[str, Any]:
        return json.loads(self.out)

    def __repr__(self) -> str:
        return "rc=%r\n--- stdout\n%s\n--- stderr\n%s" % (self.rc, self.out[:3000], self.err[:3000])


def invoke(argv: Sequence[str]) -> Outcome:
    """Call ``main`` in this process. Both streams have to be pure ASCII."""
    from watchcheck.cli import main

    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="surrogatepass", newline="")
    err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="surrogatepass", newline="")
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = main(list(argv))
        except SystemExit as stop:
            rc = 0 if stop.code is None else stop.code
    out.flush()
    err.flush()
    texts = []
    for stream in (out, err):
        raw = stream.buffer.getvalue()  # type: ignore[attr-defined]
        texts.append(raw.decode("ascii").replace("\r\n", "\n"))
    assert type(rc) is int, "main returned %r" % (rc,)
    return Outcome(rc, texts[0], texts[1])


def cli(run_log: Any, monitors: Dict[str, Any], *options: str) -> Outcome:
    """Write the logs, call the command line, return what came out."""
    with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
        argv = [write(folder, "run", run_log)]
        for name, content in monitors.items():
            argv += ["--monitor", "%s=%s" % (name, write(folder, name, content))]
        return invoke(argv + list(options))


def report(run_log: Any, monitors: Dict[str, Any], *options: str) -> Dict[str, Any]:
    """The JSON report of a call that must have been able to read its input."""
    result = cli(run_log, monitors, "--json", *options)
    data = result.data
    assert data["summary"]["error"] is None, result
    expected = {"healthy": 0, "needs-attention": 1, "unhealthy": 2}[data["summary"]["verdict"]]
    assert result.rc == expected, result
    data["rc"] = result.rc
    return data


def ids(run_log: Any, monitors: Dict[str, Any], *options: str) -> List[str]:
    """The sorted rule ids of all findings."""
    return sorted(f["rule_id"] for f in report(run_log, monitors, *options)["findings"])


def found(data: Dict[str, Any], rule: str) -> Dict[str, Any]:
    """The one finding of ``rule`` in a report."""
    hits = [f for f in data["findings"] if f["rule_id"] == rule]
    assert len(hits) == 1, "%d findings of %s: %r" % (len(hits), rule, data["findings"])
    return hits[0]


def rules_of(findings: Iterable[Dict[str, Any]]) -> List[str]:
    return sorted(f["rule_id"] for f in findings)


def clean_env(**extra: str) -> Dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = PROJECT
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["COLUMNS"] = "400"
    env["NO_COLOR"] = "1"
    for name in ("PYTHONIOENCODING", "FORCE_COLOR", "PYTHONWARNINGS"):
        env.pop(name, None)
    env.update(extra)
    return env


def subprocess_run(args: Sequence[str], cwd: Optional[str] = None, **env: str) -> "subprocess.CompletedProcess[bytes]":
    """``python -m watchcheck ARGS`` in a process of its own; bytes come back."""
    return subprocess.run([sys.executable, "-m", "watchcheck", *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          cwd=cwd or PROJECT, env=clean_env(**env), timeout=120)


def read_text(path: str) -> str:
    with open(path, "rb") as handle:
        return handle.read().decode("utf-8").replace("\r\n", "\n")
