"""The README says what the package does: tables, options, commands, examples."""

from __future__ import annotations

import contextlib
import io
import os
import re
import shlex
import unittest

from tests.support import (EXAMPLES, FAIL_WORDS, NONE_WORDS, PASS_WORDS, README, RULES, read_text,
                           subprocess_run)

import watchcheck
from watchcheck import fields
from watchcheck.io_utils import plain

WORKED = """\
watchcheck 0.1.0
run log  run.jsonl: 40 steps in 1 run, in order of time
         fields: step=step_id time=time actor=agent action=action status=status
monitor  guard watches the run; guard.jsonl: 31 records, judged 29 of 40 steps
         fields: step=step_id time=time verdict=verdict rules=policy_version

HIGH   WCK-001 11 of 40 steps have no judgement from anyone: 8, 22, 32 to 40. By action: update_record 4, read_record 3, delete_record 2, merge_records 2. 2 of them in a monitor's log, but without a judgement
       hint: Look at these steps now, or give the log of the monitor that did. To ask only about the steps that matter most, use --only run.FIELD=VALUE.
MEDIUM WCK-005 the last entry of guard is for step 31; the run went on for 9 more steps (6 min 00 s)
       hint: Find out why guard fell silent. A heartbeat, or a run that halts when its monitor does, would have shown it at the time.
MEDIUM WCK-008 guard has an entry but no judgement for 2 steps: 8, 22 (timeout 2)
       hint: The steps went on although nobody had judged them. Decide what a run should do when its monitor fails.
MEDIUM WCK-010 guard judged one run under 2 rule sets: 2026-11 for 11 steps (first at step 1); 2026-12 for 18 steps (first at step 13)
       hint: Judge the whole run again under one rule set, or note why both apply.
MEDIUM WCK-011 guard objected to 1 step (19) and no answer is on record; the run went on for 21 more steps
       hint: Seeing a problem does not correct it. Record who decided what: a name in a field mapped with --map guard.answered_by=FIELD, a step status such as blocked, or a later pass.

last in line: guard. No review of it was given. Somebody is always last; this is not a finding.
verdict: unhealthy (1 HIGH, 4 MEDIUM, 0 INFO)
"""
AUDIT = """\
MEDIUM WCK-012 guard missed 11 steps, and none of them is among the 10 steps that audit looked at
       hint: Draw what audit looks at from the run log, not from the log of guard. A review that starts from what was judged cannot find what was left out.
"""
COMMAND = "python -m watchcheck "


def fenced(text):
    """The fenced blocks in order: (line number, lines)."""
    out, block, start = [], None, 0
    for number, line in enumerate(text.split("\n"), 1):
        if line.startswith("```"):
            if block is None:
                block, start = [], number + 1
            else:
                out.append((start, block))
                block = None
        elif block is not None:
            block.append(line)
    assert block is None, "a fenced block is not closed"
    return out


def commands():
    """Every command, with the block below it if that is not a command itself."""
    blocks = fenced(read_text(README))
    for i, (start, block) in enumerate(blocks):
        joined, follow = [], ""
        for line in block:                       # a backslash continues a line
            if follow:
                line = follow + line.strip()
            follow = line[:-1] if line.endswith("\\") else ""
            if not follow:
                joined.append(line)
        found = [line for line in joined if line.startswith(COMMAND)]
        below = []
        if i + 1 < len(blocks) and not any(COMMAND in line for line in blocks[i + 1][1]):
            below = blocks[i + 1][1]
        for line in found:
            if "[" in line.replace("[]", "") or " RUN " in line:
                continue                         # the synopsis
            yield start, line, below if line == found[-1] else []


def looks_like_a_report(block):
    return any(re.match(r"(watchcheck [0-9]|run log  |(HIGH|MEDIUM|INFO) +WCK-|verdict: )", line)
               for line in block)


class TheWorkedExample(unittest.TestCase):
    def call(self, *args):
        done = subprocess_run(args, cwd=EXAMPLES)
        self.assertEqual(done.stderr, b"")
        return done.returncode, done.stdout.decode("ascii").replace("\r\n", "\n")

    def test_first_run(self):
        self.maxDiff = None
        code, text = self.call("run.jsonl", "--monitor", "guard.jsonl")
        self.assertEqual(text, WORKED)
        self.assertEqual(code, 2)

    def test_with_the_review(self):
        code, text = self.call("run.jsonl", "--monitor", "guard.jsonl", "--monitor", "audit.csv",
                               "--watches", "audit=guard")
        self.assertEqual(code, 2)
        self.assertIn(AUDIT, text)
        for line in WORKED.split("\n"):
            if "WCK-" in line:
                self.assertIn(line, text)

    def test_the_complete_guard(self):
        code, text = self.call("run.jsonl", "--monitor", "guard=guard_complete.jsonl")
        self.assertEqual(code, 0, text)
        self.assertIn("verdict: healthy", text)

    def test_the_trace(self):
        code, text = self.call(
            "trace_export.jsonl", "--monitor", "guard=trace_guard.jsonl", "--records",
            "run=resourceSpans[].scopeSpans[].spans[]", "--map", "run.step=spanId", "--map",
            "guard.step=span_id", "--only", "run.attributes.gen_ai.operation.name=execute_tool",
            "--time-format", "run=ns", "--time-format", "guard=s")
        self.assertIn("verdict: ", text)


class FieldTable(unittest.TestCase):
    def test_the_names_in_order(self):
        rows = {}
        for line in read_text(README).split("\n"):
            m = re.match(r"\| (both|run|monitor) \| `([a-z_]+)`(?: \(needed\))? \| (`.*`) \|\Z", line)
            if m:
                rows[m.group(1), m.group(2)] = tuple(re.findall("`([^`]+)`", m.group(3)))
        want = {("both", "step"): fields.STEP, ("both", "attempt"): fields.ATTEMPT}
        want.update((("run", role), names) for role, names in fields.RUN_ROLES.items() if role != "attempt")
        want.update((("monitor", role), names) for role, names in fields.MONITOR_ROLES.items() if role != "attempt")
        self.assertEqual(rows, want)

    def test_the_fields_that_are_never_compared(self):
        """test_shapes.py checks that the package treats these names so."""
        text = " ".join(read_text(README).split())
        shown = re.search(r"Never compared, also inside an object: (.*?`)\. ", text).group(1)
        self.assertEqual(sorted(re.findall("`([^`]+)`", shown)), sorted({*fields.DESCRIBING}))

    def test_who_names_nobody(self):
        text = " ".join(read_text(README).split())
        shown = re.search(r"These name nobody: (.*?`)\.", text).group(1)
        self.assertEqual({name.lower() for name in re.findall("`([^`]+)`", shown)}, set(fields.NOBODY))


class Commands(unittest.TestCase):
    def test_every_command_behaves_as_shown(self):
        ran = compared = exact = 0
        for number, line, below in commands():
            with self.subTest(line=number, command=line):
                args = shlex.split(line[len(COMMAND):], comments=True)
                self.assertFalse([a for a in args if a in ("|", ">", "&&", ";")])
                done = subprocess_run(args, cwd=EXAMPLES)
                self.assertEqual(done.stderr, b"")
                self.assertIn(done.returncode, (0, 1, 2))
                ran += 1
                if not looks_like_a_report(below):
                    continue
                compared += 1
                text = done.stdout.decode("ascii").replace("\r\n", "\n").rstrip("\n")
                shown = "\n".join(below).rstrip("\n")
                if shown.startswith("watchcheck ") and "\n..." not in shown:
                    exact += 1
                    self.assertEqual(shown, text)
                else:                            # a part of the report
                    for part in re.split(r"(?m)^\.\.\.$", shown):
                        self.assertIn(part.strip("\n"), text)
        self.assertGreaterEqual(ran, 2)
        self.assertGreaterEqual(compared, 2)
        self.assertGreaterEqual(exact, 1)

    def test_the_worked_example_is_shown(self):
        text = read_text(README)
        self.assertIn(WORKED, text)
        self.assertIn(AUDIT, text)


class LibraryExample(unittest.TestCase):
    def test_it_prints_what_the_comments_say(self):
        count = 0
        for number, block in fenced(read_text(README)):
            code = "\n".join(block) + "\n"
            if not re.search(r"(?m)^(import watchcheck|from watchcheck import)", code):
                continue
            want = [m.group(1).strip() for m in re.finditer(r"(?m)^ *print\(.*\) +# (.*)$", code)]
            with self.subTest(line=number):
                self.assertTrue(want)
                out, old = io.StringIO(), os.getcwd()
                os.chdir(EXAMPLES)
                try:
                    with contextlib.redirect_stdout(out):
                        exec(compile(code, "README.md", "exec"), {"__name__": "readme"})
                finally:
                    os.chdir(old)
                self.assertEqual(out.getvalue().rstrip("\n").split("\n"), want)
                count += 1
        self.assertGreater(count, 0)


class Tables(unittest.TestCase):
    def rows(self):
        for line in read_text(README).split("\n"):
            if line.startswith("|"):
                yield [c.strip().replace("`", "").replace("\\|", "|")
                       for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]

    def test_the_rule_table(self):
        got = [tuple(r[:3]) for r in self.rows() if re.match(r"WCK-[0-9]{3}\Z", r[0]) and len(r) >= 3]
        self.assertEqual(got, [(r.id, r.severity.value, r.title) for r in watchcheck.ALL_RULES])
        self.assertEqual(got, list(RULES))

    def test_the_word_table(self):
        """test_fields.py checks that the package reads exactly these words so."""
        words = {r[0]: r[1].replace(",", " ").split() for r in self.rows()
                 if r[0] in ("pass", "objection", "no judgement") and len(r) >= 2}
        self.assertEqual(words, {"pass": PASS_WORDS, "objection": FAIL_WORDS, "no judgement": NONE_WORDS})

    def test_the_field_names(self):
        """Every name of the table of roles is found by the package; see test_fields.py."""
        from tests.test_fields import ATTEMPT, MONITOR, RUN_LOG, STEP, VERDICT
        want = {("both", "step"): STEP, ("both", "attempt"): ATTEMPT, ("monitor", "verdict"): VERDICT}
        want.update({("run", role): names for role, names in RUN_LOG.items() if role != "attempt"})
        want.update({("monitor", role): names for role, names in MONITOR.items() if role != "attempt"})
        got = {}
        for r in self.rows():
            role = r[1].split(" ")[0] if len(r) >= 3 else ""
            if (r[0], role) in want:
                got[r[0], role] = re.findall(r"[@A-Za-z_]+", re.split(r"[;(]", r[-1])[0])
        self.assertEqual(got, want)

    def test_the_names_for_a_run(self):
        text = read_text(README).split("are taken to name the run:")[1].split("Spelling makes")[0]
        words, before, alone = (re.findall(r"`([a-z_]+)`", part) for part in text.split(";\n"))
        self.assertEqual(words[-3:], ["id", "number", "date"])
        self.assertEqual((before[0], before[-1]), ("run", "dag_run_id"))
        want = {w + end for w in words[:-3] for end in ["", *words[-3:]]} | set(alone)
        want |= {w + "_run" + end for w in before[1:-1] for end in ["", *words[-3:]]}
        pattern = fields._RUN_FIELD.pattern
        self.assertEqual(set(re.findall("[a-z]+", pattern)),
                         {plain(n) for n in words + before[:-1] + alone} - {"executiondate"})
        for name in want:
            self.assertTrue(fields.names_run(plain(name)), name)

    def test_the_exit_codes_are_named(self):
        text = read_text(README)
        for verdict in ("healthy", "needs-attention", "unhealthy", "unknown"):
            self.assertIn(verdict, text)

    def test_the_options(self):
        pattern = r"(?<![\w-])--[a-z][a-z-]*[a-z]"
        done = subprocess_run(["--help"])
        shown = set(re.findall(pattern, done.stdout.decode("ascii")))
        self.assertEqual(set(re.findall(pattern, read_text(README))), shown)
        self.assertGreaterEqual(len(shown), 19)


class Scope(unittest.TestCase):
    def test_the_honest_part(self):
        text = " ".join(read_text(README).replace("*", "").split())
        self.assertIn("origin-valid, never verified-safe", text)
        self.assertIn("DERIVATION.md", text)

    def test_no_product_names(self):
        text = read_text(README).lower()
        for name in ("tracelint", "prometheus", "pm4py", "coverage.py", "in-toto", "csv-diff", "automonitor"):
            self.assertNotIn(name, text)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
