"""The text report, the JSON report, and what they do with odd characters."""

from __future__ import annotations

import json
import os
import re
import tempfile
import unittest

from tests.support import (ALL, RULES, change, cli, found, invoke, mon, report, run, stamp,
                           subprocess_run, without, write)

import watchcheck

NOT_JUDGED_RIGHT = "healthy means that every step was judged on record, not that the judgements were right."
IN_JSON = "(all of them are in the --json report)"


class JsonReport(unittest.TestCase):
    def test_shape(self):
        data = report(run(), {"guard": mon(range(1, 8)), "audit": mon([2, 9], delay=9)}, "--watches",
                      "audit=guard")
        del data["rc"]
        self.assertEqual(set(data), {"tool", "version", "source", "findings", "summary"})
        self.assertEqual((data["tool"], data["version"]), ("watchcheck", watchcheck.__version__))
        self.assertTrue(data["source"].endswith("run.jsonl"))
        for f in data["findings"]:
            self.assertEqual(set(f), {"rule_id", "severity", "message", "hint", "monitor", "run", "steps"})
            self.assertIsInstance(f["steps"], list)
            self.assertTrue(all(isinstance(s, str) for s in f["steps"]))
            self.assertIsNone(f["run"])
        s = data["summary"]
        self.assertLessEqual({"verdict", "error", "by_severity", "runs", "steps", "judged_steps", "run_log",
                              "monitors", "last_watchers", "not_checked", "disabled"}, set(s))
        self.assertEqual((s["verdict"], s["error"], s["runs"], s["steps"], s["judged_steps"]),
                         ("unhealthy", None, 1, 10, 8))
        self.assertEqual(s["by_severity"], {"HIGH": 1, "MEDIUM": 1, "INFO": 0})
        self.assertEqual((s["last_watchers"], s["not_checked"], s["disabled"]), (["audit"], [], []))
        log = s["run_log"]
        self.assertEqual((log["path"], log["records"], log["left_out_by_only"], log["order"]),
                         (data["source"], 10, 0, "time"))
        self.assertEqual((log["fields"]["step"], log["fields"]["run"]), ("step_id", None))
        guard, audit = s["monitors"]
        self.assertEqual((guard["name"], guard["watches"], guard["records"], guard["judged_steps"]),
                         ("guard", "run", 7, 7))
        self.assertEqual((audit["name"], audit["watches"], audit["records"], audit["judged_steps"]),
                         ("audit", "guard", 2, 2))
        self.assertTrue(guard["path"].endswith("guard.jsonl"))
        self.assertEqual((guard["fields"]["step"], guard["fields"]["verdict"]), ("step_id", "verdict"))
        for key in ("left_out_by_only", "for_other_runs", "without_step", "for_steps_left_out"):
            self.assertEqual(guard[key], 0)

    def test_steps_are_complete(self):
        g = mon(range(1, 200, 2))
        data = report(run(200), {"g": g})
        want = [str(i) for i in range(2, 201, 2)]
        self.assertEqual(found(data, "WCK-001")["steps"], want)
        self.assertEqual(found(data, "WCK-007")["steps"], want)

    def test_every_record_is_in_one_counted_group(self):
        log = change(run(run_id="r1"), 4, action="note")
        g = (mon(ALL, run_id="r1") + mon([1, 2, 3], run_id="r2") +
             [{"run_id": "r1", "time": stamp(3), "verdict": "pass", "policy_version": "v1"}] * 2 +
             mon([5], "skipme", run_id="r1"))
        data = report(log, {"g": g}, "--only", "run.action=write", "--only", "g.verdict=pass")
        m = data["summary"]["monitors"][0]
        self.assertEqual((m["records"], m["left_out_by_only"], m["for_other_runs"], m["without_step"],
                          m["for_steps_left_out"]), (16, 1, 3, 2, 1))
        self.assertEqual(data["summary"]["run_log"]["left_out_by_only"], 1)
        text = cli(log, {"g": g}, "--only", "run.action=write", "--only", "g.verdict=pass").out
        self.assertIn("not used: 1 left out by --only, 3 for something else than this run, by run_id r2 (3), 2 without a step id, "
                      "1 for steps left out by --only", text)

    def test_order_of_findings(self):
        """Severity, then run in order of appearance, then rule, then monitor as given."""
        log = run(5, run_id="z") + run(5, run_id="a")
        logs = {"m2": mon([1, 2, 4], run_id="z") + mon([1, 2, 4], run_id="a"),
                "m1": mon([1, 2, 4], run_id="z") + mon([1, 2, 4], run_id="a")}
        got = [(f["rule_id"], f["run"], f["monitor"]) for f in report(log, logs)["findings"]]
        self.assertEqual([g[:2] for g in got[:2]], [("WCK-001", "z"), ("WCK-001", "a")])
        self.assertEqual(got[2:], [("WCK-007", "z", "m2"), ("WCK-007", "z", "m1"),
                                   ("WCK-007", "a", "m2"), ("WCK-007", "a", "m1")])


class TextReport(unittest.TestCase):
    def test_healthy(self):
        result = cli(run(), {"g": mon(ALL)})
        self.assertEqual(result.rc, 0)
        self.assertEqual(result.err, "")
        tail = result.out.rstrip("\n").split("\n")
        self.assertTrue(tail[0].startswith("watchcheck " + watchcheck.__version__))
        self.assertEqual(tail[-2], NOT_JUDGED_RIGHT)
        self.assertTrue(tail[-1].startswith("verdict: healthy"), tail[-1])
        self.assertIn("last in line: g. No review of it was given. Somebody is always last; this is not a "
                      "finding.", result.out)

    def test_not_healthy(self):
        result = cli(run(), {"g": mon(range(1, 8))})
        self.assertNotIn(NOT_JUDGED_RIGHT, result.out)
        self.assertEqual(result.out.rstrip("\n").split("\n")[-1],
                         "verdict: unhealthy (1 HIGH, 1 MEDIUM, 0 INFO)")
        result = cli(run(), {"g": mon(range(1, 8)), "h": mon(ALL)})
        self.assertIn("verdict: needs-attention (0 HIGH, 1 MEDIUM, 0 INFO)", result.out)

    def test_hidden_info_is_counted(self):
        logs = run(), {"g": mon(ALL, rules=None)}
        plain = cli(*logs).out.rstrip("\n").split("\n")[-1]
        self.assertIn("verdict: healthy", plain)
        self.assertIn("1 INFO", plain)
        self.assertNotIn("WCK-015", cli(*logs).out)
        shown = cli(*logs, "--include-info")
        self.assertIn("WCK-015", shown.out)
        self.assertNotEqual(shown.out.rstrip("\n").split("\n")[-1], plain)

    def test_a_long_list_of_steps(self):
        g = mon([i for i in range(1, 41) if i % 4])          # 10 single steps are missing
        text = cli(run(40), {"g": g}).out
        self.assertRegex(text, r"4, 8, 12, 16, 20, 24,? and 4 more " + re.escape(IN_JSON))
        self.assertNotIn("28", text.split("WCK-001")[1].split("\n")[0])

    def test_more_than_twenty_findings(self):
        log, g = [], []
        for i in range(25):
            log += run(3, run_id="r%02d" % i)
            g += mon([1, 3], run_id="r%02d" % i)
        text = cli(log, {"g": g}).out
        self.assertIn("run r00: ", text)
        self.assertIn("run r19: ", text)
        self.assertNotIn("run r20: ", text)
        self.assertIn("and 5 more findings of WCK-001 " + IN_JSON, text)
        self.assertIn("and 5 more findings of WCK-007 " + IN_JSON, text)
        self.assertEqual(len(report(log, {"g": g})["findings"]), 50)

    def test_one_run_is_not_named_before_its_findings(self):
        self.assertNotIn("run r1: ", cli(run(run_id="r1"), {"g": mon(range(1, 8))}).out)

    def test_disabled_rules_are_printed(self):
        text = cli(run(), {"g": mon(range(1, 8))}, "--disable", "WCK-005", "--disable", "WCK-009").out
        self.assertIn("WCK-005", text)
        self.assertIn("WCK-009", text)
        self.assertNotIn("the last entry of g", text)

    def test_last_in_line_with_a_review(self):
        logs = {"g": mon(ALL), "a": mon([2, 4], delay=9)}
        data = report(run(), logs, "--watches", "a=g")
        self.assertEqual(data["summary"]["last_watchers"], ["a"])
        self.assertIn("last in line: a.", cli(run(), logs, "--watches", "a=g").out)
        data = report(run(), {"g": mon(ALL), "a": mon(ALL)})
        self.assertEqual(sorted(data["summary"]["last_watchers"]), ["a", "g"])

    def test_parties_are_not_named(self):
        """The report counts steps, not people."""
        log = run(actor="ann-x")
        g = mon(ALL, reviewer="ann-x") + mon([1], delay=4, rules="v2", reviewer="ann-x")
        self.assertNotIn("ann-x", cli(log, {"g": g}, "--strict").out)

    def test_no_score(self):
        self.assertNotIn("%", cli(run(), {"g": mon(range(1, 8))}).out)


class OddCharacters(unittest.TestCase):
    ODD = "a\u202eb\nc\ud800d\u200b\x1b[31m\u00e9\U0001f600"
    SHOWN = "a<U+202E>b<U+000A>c<U+D800>d<U+200B><U+001B>[31m<U+00E9><U+1F600>"

    def logs(self):
        return change(run(), 5, step_id=self.ODD), {"g": mon([1, 2, 3, 4, 6, 7, 8, 9, 10])}

    def test_text(self):
        log, logs = self.logs()
        self.assertIn(self.SHOWN, cli(log, logs).out)

    def test_json(self):
        log, logs = self.logs()
        self.assertEqual(found(report(log, logs), "WCK-001")["steps"], [self.ODD])

    def test_words_actions_versions_and_runs(self):
        log = run(run_id="r\u202e", action="act\u202e") + run(2, run_id="q\u202e", action="act\u202e")
        g = change(mon(ALL, rules="v\u202e", run_id="r\u202e"), 4, verdict="w\u202e", policy_version="v2")
        g[8]["policy_version"] = "v2"
        text = cli(log, {"g": g}).out
        for part in ("run r<U+202E>: ", "act<U+202E>", "v<U+202E>", "w<U+202E>"):
            self.assertIn(part, text)

    def test_errors(self):
        for run_log, logs, options in (
                (run(action="act\u202e"), {"g": mon(ALL)}, ["--only", "run.action=x"]),
                (run(), {"g": mon(ALL)}, ["--map", "g.verdict=x\u202e"]),
                (run(), {"g": mon(ALL)}, ["--disable", "WCK\u202e"]),
                (run(), {"g": '{"step_id": 1, "x\\u202e": 1, "x\\u202e": 2}'}, []),
                (run(), {"g": [dict(r, step_id="\u202e%d" % r["step_id"]) for r in mon(ALL)]}, [])):
            with self.subTest(options=ascii(options)):
                result = cli(run_log, logs, *options)      # cli() itself insists on pure ASCII
                self.assertEqual(result.rc, 2, result)
                self.assertIn("<U+202E>", result.err)

    def test_a_long_id_is_shortened_with_its_length(self):
        name = "x" * 100
        logs = {"g": mon([1, 2, 3, 4, 6, 7, 8, 9, 10])}
        text = cli(change(run(), 5, step_id=name), logs).out
        self.assertNotIn(name, text)
        self.assertIn("100", text)
        self.assertEqual(found(report(change(run(), 5, step_id=name), logs), "WCK-001")["steps"], [name])

    def test_a_stream_that_only_knows_ascii(self):
        log, logs = self.logs()
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            args = [write(folder, "run", log), "--monitor", "g=" + write(folder, "g", logs["g"])]
            for encoding in ("ascii", "cp1252"):
                done = subprocess_run(args, PYTHONIOENCODING=encoding)
                self.assertEqual(done.returncode, 2, done.stderr)
                self.assertIn("<U+202E>", done.stdout.decode(encoding))
                self.assertNotIn(b"Traceback", done.stderr)


class Deterministic(unittest.TestCase):
    def test_same_input_same_bytes(self):
        log = run(12, run_id="r1") + run(12, run_id="r2")
        g = (mon([1, 2, 5, 6, 9], run_id="r1", evaluator="x") + mon([2, 3], "meh", run_id="r1", evaluator="y")
             + mon([4, 7, 20], "fail", run_id="r2", rules="v2", evaluator="x")
             + mon([5, 8], None, run_id="r2", evaluator="z"))
        for r in g[::3]:
            r["time"] = "soon"
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            args = [write(folder, "run", log), "--monitor", "g=" + write(folder, "g", g), "--strict"]
            for extra in ([], ["--json"]):
                seen = {subprocess_run(args + extra, PYTHONHASHSEED=seed).stdout for seed in ("0", "1", "77")}
                self.assertEqual(len(seen), 1)
                self.assertGreater(len(seen.pop()), 500)

    def test_the_calendar_does_not_matter(self):
        """The same logs a century earlier or later give the same findings."""
        g = change(mon(range(1, 9)), 3, verdict="fail")
        texts = set()
        for year in ("2026", "1970", "1999", "2126", "9998"):
            log = [dict(r, time=r["time"].replace("2026", year)) for r in run()]
            logs = {"g": [dict(r, time=r["time"].replace("2026", year)) for r in g]}
            data = report(log, logs)
            texts.add(json.dumps([data["findings"], data["summary"]["verdict"]], sort_keys=True))
        self.assertEqual(len(texts), 1)

    def test_no_file_is_written(self):
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            args = [write(folder, "run", run()), "--monitor", "g=" + write(folder, "g", mon(ALL))]
            before = {n: os.stat(os.path.join(folder, n)).st_mtime_ns for n in os.listdir(folder)}
            for extra in ([], ["--json"], ["--strict"]):
                self.assertEqual(invoke(args + extra).rc, 0)
            after = {n: os.stat(os.path.join(folder, n)).st_mtime_ns for n in os.listdir(folder)}
            self.assertEqual(before, after)


class PrintRules(unittest.TestCase):
    def test_print_rules(self):
        result = invoke(["--print-rules"])
        self.assertEqual(result.rc, 0, result)
        rows = result.out.strip().split("\n")
        self.assertEqual(len(rows), len(RULES))
        for row, (rule, severity, title) in zip(rows, RULES):
            self.assertRegex(row, r"\A%s\s+%s\s+%s\s*\Z" % (rule, severity, re.escape(title)))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
