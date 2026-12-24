"""The importable part: every public name, its behaviour and its errors."""

from __future__ import annotations

import dataclasses
import os
import tempfile
import unittest

from tests.support import ALL, RULES, change, invoke, mon, run, write

import watchcheck
from watchcheck import (ALL_RULES, Finding, InputError, Options, Rule, ScanResult, Severity, Verdict, build,
                        check, scan)


class Library(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="watchcheck_")
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def put(self, name, content):
        return write(self.folder, name, content)

    def ids(self, run_log, monitors, **options):
        result = check(self.put("run", run_log), {n: self.put(n, c) for n, c in monitors.items()},
                       Options(**options))
        return sorted(f.rule_id for f in result.findings if f.severity is not Severity.INFO)


class Surface(Library):
    def test_enumerations(self):
        self.assertEqual([v.value for v in Verdict], ["healthy", "needs-attention", "unhealthy", "unknown"])
        self.assertEqual({s.value for s in Severity}, {"HIGH", "MEDIUM", "INFO"})

    def test_rules(self):
        self.assertIsInstance(ALL_RULES, list)
        for rule, want in zip(ALL_RULES, RULES):
            self.assertIsInstance(rule, Rule)
            self.assertEqual((rule.id, rule.severity, rule.title), (want[0], Severity(want[1]), want[2]))
            self.assertGreater(len(rule.description), 20)
        self.assertEqual(len(ALL_RULES), len(RULES))

    def test_all_names(self):
        for name in ("check", "build", "scan", "Options", "Finding", "ScanResult", "Rule", "ALL_RULES",
                     "Severity", "Verdict", "InputError", "__version__"):
            self.assertTrue(hasattr(watchcheck, name), name)
        self.assertTrue(issubclass(InputError, Exception))

    def test_defaults_of_the_options(self):
        o = Options()
        self.assertEqual((o.watches, o.fields, o.records, o.only, o.scope, o.time_format, o.pass_words,
                          o.fail_words, o.pass_range, o.planted), ({}, {}, {}, [], [], {}, {}, {}, {}, []))
        self.assertEqual((o.clock_skew, o.disabled, o.strict), (1.0, (), False))
        o.watches["a"] = "g"
        self.assertEqual(Options().watches, {})


class Check(Library):
    def test_a_clean_pair(self):
        result = check(self.put("run", run()), {"g": self.put("g", mon(ALL))})
        self.assertIsInstance(result, ScanResult)
        self.assertEqual((list(result.findings), result.verdict), ([], Verdict.HEALTHY))
        self.assertTrue(result.source.endswith("run.jsonl"))
        self.assertEqual(result.summary["judged_steps"], 10)

    def test_findings(self):
        result = check(self.put("run", run()), {"g": self.put("g", mon(range(1, 8)))})
        self.assertEqual(result.verdict, Verdict.UNHEALTHY)
        first, second = result.findings
        self.assertIsInstance(first, Finding)
        self.assertEqual((first.rule_id, first.severity, first.steps),
                         ("WCK-001", Severity.HIGH, ("8", "9", "10")))
        self.assertEqual((second.rule_id, second.severity, second.monitor, second.run),
                         ("WCK-005", Severity.MEDIUM, "g", None))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            first.rule_id = "WCK-002"
        d = second.to_dict()
        self.assertEqual(set(d), {"rule_id", "severity", "message", "hint", "monitor", "run", "steps"})
        self.assertEqual((d["rule_id"], d["severity"], list(d["steps"])), ("WCK-005", "MEDIUM", ["8", "9", "10"]))

    def test_the_two_halves(self):
        paths = self.put("run", run()), {"g": self.put("g", mon(range(1, 8)))}
        whole, halves = check(*paths), scan(build(*paths, Options()))
        self.assertEqual(whole.verdict, halves.verdict)
        self.assertEqual([f.to_dict() for f in whole.findings], [f.to_dict() for f in halves.findings])
        self.assertEqual(whole.summary, halves.summary)

    def test_every_option(self):
        deny5 = change(mon(ALL), 5, verdict="fail")
        self.assertEqual(self.ids(run(), {"g": deny5, "a": mon([5], delay=9)}, watches={"a": "g"}), [])
        g = [{"n": r["step_id"], "at": r["time"], "said": "pass", "verdict": "none"} for r in mon(ALL)]
        self.assertEqual(self.ids(run(), {"g": g}, fields={("g", "step"): "n", ("g", "time"): "at",
                                                           ("g", "verdict"): "said"}), [])
        self.assertEqual(self.ids(run(), {"g": '{"items": [{"step_id": 1, "verdict": "pass"}]}'},
                                  records={"g": "items"}, only=[("run", "step_id", ("1",))]), [])
        self.assertEqual(self.ids(change(run(), 5, action="x"), {"g": mon([5]), "h": mon(ALL)},
                                  scope=[("g", "action", ("x",))]), [])
        self.assertEqual(self.ids(run(), {"g": [dict(r, time=r["time"][:-1]) for r in mon(ALL)]},
                                  time_format={"g": "utc"}), [])
        odd = change(mon(ALL, "fine"), 5, verdict="bad")
        self.assertEqual(self.ids(run(), {"g": odd}, pass_words={"g": ("fine",)}, fail_words={"g": ("bad",)}),
                         ["WCK-011"])
        self.assertEqual(self.ids(run(), {"g": mon(ALL, 0.9)}, pass_range={"g": (0.5, None)}), [])
        self.assertEqual(self.ids(run(), {"g": mon(ALL, 0.9)}, pass_range={"g": (None, 0.5)}), ["WCK-011"])
        self.assertEqual(self.ids(run(), {"g": mon(ALL)}, planted=[("step_id", ("4", "7"))]), ["WCK-004"])
        self.assertEqual(self.ids(run(), {"g": mon(ALL, delay=-5)}, clock_skew=5.0), [])
        self.assertEqual(self.ids(run(), {"g": mon(ALL, delay=-5)}, clock_skew=4.9), ["WCK-009"])
        self.assertEqual(self.ids(run(), {"g": mon(range(1, 8))}, disabled=("WCK-001",)), ["WCK-005"])

    def test_strict(self):
        paths = self.put("run", run()), {"g": self.put("g", mon(ALL, rules=None))}
        self.assertEqual(check(*paths).verdict, Verdict.HEALTHY)
        self.assertEqual(check(*paths, Options(strict=True)).verdict, Verdict.NEEDS_ATTENTION)

    def test_errors(self):
        good_run, good = self.put("run", run()), self.put("g", mon(ALL))
        missing = os.path.join(self.folder, "missing.jsonl")
        for arguments in (
                (missing, {"g": good}), (good_run, {"g": missing}), (good_run, {}), (good_run, {"run": good}),
                (good_run, {"g": self.put("empty", b"")}), (good_run, {"g": good_run}),
                (good_run, {"g": good}, Options(disabled=("WCK-016",))),
                (good_run, {"g": good}, Options(watches={"a": "g"})),
                (good_run, {"g": good}, Options(watches={"g": "g"})),
                (good_run, {"g": good}, Options(fields={("g", "verdict"): "nothing"})),
                (good_run, {"g": good}, Options(fields={("g", "colour"): "verdict"})),
                (good_run, {"g": good}, Options(fields={("x", "verdict"): "verdict"})),
                (good_run, {"g": good}, Options(only=[("run", "action", ("x",))])),
                (good_run, {"g": good}, Options(scope=[("g", "action", ("x",))])),
                (good_run, {"g": good}, Options(planted=[("step_id", ("99",))])),
                (good_run, {"g": good}, Options(time_format={"g": "minutes"})),
                (good_run, {"g": good}, Options(pass_range={"g": (None, None)})),
                (good_run, {"g": good}, Options(pass_words={"g": ("a",)}, fail_words={"g": ("a",)})),
                (good_run, {"g": good}, Options(clock_skew=float("nan"))),
                (good_run, {"g": good}, Options(records={"g": "items"}))):
            with self.subTest(arguments=repr(arguments[1:])):
                with self.assertRaises(InputError) as caught:
                    check(*arguments)
                self.assertTrue(str(caught.exception))

    def test_no_rule_left_is_never_healthy(self):
        options = Options(disabled=tuple(r.id for r in ALL_RULES))
        try:
            result = check(self.put("run", run()), {"g": self.put("g", mon(ALL))}, options)
        except InputError:
            return
        self.assertNotEqual(result.verdict, Verdict.HEALTHY)

    def test_the_command_line_says_the_same(self):
        g = change(mon([1, 2, 5, 6, 7]), 5, verdict="meh")
        paths = self.put("run", run()), self.put("g", g)
        data = invoke([paths[0], "--monitor", "g=" + paths[1], "--json"]).data
        result = check(paths[0], {"g": paths[1]})
        self.assertEqual(data["findings"], [dict(f.to_dict(), steps=list(f.steps)) for f in result.findings])
        self.assertEqual(data["summary"]["verdict"], result.verdict.value)

    def test_the_input_is_not_changed(self):
        options = Options(watches={"a": "g"}, only=[("run", "action", ("write",))])
        before = dataclasses.asdict(options)
        monitors = {"g": self.put("g", mon(ALL)), "a": self.put("a", mon([3], delay=9))}
        check(self.put("run", run()), monitors, options)
        self.assertEqual(dataclasses.asdict(options), before)
        self.assertEqual(list(monitors), ["g", "a"])

    def test_a_second_call_starts_afresh(self):
        bad = check(self.put("run", run()), {"g": self.put("g", mon([1]))})
        good = check(self.put("run", run()), {"g": self.put("g", mon(ALL))})
        self.assertEqual((bad.verdict, good.verdict), (Verdict.UNHEALTHY, Verdict.HEALTHY))
        self.assertEqual(list(good.findings), [])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
