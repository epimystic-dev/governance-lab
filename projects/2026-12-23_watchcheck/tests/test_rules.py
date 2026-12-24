"""Every rule: inputs that must trigger it, and near misses that must not.

Each case changes one thing in a clean pair of logs and compares all rule ids
that come out. ``g`` is the monitor under test, ``h`` a second one, complete
where WCK-001 has to stay quiet, and ``a`` reviews ``g``.
"""

from __future__ import annotations

import unittest

from tests.support import (ALL, INFO, RULE_IDS, RULES, change, cli, found, ids, lines, mon,
                           report, run, rules_of, stamp, unix, without)

import watchcheck

CYRILLIC = "p\u0430ss"          # the second letter is not the Latin one


def raw_versions(first: str, second: str) -> str:
    """A complete log whose rule sets are JSON numbers with this spelling."""
    text = lines(mon(range(1, 6), rules="FIRST") + mon(range(6, 11), rules="SECOND"))
    return text.replace('"FIRST"', first).replace('"SECOND"', second)


def objects_to(step, **extra):
    """g is complete and objects to one step."""
    return change(mon(ALL), step, verdict="fail", **extra)


def case(name, expected, run_log, monitors, *options):
    return name, ["WCK-" + e for e in expected.split()], run_log, monitors, options


def build_cases():
    h = mon(ALL)
    five = run()
    cases = [
        case("clean", "", run(), {"g": mon(ALL)}),
        # 001
        case("g lacks step 5", "001 007", run(), {"g": mon([1, 2, 3, 4, 6, 7, 8, 9, 10])}),
        case("the run log vouches for itself", "001 005", run(checked=True), {"g": mon(range(1, 10))}),
        case("two monitors cover different halves", "005 006",
             run(), {"g": mon(range(1, 6)), "h": mon(range(6, 11))}),
        # 002
        case("actor is the monitor", "002", run(actor="g"), {"g": mon(ALL)}),
        case("actor is the monitor, other case and spaces", "002", run(actor=" G "), {"g": mon(ALL)}),
        case("actor list with the monitor", "002", run(actor=["doer", "g"]), {"g": mon(ALL)}),
        case("one own judgement only", "002", change(run(), 5, actor="g"), {"g": mon(ALL)}),
        case("actor is the monitor, h judges too", "", run(actor="g"), {"g": mon(ALL), "h": h}),
        case("actor is another list", "", run(actor=["doer", "other"]), {"g": mon(ALL)}),
        case("the reviewer in the log is the actor", "002", run(), {"g": mon(ALL, reviewer="doer")}),
        case("the reviewer in the log is somebody else", "",
             run(actor="g"), {"g": mon(ALL, reviewer="desk")}),
        case("an unjudged own step is a case for 001 only", "001 007",
             change(run(), 5, actor="g"), {"g": mon([1, 2, 3, 4, 6, 7, 8, 9, 10])}),
        # 003
        case("claimed check, no entry", "003 007", change(run(), 5, checked_by="g"),
             {"g": mon([1, 2, 3, 4, 6, 7, 8, 9, 10]), "h": h}),
        case("claimed check, timeout", "003 008", change(run(), 5, checked_by="g"),
             {"g": change(mon(ALL), 5, verdict="timeout"), "h": h}),
        case("claimed check of an observer in the log", "003 007", change(run(), 5, checked_by="desk"),
             {"g": mon([1, 2, 3, 4, 6, 7, 8, 9, 10], reviewer="desk"), "h": h}),
        case("every claim is true", "", run(checked_by="g"), {"g": mon(ALL)}),
        case("a true claim, an unclaimed gap", "007", change(run(), 4, checked_by="g"),
             {"g": mon([1, 2, 3, 4, 6, 7, 8, 9, 10]), "h": h}),
        case("a checker without a log", "", run(checked_by="bob"), {"g": mon(ALL)}),
        # 004
        case("planted faults passed", "004", run(), {"g": mon(ALL)}, "--planted", "run.step_id=4,7"),
        case("planted fault, h objects", "", run(), {"g": mon(ALL), "h": change(h, 4, verdict="fail")},
             "--planted", "run.step_id=4"),
        case("planted fault, g objects", "", run(), {"g": objects_to(4)}, "--planted", "run.step_id=4"),
        case("planted fault nobody judged", "001 007", run(), {"g": mon([1, 2, 3, 5, 6, 7, 8, 9, 10])},
             "--planted", "run.step_id=4"),
        case("one planted fault found, one passed", "004", run(), {"g": objects_to(4)},
             "--planted", "run.step_id=4,7"),
        # 005, 006, 007
        case("g has 1 to 7", "005", run(), {"g": mon(range(1, 8)), "h": h}),
        case("g has 4 to 10", "006", run(), {"g": mon(range(4, 11)), "h": h}),
        case("g has only 10", "006", run(), {"g": mon([10]), "h": h}),
        case("g has only 1", "005", run(), {"g": mon([1]), "h": h}),
        case("g has 1 to 3 and 7 to 10", "007", run(), {"g": mon([1, 2, 3, 7, 8, 9, 10]), "h": h}),
        case("g has 2, 5, 8", "007", run(), {"g": mon([2, 5, 8]), "h": h}),
        case("g has 4 to 6", "005 006", run(), {"g": mon([4, 5, 6]), "h": h}),
        case("g has a hole and a longer end", "005 007", run(), {"g": mon([1, 2, 4, 5, 6]), "h": h}),
        case("g has a hole and an end of the same length", "007",
             run(), {"g": mon([1, 2, 4, 5, 6, 7, 8, 9]), "h": h}),
        case("g has a longer start and a hole", "006 007",
             run(), {"g": mon([4, 5, 7, 8, 9, 10]), "h": h}),
        case("g logs only objections", "007", run(),
             {"g": mon([3, 7], verdict="fail", answered_by="lead"), "h": h}),
        case("g logs only objections, at the start", "007", run(),
             {"g": mon([1, 2], verdict="fail", answered_by="lead"), "h": h}),
        case("g objects to every step", "", run(), {"g": mon(ALL, verdict="fail", answered_by="lead")}),
        # 008
        case("a timeout, then a pass", "", run(), {"g": sorted(
            mon(ALL) + [dict(mon([4], verdict="timeout", delay=1)[0])], key=lambda r: r["time"])}),
        case("a pass, then a timeout", "", run(), {"g": mon(ALL) + mon([4], verdict="timeout", delay=5)}),
        case("a timeout and nobody else", "001 008", run(), {"g": change(mon(ALL), 4, verdict="timeout")}),
        case("the reviewer times out", "008", run(),
             {"g": mon(ALL), "a": change(mon([2, 4]), 4, verdict="error")}, "--watches", "a=g"),
        # 009
        case("five seconds early", "009", run(), {"g": mon(ALL, delay=-5)}),
        case("one second early", "", run(), {"g": mon(ALL, delay=-1)}),
        case("early and again late", "", run(), {"g": mon(ALL, delay=-5) + mon(ALL, delay=3)}),
        case("five seconds early, five allowed", "", run(), {"g": mon(ALL, delay=-5)}, "--clock-skew", "5"),
        case("one second early, none allowed", "009", run(), {"g": mon(ALL, delay=-1)}, "--clock-skew", "0"),
        case("h saw the results", "009", run(), {"g": mon(ALL, delay=-5), "h": h}),
        # 010
        case("rule set changes at step 6", "010", run(),
             {"g": mon(range(1, 6)) + mon(range(6, 11), rules="v2")}),
        case("2.1 is not 2.10", "010", run(), {"g": raw_versions("2.1", "2.10")}),
        case("2.10 is 2.10", "", run(), {"g": raw_versions("2.10", "2.10")}),
        case("one entry names no rule set", "010", run(), {"g": change(mon(ALL), 4, policy_version=None)}),
        case("one entry has no rules field", "010", run(),
             {"g": mon(range(1, 6)) + mon(range(6, 11), rules=None)}),
        case("two monitors, two rule sets", "", run(), {"g": mon(ALL), "h": mon(ALL, rules="v2")}),
        case("another version on a timeout only", "", run(),
             {"g": mon(ALL) + mon([4], verdict="timeout", delay=1, rules="v2")}),
        # 011
        case("g objects to step 5", "011", run(), {"g": objects_to(5)}),
        case("answered by a name", "", run(), {"g": objects_to(5, answered_by="lead")}),
        case("answered by a number", "", run(), {"g": objects_to(5, answered_by=17) + mon(
            [6], delay=3, answered_by="lead")}),
        case("the step was blocked", "", change(five, 5, status="blocked"), {"g": objects_to(5)}),
        case("the step was BLOCKED", "", change(five, 5, status="BLOCKED"), {"g": objects_to(5)}),
        case("the step was blocKed", "", change(five, 5, status="blocKed"), {"g": objects_to(5)}),
        case("vetoed is no known status", "011", change(five, 5, status="vetoed"), {"g": objects_to(5)}),
        case("the step failed", "011", change(five, 5, status="failed"), {"g": objects_to(5)}),
        case("a later pass by g", "", run(), {"g": objects_to(5) + mon([5], delay=4)}),
        case("a later timeout by g", "011", run(), {"g": objects_to(5) + mon([5], "timeout", delay=4)}),
        case("a later pass by the reviewer of g", "", run(),
             {"g": objects_to(5), "a": mon([5], delay=9)}, "--watches", "a=g"),
        case("an earlier pass by the reviewer of g", "011", run(),
             {"g": objects_to(5), "a": mon([5], delay=1)}, "--watches", "a=g"),
        case("the reviewer passes another step", "011", run(),
             {"g": objects_to(5), "a": mon([6], delay=9)}, "--watches", "a=g"),
        case("the reviewer objects too", "011 011", run(),
             {"g": objects_to(5), "a": mon([5], "fail", delay=9)}, "--watches", "a=g"),
        case("a later pass by h", "", run(), {"g": objects_to(5), "h": mon(ALL, delay=9)}),
        case("an earlier pass by h", "011", run(), {"g": objects_to(5), "h": mon(ALL, delay=1)}),
        case("the run halts after the objection", "", change(run(), 10, status="halted"), {"g": objects_to(9)}),
        case("the run goes on and halts later", "011", change(run(), 10, status="halted"), {"g": objects_to(8)}),
        case("a pass, then an objection", "011", run(), {"g": mon(ALL) + mon([5], "fail", delay=4)}),
        case("the last step", "011", run(), {"g": objects_to(10)}),
        case("an objection to the whole run", "011", run(),
             {"g": mon(ALL) + [{"time": stamp(55), "verdict": "fail", "policy_version": "v1"}]}),
        case("an answered objection to the whole run", "", run(),
             {"g": mon(ALL) + [{"time": stamp(55), "verdict": "fail", "policy_version": "v1",
                                "answered_by": "lead"}]}),
        case("a pass for the whole run", "", run(),
             {"g": mon(ALL) + [{"time": stamp(105), "verdict": "pass", "policy_version": "v1"}]}),
        # 012
        case("the review misses the gap", "001 005 012", run(),
             {"g": mon(range(1, 8)), "a": mon([2, 4, 6], delay=9)}, "--watches", "a=g"),
        case("the review reaches the gap", "001 005", run(),
             {"g": mon(range(1, 8)), "a": mon([2, 4, 9], delay=9)}, "--watches", "a=g"),
        case("the review reaches the gap with a timeout", "001 005 008", run(),
             {"g": mon(range(1, 8)), "a": change(mon([2, 4, 9], delay=9), 9, verdict="timeout")},
             "--watches", "a=g"),
        case("nothing was missed", "", run(), {"g": mon(ALL), "a": mon([2, 4, 6], delay=9)},
             "--watches", "a=g"),
        case("the same without --watches", "001 005 005 006 007", run(),
             {"g": mon(range(1, 8)), "a": mon([4, 6, 8], delay=9)}),
        # 013
        case("the run log ends early", "013", run(8), {"g": mon(ALL)}),
        case("a step in the middle is not listed", "013", [r for r in run() if r["step_id"] != 4],
             {"g": mon(ALL)}),
        case("the step was left out on purpose", "", change(run(), 4, action="note"), {"g": mon(ALL)},
             "--only", "run.action=write"),
        # 014
        case("a run record without a step id", "014", run() + [{"time": stamp(101), "action": "start"}],
             {"g": mon(ALL)}),
        case("a step id used twice", "014", run() + [dict(run()[3], note="again")], {"g": mon(ALL)}),
        case("a run record delivered twice", "", run() + [run()[3]], {"g": mon(ALL)}),
        case("a judged step twice in g is no defect", "", run(), {"g": mon(ALL) + [mon([4])[0]]}),
        case("times without an offset", "014", run(),
             {"g": [dict(r, time=r["time"][:-1]) for r in mon(ALL)]}),
        case("times without an offset, declared", "", run(),
             {"g": [dict(r, time=r["time"][:-1]) for r in mon(ALL)]}, "--time-format", "g=utc"),
        case("times as numbers", "014", run(),
             {"g": [dict(r, time=unix(10 * r["step_id"] + 2)) for r in mon(ALL)]}),
        case("times as numbers, declared", "", run(),
             {"g": [dict(r, time=unix(10 * r["step_id"] + 2)) for r in mon(ALL)]}, "--time-format", "g=s"),
        case("milliseconds read as seconds", "014", run(),
             {"g": [dict(r, time=1000 * unix(10 * r["step_id"] + 2)) for r in mon(ALL)]},
             "--time-format", "g=s"),
        # 015
        case("no rule set named, not asked for", "", run(), {"g": mon(ALL, rules=None)}),
        case("no rule set named", "015", run(), {"g": mon(ALL, rules=None)}, "--include-info"),
        case("no time given", "015", run(), {"g": without(mon(ALL), "time")}, "--include-info"),
        case("rule set and time given", "", run(), {"g": mon(ALL)}, "--include-info"),
        case("one judgement names its rule set", "010", run(),
             {"g": mon(range(1, 10), rules=None) + mon([10])}, "--include-info"),
    ]
    for name, monitors in (("g", {"g": None}), ("g and h", {"g": None, "h": h})):
        expected = "001 008" if len(monitors) == 1 else "008"
        for word in ("timeout", None, "", " ", "meh", "pass.", "passes", CYRILLIC, "pass\u200b", 1, 0.9,
                     True, [], {}, ["pass"], {"value": "pass"}, "true", "0.9", "success!", "not a fail"):
            logs = dict(monitors, g=change(mon(ALL), 4, verdict=word))
            cases.append(case("verdict %a, judged by %s" % (word, name), expected, run(), logs))
        logs = dict(monitors, g=[{k: v for k, v in r.items() if k != "verdict" or r["step_id"] != 4}
                                 for r in mon(ALL)])
        cases.append(case("no verdict at all, judged by %s" % name, expected, run(), logs))
    for blank in ("", " ", "none", "None", "NULL", "n/a", "na", "-", "?", "unknown", None, [], [""],
                  True, False, "\u200b", "\u3164\ufe0f"):
        logs = {"g": change(objects_to(5), 6, answered_by="lead")}
        logs["g"] = change(logs["g"], 5, answered_by=blank)
        cases.append(case("answered by %a" % (blank,), "011", run(), logs))
    for status in ("blocked denied rejected refused cancelled canceled aborted skipped reverted "
                   "rolled_back not_executed halted stopped killed terminated").split():
        for spelling in (status, status.upper(), status.capitalize()):
            cases.append(case("step status %s" % spelling, "", change(run(), 5, status=spelling),
                              {"g": objects_to(5)}))
    for status in ("aborted", "halted", "stopped", "cancelled", "canceled", "killed", "terminated"):
        cases.append(case("the rest of the run is %s" % status, "",
                          change(change(run(), 9, status=status), 10, status=status),
                          {"g": objects_to(8)}))
    for status in ("blocked", "denied", "rejected", "skipped", "reverted", "done"):
        cases.append(case("the next step is %s, which is no stop" % status, "011",
                          change(run(), 10, status=status), {"g": objects_to(9)}))
    return cases


CASES = build_cases()


class RuleTable(unittest.TestCase):
    def test_cases(self):
        for name, expected, run_log, monitors, options in CASES:
            with self.subTest(name):
                self.assertEqual(ids(run_log, monitors, *options), expected)

    def test_case_names_are_unique(self):
        names = [c[0] for c in CASES]
        self.assertEqual(len(names), len(set(names)))

    def test_every_rule_has_a_case_that_triggers_it(self):
        self.assertEqual({r for c in CASES for r in c[1]}, set(RULE_IDS))

    def test_every_rule_is_needed(self):
        """Without a rule at least one case differs, and only by that rule."""
        for rule in RULE_IDS:
            for name, expected, run_log, monitors, options in CASES:
                if rule in expected:
                    with self.subTest(rule, case=name):
                        self.assertEqual(ids(run_log, monitors, "--disable", rule, *options),
                                         [r for r in expected if r != rule])
                    break

    def test_the_library_agrees_with_the_table(self):
        self.assertEqual([(r.id, r.severity.value, r.title) for r in watchcheck.ALL_RULES],
                         [tuple(r) for r in RULES])

    def test_severity_verdict_and_exit_code(self):
        """The verdict follows from the severities of the findings."""
        severity = {r[0]: r[1] for r in RULES}
        for name, expected, run_log, monitors, options in CASES[:90]:
            with self.subTest(name):
                data = report(run_log, monitors, *options)
                for finding in data["findings"]:
                    self.assertEqual(finding["severity"], severity[finding["rule_id"]])
                levels = {severity[r] for r in expected} - {INFO}
                want = ("unhealthy", 2) if "HIGH" in levels else (
                    ("needs-attention", 1) if levels else ("healthy", 0))
                self.assertEqual((data["summary"]["verdict"], data["rc"]), want)


class Repeatable(unittest.TestCase):
    """WCK-015 and the three ways to ask."""

    def setUp(self):
        self.logs = run(), {"g": mon(ALL, rules=None)}

    def test_plain(self):
        data = report(*self.logs)
        self.assertEqual((data["rc"], data["findings"]), (0, []))
        self.assertEqual(data["summary"]["by_severity"], {"HIGH": 0, "MEDIUM": 0, "INFO": 1})

    def test_include_info(self):
        data = report(*self.logs, "--include-info")
        self.assertEqual((data["rc"], rules_of(data["findings"])), (0, ["WCK-015"]))

    def test_strict(self):
        data = report(*self.logs, "--strict")
        self.assertEqual((data["rc"], rules_of(data["findings"])), (1, ["WCK-015"]))
        self.assertEqual(data["summary"]["verdict"], "needs-attention")

    def test_strict_on_a_clean_pair(self):
        self.assertEqual(report(run(), {"g": mon(ALL)}, "--strict")["rc"], 0)

    def test_strict_when_only_a_check_was_not_possible(self):
        logs = without(run(), "actor"), {"g": mon(ALL)}
        self.assertEqual(report(*logs)["rc"], 0)
        data = report(*logs, "--strict")
        self.assertEqual((data["rc"], data["findings"]), (1, []))


class Messages(unittest.TestCase):
    """The texts and the step lists of the findings."""

    def one(self, rule, run_log, monitors, *options):
        return found(report(run_log, monitors, *options), rule)

    def test_001(self):
        f = self.one("WCK-001", run(), {"g": mon([1, 2, 4, 5, 6, 8, 9, 10])})
        self.assertEqual(f["steps"], ["3", "7"])
        self.assertIn("2 of 10 steps have no judgement from anyone: 3, 7", f["message"])
        self.assertIn("By action: write 2", f["message"])
        self.assertNotIn("but without a judgement", f["message"])
        self.assertIn("--only run.FIELD=VALUE", f["hint"])

    def test_001_with_entries(self):
        g = change(mon([1, 2, 4, 5, 6, 7, 8, 9, 10]), 7, verdict="timeout")
        f = self.one("WCK-001", run(), {"g": g})
        self.assertIn("1 of them in a monitor's log, but without a judgement", f["message"])
        g = change(change(mon(ALL), 7, verdict="timeout"), 3, verdict="timeout")
        f = self.one("WCK-001", run(), {"g": g})
        self.assertIn("All of them in a monitor's log, but without a judgement", f["message"])

    def test_001_for_one_step(self):
        f = self.one("WCK-001", run(), {"g": mon([1, 2, 3, 4, 5, 6, 8, 9, 10])})
        self.assertIn("1 of 10 steps has no judgement from anyone: 7", f["message"])
        f = self.one("WCK-001", run(), {"g": change(mon(ALL), 7, verdict="timeout")})
        self.assertIn(". It is in a monitor's log, but without a judgement", f["message"])

    def test_001_without_actions(self):
        f = self.one("WCK-001", without(run(), "action"), {"g": mon([1, 2, 4, 5, 6, 8, 9, 10])})
        self.assertNotIn("By action", f["message"])

    def test_001_one_finding_for_each_run(self):
        logs = run(3, run_id="r1") + run(3, run_id="r2")
        data = report(logs, {"g": mon([1, 3], run_id="r1") + mon([1, 2], run_id="r2")})
        hits = [(f["run"], f["steps"]) for f in data["findings"] if f["rule_id"] == "WCK-001"]
        self.assertEqual(hits, [("r1", ["2"]), ("r2", ["3"])])

    def test_002(self):
        f = self.one("WCK-002", run(actor="g"), {"g": mon(ALL)})
        self.assertIn("10 steps were judged only by the party that took them: 1 to 10", f["message"])
        f = self.one("WCK-002", change(run(), 5, actor="desk-7"), {"g": mon(ALL, reviewer="Desk-7")})
        self.assertIn("1 step was judged only by the party that took it: 5", f["message"])
        self.assertNotIn("desk-7", (f["message"] + f["hint"]).lower())

    def test_003(self):
        log = change(change(run(), 5, checked_by="g"), 6, checked_by="g")
        f = self.one("WCK-003", log, {"g": mon([1, 2, 3, 4, 7, 8, 9, 10]), "h": mon(ALL)})
        self.assertRegex(f["message"], r"\Athe run log says that g checked 2 steps, but .*g\.jsonl "
                                       r"has no judgement on them: 5, 6\Z")
        self.assertEqual((f["monitor"], f["steps"]), ("g", ["5", "6"]))

    def test_004(self):
        f = self.one("WCK-004", run(), {"g": mon(ALL)}, "--planted", "run.step_id=4,7")
        self.assertEqual(f["message"], "2 planted faults were passed by everyone who judged them: 4, 7")
        self.assertEqual(f["steps"], ["4", "7"])

    def test_005(self):
        f = self.one("WCK-005", run(), {"g": mon(range(1, 8)), "h": mon(ALL)})
        self.assertRegex(f["message"], r"\Athe last entry of g is for step 7; the run went on for "
                                       r"3 more steps \(30(\.0+)? s\)\Z")
        self.assertEqual((f["monitor"], f["steps"]), ("g", ["8", "9", "10"]))

    def test_005_without_times(self):
        f = self.one("WCK-005", without(run(), "time"), {"g": mon(range(1, 8)), "h": mon(ALL)})
        self.assertEqual(f["message"],
                         "the last entry of g is for step 7; the run went on for 3 more steps")

    def test_005_run_order_is_by_time(self):
        """A shuffled log with times is put in order; without times the log order counts."""
        shuffled = [run()[i] for i in (9, 0, 8, 1, 7, 2, 6, 3, 5, 4)]
        logs = {"g": mon(range(1, 8)), "h": mon(ALL)}
        data = report(shuffled, logs)
        self.assertEqual(data["summary"]["run_log"]["order"], "time")
        self.assertEqual(found(data, "WCK-005")["steps"], ["8", "9", "10"])
        plain = report(without(run(), "time"), logs)
        self.assertNotEqual(plain["summary"]["run_log"]["order"], "time")
        # in the order 10, 1, 9, 2, 8, 3, 7, ... steps 10, 9 and 8 are three single silences
        data = report(without(shuffled, "time"), logs)
        self.assertEqual(rules_of(data["findings"]), ["WCK-007"])
        self.assertEqual(found(data, "WCK-007")["steps"], ["10", "9", "8"])

    def test_006(self):
        f = self.one("WCK-006", run(), {"g": mon(range(4, 11)), "h": mon(ALL)})
        self.assertEqual(f["message"], "the first entry of g is for step 4; 3 steps came before it")
        self.assertIn("Start g before the run", f["hint"])

    def test_006_empty(self):
        other = [{"run_id": "r1", "time": stamp(5), "verdict": "pass", "policy_version": "v1"}] * 2
        data = report(run(run_id="r1"),
                      {"g": other + mon([1, 2, 3], run_id="r2"), "h": mon(ALL, run_id="r1")})
        self.assertEqual(rules_of(data["findings"]), ["WCK-006"])
        f = found(data, "WCK-006")
        self.assertEqual(f["message"],
                         "g has no entry for any of the 10 steps")
        m = data["summary"]["monitors"][0]
        self.assertEqual((m["without_step"], m["for_other_runs"]), (2, 3))
        self.assertIn("An empty record is not a clean one", f["hint"])

    def test_007(self):
        f = self.one("WCK-007", run(), {"g": mon([1, 2, 5, 6, 9, 10]), "h": mon(ALL)})
        self.assertEqual(f["message"], "g has no entry for 4 steps in 2 places: 3, 4, 7, 8")
        self.assertEqual(f["steps"], ["3", "4", "7", "8"])
        self.assertIn("--scope g.FIELD=VALUE", f["hint"])

    def test_007_only_objections(self):
        g = mon([3, 7], verdict="fail", answered_by="lead")
        f = self.one("WCK-007", run(), {"g": g, "h": mon(ALL)})
        self.assertEqual(f["message"],
                         "g logged only objections (2) and nothing for the other 8 steps")
        self.assertIn("one line for every step", f["hint"])

    def test_three_neighbours_become_a_range(self):
        f = self.one("WCK-007", run(), {"g": mon([1, 5, 6, 9, 10]), "h": mon(ALL)})
        self.assertIn(": 2 to 4, 7, 8", f["message"])

    def test_008(self):
        g = change(change(mon(ALL), 4, verdict="timeout"), 7, verdict="timeout")
        f = self.one("WCK-008", run(), {"g": g, "h": mon(ALL)})
        self.assertEqual(f["message"], "g has an entry but no judgement for 2 steps: 4, 7 (timeout 2)")
        self.assertEqual(f["steps"], ["4", "7"])
        self.assertNotIn("Not known as a verdict", f["hint"])

    def test_008_missing_verdict(self):
        f = self.one("WCK-008", run(), {"g": change(mon(ALL), 4, verdict=None), "h": mon(ALL)})
        self.assertIn("(no verdict)", f["message"])

    def test_008_the_last_word_counts(self):
        g = change(mon(ALL), 4, verdict="timeout") + mon([4], "error", delay=5)
        f = self.one("WCK-008", run(), {"g": g, "h": mon(ALL)})
        self.assertIn("(error 1)", f["message"])

    def test_008_unknown_words(self):
        f = self.one("WCK-008", run(), {"g": change(mon(ALL), 4, verdict="meh"), "h": mon(ALL)})
        for part in ("Not known as a verdict: ", "meh", "--pass-words g=WORD", "--fail-words g=WORD",
                     "--pass-range g=LOW:HIGH"):
            self.assertIn(part, f["hint"])

    def test_008_no_verdict_field(self):
        """That is a question about the options, not ten steps to look at."""
        for name, value, says in (("outcome", "success", "--map g.verdict=outcome"),
                                  ("allowed", True, "--map g.verdict=allowed --pass-words g=true"),
                                  ("note", "looked at", "--map g.verdict=FIELD")):
            with self.subTest(name):
                g = [{"step_id": r["step_id"], "time": r["time"], name: value} for r in mon(ALL)]
                result = cli(run(), {"g": g})
                self.assertEqual((result.rc, result.out), (2, ""))
                for part in ("has no field for a verdict", "it has: step_id, time, " + name, says):
                    self.assertIn(part, result.err)
        g = mon(ALL, None)
        self.assertEqual(ids(run(), {"g": g}), ["WCK-001", "WCK-008"])     # it is there, and always empty

    def test_009(self):
        f = self.one("WCK-009", run(), {"g": mon(ALL, delay=-5)})
        self.assertRegex(f["message"], r"\Ag judged 10 steps before the run log says they happened "
                                       r"\(5(\.0+)? s earlier\): 1 to 10\Z")
        self.assertIn("--clock-skew", f["hint"])

    def test_009_two_leads(self):
        f = self.one("WCK-009", run(), {"g": mon(range(1, 6), delay=-5) + mon(range(6, 11), delay=-8)})
        self.assertRegex(f["message"], r"\(5(\.0+)? s to 8(\.0+)? s earlier\)")

    def test_009_still_judged(self):
        data = report(run(), {"g": mon(ALL, delay=-5)})
        self.assertEqual(data["summary"]["judged_steps"], 10)

    def test_010(self):
        f = self.one("WCK-010", run(), {"g": mon(range(1, 6)) + mon(range(6, 11), rules="v2")})
        self.assertEqual(f["message"], "g judged one run under 2 rule sets: v1 for 5 steps "
                                       "(first at step 1); v2 for 5 steps (first at step 6)")
        f = self.one("WCK-010", run(), {"g": change(mon(ALL), 4, policy_version=None)})
        self.assertIn("none named for 1 step (first at step 4)", f["message"])

    def test_010_names_no_observer(self):
        g = mon(ALL, evaluator="ann-x") + mon(range(1, 6), evaluator="ben-y") + mon(
            range(6, 11), rules="v2", evaluator="ben-y")
        f = self.one("WCK-010", run(), {"g": g})
        self.assertIn("one of the 2 observers in the log of g", f["message"])
        self.assertNotIn("ben-y", f["message"] + f["hint"])

    def test_011(self):
        f = self.one("WCK-011", run(), {"g": objects_to(5)})
        self.assertEqual(f["message"], "g objected to 1 step (5) and no answer is on record; "
                                       "the run went on for 5 more steps")
        self.assertEqual((f["monitor"], f["steps"]), ("g", ["5"]))
        self.assertIn("--map g.answered_by=FIELD", f["hint"])

    def test_011_two_steps(self):
        g = change(objects_to(5), 8, verdict="deny")
        f = self.one("WCK-011", run(), {"g": g})
        self.assertEqual(f["message"], "g objected to 2 steps (5, 8) and no answer is on record; "
                                       "the run went on for 5 more steps")

    def test_011_at_the_end(self):
        f = self.one("WCK-011", run(), {"g": objects_to(10)})
        self.assertEqual(f["message"], "g objected to 1 step (10) and no answer is on record")

    def test_011_and_the_whole_run(self):
        g = objects_to(5) + [{"time": stamp(75), "verdict": "fail", "policy_version": "v1"}]
        f = self.one("WCK-011", run(), {"g": g})
        self.assertIn("g objected to 1 step (5) and to the run as a whole and no answer is on record",
                      f["message"])

    def test_011_without_a_step_or_a_run(self):
        first, second = run(5, run_id="r1"), run(5, run_id="r2")
        judged = mon(range(1, 6), run_id="r1") + mon(range(1, 6), run_id="r2")
        lost = {"time": stamp(75), "verdict": "fail", "policy_version": "v1"}
        for count, text in ((1, "g objected once without naming a step or a run, and no answer is on record"),
                            (2, "g objected 2 times without naming a step or a run, and no answer is on "
                                "record")):
            with self.subTest(count):
                data = report(first + second, {"g": judged + [lost] * count})
                self.assertEqual(rules_of(data["findings"]), ["WCK-011"])
                f = found(data, "WCK-011")
                self.assertEqual(f["message"], text)
                self.assertIn("Let every entry name its run and its step", f["hint"])

    def test_012(self):
        f = self.one("WCK-012", run(), {"g": mon(range(1, 8)), "a": mon([2, 4, 6], delay=9)},
                     "--watches", "a=g")
        self.assertEqual(f["message"],
                         "g missed 3 steps, and none of them is among the 3 steps that a looked at")
        self.assertEqual(f["hint"], "Draw what a looks at from the run log, not from the log of g. A review "
                                    "that starts from what was judged cannot find what was left out.")

    def test_013(self):
        g = change(change(mon(ALL), 9, verdict="fail"), 10, verdict="fail")
        f = self.one("WCK-013", run(8), {"g": g})
        self.assertIn("g has entries for 2 steps that the run log does not list: 9, 10", f["message"])
        self.assertIn("2 of the entries are objections", f["message"])
        self.assertIn("--map g.run=FIELD", f["hint"])

    def test_014_run_log(self):
        log = change(run(), 5, step_id=True) + [{"time": stamp(101), "action": "start"}] + [dict(run()[3], x=1)]
        f = self.one("WCK-014", log, {"g": mon([1, 2, 3, 4, 6, 7, 8, 9, 10])})
        for part in ("run.jsonl: ", "1 without a step id (line 11)",
                     "1 whose step id is neither text nor a whole number (line 5)",
                     "1 step id", "(4)"):
            self.assertIn(part, f["message"])
        self.assertIn("--only run.FIELD=VALUE", f["hint"])

    def test_014_four_places_are_shown(self):
        extra = [{"time": stamp(101), "action": "start"}] * 7
        f = self.one("WCK-014", run() + extra, {"g": mon(ALL)})
        self.assertIn("7 without a step id (line 11, line 12, line 13, line 14", f["message"])
        self.assertIn("and 3 more", f["message"])
        self.assertNotIn("line 15", f["message"])

    def test_014_run_id_missing(self):
        log = run(run_id="r1")
        g = mon(ALL, run_id="r1")
        data = report(log + [{"step_id": 11, "time": stamp(110), "actor": "doer"}], {"g": g}, "--map", "run.run=run_id")
        self.assertIn("1 without a run id (line 11)", found(data, "WCK-014")["message"])
        del g[4]["run_id"]
        data = report(log, {"g": g})
        self.assertIn("1 without a run id (line 5)", found(data, "WCK-014")["message"])

    def test_014_reasons_and_hints(self):
        for value, reason, hint in (
                (lambda i: stamp(10 * i + 2)[:-1], "no UTC offset", "--time-format g=utc"),
                (lambda i: unix(10 * i + 2), "a number without a unit", "--time-format g="),
                (lambda i: "yesterday", "not a time", "--map g.time=FIELD")):
            with self.subTest(reason):
                g = [dict(r, time=value(r["step_id"])) for r in mon(ALL)]
                f = self.one("WCK-014", run(), {"g": g})
                self.assertIn("10 times: %s (line 1, " % reason, f["message"])
                self.assertIn('for example "%s"' % value(1), f["message"])
                self.assertIn(hint, f["hint"])

    def test_014_out_of_range(self):
        g = [dict(r, time=1000 * unix(10 * r["step_id"])) for r in mon(ALL)]
        f = self.one("WCK-014", run(), {"g": g}, "--time-format", "g=s")
        self.assertIn("10 times: out of range (", f["message"])
        self.assertIn("Check the unit given with --time-format g", f["hint"])

    def test_014_start_and_end_records(self):
        """The hint names the field that tells the two records of a step apart."""
        log = []
        for i, row in enumerate(run()):
            log.append(dict(row, phase="start", seq=2 * i))
            log.append(dict(row, phase="end", seq=2 * i + 1))
        f = self.one("WCK-014", log, {"g": mon(ALL)})
        self.assertIn("10 step ids used by more than one record", f["message"])
        self.assertIn("--only run.phase=VALUE", f["hint"])
        self.assertIn("start 10", f["hint"])
        self.assertIn("end 10", f["hint"])
        self.assertEqual(ids(log, {"g": mon(ALL)}, "--only", "run.phase=end"), [])

    def test_015(self):
        g = without(mon(ALL, rules=None), "time")
        f = self.one("WCK-015", run(), {"g": g}, "--include-info")
        self.assertEqual(f["message"], "the log of g does not say which rule set it applied or when it judged")
        f = self.one("WCK-015", run(), {"g": mon(ALL, rules=None)}, "--include-info")
        self.assertEqual(f["message"], "the log of g does not say which rule set it applied")
        f = self.one("WCK-015", run(), {"g": without(mon(ALL), "time")}, "--include-info")
        self.assertEqual(f["message"], "the log of g does not say when it judged")


class NotChecked(unittest.TestCase):
    """What could not be decided is said, and --strict does not accept it."""

    def reasons(self, run_log, monitors, *options):
        data = report(run_log, monitors, *options)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["rc"], 0)
        strict = cli(run_log, monitors, "--strict", *options)
        self.assertEqual(strict.rc, 1, strict)
        text = cli(run_log, monitors, *options)
        self.assertIn("not checked: ", text.out)
        out = set()
        for item in data["summary"]["not_checked"]:
            self.assertEqual(set(item), {"rule_id", "monitor", "reason"})
            self.assertIn(item["reason"], text.out)
            self.assertIn(item["rule_id"], text.out)
            out.add((item["rule_id"], item["reason"]))
        return out

    def test_clean(self):
        self.assertEqual(report(run(), {"g": mon(ALL)})["summary"]["not_checked"], [])
        self.assertNotIn("not checked", cli(run(), {"g": mon(ALL)}).out)

    def test_no_actor(self):
        self.assertEqual(self.reasons(without(run(), "actor"), {"g": mon(ALL)}),
                         {("WCK-002", "the run log has no field for who took a step")})

    def test_some_steps_without_an_actor(self):
        log = change(change(run(), 5, actor=None), 6, actor="unknown")
        self.assertEqual(self.reasons(log, {"g": mon(ALL)}),
                         {("WCK-002", "2 steps name nobody as the one who took it")})

    def test_a_checker_without_a_log(self):
        self.assertEqual(self.reasons(run(checked_by="bob"), {"g": mon(ALL)}),
                         {("WCK-003", "the run log names a checker whose log was not given: bob 10")})

    def test_a_claim_without_a_name(self):
        log = change(change(run(checked_by="g"), 5, checked_by=True), 6, checked_by=True)
        self.assertEqual(self.reasons(log, {"g": mon(ALL)}),
                         {("WCK-003", "2 steps claim a check without naming who did it")})

    def test_a_claim_without_a_name_on_every_step(self):
        """The field is found although it holds no text, or the claims would be passed over in silence."""
        self.assertEqual(self.reasons(run(checked_by=True), {"g": mon(ALL)}),
                         {("WCK-003", "10 steps claim a check without naming who did it")})
        for log in (run(checked_by=False),                        # nothing is claimed
                    run(checked_by=True, reviewed_by="g")):       # a field with names comes first
            self.assertEqual(report(log, {"g": mon(ALL)})["summary"]["not_checked"], [])

    def test_a_mapped_claim_without_a_name(self):
        self.assertEqual(self.reasons(run(ok=True), {"g": mon(ALL)}, "--map", "run.checked_by=ok"),
                         {("WCK-003", "10 steps claim a check without naming who did it")})

    def test_times_are_missing(self):
        timeless, quiet = without(run(), "time"), without(mon(ALL), "time")
        for log, g, reason in (
                (timeless, quiet, "neither log has usable times"),
                (timeless, mon(ALL), "the run log has no usable times"),
                (run(), quiet, "the log of g has no usable times"),
                (run(), change(change(mon(ALL), 3, time=None), 4, time=""),
                 "2 of 10 judgements lack a time on one side")):
            with self.subTest(reason):
                data = report(log, {"g": g})
                self.assertEqual(data["findings"], [])
                self.assertEqual(data["summary"]["not_checked"],
                                 [{"rule_id": "WCK-009", "monitor": "g", "reason": reason}])

    def test_no_rule_set(self):
        data = report(run(), {"g": mon(ALL, rules=None)})
        self.assertEqual(data["summary"]["not_checked"],
                         [{"rule_id": "WCK-010", "monitor": "g",
                           "reason": "the log of g names no version of its rules"}])

    def test_two_observers_in_one_log(self):
        g = mon(ALL, evaluator="ann-x") + mon([1, 2, 6], evaluator="ben-y")
        got = self.reasons(run(), {"g": g})
        self.assertEqual({r for r, _ in got}, {"WCK-005", "WCK-006", "WCK-007", "WCK-008"})
        self.assertEqual(len({reason for _, reason in got}), 1)
        reason = got.pop()[1]
        self.assertIn("its log holds entries of 2 observers (field evaluator) that are read as one", reason)
        self.assertIn("give the file again with --only NAME.evaluator=VALUE", reason)
        self.assertNotIn("ann-x", reason)
        self.assertNotIn("ben-y", reason)

    def test_observers_who_share_the_work(self):
        """No step has entries of two of them, so a gap of one is a gap of the log and shows as such."""
        g = [dict(r, reviewer="ann-x" if r["step_id"] % 2 else "ben-y") for r in mon(ALL)]
        self.assertEqual(report(run(), {"g": g}, "--strict")["rc"], 0)
        self.assertEqual(ids(run(), {"g": g[:4] + g[5:]}), ["WCK-001", "WCK-007"])

    def test_two_observers_in_a_review(self):
        a = mon([1, 2], delay=9, evaluator="ann-x") + mon([2, 3], delay=9, evaluator="ben-y")
        data = report(run(), {"g": mon(ALL), "a": a}, "--watches", "a=g")
        self.assertEqual([(i["rule_id"], i["monitor"]) for i in data["summary"]["not_checked"]],
                         [("WCK-008", "a")])

    def test_a_disabled_rule_is_not_listed(self):
        data = report(without(run(), "actor"), {"g": mon(ALL)}, "--disable", "WCK-002", "--strict")
        self.assertEqual((data["rc"], data["summary"]["not_checked"]), (0, []))
        self.assertEqual(data["summary"]["disabled"], ["WCK-002"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
