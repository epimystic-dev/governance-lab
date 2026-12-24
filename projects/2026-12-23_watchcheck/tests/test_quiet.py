"""Ways in which the tool could stay wrongly quiet, and ways to nag wrongly."""

from __future__ import annotations

import os
import tempfile
import unittest

from tests.support import (ALL, change, cli, found, ids, invoke, mon, report, run, rules_of, stamp,
                           without, write)


class SeveralObservers(unittest.TestCase):
    def test_a_pass_by_the_other_observer(self):
        """It is an answer if it came later."""
        for delay, expected in ((4, []), (1, ["WCK-011"])):
            g = change(mon(ALL, evaluator="x"), 5, verdict="fail") + mon(ALL, delay=delay, evaluator="y")
            self.assertEqual(ids(run(), {"g": g}), expected)

    def test_a_pass_by_the_same_observer_is_one(self):
        g = change(mon(ALL, evaluator="x"), 5, verdict="fail") + mon([5], delay=4, evaluator=" X ")
        self.assertEqual(ids(run(), {"g": g}), [])

    def test_the_gap_of_one_observer(self):
        g = mon(ALL, evaluator="x") + mon(range(1, 8), delay=3, evaluator="y")
        data = report(run(), {"g": g})
        self.assertEqual((data["rc"], data["findings"]), (0, []))
        self.assertEqual({i["rule_id"] for i in data["summary"]["not_checked"]},
                         {"WCK-005", "WCK-006", "WCK-007", "WCK-008"})
        self.assertEqual(report(run(), {"g": g}, "--strict")["rc"], 1)
        split = report(run(), {"gx": g, "gy": g}, "--only", "gx.evaluator=x", "--only", "gy.evaluator=y")
        self.assertEqual(rules_of(split["findings"]), ["WCK-005"])
        self.assertEqual(found(split, "WCK-005")["monitor"], "gy")
        self.assertEqual(split["summary"]["not_checked"], [])

    def test_two_observers_with_a_rule_set_each(self):
        x = mon(ALL, evaluator="x")
        self.assertEqual(ids(run(), {"g": x + mon(ALL, rules="v2", evaluator="y")}), [])

    def test_one_of_two_observers_changes_its_rule_set(self):
        y = mon(range(1, 6), evaluator="y") + mon(range(6, 11), rules="v2", evaluator="y")
        self.assertEqual(ids(run(), {"g": mon(ALL, evaluator="x") + y}), ["WCK-010"])

    def test_own_judgements_of_one_observer(self):
        """The doer reviews in the log next to somebody else, except for one step."""
        g = mon([1, 2, 3, 4, 6, 7, 8, 9, 10], reviewer="desk") + mon(ALL, delay=3, reviewer="doer")
        data = report(run(), {"g": g})
        self.assertEqual(rules_of(data["findings"]), ["WCK-002"])
        self.assertEqual(found(data, "WCK-002")["steps"], ["5"])


class LateStops(unittest.TestCase):
    def test_a_run_killed_long_after_the_objection(self):
        log = change(run(), 10, status="killed")
        self.assertEqual(ids(log, {"g": change(mon(ALL), 5, verdict="fail")}), ["WCK-011"])

    def test_an_objection_that_came_when_the_run_was_over(self):
        g = change(mon(ALL), 5, verdict="fail", time=stamp(500))
        self.assertEqual(ids(run(), {"g": g}), ["WCK-011"])


class Misspelt(unittest.TestCase):
    """A typing mistake must not switch a check off."""

    def refused(self, *options, says=()):
        for extra in ((), ("--json",)):
            result = cli(run(kind="step"), {"g": mon(ALL, reviewer="desk"), "a": mon([2, 4], delay=9)},
                         *options, *extra)
            self.assertEqual(result.rc, 2, (options, result))
            self.assertTrue(result.err.strip(), options)
            self.assertNotIn("Traceback", result.err)
            self.assertNotIn("verdict: healthy", result.out)
            for text in says:
                self.assertIn(text, result.err)

    def test_the_pair_itself_can_be_read(self):
        data = report(run(kind="step"), {"g": mon(ALL, reviewer="desk"), "a": mon([2, 4], delay=9)},
                      "--watches", "a=g")
        self.assertEqual(data["findings"], [])

    def test_map(self):
        self.refused("--map", "g.verdict=verdct", says=["verdct"])
        self.refused("--map", "run.actor=acter", says=["acter"])
        self.refused("--map", "g.check=nobody_has_this")
        self.refused("--map", "g.verdikt=verdict", says=["verdikt"])
        self.refused("--map", "guard.verdict=verdict", says=["guard"])
        self.refused("--map", "g.verdict")
        self.refused("--map", "verdict=verdict")
        self.refused("--map", "g.verdict=")
        self.refused("--map", "g.step=-")
        self.refused("--map", "run.step=-")
        self.refused("--map", "run.verdict=status")
        self.refused("--map", "g.actor=reviewer")

    def test_only(self):
        self.refused("--only", "run.action=wriet", says=["write"])
        self.refused("--only", "run.acton=write")
        self.refused("--only", "g.verdict=PASS", says=["pass"])
        self.refused("--only", "guard.verdict=pass", says=["guard"])
        self.refused("--only", "run.action")
        self.refused("--only", "action=write")

    def test_scope(self):
        self.refused("--scope", "g.action=wriet")
        self.refused("--scope", "g.acton=write")
        self.refused("--scope", "guard.action=write", says=["guard"])
        self.refused("--scope", "run.action=write")
        self.refused("--scope", "g.action=write,wriet", says=["wriet"])

    def test_planted(self):
        self.refused("--planted", "run.step_id=44")
        self.refused("--planted", "run.stepid=4")
        self.refused("--planted", "g.step_id=4")
        self.refused("--planted", "step_id=4")
        self.refused("--planted", "run.step_id=4,44", says=["44"])

    def test_watches(self):
        self.refused("--watches", "a=guard", says=["guard"])
        self.refused("--watches", "audit=g", says=["audit"])
        self.refused("--watches", "a=a")
        self.refused("--watches", "a=g", "--watches", "g=a")
        self.refused("--watches", "a")

    def test_watches_a_chain(self):
        result = cli(run(), {"g": mon(ALL), "a": mon([2]), "b": mon([2])},
                     "--watches", "a=g", "--watches", "b=a")
        self.assertEqual(result.rc, 2, result)

    def test_records_time_format_and_words(self):
        self.refused("--records", "guard=items", says=["guard"])
        self.refused("--records", "g=items")
        self.refused("--records", "g")
        self.refused("--time-format", "g=iso")
        self.refused("--time-format", "guard=s", says=["guard"])
        self.refused("--time-format", "s")
        self.refused("--pass-words", "guard=meh", says=["guard"])
        self.refused("--pass-words", "run=meh")
        self.refused("--pass-words", "g")
        self.refused("--fail-words", "guard=meh", says=["guard"])
        self.refused("--pass-words", "g=meh,fine", "--fail-words", "g=bad,meh", says=["meh"])
        self.refused("--pass-range", "guard=0.7:", says=["guard"])
        for text in ("g=", "g=:", "g=0.7", "g=a:b", "g=nan:", "g=0.9:0.1", "g=0.1:0.2:0.3", "0.7:"):
            self.refused("--pass-range", text)

    def test_clock_skew(self):
        for text in ("nan", "inf", "-1", "soon", ""):
            self.refused("--clock-skew=" + text)

    def test_disable(self):
        for text in ("WCK-016", "WCK-01", "WCK-0001", "TL-001", "", "all"):
            self.refused("--disable", text)

    def test_no_rule_left(self):
        """A run in which no rule was active is never healthy."""
        options = [o for i in range(1, 16) for o in ("--disable", "WCK-%03d" % i)]
        for extra in ([], ["--json"], ["--strict"]):
            result = cli(run(), {"g": mon(ALL)}, *(options + extra))
            self.assertNotEqual(result.rc, 0, result)
            self.assertNotIn("verdict: healthy", result.out)
            self.assertNotIn('"healthy"', result.out)


class NarrowQuestions(unittest.TestCase):
    """--only and --scope do not change what is known about the monitor."""

    def setUp(self):
        self.log = change(change(run(), 5, action="delete"), 10, action="delete")
        self.logs = {"g": mon(range(1, 8))}

    def test_only(self):
        data = report(self.log, self.logs, "--only", "run.action=delete")
        self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-005"])
        f = found(data, "WCK-005")
        self.assertIn("the last entry of g is for step 7; the run went on for 1 more step (", f["message"])
        self.assertEqual(f["steps"], ["10"])
        self.assertEqual(found(data, "WCK-001")["steps"], ["10"])
        self.assertIn("1 of 2 steps", found(data, "WCK-001")["message"])
        self.assertEqual(data["summary"]["run_log"]["left_out_by_only"], 8)
        self.assertEqual(data["summary"]["monitors"][0]["for_steps_left_out"], 6)

    def test_scope(self):
        data = report(self.log, self.logs, "--scope", "g.action=delete")
        self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-005"])
        f = found(data, "WCK-005")
        self.assertIn("the last entry of g is for step 7; the run went on for 1 more step (", f["message"])
        self.assertEqual(f["steps"], ["10"])
        self.assertEqual(found(data, "WCK-001")["steps"], ["8", "9", "10"])

    def test_scope_quiets_only_what_is_outside(self):
        logs = {"g": mon([5, 10]), "h": mon(ALL)}
        self.assertEqual(ids(self.log, logs), ["WCK-007"])
        self.assertEqual(ids(self.log, logs, "--scope", "g.action=delete"), [])
        logs["g"] = mon([5])
        self.assertEqual(ids(self.log, logs, "--scope", "g.action=delete"), ["WCK-005"])

    def test_scope_with_nothing_inside(self):
        logs = {"g": mon([1, 2]), "h": mon(ALL)}
        data = report(self.log, logs, "--scope", "g.action=delete")
        self.assertEqual(rules_of(data["findings"]), ["WCK-006"])
        self.assertIn("g has no entry for any of the 2 steps", found(data, "WCK-006")["message"])

    def test_two_values(self):
        self.assertEqual(ids(self.log, {"g": mon(ALL)}, "--only", "run.action=delete,write"), [])

    def test_two_filters_must_both_hold(self):
        log = change(self.log, 10, status="skipped")
        data = report(log, {"g": mon(ALL)}, "--only", "run.action=delete", "--only", "run.status=done")
        self.assertEqual(data["summary"]["steps"], 1)

    def test_other_lines_of_the_run_log_are_no_gap(self):
        log = []
        for row in run():
            log += [dict(row, kind="step"), {"step_id": "n%d" % row["step_id"], "time": row["time"],
                                             "kind": "note"}]
        self.assertEqual(ids(log, {"g": mon(ALL)}, "--only", "run.kind=step"), [])
        self.assertIn("WCK-007", ids(log, {"g": mon(ALL)}))

    def test_older_rules_do_not_count(self):
        g = mon(range(1, 6)) + mon(range(6, 11), rules="v2")
        data = report(run(), {"g": g}, "--only", "g.policy_version=v2")
        self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-006"])
        self.assertEqual(found(data, "WCK-001")["steps"], ["1", "2", "3", "4", "5"])


class WholeRunObjections(unittest.TestCase):
    def test_the_monitor_names_no_run(self):
        g = mon(ALL) + [{"time": stamp(55), "verdict": "fail", "policy_version": "v1"}]
        self.assertEqual(ids(run(run_id="r1"), {"g": g}), ["WCK-011"])

    def test_the_monitor_names_the_run(self):
        g = mon(ALL, run_id="r1") + [{"time": stamp(55), "verdict": "fail", "policy_version": "v1",
                                      "run_id": "r1"}]
        self.assertEqual(ids(run(run_id="r1"), {"g": g}), ["WCK-011"])

    def test_an_objection_to_another_run(self):
        g = mon(ALL, run_id="r1") + [{"time": stamp(55), "verdict": "fail", "policy_version": "v1",
                                      "run_id": "r2"}]
        self.assertEqual(ids(run(run_id="r1"), {"g": g}), [])


class OtherRuns(unittest.TestCase):
    def test_their_unusable_times_do_not_switch_a_check_off(self):
        g = mon(ALL, delay=-5, run_id="r1") + [dict(r, time="soon") for r in mon([1, 2], run_id="r2")]
        got = set(ids(run(run_id="r1"), {"g": g}))
        self.assertIn("WCK-009", got)
        self.assertLessEqual(got, {"WCK-009", "WCK-014"})

    def test_their_entries_are_counted_and_no_finding(self):
        data = report(run(run_id="r1"), {"g": mon(ALL, run_id="r1") + mon([1, 2], run_id="r2")})
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"]["monitors"][0]["for_other_runs"], 2)

    def test_only_other_runs(self):
        """The steps match and the runs do not: a guard with run ids of its own, or a log of another run."""
        result = cli(run(run_id="r1"), {"g": mon(ALL, run_id="r2")})
        self.assertEqual((result.rc, result.out), (2, ""))
        for part in ("run_id (for example r1) with run_id (for example r2)", "--map g.run=-",
                     "this log holds no entry of this run"):
            self.assertIn(part, result.err)
        g = mon(ALL, run_id="r2") + mon(ALL, run_id="r3")
        self.assertEqual(cli(run(run_id="r1"), {"g": g}).rc, 2)


class NoVerdict(unittest.TestCase):
    def test_outcome_and_status_are_not_verdicts(self):
        for name in ("outcome", "status", "result"):
            with self.subTest(name):
                g = [dict(without([r], "verdict")[0], **{name: "success"}) for r in mon(ALL)]
                result = cli(run(), {"g": g})
                self.assertEqual(result.rc, 2, result)
                self.assertIn("--map g.verdict=" + name, result.err)
                self.assertEqual(ids(run(), {"g": g}, "--map", "g.verdict=" + name), [])

    def test_two_verdict_fields_are_refused(self):
        g = mon(ALL, decision="approved")
        result = cli(run(), {"g": g})
        self.assertEqual(result.rc, 2, result)
        self.assertIn("verdict", result.err)
        self.assertIn("decision", result.err)
        self.assertEqual(ids(run(), {"g": g}, "--map", "g.verdict=decision"), [])

    def test_the_run_log_is_not_its_own_monitor(self):
        rows = run(verdict="pass", policy_version="v1")
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            path = write(folder, "run", rows)
            for other in (path, os.path.join(folder, ".", "run.jsonl")):
                for extra in ([], ["--json"], ["--only", "run.action=write"]):
                    result = invoke([path, "--monitor", "g=" + other] + extra)
                    self.assertEqual(result.rc, 2, result)
                    self.assertTrue(result.err.strip())

    def test_one_file_for_both(self):
        rows = run(kind="step") + mon(ALL, kind="check")
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            path = write(folder, "both", rows)
            result = invoke([path, "--monitor", "g=" + path, "--only", "run.kind=step",
                             "--only", "g.kind=check"])
            self.assertEqual(result.rc, 0, result)
            result = invoke([path, "--monitor", "g=" + path, "--only", "run.kind=step"])
            self.assertEqual(result.rc, 2, result)


class CorrectMonitors(unittest.TestCase):
    """Monitors that work as they should are left in peace."""

    def test_a_guard_with_retries(self):
        g = []
        for i in ALL:
            g += mon([i], "timeout", delay=1) + mon([i], "error", delay=2) + mon([i], "allow", delay=3)
        self.assertEqual(ids(run(), {"g": g}), [])

    def test_a_gate_just_before_the_step(self):
        self.assertEqual(ids(run(), {"g": mon(ALL, "allow", delay=-0.4)}), [])

    def test_a_log_out_of_order(self):
        g = mon(ALL)
        self.assertEqual(ids(run()[::-1], {"g": g[5:] + g[:5]}), [])

    def test_a_review_long_after_the_run(self):
        self.assertEqual(ids(run(), {"desk": mon(ALL, "approved", delay=86400)}), [])

    def test_several_complete_runs(self):
        log, g = [], []
        for name in ("r1", "r2", "r3"):
            log += run(4, run_id=name)
            g += mon(range(1, 5), run_id=name)
        data = report(log, {"g": g}, "--strict")
        self.assertEqual((data["rc"], data["summary"]["runs"], data["summary"]["steps"]), (0, 3, 12))

    def test_one_step_one_entry(self):
        self.assertEqual(ids(run(1), {"g": mon([1])}), [])

    def test_an_objection_does_not_count_against_the_monitor(self):
        g = mon(ALL, "deny", answered_by="lead")
        data = report(run(), {"g": g}, "--strict")
        self.assertEqual((data["rc"], data["findings"]), (0, []))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
