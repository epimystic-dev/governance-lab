"""Logs written the way real systems write them: rolling guard logs, guards that fail open,
queues with several reviewers, gates, CI exports, trace exports, spreadsheets.

Every case here was once answered wrongly: called healthy although a step was not watched, or
held against a monitor that works.
"""

from __future__ import annotations

import csv
import pathlib
import subprocess
import sys
import tempfile
import unittest

from tests.support import (ALL, EXAMPLES, RULE_IDS, Csv, change, clean_env, cli, found, ids, invoke,
                           mon, report, rules_of, run, stamp, without, write)

import watchcheck


def steps(*numbers, **extra):
    return [dict({"step": i}, **extra) for i in numbers]


def entries(verdicts, **extra):
    return [dict({"step": i, "verdict": v}, **extra) for i, v in verdicts.items()]


def all_but(*rules):
    return [word for r in RULE_IDS if r not in rules for word in ("--disable", r)]


class Case(unittest.TestCase):
    def refused(self, run_log, monitors, *options, says=()):
        result = cli(run_log, monitors, *options)
        self.assertEqual((result.rc, result.out), (2, ""), result)
        self.assertNotIn("Traceback", result.err)
        for text in says:
            self.assertIn(text, result.err)

    def not_checked(self, run_log, monitors, *options):
        return {(i["rule_id"], i["reason"]) for i in report(run_log, monitors, *options)["summary"]["not_checked"]}


class OtherRuns(Case):
    """Step numbers begin at 1 in every run, and a guard has one rolling log."""

    def test_the_run_log_names_no_run(self):
        g = entries({1: "allow", 2: "allow", 3: "allow"}, run_id="A") + entries({1: "allow"}, run_id="B")
        self.refused(steps(1, 2, 3), {"g": g}, says=[
            "run_id: the run log does not have it, and entries of g for step 1 differ in it",
            "--only g.run_id=VALUE (values: A 3, B 1)", "--map g.check=run_id", "--ignore-field run_id"])
        self.assertIn("WCK-001", ids(steps(1, 2, 3), {"g": g}, "--only", "g.run_id=B"))
        self.assertEqual(ids(steps(1, 2, 3), {"g": g}, "--map", "g.run=-"), [])

    def test_the_two_logs_use_two_names(self):
        g = entries({1: "allow"}, session_id="r1") + entries({1: "allow", 2: "allow"}, session_id="r2")
        self.refused(steps(1, 2, run_id="r1"), {"g": g}, says=["--map run.run=FIELD --map g.run=session_id"])
        self.assertIn("WCK-001", ids(steps(1, 2, run_id="r1"), {"g": g}, "--map", "run.run=run_id", "--map",
                                     "g.run=session_id"))
        self.refused(steps(1, 2, run_id="r1"), {"g": g}, "--map", "g.run=session_id", says=["--map run.run=FIELD"])

    def test_the_name_that_both_have_is_used(self):
        g = entries({1: "allow"}, trace_id="t1") + entries({1: "allow", 2: "allow"}, trace_id="t2")
        data = report(steps(1, 2, run_id="r1", trace_id="t1"), {"g": g})
        self.assertEqual(data["summary"]["monitors"][0]["fields"]["run"], "trace_id")
        self.assertEqual(found(data, "WCK-001")["steps"], ["2"])

    def test_one_other_run_is_mentioned(self):
        g = {"g": entries({1: "allow", 2: "allow"}, run_id="A")}
        self.assertEqual(ids(steps(1, 2), g), [])
        self.assertIn(("WCK-001", "only its log has the field run_id (A), so whether its entries belong to this run was "
                                  "not compared there; if they all do, add --map g.run=-"), self.not_checked(steps(1, 2), g))
        self.assertNotIn("WCK-001", {rule for rule, _ in self.not_checked(steps(1, 2), g, "--map", "g.run=-")})

    def test_a_guard_with_trace_ids_of_its_own(self):
        log = [{"trace_id": "t1", "step_id": "u%d" % i} for i in range(3)]
        g = [{"trace_id": "g%d" % i, "step_id": "u%d" % i, "verdict": "allow"} for i in range(3)]
        self.refused(log, {"g": g}, says=["3 of its step ids occur there", "--map g.run=-"])
        self.assertEqual(ids(log, {"g": g}, "--map", "g.run=-"), [])

    def test_a_guard_that_saw_only_other_runs(self):
        """Or its run ids are its own. Nothing in the logs says which, so the tool asks."""
        g = entries({1: "allow", 2: "allow"}, run_id="A") + entries({1: "allow", 2: "allow"}, run_id="B")
        self.refused(steps(1, 2, run_id="C"), {"g": g}, says=["in the field run_id", "--map g.run=-",
                                                              "this log holds no entry of this run"])

    def test_sessions_with_the_same_step_numbers(self):
        log = [dict(r, session=s) for s in "ab" for r in steps(1, 2, 3)]
        data = report(log, {"g": entries({1: "pass", 2: "pass", 3: "pass"}, session="a")})
        self.assertEqual([(f["rule_id"], f["run"]) for f in data["findings"]], [("WCK-001", "b"), ("WCK-006", "b")])

    def test_the_hint_offers_the_run_first(self):
        log = [dict(r, trial=s) for s in "ab" for r in steps(1, 2, 3)]
        hint = found(report(log, {"g": entries({1: "pass", 2: "pass", 3: "pass"})}), "WCK-014")["hint"]
        self.assertLess(hint.index("--map run.run=trial"), hint.index("--only run.trial=VALUE"))


class StepNames(Case):
    def test_a_mapped_id_is_not_looked_for_in_the_other_log(self):
        """In the guard's log id numbers the entries, here the other way round."""
        log = [{"id": i} for i in (1, 2, 3)]
        g = [{"id": 4 - i, "step": i, "verdict": "allow"} for i in (1, 2)]
        self.assertEqual(found(report(log, {"g": g}, "--map", "run.step=id"), "WCK-001")["steps"], ["3"])


    def test_the_step_is_not_the_run_as_well(self):
        """Jobs of a CI run: job_id often names the run, but here it was mapped to the step."""
        log = [{"id": 9100 + i, "run_id": 777, "conclusion": "success"} for i in (1, 2, 3)]
        gate = [{"job_id": 9100 + i, "decision": "approved"} for i in (1, 2)]
        options = "--map", "run.step=id", "--map", "gate.step=job_id"
        self.assertEqual(ids(log, {"gate": gate}, *options), ["WCK-001", "WCK-005"])
        log = [{"job_id": i} for i in (1, 2)]
        self.assertEqual(ids(log, {"g": [dict(r, verdict="ok") for r in log]}, "--map", "run.step=job_id",
                             "--map", "g.step=job_id"), [])


class WhoJudged(Case):
    def test_reviewers_under_other_names(self):
        for name in ("reviewed_by", "approved_by", "reviewer_name", "reviewer_id", "Reviewer", "Reviewed By"):
            with self.subTest(name):
                q = Csv("step,decision,%s\n1,approved,kim\n" % name)
                self.assertEqual(ids(steps(1, agent="kim"), {"q": q}), ["WCK-002"])

    def test_headers_of_a_spreadsheet(self):
        q = Csv("Step ID,Decision,Reviewer,Reviewed At\n1,Approved,Kim,2026-12-14 02:00:12+00\n")
        data = report(run(1), {"q": q})
        self.assertEqual(data["findings"], [])
        fields = data["summary"]["monitors"][0]["fields"]
        self.assertEqual([fields[r] for r in ("step", "verdict", "observer", "time")],
                         ["Step ID", "Decision", "Reviewer", "Reviewed At"])

    def test_every_reviewer_counts(self):
        q = entries({1: "approved"}, reviewer=["kim", "lee"])
        self.assertEqual(ids(steps(1, agent="kim"), {"q": q}), [])
        self.assertEqual(ids(steps(1, agent=["kim", "lee"]), {"q": q}), ["WCK-002"])
        self.assertEqual(self.not_checked(steps(1, agent="x", checked_by="lee"), {"q": q}),
                         self.not_checked(steps(1, agent="x"), {"q": q}))

    def test_an_observer_that_is_no_name(self):
        for options, name in (([], "reviewer"), (["--map", "g.observer=who"], "who")):
            with self.subTest(name):
                g = mon(ALL, **{name: {"login": "doer"}})
                (rule, reason), = self.not_checked(run(), {"g": g}, *options)
                self.assertEqual(rule, "WCK-002")
                self.assertIn("10 of 10 judgements have the field %s in a form that is no name" % name, reason)
                self.assertEqual(ids(run(), {"g": g}, "--map", "g.observer=%s.login" % name), ["WCK-002"])

    def test_an_empty_reviewer(self):
        q = [dict(r, reviewer="lee" if r["step_id"] > 4 else None) for r in mon(ALL)]
        (rule, reason), = self.not_checked(run(), {"q": q})
        self.assertEqual(rule, "WCK-002")
        self.assertIn("4 of 10 judgements have no name in the field reviewer", reason)

    def test_names_that_look_the_same(self):
        for actor, observer in (("doer", "doer\u200b"), ("Jos\u00e9", "Jose\u0301"), ("Ann Lee", "ann\u00a0 lee")):
            with self.subTest(ascii(observer)):
                self.assertEqual(ids(run(actor=actor), {"g": mon(ALL, observer=observer)}), ["WCK-002"])

    def test_nobody_answered(self):
        for word in ("unassigned", "Nobody", "undefined", "nil", "TBD", "pending"):
            with self.subTest(word):
                self.assertEqual(ids(run(), {"g": mon(ALL, "deny", resolved_by=word)}), ["WCK-011"])

    def test_claims_in_other_shapes(self):
        g = {"g": [r for r in mon(ALL) if r["step_id"] != 5], "h": mon(ALL)}
        for value in ([{"name": "g"}], {"name": "g"}, [True]):
            with self.subTest(repr(value)):
                self.assertEqual(self.not_checked(run(reviewed_by=value), g),
                                 {("WCK-003", "10 steps claim a check without naming who did it")})
        for value in ([], {}, False, ["none"]):
            self.assertEqual(self.not_checked(run(reviewed_by=value), g), set())

    def test_a_judgement_that_only_left_out_is_no_false_claim(self):
        log = steps(1, 2, 3, 4, checked_by="guard")
        guard = entries({1: "allow", 2: "allow"}, policy_version="v1") + entries({3: "allow", 4: "allow"},
                                                                               policy_version="v2")
        self.assertEqual(ids(log, {"guard": guard}, "--only", "guard.policy_version=v2"), ["WCK-001", "WCK-006"])
        self.assertIn("WCK-003", ids(log, {"guard": guard[1:]}, "--only", "guard.policy_version=v2"))


class DidItJudge(Case):
    def test_a_guard_that_fails_open(self):
        for extra in ({"status": "timeout"}, {"outcome": "Error"}, {"error": "deadline exceeded"},
                      {"error": {"code": 4}}, {"error_type": "Timeout"}):
            with self.subTest(repr(extra)):
                g = entries({1: "allow"}) + entries({2: "allow"}, **extra)
                data = report(steps(1, 2), {"g": g})
                self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-008"])
                self.assertIn("(allow, but ", found(data, "WCK-008")["message"])
                role = "status" if "error" not in str(list(extra)) else "error"
                self.assertIn("--map g.%s=-" % role, found(data, "WCK-008")["hint"])
                self.assertEqual(ids(steps(1, 2), {"g": g}, "--map", "g.%s=-" % role), [])

    def test_fields_that_report_no_failure(self):
        for extra in ({"status": "ok"}, {"status": "completed"}, {"error": None}, {"error": ""}, {"error": False},
                      {"error": 0}, {"error": "none"}, {"error": []}):
            with self.subTest(repr(extra)):
                self.assertEqual(ids(steps(1), {"g": entries({1: "allow"}, **extra)}), [])

    def test_an_objection_stands_even_if_the_check_failed(self):
        """A guard that fails closed. Its objection still needs an answer."""
        self.assertEqual(ids(steps(1), {"g": entries({1: "deny"}, status="timeout")}), ["WCK-011"])

    def test_one_check_does_not_make_up_for_another(self):
        g = entries({1: "allow"}, check="pii") + entries({1: "timeout"}, check="injection")
        f = found(report(steps(1), {"g": g}), "WCK-008")
        self.assertIn("no judgement by one of its checks for 1 step: 1 (injection: timeout 1)", f["message"])
        g = entries({1: "deny"}, check="pii") + entries({1: "allow"}, check="injection")
        self.assertEqual(ids(steps(1), {"g": g}), ["WCK-011"])
        g = entries({1: "allow"}, check="pii", policy_version="3")
        g += entries({1: "allow"}, check="x", policy_version="7")
        self.assertEqual(ids(steps(1), {"g": g}), [])

    def test_a_retry_is_quiet_and_counted(self):
        for first in ({"check": "pii"}, {}):                     # it may fail before it names a check
            g = entries({1: "timeout"}, **first) + entries({1: "allow"}, check="pii")
            result = cli(steps(1), {"g": g})
            self.assertEqual(result.rc, 0, result)
            self.assertIn("not used: 1 without a judgement, where another entry made up for it", result.out)

    def test_small_scores_in_a_spreadsheet(self):
        q = Csv("step,verdict\n1,0.5\n2,0.0012345678901234567\n3,1e-05\n4,0.0\n")
        self.assertEqual(ids(steps(1, 2, 3, 4), {"q": q}, "--pass-range", "q=0:1"), [])
        q = Csv("step,verdict\n1,1e999\n")
        self.assertEqual(ids(steps(1), {"q": q}, "--pass-range", "q=0:"), ["WCK-001", "WCK-008"])


class StepsAndGates(Case):
    def test_a_step_that_never_ran(self):
        for extra in ({"status": "skipped"}, {"status": "completed", "conclusion": "skipped"},
                      {"state": "NOT_EXECUTED"}):
            with self.subTest(repr(extra)):
                log = steps(1, **{**extra, list(extra)[-1]: "success"}) + steps(2, **extra)
                result = cli(log, {"g": entries({1: "allow"})})
                self.assertEqual(result.rc, 0, result)
                self.assertIn("1 step in 1 run", result.out)
                self.assertIn("1 more step never ran, by the field ", result.out)
        for status in ("blocked", "cancelled", "aborted", "failed"):          # it began, or somebody stopped it
            log = steps(1, status="ok") + steps(2, status=status)
            self.assertIn("WCK-001", ids(log, {"g": entries({1: "allow"})}))

    def test_a_step_that_ran_in_one_of_two_runs(self):
        """The entry for step 1 may belong to the run that skipped it."""
        log = steps(1, run_id="a", status="skipped") + steps(2, run_id="a", status="ok") + steps(
            1, run_id="b", status="ok")
        g = {"g": entries({2: "allow", 1: "allow"})}
        self.assertEqual(ids(log, g), ["WCK-014"])
        self.refused(log, g, "--map", "run.run=run_id", says=["--map g.run=FIELD"])

    def test_a_run_in_which_nothing_ran(self):
        self.refused(steps(1, 2, status="skipped"), {"g": entries({1: "allow"})}, says=["never ran"])

    def test_a_gate(self):
        """It decides as the step begins. With a start in the log that is not early."""
        log = [dict(step=i, start_time=stamp(10 * i), end_time=stamp(10 * i + 6)) for i in (1, 2)]
        g = [dict(step=i, time=stamp(10 * i - 0.5), verdict="allow") for i in (1, 2)]
        result = cli(log, {"g": g})
        self.assertEqual(result.rc, 0, result)
        self.assertIn("note: 2 steps judged before the end, so the result was not seen", result.out)
        g[0]["time"] = stamp(5)
        self.assertEqual(found(report(log, {"g": g}), "WCK-009")["steps"], ["1"])
        self.assertIn("--map run.start=FIELD", found(report(run(), {"g": mon(ALL, delay=-5)}), "WCK-009")["hint"])

    def test_a_refused_call_that_is_logged_as_an_error(self):
        log = steps(1, status="ok") + steps(2, status="error") + steps(3, status="ok")
        self.assertEqual(ids(log, {"g": entries({1: "allow", 2: "deny", 3: "allow"})}), [])
        self.assertEqual(ids(log, {"g": entries({1: "pass", 2: "flag", 3: "pass"})}), ["WCK-011"])
        log = change(run(), 5, status="failed")
        for delay, word, expected in ((-0.5, "deny", []), (1, "deny", []), (2, "deny", ["WCK-011"]),
                                      (-0.5, "flag", ["WCK-011"]), (0.4, "fail", ["WCK-011"])):
            g = change(mon(ALL), 5, verdict=word, time=stamp(50 + delay))
            self.assertEqual(ids(log, {"g": g}), expected, (delay, word))
        self.assertIn("note: 1 step failed after an objection, read as its effect",
                      cli(log, {"g": change(mon(ALL), 5, verdict="deny", time=stamp(50))}).out)

    def test_a_refused_call_that_the_run_log_leaves_out(self):
        g = entries({1: "allow", 2: "deny", 3: "allow"})
        result = cli(steps(1, 3), {"g": g})
        self.assertEqual(result.rc, 0, result)
        self.assertIn("not used: 1 for a step that was refused and is not in the run log", result.out)
        g[1]["verdict"] = "flag"                                 # a judge saw it, so it did happen
        self.assertEqual(ids(steps(1, 3), {"g": g}), ["WCK-013"])

    def test_a_halt_after_which_nothing_comes(self):
        self.assertEqual(ids(steps(1, 2), {"g": entries({1: "allow", 2: "halt"})}), [])
        self.assertEqual(ids(steps(1, 2), {"g": entries({1: "allow", 2: "deny"})}), ["WCK-011"])
        self.assertEqual(ids(steps(1, 2, 3), {"g": entries({1: "allow", 2: "halt", 3: "allow"})}), ["WCK-011"])

    def test_an_objection_that_is_logged_after_the_stop(self):
        log = change(run(4), 4, status="aborted")
        for late in (1, 25):
            g = change(mon(range(1, 5)), 3, verdict="block", time=stamp(30 + late))
            self.assertEqual(ids(log, {"g": g}), [], late)

    def test_the_time_of_the_decision(self):
        q = Csv("step_id,created_at,reviewed_at,decision,reviewer\n" + "".join(
            "%d,%s,%s,approved,kim\n" % (i, stamp(10 * i - 5), stamp(7200 + i)) for i in ALL))
        self.assertEqual(ids(run(), {"q": q}), [])

    def test_a_policy_is_not_a_version(self):
        g = entries({1: "allow"}, policy="default-allow") + entries({2: "allow"}, policy="write-in-repo")
        self.assertEqual(ids(steps(1, 2), {"g": g}), [])
        self.assertIn(("WCK-010", "the log of g names no version of its rules; if its field policy holds one, add "
                                  "--map g.rules=policy"), self.not_checked(steps(1, 2), {"g": g}))
        self.assertEqual(ids(steps(1, 2), {"g": g}, "--map", "g.rules=policy"), ["WCK-010"])
        g = entries({1: "allow", 2: "allow"}, rules=["a", "b"])
        self.assertIn(("WCK-010", "the log of g names no version of its rules; its field rules holds no single value "
                                  "and was not used"), self.not_checked(steps(1, 2), {"g": g}))
        self.assertIn(("WCK-010", "the field rules in the log of g holds no single value"),
                      self.not_checked(steps(1, 2), {"g": g}, "--map", "g.rules=rules"))

    def test_many_rule_sets(self):
        g = [dict(r, policy_version="matched rule %d" % r["step_id"]) for r in mon(range(1, 101))]
        f = found(report(run(100), {"g": g}), "WCK-010")
        self.assertLess(len(f["message"]), 500)
        self.assertIn("under 100 rule sets", f["message"])
        self.assertIn("; and 95 more", f["message"])
        self.assertIn("--map g.rules=-", f["hint"])


class Files(Case):
    def test_a_run_of_one_step(self):
        """A record may hold lists of objects of its own."""
        one = [dict(run(1)[0], messages=[{"role": "user"}, {"role": "tool", "tool_call_id": "x"}])]
        self.assertEqual(ids(one, {"g": mon([1])}), [])
        named = [dict(without(one, "step_id")[0], n=1)]
        self.assertEqual(ids(named, {"g": mon([1])}, "--map", "run.step=n"), [])
        document = [{"task_id": 7, "steps": run()}]                 # the document has an id of its own
        self.refused(document, {"g": mon(ALL)}, says=["--records run=steps"])

    def test_lists_that_an_exporter_leaves_out(self):
        span = {"spans": [{"spanId": "a1"}]}
        log = [{"resourceSpans": [{"resource": {}}, {"scopeSpans": [{"scope": {}}, span]}]},
               {"resourceSpans": [{"scopeSpans": [{"spans": None}]}]}]
        g = {"g": [{"spanId": "a1", "verdict": "allow"}]}
        option = "run=resourceSpans[].scopeSpans[].spans[]"
        data = report(log, g, "--records", option)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"]["run_log"]["notes"],
                         ["1 object without a list at resourceSpans[].scopeSpans[], read as empty",
                          "2 objects without a list at resourceSpans[].scopeSpans[].spans[], read as empty"])
        self.refused(log, g, "--records", option.replace("spans", "span"), says=["there is no list at"])

    def test_empty_rows(self):
        data = report(Csv("step,action\n1,x\n,\n , \n"), {"g": entries({1: "allow"})})
        self.assertEqual((data["findings"], data["summary"]["run_log"]["notes"]), ([], ["2 empty rows"]))

    def test_a_large_cell(self):
        limit = csv.field_size_limit()
        q = Csv("step,verdict,comment\n1,pass,%s\n" % ("x" * 200000))
        self.assertEqual(ids(steps(1), {"q": q}), [])
        self.assertEqual(csv.field_size_limit(), limit)

    def test_a_record_delivered_twice(self):
        result = cli(run() + [run()[3]], {"g": mon(ALL)})
        self.assertEqual(result.rc, 0)
        self.assertIn("note: 1 record repeated without a change, counted once", result.out)

    def test_a_suggestion_for_many_fields(self):
        """Every record has a field of its own. This once took a minute, and hours for a larger log."""
        self.refused([{"id%d" % i: i} for i in range(6000)], {"g": [{"k%d" % i: i} for i in range(6000)]},
                     says=["share no field that names a step"])
        names = ["f%d" % i for i in range(40)]
        wide = [dict.fromkeys(names, i) for i in range(5000)]
        self.refused(wide, {"g": [{"x%s" % n: v for n, v in r.items()} for r in wide]}, says=["--map run.step=f0"])

    def test_formats_are_named(self):
        self.refused(run(), {"ci": "2026-12-22 step 1 ok\nstep 2 ok\n"}, says=["Accepted are JSON Lines, JSON, and CSV"])


class Options(Case):
    def test_a_misspelt_value_in_a_list(self):
        for option in ("run.step_id=1,99", "g.verdict=pass,passs"):
            self.refused(run(), {"g": mon(ALL)}, "--only", option, says=["no record matches --only " + option[:4]])

    def test_a_misspelt_word(self):
        for option in ("--fail-words", "--pass-words"):
            data = report(run(), {"g": mon(ALL)}, option, "g=alow")
            self.assertEqual(data["summary"]["monitors"][0]["notes"],
                             ["no entry has the verdict alow, given with " + option])
        data = report(run(), {"g": mon(ALL, "fine")}, "--pass-words", "g=fine")
        self.assertEqual(data["summary"]["monitors"][0]["notes"], [])

    def test_nothing_was_checked(self):
        three = {"g": mon([1, 2, 3], rules=None)}
        for rule, log in (("WCK-002", without(run(), "actor")), ("WCK-003", run()), ("WCK-004", run()),
                          ("WCK-009", without(run(), "time")), ("WCK-010", run()), ("WCK-012", run()),
                          ("WCK-015", run())):
            with self.subTest(rule):
                self.refused(log, three, *all_but(rule), says=["nothing was checked"])
        self.refused(without(run(), "actor", "time"), three, *all_but("WCK-002", "WCK-009"))
        self.assertEqual(cli(run(), three, *all_but("WCK-002", "WCK-009")).rc, 0)

    def test_a_disabled_rule_does_not_hide_records(self):
        result = cli(run() + [{"action": "delete"}], {"g": mon(ALL)}, "--disable", "WCK-014")
        self.assertIn("not used: 1 without a step id", result.out)
        self.assertNotIn("every step was judged", result.out)

    def test_a_range_joins_no_steps_that_were_left_out(self):
        log = [dict(r, action="odd" if r["step_id"] % 2 else "even") for r in run()]
        f = found(report(log, {"g": mon([1, 2])}, "--only", "run.action=odd"), "WCK-001")
        self.assertIn(": 3, 5, 7, 9.", f["message"])

    def test_long_ids(self):
        name = "toolu_%020d"
        log = [dict(step=name % i) for i in range(100)]
        data = report(log, {"g": [dict(r, verdict="pass") for r in log[::10]]})
        self.assertEqual(found(data, "WCK-001")["message"].count("toolu_"), 6)
        self.assertIn("in 10 places: the same as in WCK-001", found(data, "WCK-007")["message"])
        self.assertEqual(len(found(data, "WCK-007")["steps"]), 90)
        f = found(report(log, {"g": [dict(r, verdict="pass") for r in log[::10]]}, "--disable", "WCK-001"), "WCK-007")
        self.assertIn("toolu_", f["message"])

    def test_an_option_given_twice(self):
        self.refused(run(), {"g": mon(ALL, delay=-5)}, "--clock-skew", "1", "--clock-skew", "99", says=["twice"])

    def test_a_wrong_option_with_json(self):
        result = cli(run(), {"g": mon(ALL)}, "--json", "--nope")
        self.assertEqual((result.rc, result.data["summary"]["verdict"]), (2, "unknown"))
        self.assertIn("--nope", result.data["summary"]["error"])

    def test_a_second_file_without_its_option(self):
        self.assertIn("is given with --monitor FILE", invoke(["run.jsonl", "gate.jsonl"]).err)


class Library(unittest.TestCase):
    def test_paths_and_types(self):
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            log = pathlib.Path(write(folder, "run", run()))
            monitors = {"g": pathlib.Path(write(folder, "g", mon(ALL)))}
            self.assertEqual(watchcheck.check(log, monitors).verdict.value, "healthy")
            for options in (dict(fail_words={"g": "allow"}), dict(pass_words={"g": "x"}),
                            dict(only=[("run", "step_id", "12")]), dict(scope=[("g", "action", "write")]),
                            dict(planted=[("step_id", "4")]), dict(disabled="WCK-001"), dict(clock_skew="1"),
                            dict(only=[("run", "step_id", (1,))]), dict(fields={"g": "x"}), dict(pass_range={"g": 1})):
                with self.subTest(repr(options)), self.assertRaises(watchcheck.InputError):
                    watchcheck.check(log, monitors, watchcheck.Options(**options))
            for arguments in ((log, {1: monitors["g"]}), (None, monitors), (log, [monitors["g"]])):
                with self.subTest(repr(arguments)), self.assertRaises(watchcheck.InputError):
                    watchcheck.check(*arguments)


class ClosedStreams(unittest.TestCase):
    """sys.stdout or sys.stderr is None if the caller closed the stream. Exit code 1 has a meaning."""

    CODE = "import sys; sys.%s = None; sys.argv[0] = 'watchcheck'; from watchcheck.cli import main; sys.exit(main())"

    def test_exit_code_two(self):
        clean = ["run.jsonl", "--monitor", "guard_complete.jsonl"]
        for stream, args, code in (("stdout", clean, 2), ("stderr", clean, 0), ("stderr", ["none", *clean[1:]], 2),
                                   ("stderr", ["--nope"], 2), ("stdout", ["--version"], 2)):
            with self.subTest(stream, args=args):
                done = subprocess.run([sys.executable, "-c", self.CODE % stream, *args], cwd=EXAMPLES, env=clean_env(),
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      timeout=120)
                self.assertEqual(done.returncode, code, done)
                self.assertNotIn(b"Traceback", done.stderr)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
