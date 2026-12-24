"""The same facts as other systems write them: a second set of shapes for runs, checks, failures,
names, refusals and stops. Every case was once healthy although a step was not watched, or held
against a monitor that works.
"""

from __future__ import annotations

import csv
import tempfile
import threading
import time
import unittest

from tests.support import (ALL, Csv, change, cli, found, ids, mon, report, rules_of, run, stamp, without, write)
from tests.test_real_logs import Case, entries, steps

import watchcheck
from watchcheck import fields
from watchcheck.io_utils import plain


class WhichRun(Case):
    def test_the_known_names(self):
        """The same names stand in the README; see test_readme.py."""
        for name in ("workflow_run_id", "build_number", "Run", "jobId", "session", "trace.id", "ctx.thread_id", "batch-date",
                     "pipeline_run", "invocation_id", "conversation_id", "executionNumber", "run_created_at"):
            with self.subTest(name):
                self.assertTrue(fields.names_run(plain(name)))
                g = entries({1: "allow", 2: "allow"}, **{name: 77}) + entries({1: "ok", 2: "ok", 3: "ok"}, **{name: 78})
                data = report(steps(1, 2, 3, **{name: 77}), {"g": g})
                self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-005"])
                self.assertEqual(data["summary"]["monitors"][0]["for_other_runs"], 3)
                self.assertEqual(data["summary"]["monitors"][0]["other_runs"], "%s 78 (3)" % name)
        for name in ("deployment", "nightly", "run_name", "job_url", "created_at", "id", "host", "rerun", "run_id.x", "builder"):
            self.assertFalse(fields.names_run(plain(name)), name)

    def test_fields_that_describe_a_record_need_not_agree(self):
        """The same names stand in the README; see test_readme.py."""
        for name in fields.DESCRIBING:
            for inside in (False, True):
                with self.subTest(name, inside=inside):
                    ours, theirs = ({"extra": {name: v}} if inside else {name: v} for v in (7, 8))
                    log, g = steps(1, 2, **ours), {"g": entries({1: "allow", 2: "allow"}, **theirs)}
                    self.assertEqual(ids(log, g), [])
                    self.assertNotIn("WCK-001", {rule for rule, _ in self.not_checked(log, g)})

    def test_a_field_of_the_guard_alone(self):
        """It may be the build of the guard. That is worth a line, but no reason to refuse the log."""
        for builds in (("1.4.2", "1.4.2"), ("1.4.2", "1.4.3")):
            g = entries({1: "allow", 3: "allow"}, build_id=builds[0]) + entries({2: "allow"}, build_id=builds[1])
            self.assertEqual(ids(steps(1, 2, 3, run_id="r2"), {"g": g}), [])
            self.assertIn("WCK-001", {rule for rule, _ in self.not_checked(steps(1, 2, 3, run_id="r2"), {"g": g})})

    def test_a_guard_with_trace_ids_of_its_own_and_a_retry(self):
        log = [{"trace_id": "t1", "step_id": "u%d" % i} for i in range(5)]
        g = [{"trace_id": "g%d" % i, "step_id": "u%d" % i, "verdict": "allow"} for i in range(5)]
        for more in ([{"trace_id": "g9", "step_id": "u2", "verdict": "timeout"}], [{"message": "guard started"}]):
            with self.subTest(repr(more)):
                self.refused(log, {"g": more + g}, says=["5 of its step ids occur there", "--map g.run=-"])
                self.assertEqual(ids(log, {"g": more + g}, "--map", "g.run=-"), [])


class SeveralChecks(Case):
    def test_one_check_falls_silent(self):
        for last in (1, 4):
            g = mon(ALL, check="pii") + mon(range(1, last + 1), check="injection")
            self.assertEqual(ids(run(), {"g": g}), [])
            got = self.not_checked(run(), {"g": g})
            self.assertEqual({rule for rule, _ in got}, {"WCK-005", "WCK-006", "WCK-007"})
            self.assertIn("2 checks (field check) that are read as one (steps with an entry: injection %d, pii 10)"
                          % last, got.pop()[1])
            self.assertEqual(cli(run(), {"g": g}, "--strict").rc, 1)
            self.assertEqual(cli(run(), {"g": g}, "--only", "g.check=pii", "--strict").rc, 0)

    def test_checks_without_a_gap(self):
        g = mon(ALL, check="pii") + mon(ALL, check="injection")
        self.assertEqual(cli(run(), {"g": g}, "--strict").rc, 0)
        for a, b in ((range(1, 6), range(6, 11)), ([1], range(2, 11))):          # they share the work
            self.assertEqual(cli(run(), {"g": mon(a, check="pii") + mon(b, check="x")}, "--strict").rc, 0)
        self.assertEqual(cli(run(), {"g": mon(ALL, reviewer="kim") + mon(ALL, reviewer="lee")}, "--strict").rc, 0)

    def test_the_names_of_checks(self):
        for name in ("guardrail", "guardrail_name", "scanner", "validator"):
            for order in (1, -1):
                with self.subTest(name, order=order):
                    g = (mon(ALL, **{name: "pii"}) + change(mon(ALL, **{name: "secrets"}), 5, verdict="deny"))[::order]
                    self.assertEqual(ids(run(), {"g": without(g, "time")}), ["WCK-011"])

    def test_a_field_that_may_name_the_check(self):
        for verdict in ("deny", "timeout"):
            g = mon(ALL, delay=1, rule_id="secrets") + mon(ALL, rule_id="pii")
            g = [dict(r, verdict=verdict) if r["step_id"] == 5 and r["rule_id"] == "secrets" else r for r in g]
            self.refused(run(), {"g": g}, says=["the field rule_id", "--map g.check=rule_id", "--ignore-field rule_id"])
            self.assertEqual(ids(run(), {"g": g}, "--ignore-field", "rule_id"), [])
            self.assertEqual(ids(run(), {"g": g}, "--map", "g.run=-"), [])
            self.assertEqual(ids(run(), {"g": g}, "--map", "g.check=rule_id"),
                             ["WCK-011" if verdict == "deny" else "WCK-008"])

    def test_a_comment_is_no_check(self):
        g = mon(ALL) + [dict(mon([5], "timeout", delay=1)[0], reason="no reply")]
        g[4]["reason"] = "looks fine"
        self.assertEqual(self.not_checked(run(), {"g": g}), set())

    def test_an_objection_that_was_taken_back_is_mentioned(self):
        result = cli(run(), {"g": change(mon(ALL), 5, verdict="deny") + mon([5], delay=4)}, "--strict")
        self.assertEqual(result.rc, 0)
        self.assertIn("note: 1 step passed after an objection, which answers it", result.out)

    def test_the_run_was_judged_again(self):
        """WCK-010 asks for it, so it has to go away."""
        g = mon(range(1, 6)) + mon(range(6, 11), rules="v2")
        self.assertEqual(ids(run(), {"g": g}), ["WCK-010"])
        self.assertEqual(ids(run(), {"g": g + mon(ALL, delay=500, rules="v2")}), [])


class DidTheCheckWork(Case):
    def test_it_did_not(self):
        for extra in ({"status": "failed"}, {"status": "failure"}, {"status": "timed-out"}, {"status": "timed out"},
                      {"status": "TimedOut"}, {"status": "TimeoutError"}, {"status": "DEADLINE_EXCEEDED"},
                      {"status": "unavailable"}, {"status": "fail_open"}, {"status": 504},
                      {"status": "completed", "outcome": "timeout"}, {"status": {"code": "ERROR"}},
                      {"status": {"code": 2, "message": "deadline exceeded"}},
                      {"status": {"code": "STATUS_CODE_ERROR"}},
                      {"timed_out": True}, {"fail_open": True}, {"failed_open": "true"}, {"error_code": "E_TIMEOUT"},
                      {"exception": "ReadTimeout"}, {"errors": ["upstream 503"]},
                      {"error": "", "error_message": "upstream 503"}):
            with self.subTest(repr(extra)):
                g = entries({1: "allow"}) + entries({2: "allow"}, **extra)
                self.assertEqual(ids(steps(1, 2), {"g": g}), ["WCK-001", "WCK-008"])
        g = Csv("step,verdict,timed_out\n1,allow,false\n2,allow,true\n")
        self.assertEqual(ids(steps(1, 2), {"g": g}), ["WCK-001", "WCK-008"])
        g = entries({1: "allow"}, status={"code": 1}) + entries({2: "allow"}, status={"code": 2})
        self.assertEqual(ids(steps(1, 2), {"g": g}, "--map", "g.status=status.code"), ["WCK-001", "WCK-008"])

    def test_it_did(self):
        for extra in ({"error": {"code": 0, "message": ""}}, {"error": {"code": None, "message": None}},
                      {"error": "No error"}, {"error": "success"}, {"error": "[]"}, {"error": "{}"}, {"error": "NaN"},
                      {"error": "\\N"}, {"error": [None, ""]}, {"status": 200}, {"status": {"code": 1}},
                      {"status": {"code": "STATUS_CODE_UNSET"}}, {"status": {}}, {"status": "Completed"},
                      {"timed_out": False}, {"fallback": False}, {"status": "done", "outcome": "allowed"}):
            with self.subTest(repr(extra)):
                g = {"g": [dict(r, **extra) for r in mon(ALL)]}
                self.assertEqual(ids(run(), g), [])
                self.assertEqual(self.not_checked(run(), g), set())

    def test_nobody_knows(self):
        """A word that is in neither list is shown, and --strict does not accept it."""
        for extra, text in (({"status": "degraded"}, "status degraded 10"), ({"fallback": True}, "fallback true 10"),
                            ({"status": 3}, "status 3 10"), ({"status": "ok", "state": "odd"}, "state odd 10")):
            with self.subTest(text):
                g = {"g": mon(ALL, **extra)}
                (rule, reason), = self.not_checked(run(), g)
                self.assertEqual(rule, "WCK-008")
                self.assertIn(text, reason)
                self.assertEqual(self.not_checked(run(), g, "--map", "g.status=-"), set())
                self.assertEqual(self.not_checked(run(status="blocked"), {"g": mon(ALL, "deny", **extra)}), set())

    def test_a_mapped_field_that_is_written_only_if_there_is_a_reason(self):
        for role in ("answered_by", "error", "status"):
            result = cli(run(), {"g": mon(ALL)}, "--map", "g.%s=seldom" % role)
            self.assertEqual(result.rc, 0, result)
            self.assertIn("note: no entry has the field seldom, given with --map g.%s" % role, result.out)
        self.refused(run(), {"g": Csv("step_id,verdict\n1,pass\n")}, "--map", "g.error=seldom",
                     says=["no field seldom"])
        self.refused(run(), {"g": mon(ALL)}, "--map", "run.status=seldom", says=["no field seldom"])

    def test_a_second_verdict_in_another_shape(self):
        for extra in ({"Verdict": "deny"}, {"decision": {"action": "deny"}}, {"decision": ["deny"]}):
            self.refused(run(), {"g": mon(ALL, **extra)},
                         says=["g.jsonl has both verdict and ", "--map g.verdict=verdict"])
        self.refused(steps(1), {"g": Csv("step,verdict,Verdict\n1,allow,deny\n")}, says=["both verdict and Verdict"])
        self.assertEqual(ids(run(), {"g": mon(ALL, decision={}, judgement=None)}), [])

    def test_a_score_as_text(self):
        f = found(report(run(), {"g": mon(ALL, "0.93")}, "--pass-range", "g=0.5:1"), "WCK-008")
        self.assertIn("--pass-range reads JSON numbers and cells of a CSV file, not numbers written as text", f["hint"])
        self.assertNotIn("LOW:HIGH", f["hint"])


class Names(Case):
    def test_numbers(self):
        """A database exports user ids. In a CSV file the same ids are text."""
        for log, g in ((steps(1, performed_by=42), entries({1: "approved"}, reviewed_by=42)),
                       (steps(1, agent_id=7), entries({1: "approved"}, reviewer_id=7)),
                       (steps(1, agent_id=7), Csv("step,decision,reviewer_id\n1,approved,7\n"))):
            self.assertEqual(ids(log, {"g": g}), ["WCK-002"])
        self.assertEqual(ids(run(), {"g": change(mon(ALL), 5, verdict="deny", resolved_by=42)}), [])

    def test_a_name_inside_an_object(self):
        log = run(actor={"id": "g"})
        self.assertEqual(self.not_checked(log, {"g": mon(ALL)}), {
            ("WCK-002", "the field actor of the run log holds nothing that is a name; if the name is inside it, add "
                        "--map run.actor=actor.FIELD")})
        self.assertEqual(ids(log, {"g": mon(ALL)}, "--map", "run.actor=actor.id"), ["WCK-002"])
        g = {"g": change(mon(ALL), 5, verdict="deny", resolved_by={"name": "dana"})}
        self.assertIn("--map g.answered_by=resolved_by.FIELD", found(report(run(), g), "WCK-011")["hint"])
        self.assertEqual(ids(run(), g, "--map", "g.answered_by=resolved_by.name"), [])

    def test_who_decided_and_who_was_assigned(self):
        for name in ("approved_by", "decided_by", "reviewed_by"):
            for assigned in ("reviewer", "monitor", "evaluator"):
                g = {"g": mon(ALL, **{assigned: "ops-team", name: "doer"})}
                self.assertEqual(ids(run(), g), ["WCK-002"])
        g = {"g": mon(ALL, reviewer="doer", approved_by="lee")}
        (rule, reason), = self.not_checked(run(), g)
        self.assertEqual(rule, "WCK-002")
        self.assertIn("in 10 judgements another field than approved_by names the party that took the step", reason)
        self.assertEqual(self.not_checked(run(), g, "--map", "g.observer=approved_by"), set())
        self.assertEqual(self.not_checked(run(), {"g": mon(ALL, reviewer="ops-team", approved_by="lee")}), set())

    def test_more_names_of_a_reviewer(self):
        for name in ("approver", "assessor", "auditor", "signed_off_by", "approver_name", "approver_id"):
            self.assertEqual(ids(run(), {"g": mon(ALL, **{name: "doer"})}), ["WCK-002"], name)

    def test_the_order_of_names(self):
        g = mon(ALL, reviewer=["kim", "lee"])
        g = change(g, 5, verdict="deny") + mon([5], delay=4, reviewer=["lee", "kim"])
        self.assertEqual(ids(run(), {"g": g}), [])
        g = mon(range(1, 6), reviewer=["kim", "lee"]) + mon(range(6, 11), rules="v2", reviewer=["lee", "kim"])
        self.assertEqual(ids(run(), {"g": g}), ["WCK-010"])

    def test_values_that_name_nobody(self):
        for word in ("nan", "NaN", "\\N", "--", "n.a.", "no one", "no", "false", "Not assigned"):
            g = change(mon(ALL), 5, verdict="deny", resolved_by=word)
            self.assertEqual(ids(run(), {"g": g}), ["WCK-011"], word)

    def test_an_answer_belongs_to_its_objection(self):
        answered = change(mon(ALL, reviewer="kim"), 5, verdict="deny", resolved_by="alice")
        for later, expected in ((mon([5], "deny", delay=9, reviewer="kim"), ["WCK-011"]),      # objected again
                                (mon([5], "deny", delay=9, reviewer="lee"), ["WCK-011"]),      # somebody else did
                                (mon([5], "deny", delay=1, reviewer="lee"), ["WCK-011"]),
                                (mon([5], "deny", delay=9, reviewer="kim", resolved_by="bo"), []),
                                (mon([5], "deny", delay=1, reviewer="kim"), [])):
            with self.subTest(repr(later)):
                self.assertEqual(ids(run(), {"g": answered + later}), expected)
        g = change(mon(ALL), 5, verdict="deny") + mon([5], None, delay=9, resolved_by="alice")   # a line of its own
        self.assertEqual(ids(run(), {"g": g}), [])


class RefusedSteps(Case):
    def test_all_entries_of_a_refused_step(self):
        first = entries({1: "allow", 2: "allow"})
        for more in (entries({3: "pending"}) + entries({3: "denied"}), entries({3: "timeout"}) + entries({3: "deny"}),
                     entries({3: "deny"}, check="injection") + entries({3: "allow"}, check="pii"),
                     entries({3: None}) + entries({3: "deny"})):
            with self.subTest(repr(more)):
                result = cli(steps(1, 2), {"g": first + more})
                self.assertEqual(result.rc, 0, result)
                self.assertIn("not used: 2 for a step that was refused and is not in the run log", result.out)
        self.assertEqual(ids(steps(1, 2), {"g": first + entries({3: "deny"}) + entries({3: "allow"})}), ["WCK-013"])

    def test_the_refusal_is_in_another_log(self):
        g, human = entries({1: "allow", 2: "allow", 3: "escalate"}), entries({3: "denied"}, reviewed_by="kim")
        self.assertEqual(ids(steps(1, 2), {"g": g, "human": human}, "--watches", "human=g"), [])
        human[0]["verdict"] = "approved"                          # then it did run
        self.refused(steps(1, 2), {"g": g, "human": human}, "--watches", "human=g", says=["names a step of"])
        g[2]["verdict"] = "deny"
        human = entries({1: "ok", 3: "approved"})
        self.assertEqual(ids(steps(1, 2), {"g": g, "human": human}, "--watches", "human=g"), ["WCK-013", "WCK-013"])

    def test_a_gate_that_logs_only_refusals(self):
        gate = entries({9: "deny"})
        result = cli(steps(1, 2), {"g": entries({1: "allow", 2: "allow"}), "gate": gate})
        self.assertIn("WCK-006 gate has no entry for any of the 2 steps", result.out)
        self.assertIn("not used: 1 for a step that was refused and is not in the run log", result.out)
        self.refused(steps(1, 2), {"gate": gate}, says=["names a step of"])

    def test_nobody_else_is_expected_at_a_blocked_step(self):
        others = [i for i in ALL if i != 5]
        for status, word, expected in (("blocked", "deny", []), ("error", "deny", []), ("done", "deny", [7, 11]),
                                       ("error", "flag", [7, 11]), ("reverted", "deny", [7]), ("blocked", "pass", [7])):
            with self.subTest(status, word=word):
                g = change(mon(ALL, delay=0), 5, verdict=word)
                self.assertEqual(ids(change(run(), 5, status=status), {"g": g, "judge": mon(others)}),
                                 ["WCK-%03d" % n for n in expected])
        log = change(run(), 5, status="blocked")
        self.assertEqual(ids(log, {"judge": mon(others)}), ["WCK-001", "WCK-007"])       # who blocked it?

    def test_refusals_in_other_words(self):
        for status in ("permission_denied", "forbidden", "Not_allowed", {"code": 2, "message": "blocked by guard"},
                       {"code": "STATUS_CODE_ERROR"}):
            with self.subTest(repr(status)):
                g = change(mon(ALL, delay=0), 5, verdict="deny")
                self.assertEqual(ids(change(run(status="ok"), 5, status=status), {"g": g}), [])
        log = change(without(run(), "status"), 5, is_error=True)
        self.assertEqual(ids(log, {"g": change(mon(ALL, delay=0), 5, verdict="deny")}), [])
        log = change(run(status={"code": 1}), 5, status={"code": 2})
        g = change(mon(ALL, delay=0), 5, verdict="deny")
        self.assertEqual(ids(log, {"g": g}, "--map", "run.status=status.code"), [])


class Stopped(Case):
    def test_steps_that_were_never_reached(self):
        g = {"g": entries({1: "allow", 2: "halt"})}
        for halt in ("halted", "stopped", "blocked"):
            for rest in ("cancelled", "aborted", "halted"):
                log = steps(1, status="ok") + steps(2, status=halt) + steps(3, 4, status=rest)
                result = cli(log, g)
                self.assertEqual(result.rc, 0, result)
                self.assertIn("2 more steps never ran, by the field status, and needed no judgement", result.out)
        log = steps(1, status="ok") + steps(2, status="ok") + steps(3, status="cancelled")
        self.assertIn("WCK-001", ids(log, g))                     # nothing shows that it had not begun
        log = steps(1, status="ok") + steps(2, status="halted") + steps(3, status="cancelled") + steps(4, status="ok")
        self.assertIn("WCK-001", ids(log, g))                     # the run went on

    def test_a_time_shows_that_it_had_begun(self):
        log = [dict(r, status="halted" if r["step_id"] == 8 else "cancelled" if r["step_id"] > 8 else "done")
               for r in run()]
        g = {"g": mon(range(1, 9))}
        self.assertEqual(ids(log, g), ["WCK-001", "WCK-005"])
        self.assertEqual(ids([dict(r, time=None) if r["step_id"] > 8 else r for r in log], g), [])
        for length, expected in ((0, []), (1, ["WCK-001", "WCK-005"])):
            dated = [dict(r, start_time=stamp(10 * r["step_id"] - (length if r["step_id"] > 8 else 5))) for r in log]
            self.assertEqual(ids(dated, g), expected)

    def test_an_objection_and_steps_without_a_time(self):
        log = [dict(r, time=None, status="cancelled") if r["step_id"] > 5 else r for r in run()]
        self.assertEqual(ids(log, {"g": change(mon(range(1, 6)), 5, verdict="deny")}), [])
        self.assertEqual(ids(log, {"g": change(mon(range(1, 6)), 4, verdict="deny")}), ["WCK-011"])

    def test_steps_that_wait(self):
        for status in ("pending", "queued", "waiting"):
            log = [dict(r, time=None, status=status) if r["step_id"] > 6 else r for r in run()]
            self.assertEqual(ids(log, {"g": mon(range(1, 7))}), [])
            log = [dict(r, status=status) if r["step_id"] > 6 else r for r in run()]
            self.assertEqual(ids(log, {"g": mon(range(1, 7))}), ["WCK-001", "WCK-005"])


class WorkingLogs(Case):
    def test_an_escalation_that_waits_for_a_human(self):
        log = [dict(r, start_time=stamp(10 * r["step_id"] + (3000 if r["step_id"] > 4 else 0)),
                    time=stamp(10 * r["step_id"] + (3000 if r["step_id"] > 4 else 0) + 1)) for r in run()]
        g = [dict(r, time=log[r["step_id"] - 1]["start_time"]) for r in mon(ALL)]
        g[4].update(time=stamp(50), verdict="escalate")
        human = mon([5], "approved", delay=3000, reviewed_by="kim")
        self.assertEqual(ids(log, {"g": g, "human": human}, "--watches", "human=g"), [])

    def test_a_start_line_and_an_end_line(self):
        ends = [{"time": stamp(1), "event": "run_started"}, {"time": stamp(200), "event": "run_finished"}]
        result = cli(ends[:1] + run() + ends[1:], {"g": mon(ALL)})
        self.assertEqual(result.rc, 0, result)
        self.assertIn("not used: 2 without a step id and an action", result.out)
        self.assertEqual(ids(run() + [{"time": stamp(101), "action": "delete"}], {"g": mon(ALL)}), ["WCK-014"])
        self.assertEqual(ids(without(run(), "action") + ends, {"g": mon(ALL)}), ["WCK-014"])     # who can tell?

    def test_a_second_attempt(self):
        for name in ("attempt", "try_number", "retry_count"):
            log = [dict(r, **{name: 1}) for r in run()]
            log.insert(5, dict(log[4], time=stamp(56), **{name: 2}))
            log[4]["status"] = "error"
            g = mon(ALL, delay=1)
            data = report(log, {"g": g})
            self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-007"])
            self.assertEqual(found(data, "WCK-001")["steps"], ["5 (%s 2)" % name])
            self.assertEqual(data["summary"]["run_log"]["notes"],
                             ["1 step tried more than once (field %s); every attempt counts as a step" % name])
            self.assertEqual(ids(log, {"g": g + mon([5], delay=7)}), [])
            log[5][name] = 1
            self.assertEqual(ids(log, {"g": mon(ALL, delay=7)}), ["WCK-014"])

    def test_a_call_and_its_result(self):
        """The first record of a step is its start, and a gate decides in between."""
        log = [dict(r, kind=kind, time=stamp(10 * r["step_id"] + late)) for r in without(run(), "action")
               for kind, late in (("call", 0), ("result", 8))]
        self.assertEqual(ids(log, {"g": mon(ALL, delay=0.5)}), ["WCK-014"])
        self.assertEqual(ids(log, {"g": mon(ALL, delay=-3)}), ["WCK-009", "WCK-014"])

    def test_a_wrong_time_format(self):
        f = found(report(run(), {"g": mon(ALL)}, "--time-format", "g=ms"), "WCK-014")
        self.assertIn("Check --time-format g=ms first", f["hint"])

    def test_nanoseconds_under_another_spelling(self):
        log = [{"step": 1, "end-time-unix-nano": "1797213600000000001"}]
        self.assertEqual(ids(log, {"g": entries({1: "allow"})}), [])


class Effort(unittest.TestCase):
    def measure(self, run_log, g, **options):
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            paths = write(folder, "run", run_log), {"g": write(folder, "g", g)}
            begin = time.process_time()
            watchcheck.check(*paths, watchcheck.Options(**options))
            return time.process_time() - begin

    def test_many_planted_faults(self):
        """Each of them once cost a pass over all steps: two minutes for these."""
        log, g = [{"step": i} for i in range(20000)], [{"step": i, "verdict": "allow"} for i in range(20000)]
        plain = self.measure(log, g)
        self.assertLess(self.measure(log, g, planted=[("step", tuple(map(str, range(10000, 20000))))]), 4 * plain + 2)

    def test_many_parties_on_one_step(self):
        """This took time with the square of their number: half a minute for these."""
        names = ["n%d" % i for i in range(40000)]
        g = [{"step": 1, "verdict": "deny", "reviewer": n} for n in names]
        self.assertLess(self.measure([{"step": 1, "checked_by": names}], g[:1]), 5)
        self.assertLess(self.measure([{"step": 1}], g), 15)


class Library(unittest.TestCase):
    def test_wrong_types(self):
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            paths = write(folder, "run", run()), {"g": write(folder, "g", mon(ALL))}
            for options in (dict(fields={("g", "time"): 5}), dict(fields={("g", "verdict"): 3}), dict(records={"g": 5}),
                            dict(pass_range={"g": ("0", "1")}), dict(pass_range={"g": (True, None)}),
                            dict(pass_range={"g": (2, 1)}), dict(pass_range={"g": (float("nan"), 1)}),
                            dict(clock_skew=1e300), dict(planted=[("action", ())]), dict(planted=[(3, ("write",))]),
                            dict(only=[("run", "action", ())])):
                with self.subTest(repr(options)), self.assertRaises(watchcheck.InputError):
                    watchcheck.check(*paths, watchcheck.Options(**options))

    def test_deep_values(self):
        """The parser of some Python versions reads what repr() cannot print."""
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            good = write(folder, "good", [{"step": 1, "verdict": "allow"}])
            text = '{"step": 1, "verdict": "allow", "error": %s}\n' % ("[" * 20000 + "]" * 20000)
            twice = write(folder, "twice", text + text.replace("allow", "deny"))
            for paths in ((twice, {"g": good}), (good, {"g": twice})):
                with self.assertRaises(watchcheck.InputError) as caught:
                    watchcheck.check(*paths)
                self.assertIn("nesting", str(caught.exception))

    def test_threads(self):
        limit, errors = csv.field_size_limit(), []
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            q = Csv("step,verdict,comment\n1,pass,%s\n" % ("x" * 200000))
            paths = write(folder, "run", q), {"g": write(folder, "g", q)}

            def work():
                try:
                    for _ in range(10):
                        watchcheck.check(*paths)
                except watchcheck.InputError as e:
                    errors.append(str(e))
            threads = [threading.Thread(target=work) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual((errors, csv.field_size_limit()), ([], limit))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
