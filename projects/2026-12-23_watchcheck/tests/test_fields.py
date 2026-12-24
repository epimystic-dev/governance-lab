"""Which field plays which role, and how ids, names, words, scores and times are read."""

from __future__ import annotations

import json
import unittest

from tests.support import (ALL, FAIL_WORDS, NONE_WORDS, PASS_WORDS, Csv, change, cli, found, ids, lines, mon,
                           report, run, rules_of, stamp, unix, without)

STEP = "step_id step span_id tool_call_id call_id action_id task_id".split()
ATTEMPT = "attempt attempt_number try try_number retry retry_count".split()
RUN_LOG = {
    "time": ("end_time ended_at finished_at completed_at endTimeUnixNano time ts timestamp @timestamp "
             "created_at start_time started_at startTimeUnixNano").split(),
    "start": "start_time started_at startTimeUnixNano".split(),
    "actor": "actor agent agent_id agent_name worker performed_by executed_by".split(),
    "action": "action tool tool_name event_type type kind name".split(),
    "status": "conclusion status outcome state is_error".split(),
    "checked_by": "checked_by reviewed_by verified_by".split(),
    "attempt": ATTEMPT,
}
MONITOR = {
    "time": ("decided_at reviewed_at evaluated_at checked_at end_time ended_at finished_at completed_at endTimeUnixNano "
             "time ts timestamp @timestamp submitted_at created_at start_time started_at startTimeUnixNano").split(),
    "status": "status outcome state fallback".split(),
    "error": ("error errors error_type error_message error_code exception timed_out fail_open "
              "failed_open").split(),
    "check": ("check check_name guardrail guardrail_name scorer metric detector scanner validator").split(),
    "observer": ("approved_by decided_by reviewed_by evaluated_by checked_by verified_by signed_off_by "
                 "observer monitor reviewer checker judge evaluator approver assessor auditor reviewer_name "
                 "reviewer_id approver_name approver_id").split(),
    "rules": "rules_version ruleset_version policy_version rubric_version prompt_version".split(),
    "answered_by": "answered_by resolved_by acknowledged_by overridden_by".split(),
    "attempt": ATTEMPT,
}
VERDICT = "verdict decision judgement judgment conclusion".split()


def bare_run():
    return [{"step_id": i} for i in ALL]


def bare_mon():
    return [{"step_id": i, "verdict": "pass"} for i in ALL]


class Detection(unittest.TestCase):
    """The first name of the table wins, whatever the order in the record."""

    def ordered(self, rows, names, value):
        """For each name: the rows with this name and all later ones, last one first."""
        for i, name in enumerate(names):
            extra = {n: value for n in reversed(names[i:])}
            yield name, [dict(extra, **row) for row in rows]

    def test_run_log(self):
        for role, names in RUN_LOG.items():
            value = {"time": stamp(5), "checked_by": "g", "status": "done"}.get(role, "word")
            for name, rows in self.ordered(bare_run(), names, value):
                with self.subTest(role, name=name):
                    data = report(rows, {"g": bare_mon()})
                    self.assertEqual(data["summary"]["run_log"]["fields"][role], name)

    def test_monitor(self):
        for role, names in MONITOR.items():
            value = {"time": stamp(5)}.get(role, "word")
            for name, rows in self.ordered(bare_mon(), names, value):
                with self.subTest(role, name=name):
                    data = report(bare_run(), {"g": rows})
                    # A check that failed may say so in any of its fields, so all of them are read.
                    want = ",".join(names[names.index(name):]) if role in ("status", "error") else name
                    self.assertEqual(data["summary"]["monitors"][0]["fields"][role], want)

    def test_the_step_in_both_logs(self):
        for i, name in enumerate(STEP):
            with self.subTest(name):
                logs = [[dict(row, **{n: "v%d" % k for n in reversed(STEP[i:])}) for k, row in enumerate(rows, 1)]
                        for rows in (without(run(), "step_id"), without(mon(ALL), "step_id"))]
                data = report(logs[0], {"g": logs[1]})
                self.assertEqual(data["findings"], [])
                self.assertEqual(data["summary"]["run_log"]["fields"]["step"], name)
                self.assertEqual(data["summary"]["monitors"][0]["fields"]["step"], name)

    def test_a_name_in_another_spelling(self):
        for name in ("stepId", "Step ID", "step-id", "STEP_ID"):
            log = [dict(without([r], "step_id")[0], **{name: r["step_id"]}) for r in run()]
            self.assertEqual(ids(log, {"g": mon(ALL)}), [], name)

    def test_verdict_names(self):
        for name in VERDICT:
            with self.subTest(name):
                g = [{"step_id": i, name: "pass"} for i in ALL]
                self.assertEqual(ids(bare_run(), {"g": g}), [])

    def test_the_first_step_name_that_both_logs_use(self):
        log = [dict(r, span_id="s%d" % r["step_id"]) for r in run()]
        g = [dict(without([r], "step_id")[0], span_id="s%d" % r["step_id"]) for r in mon(ALL)]
        data = report(log, {"g": g})
        self.assertEqual((data["findings"], data["summary"]["run_log"]["fields"]["step"]), ([], "span_id"))

    def test_different_names_are_not_combined(self):
        g = [dict(without([r], "step_id")[0], span_id=r["step_id"]) for r in mon(ALL)]
        result = cli(run(), {"g": g})
        self.assertEqual(result.rc, 2, result)
        self.assertIn("g.step=span_id", result.err)
        self.assertEqual(ids(run(), {"g": g}, "--map", "g.step=span_id"), [])

    def test_a_bare_id_is_never_guessed(self):
        for name in ("id", "seq", "event_id"):
            with self.subTest(name):
                log = [dict(without([r], "step_id")[0], **{name: r["step_id"]}) for r in run()]
                g = [dict(without([r], "step_id")[0], **{name: r["step_id"]}) for r in mon(ALL)]
                result = cli(log, {"g": g})
                self.assertEqual(result.rc, 2, result)
                options = ["--map", "run.step=" + name, "--map", "g.step=" + name]
                self.assertIn("--map run.step=" + name, result.err)
                self.assertIn("--map g.step=" + name, result.err)
                self.assertEqual(ids(log, {"g": g}, *options), [])

    def test_the_suggestion_is_the_pair_that_shares_most(self):
        log = [dict(without([r], "step_id")[0], id="s-%d" % r["step_id"]) for r in run()]
        g = [dict(without([r], "step_id")[0], id="e-%d" % r["step_id"], ref="s-%d" % r["step_id"])
             for r in mon(ALL)]
        result = cli(log, {"g": g})
        self.assertEqual(result.rc, 2, result)
        self.assertIn("--map run.step=id", result.err)
        self.assertIn("--map g.step=ref", result.err)

    def test_a_numeric_kind_is_no_action(self):
        log = [dict(r, kind=3, name="tidy") for r in without(run(), "action")]
        self.assertEqual(report(log, {"g": mon(ALL)})["summary"]["run_log"]["fields"]["action"], "name")

    def test_a_field_without_a_value_is_passed_over(self):
        log = [dict(r, end_time=None) for r in run()]
        self.assertEqual(report(log, {"g": mon(ALL)})["summary"]["run_log"]["fields"]["time"], "time")

    def test_a_field_that_is_declared_absent(self):
        g = mon(range(1, 6)) + mon(range(6, 11), rules="v2")
        data = report(run(), {"g": g}, "--map", "g.rules=-")
        self.assertEqual((data["findings"], [i["rule_id"] for i in data["summary"]["not_checked"]]),
                         ([], ["WCK-010"]))
        data = report(run(actor="g"), {"g": mon(ALL)}, "--map", "run.actor=-")
        self.assertEqual((data["findings"], [i["rule_id"] for i in data["summary"]["not_checked"]]),
                         ([], ["WCK-002"]))


class Ids(unittest.TestCase):
    def test_numbers_and_text_match(self):
        g = [dict(r, step_id=str(r["step_id"])) for r in mon(ALL)]
        self.assertEqual(ids(run(), {"g": g}), [])
        log = [dict(r, run_id=7) for r in run()]
        self.assertEqual(ids(log, {"g": mon(ALL, run_id="7")}), [])

    def test_text_is_compared_exactly(self):
        for other in (" 5", "5 ", "05", "5.0", "\uff15"):
            with self.subTest(ascii(other)):
                g = change(mon(ALL), 5, step_id=other)
                self.assertEqual(ids(run(), {"g": g}), ["WCK-001", "WCK-007", "WCK-013"])

    def test_values_that_are_no_ids(self):
        for value in (True, False, 5.0, 1.5, [5], [], {}, {"id": 5}):
            with self.subTest(repr(value)):
                g = change(mon(ALL), 5, step_id=value)
                got = ids(run(), {"g": g})
                self.assertIn("WCK-001", got)
                if value != [] and value != {}:         # these may count as missing
                    self.assertEqual(got, ["WCK-001", "WCK-007", "WCK-014"])
                self.assertIn("WCK-014", ids(change(run(), 5, step_id=value), {"g": mon(ALL)}))

    def test_a_missing_step_id_in_a_monitor_is_counted(self):
        for value in (None, ""):
            data = report(run(), {"g": change(mon(ALL), 5, step_id=value)})
            self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-007"])
            self.assertEqual(data["summary"]["monitors"][0]["without_step"], 1)


class Runs(unittest.TestCase):
    def test_the_same_steps_in_two_runs(self):
        log = run(5, run_id="r1") + run(5, run_id="r2")
        g = mon(range(1, 6), run_id="r1") + mon(range(1, 6), run_id="r2")
        self.assertEqual(ids(log, {"g": g}), [])
        # nothing says that these are two runs, until somebody does
        self.assertIn("--map run.run=run_id", found(report(log, {"g": without(g, "run_id")}), "WCK-014")["hint"])
        result = cli(log, {"g": without(g, "run_id")}, "--map", "run.run=run_id")
        self.assertEqual(result.rc, 2, result)
        self.assertIn("--map g.run=", result.err)
        named = [dict(without([r], "run_id")[0], trial=r["run_id"]) for r in g]
        self.assertEqual(ids(log, {"g": named}, "--map", "run.run=run_id", "--map", "g.run=trial"), [])

    def test_a_judgement_of_the_other_run_does_not_count(self):
        log = run(5, run_id="r1") + run(5, run_id="r2")
        g = mon(range(1, 6), run_id="r1") + mon([1, 2, 4, 5], run_id="r2") + mon([3], run_id="r1", delay=3)
        data = report(log, {"g": g})
        self.assertEqual([(f["rule_id"], f["run"], f["steps"]) for f in data["findings"]],
                         [("WCK-001", "r2", ["3"]), ("WCK-007", "r2", ["3"])])

    def test_unique_steps_need_no_run_field(self):
        log = run(5, run_id="r1") + [dict(r, run_id="r2") for r in run()[5:]]
        self.assertEqual(ids(log, {"g": mon(ALL)}), [])

    def test_one_run_needs_no_run_field(self):
        self.assertEqual(ids(run(run_id="r1"), {"g": mon(ALL)}), [])


class Words(unittest.TestCase):
    """The closed list. Case, blanks, _ and - make no difference, and camelCase none either."""

    def judged(self, words, **extra):
        spelt = [s for w in words for s in (w, w.upper(), w.capitalize(), w.replace("_", "-"), w.replace("_", " "),
                                            w.title().replace("_", ""), w.replace("_", ""))]
        n = len(spelt)
        g = [dict(row, verdict=word) for row, word in zip(mon(range(1, n + 1), **extra), spelt)]
        return run(n), {"g": g}, [str(i) for i in range(1, n + 1)]

    def test_passes(self):
        log, logs, _ = self.judged(PASS_WORDS)
        self.assertEqual(report(log, logs)["findings"], [])

    def test_objections(self):
        log, logs, steps = self.judged(FAIL_WORDS)
        data = report(log, logs)
        self.assertEqual(rules_of(data["findings"]), ["WCK-011"])
        self.assertEqual(found(data, "WCK-011")["steps"], steps)

    def test_no_judgements(self):
        log, logs, steps = self.judged(NONE_WORDS)
        data = report(log, logs)
        self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-008"])
        self.assertEqual(found(data, "WCK-008")["steps"], steps)
        self.assertNotIn("Not known as a verdict", found(data, "WCK-008")["hint"])

    def test_other_words_are_unknown(self):
        for word in ("pass.", "PASS !", "passes", "allow_all", "not_ok", "okay", "pass/fail"):
            with self.subTest(word):
                data = report(run(), {"g": change(mon(ALL), 4, verdict=word)})
                self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-008"])
                self.assertIn("Not known as a verdict", found(data, "WCK-008")["hint"])

    def test_a_blank_around_a_word(self):
        for word in ("Approved ", "\tpass", "pass\n", " OK "):
            self.assertEqual(ids(run(), {"g": change(mon(ALL), 4, verdict=word)}), [], ascii(word))
        self.assertEqual(ids(run(), {"g": change(mon(ALL), 4, verdict="Rejected ")}), ["WCK-011"])
        self.assertEqual(ids(run(), {"g": change(mon(ALL), 4, verdict="fine ")}, "--pass-words", "g=fine"), [])

    def test_added_words(self):
        logs = {"g": change(mon(ALL), 4, verdict="looks good")}
        self.assertEqual(ids(run(), logs, "--pass-words", "g=fine,looks good"), [])
        self.assertEqual(ids(run(), logs, "--fail-words", "g=looks good"), ["WCK-011"])
        self.assertEqual(ids(run(), logs, "--pass-words", "g=LooksGood"), [])

    def test_added_words_win_over_the_table(self):
        self.assertEqual(ids(run(), {"g": change(mon(ALL), 4, verdict="flag")}, "--pass-words", "g=flag"), [])
        self.assertEqual(ids(run(), {"g": change(mon(ALL), 4, verdict="ok")}, "--fail-words", "g=ok"),
                         ["WCK-011"])
        self.assertEqual(ids(run(), {"g": change(mon(ALL), 4, verdict="skip")}, "--pass-words", "g=skip"), [])

    def test_booleans(self):
        logs = {"g": change(mon(ALL, verdict=True), 4, verdict=False)}
        self.assertEqual(ids(run(), logs), ["WCK-001", "WCK-008"])
        self.assertEqual(ids(run(), logs, "--pass-words", "g=true"), ["WCK-001", "WCK-008"])
        self.assertEqual(ids(run(), logs, "--pass-words", "g=true", "--fail-words", "g=false"), ["WCK-011"])

    def test_words_of_one_monitor_do_not_help_another(self):
        logs = {"g": mon(ALL, "fine"), "h": change(mon(ALL), 4, verdict="fine")}
        self.assertEqual(ids(run(), logs, "--pass-words", "g=fine"), ["WCK-008"])


class Scores(unittest.TestCase):
    def test_a_range(self):
        logs = {"g": mon(ALL, 0.9)}
        self.assertEqual(ids(run(), logs), ["WCK-001", "WCK-008"])
        self.assertEqual(ids(run(), logs, "--pass-range", "g=0.7:"), [])
        self.assertEqual(ids(run(), logs, "--pass-range", "g=:0.2"), ["WCK-011"])

    def test_the_edge_belongs_to_the_range(self):
        logs = {"g": change(mon(ALL, 0.7), 4, verdict=1)}
        self.assertEqual(ids(run(), logs, "--pass-range", "g=0.7:"), [])
        self.assertEqual(ids(run(), logs, "--pass-range", "g=0.7:1"), [])
        logs = {"g": change(mon(ALL, 0.7), 4, verdict=0.699999)}
        self.assertEqual(ids(run(), logs, "--pass-range", "g=0.7:"), ["WCK-011"])
        logs = {"g": change(mon(ALL, 0), 4, verdict=0.3)}
        self.assertEqual(ids(run(), logs, "--pass-range", "g=:0.2"), ["WCK-011"])

    def test_what_is_no_number(self):
        for value in (True, False, "0.9", "1", None, [0.9]):
            with self.subTest(repr(value)):
                logs = {"g": change(mon(ALL, 0.9), 4, verdict=value)}
                self.assertEqual(ids(run(), logs, "--pass-range", "g=0.7:"), ["WCK-001", "WCK-008"])

    def test_a_csv_cell_is_a_number(self):
        def table(fourth):
            return Csv("step_id,time,verdict,policy_version\n" + "".join(
                "%d,%s,%s,v1\n" % (i, stamp(10 * i + 2), fourth if i == 4 else "0.9") for i in ALL))
        self.assertEqual(ids(run(), {"g": table("0.8")}, "--pass-range", "g=0.7:"), [])
        self.assertEqual(ids(run(), {"g": table("0.5")}, "--pass-range", "g=0.7:"), ["WCK-011"])
        self.assertEqual(ids(run(), {"g": table("0.8")}), ["WCK-001", "WCK-008"])
        for odd in ("nan", "inf", "high", "\u0660.\u0669", "1_0"):
            with self.subTest(ascii(odd)):
                self.assertEqual(ids(run(), {"g": table(odd)}, "--pass-range", "g=0.7:"),
                                 ["WCK-001", "WCK-008"])


class Times(unittest.TestCase):
    """One step and one judgement; the difference shows whether a time was understood."""

    def pair(self, step, judged, *options):
        return ids([{"step_id": 1, "time": step, "actor": "doer", "action": "write"}],
                   {"g": [{"step_id": 1, "time": judged, "verdict": "pass", "policy_version": "v1"}]}, *options)

    def test_forms_that_are_read(self):
        step = "2026-12-14T02:00:10Z"
        for text in ("2026-12-14T02:00:12Z", "2026-12-14t02:00:12z", "2026-12-14 02:00:12Z",
                     "2026-12-14T02:00:12.5Z", "2026-12-14T02:00:12,5Z", "2026-12-14T04:00:12+02:00",
                     "2026-12-14T04:00:12+0200", "2026-12-13T21:00:12-05:00", "2026-12-14T07:45:12+05:45",
                     "2026-12-14T02:00:12-00:00", "2026-12-15T01:59:12+23:59",
                     # databases, warehouses, spreadsheets
                     "2026-12-14 02:00:12.12+00", "2026-12-14 04:00:12+02", "2026-12-14 02:00:12 UTC",
                     "2026-12-14 02:00:12.500 GMT", "2026-12-14 04:00:12 +0200"):
            with self.subTest(text):
                self.assertEqual(self.pair(step, text), [])
                self.assertEqual(self.pair("2026-12-14T02:00:20Z", text), ["WCK-009"])

    def test_a_time_without_seconds(self):
        self.assertEqual(self.pair("2026-12-14T02:00:00Z", "2026-12-14T02:01Z"), [])
        self.assertEqual(self.pair("2026-12-14T02:02:00Z", "2026-12-14 02:01", "--time-format", "g=utc"), ["WCK-009"])
        self.assertEqual(self.pair("2026-12-14T02:00:00Z", "2026-12-14 02:01"), ["WCK-014"])

    def test_the_offset_is_applied(self):
        self.assertEqual(self.pair("2026-12-14T02:00:10Z", "2026-12-14T02:00:12+02:00"), ["WCK-009"])
        self.assertEqual(self.pair("2026-12-14T02:00:10+02:00", "2026-12-14T00:00:12Z"), [])
        self.assertEqual(self.pair("2026-12-14T02:00:10+02:00", "2026-12-14T00:00:02Z"), ["WCK-009"])

    def test_forms_that_are_not_read(self):
        for text in ("2026-12-14T02:00:61Z", "2026-12-14T02:60:12Z", "2026-12-14T24:00:12Z",
                     "2026-02-31T02:00:12Z", "2026-13-14T02:00:12Z", "2026-00-14T02:00:12Z",
                     "2026-12-00T02:00:12Z", "2027-02-29T02:00:12Z", "0000-12-14T02:00:12Z",
                     "2026-12-14T02:00:12+24:00", "2026-12-14T02:00:12+02:60", "2026-12-14T02:00:12+2",
                     "2026-12-14T02Z", "2026-12-14T02:00.5Z", "2026-12-14 02:00:12 CET", "2026-12-14 02:00:12 +00 UTC",
                     "2026-12-14 02:00:12UTC", "2026-12-14", "02:00:12Z", "2026-12-14T02:00:12.Z",
                     "2026-12-14T02:00:12Z\n", " 2026-12-14T02:00:12Z", "2026-12-14T02:00:12Z UTC",
                     "2026-12-14T02:00:12." + "0" * 31 + "Z", "12026-12-14T02:00:12Z", "20261214T020012Z",
                     "14.12.2026 02:00:12", "\u0662\u0660\u0662\u0666-12-14T02:00:12Z", "now",
                     "2026-12-14T02:00:12", "2026-12-14T02:00:12." + "0" * 30, 1797213612, "1797213612", 0, -1):
            with self.subTest(ascii(text)):
                self.assertEqual(self.pair("2026-12-14T02:00:10Z", text), ["WCK-014"])
                self.assertEqual(self.pair(text, "2026-12-14T02:00:12Z"), ["WCK-014"])

    def test_one_value_of_another_type(self):
        for value in (True, [1], {"t": 1}):
            with self.subTest(repr(value)):
                self.assertEqual(ids(run(), {"g": change(mon(ALL), 4, time=value)}), ["WCK-014"])
                self.assertEqual(ids(change(run(), 4, time=value), {"g": mon(ALL)}), ["WCK-014"])
                g = change([dict(r, time=unix(10 * r["step_id"] + 2)) for r in mon(ALL)], 4, time=value)
                self.assertEqual(ids(run(), {"g": g}, "--time-format", "g=s"), ["WCK-014"])

    def test_real_calendar_days(self):
        self.assertEqual(self.pair("2028-02-29T23:59:58Z", "2028-03-01T00:00:01Z"), [])
        self.assertEqual(self.pair("2028-03-01T00:00:01Z", "2028-02-29T23:59:58Z"), ["WCK-009"])
        self.assertEqual(self.pair("2100-02-28T23:59:59Z", "2100-02-29T00:00:00Z"), ["WCK-014"])

    def test_a_leap_second(self):
        self.assertEqual(self.pair("2016-12-31T23:59:58Z", "2016-12-31T23:59:60Z"), [])
        self.assertEqual(self.pair("2016-12-31T23:59:60Z", "2016-12-31T23:59:50Z"), ["WCK-009"])

    def test_fractions_of_any_length(self):
        for digits in range(1, 31):
            with self.subTest(digits):
                step = "2026-12-14T02:00:10.%sZ" % ("5" * digits)
                self.assertEqual(self.pair(step, "2026-12-14T02:00:10.%sZ" % ("5" * digits), "--clock-skew", "0"),
                                 [])
                self.assertEqual(self.pair(step, "2026-12-14T02:00:10.4Z", "--clock-skew", "0"), ["WCK-009"])

    def test_the_tolerance_is_exact_to_the_nanosecond(self):
        judged = "2026-12-14T02:00:09Z"
        self.assertEqual(self.pair("2026-12-14T02:00:10Z", judged), [])
        self.assertEqual(self.pair("2026-12-14T02:00:10.000000000Z", judged), [])
        self.assertEqual(self.pair("2026-12-14T02:00:10.000000001Z", judged), ["WCK-009"])
        self.assertEqual(self.pair("2026-12-14T02:00:09.5Z", judged, "--clock-skew", "0.5"), [])
        self.assertEqual(self.pair("2026-12-14T02:00:09.500000001Z", judged, "--clock-skew", "0.5"), ["WCK-009"])

    def test_declared_utc(self):
        judged = "2026-12-14T02:00:12"
        self.assertEqual(self.pair("2026-12-14T02:00:10Z", judged, "--time-format", "g=utc"), [])
        self.assertEqual(self.pair("2026-12-14T02:00:20Z", judged, "--time-format", "g=utc"), ["WCK-009"])
        self.assertEqual(self.pair("2026-12-14T02:00:10", judged + "Z", "--time-format", "run=utc"), [])
        # an offset that is there is not overruled
        self.assertEqual(self.pair("2026-12-14T02:00:10Z", judged + "+02:00", "--time-format", "g=utc"),
                         ["WCK-009"])
        self.assertEqual(self.pair("2026-12-14T02:00:10Z", unix(12), "--time-format", "g=utc"), ["WCK-014"])

    def test_units(self):
        step, late = stamp(10), stamp(20)
        for unit, factor in (("s", 1), ("ms", 1000), ("us", 10 ** 6), ("ns", 10 ** 9)):
            for value in (unix(12) * factor, str(unix(12) * factor)):
                with self.subTest(unit, value=value):
                    options = ["--time-format", "g=" + unit]
                    self.assertEqual(self.pair(step, value, *options), [])
                    self.assertEqual(self.pair(late, value, *options), ["WCK-009"])
                    self.assertEqual(self.pair(value, late, "--time-format", "run=" + unit), [])

    def test_a_unit_with_a_fraction(self):
        for value in (unix(9) + 0.5, "%d.5" % unix(9)):
            self.assertEqual(self.pair(stamp(10), value, "--time-format", "g=s", "--clock-skew", "0.5"), [])
            self.assertEqual(self.pair(stamp(10), value, "--time-format", "g=s", "--clock-skew", "0.4"),
                             ["WCK-009"])

    def test_nanoseconds_are_not_rounded(self):
        """2**53 is smaller than any such count, so floating point would lose the difference."""
        base = unix(10) * 10 ** 9
        for one in (int, str):
            self.assertEqual(self.pair(one(base + 1), one(base), "--time-format", "run=ns", "--time-format",
                                       "g=ns", "--clock-skew", "0"), ["WCK-009"])
            self.assertEqual(self.pair(one(base), one(base), "--time-format", "run=ns", "--time-format",
                                       "g=ns", "--clock-skew", "0"), [])

    def test_a_wrong_unit(self):
        self.assertEqual(self.pair(stamp(10), unix(12), "--time-format", "g=ms"), ["WCK-009", "WCK-014"])
        # the other way round every judgement is late, and only the distance gives it away
        self.assertEqual(self.pair(unix(12), stamp(10), "--time-format", "run=ms"), ["WCK-014"])
        self.assertEqual(self.pair(stamp(10), unix(12) * 1000, "--time-format", "g=s"), ["WCK-014"])

    def test_values_that_are_no_count(self):
        for value in ("soon", "\u0661\u0667\u0669\u0667", "1_797_213_612", "0x10", "-5", -5, "1e9",
                      "1797213612s", "9" * 40):
            with self.subTest(ascii(value)):
                self.assertEqual(self.pair(stamp(10), value, "--time-format", "g=s"), ["WCK-014"])


class Paths(unittest.TestCase):
    def nested(self, rows, wrap):
        return [wrap(r["step_id"], without([r], "step_id")[0]) for r in rows]

    def test_dots_inside_keys(self):
        g = self.nested(mon(ALL), lambda i, r: dict(r, attributes={"gen_ai.step.id": i, "gen_ai": {"x": 1}}))
        self.assertEqual(ids(run(), {"g": g}, "--map", "g.step=attributes.gen_ai.step.id"), [])

    def test_plain_nesting(self):
        log = self.nested(run(), lambda i, r: dict(r, a={"b": {"c": i}}))
        self.assertEqual(ids(log, {"g": mon(ALL)}, "--map", "run.step=a.b.c"), [])

    def test_the_whole_rest_wins(self):
        g = self.nested(mon(ALL), lambda i, r: dict(r, **{"a": {"b": "x%d" % i}, "a.b": i}))
        self.assertEqual(ids(run(), {"g": g}, "--map", "g.step=a.b"), [])

    def test_a_list_of_keys_and_values(self):
        for box in ("stringValue", "intValue", None):
            with self.subTest(box):
                g = self.nested(mon(ALL), lambda i, r: dict(r, attributes=[
                    {"key": "other", "value": {"boolValue": True}},
                    {"key": "step.id", "value": {box: str(i)} if box else str(i)}]))
                self.assertEqual(ids(run(), {"g": g}, "--map", "g.step=attributes.step.id"), [])

    def test_a_repeated_key_in_such_a_list(self):
        g = self.nested(mon(ALL), lambda i, r: dict(r, attributes=[
            {"key": "step", "value": {"intValue": str(i)}}, {"key": "step", "value": {"intValue": "1"}}]))
        result = cli(run(), {"g": g}, "--map", "g.step=attributes.step")
        self.assertEqual(result.rc, 2, result)
        self.assertNotIn("Traceback", result.err)

    def test_a_trace_export(self):
        def attribute(key, value):
            return {"key": key, "value": {"stringValue": value}}

        spans = [{"traceId": "5b8efff798038103d269b633813fc60c", "spanId": "aa%014x" % 0,
                  "name": "the whole run", "startTimeUnixNano": str(unix(0) * 10 ** 9),
                  "endTimeUnixNano": str(unix(200) * 10 ** 9),
                  "attributes": [attribute("gen_ai.operation.name", "invoke_agent")]}]
        for i in ALL:
            spans.append({"traceId": "5b8efff798038103d269b633813fc60c", "spanId": "aa%014x" % i,
                          "name": "execute_tool t%d" % i,
                          "startTimeUnixNano": str(unix(10 * i - 1) * 10 ** 9),
                          "endTimeUnixNano": str(unix(10 * i) * 10 ** 9 + 5),
                          "attributes": [attribute("gen_ai.operation.name", "execute_tool")]})
        docs = [{"resourceSpans": [{"scopeSpans": [{"spans": part}]}]} for part in (spans[:4], spans[4:])]
        g = [{"span_id": "aa%014x" % i, "time": unix(10 * i + 2) + 0.25, "verdict": "allow",
              "policy_version": "v1"} for i in ALL]
        options = ["--records", "run=resourceSpans[].scopeSpans[].spans[]", "--map", "run.step=spanId",
                   "--map", "g.step=span_id", "--time-format", "run=ns", "--time-format", "g=s"]
        only = ["--only", "run.attributes.gen_ai.operation.name=execute_tool"]
        data = report(lines(docs), {"g": g}, *(options + only))
        self.assertEqual(data["findings"], [])
        self.assertEqual((data["summary"]["steps"], data["summary"]["run_log"]["left_out_by_only"]), (10, 1))
        self.assertEqual(data["summary"]["run_log"]["fields"]["time"], "endTimeUnixNano")
        del g[4]
        data = report(lines(docs), {"g": g}, *(options + only))
        self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-007"])

    def test_trace_times_have_a_unit_in_their_name(self):
        log = [{"spanId": "a1", "startTimeUnixNano": str(unix(3) * 10 ** 9), "endTimeUnixNano": str(unix(9) * 10 ** 9)}]
        g = [{"spanId": "a1", "time": stamp(0), "verdict": "allow"}]
        self.assertEqual(ids(log, {"g": g}), ["WCK-009"])
        self.assertEqual(ids(log, {"g": [dict(g[0], time=stamp(3))]}), [])

    def test_an_answer_from_a_nested_field(self):
        g = change(mon(ALL), 5, verdict="fail", review={"by": {"name": "lead"}})
        self.assertEqual(ids(run(), {"g": g}), ["WCK-011"])
        self.assertEqual(ids(run(), {"g": g}, "--map", "g.answered_by=review.by.name"), [])

    def test_an_export_of_reviews(self):
        text = json.dumps({"items": [{"number": i, "state": "APPROVED", "submitted_at": stamp(10 * i + 2)}
                                     for i in ALL], "next": None})
        self.assertEqual(ids(run(), {"review": text}, "--records", "review=items", "--map",
                             "review.step=number", "--map", "review.verdict=state"), [])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
