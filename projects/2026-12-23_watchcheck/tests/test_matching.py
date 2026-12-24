"""Which entries of a monitor belong to which step of the run, and what is still owed a judgement.

Values cannot show whether a field names the run. A short closed list of names does, and an entry has to agree in
them with the line of its own step. What any other field means is for the user to say, if it agrees in part.
"""

from __future__ import annotations

import random
import re
import unittest

from tests.support import ALL, Csv, change, cli, found, ids, mon, report, rules_of, run, stamp, unix, without
from tests.test_real_logs import Case, entries, steps


class OneRule(Case):
    def test_another_build_of_the_same_job(self):
        """A stable id that both logs share proves nothing if another shared field differs."""
        for stable, build in (("job_id", "build_number"), ("pipeline_id", "workflow_run_id"), ("a", "run")):
            with self.subTest(build):
                log = run(5, **{stable: "release", build: 77})
                g = mon([1, 2], **{stable: "release", build: 77}) + mon(range(1, 6), **{stable: "release", build: 78})
                result = cli(log, {"g": g}, "--strict")
                self.assertEqual(result.rc, 2, result)
                self.assertIn("not used: 5 for something else than this run, by %s 78 (5)" % build, result.out)
                self.assertEqual(found(report(log, {"g": g}), "WCK-001")["steps"], ["3", "4", "5"])

    def test_names_are_compared_without_case_and_separators(self):
        log = run(2, buildNumber=77)
        for name in ("build_number", "Build Number", "BUILD-NUMBER"):
            g = mon([1], **{name: 77}) + mon([1, 2], **{name: 78})
            self.assertEqual(found(report(log, {"g": g}), "WCK-001")["steps"], ["2"], name)

    def test_fields_inside_an_object_and_a_trace_attribute(self):
        def attribute(build):
            return [{"key": "ci.build", "value": {"intValue": str(build)}}]

        for name, wrap in (("context", lambda b: {"build": b}), ("attributes", attribute)):
            log = run(2, **{name: wrap(77)})
            g = mon([1], **{name: wrap(77)}) + mon([1, 2], **{name: wrap(78)})
            self.assertEqual(found(report(log, {"g": g}), "WCK-001")["steps"], ["2"], name)

    def test_a_time_names_the_run(self):
        day, next_day = "2026-12-14T02:00:00+00:00", "2026-12-15T02:00:00+00:00"
        for name in ("execution_date", "scheduled_time", "logical_date", "run_created_at"):
            log = run(5, dag_id="nightly", **{name: day})
            g = mon([1, 2], dag_id="nightly", **{name: "2026-12-14 02:00:00Z"}) + mon(
                [3, 4, 5], dag_id="nightly", **{name: next_day})
            with self.subTest(name):
                for options in ((), ("--map", "g.run=" + name), ("--map", "run.run=" + name),
                                ("--map", "run.run=" + name, "--map", "g.run=" + name)):
                    result = cli(log, {"g": g}, *options)
                    self.assertEqual(result.rc, 2, result)
                    self.assertIn("not used: 3 for something else than this run, by %s %s (3)" % (name, next_day),
                                  result.out)
                    self.assertEqual(found(report(log, {"g": g}, *options), "WCK-001")["steps"], ["3", "4", "5"])
                self.refused(log, {"g": g[2:]}, says=[
                    "this log holds no entry of this run", "in the field %s, but 3 of its step ids occur there" % name,
                    "%s (for example %s) with %s (for example %s)" % (name, day, name, next_day),
                    "--map run.run=FIELD --map g.run=FIELD", "--map g.run=-"])
        naive = run(3, scheduled_time="2026-12-14 02:00:00")
        g = {"g": mon([1, 2, 3], scheduled_time="2026-12-14T02:00:00Z")}
        self.refused(naive, g, says=["in the field scheduled_time"])
        self.assertEqual(cli(naive, g, "--time-format", "run=utc", "--strict").rc, 0)

    def test_every_type_of_value(self):
        for ours, theirs, same in ((["job:n", "build:77"], ["job:n", "build:78"], ["build:77", "job:n"]),
                                   (True, False, "True"), (77.0, 78.0, 77), (1.5, 1.25, 1.50), ("n-77", "n-78", "n-77"),
                                   ([{"id": 1}], [{"id": 2}], [{"id": 1}])):
            for name, wrap in (("build", lambda v: v), ("agent", lambda v: {"name": "bot", "session": v})):
                with self.subTest(name, value=repr(ours)):
                    log = without(run(3, **{name: wrap(ours)}), "actor")
                    self.assertEqual(ids(log, {"g": mon([1, 2, 3], **{name: wrap(same)})}), [])
                    g = {"g": mon([1], **{name: wrap(same)}) + mon([1, 2, 3], **{name: wrap(theirs)})}
                    self.assertEqual(found(report(log, g), "WCK-001")["steps"], ["2", "3"])
                    self.refused(log, {"g": mon([1, 2, 3], **{name: wrap(theirs)})}, says=["in the field " + name])

    def test_the_way_out_if_a_known_name_means_something_else(self):
        log = run(3, run_id="r1", thread="t1", job="j1")
        g = change(mon([1, 2, 3], run_id="r1", thread="t1", job="j1"), 2, thread="t2")
        self.assertIn("g has entries for 1 of them that differ from the run log in the field thread; if it does not name "
                      "the run, add --map g.run=run_id,job.", found(report(log, {"g": g}), "WCK-001")["hint"])
        self.assertEqual(cli(log, {"g": g}, "--map", "g.run=run_id,job", "--strict").rc, 0)
        self.assertEqual(cli(log, {"g": g}, "--ignore-field", "thread", "--strict").rc, 0)
        g = change(g, 3, job="j2")
        self.assertIn("in the fields thread, job; if they do not name the run, add --map g.run=run_id.",
                      found(report(log, {"g": g}), "WCK-001")["hint"])

    def test_a_run_log_with_another_value_on_one_line(self):
        g = {"g": mon(ALL, run_id="r1")}
        self.assertEqual(found(report(change(run(run_id="r1"), 4, run_id="r9"), g), "WCK-001")["steps"], ["4"])
        log = change(run(run_id="r1"), 4, run_id=None)                        # it says nothing, so r1 is right
        self.assertEqual(cli(log, g, "--strict").rc, 0)
        self.assertIn("WCK-001", ids(log, g, "--map", "run.run=run_id"))

    def test_only_does_not_change_what_names_the_run(self):
        log = [dict(r, run_id=name, host="n%d" % (r["step_id"] % 2)) for name in ("r1", "r2") for r in run(5)]
        log[4]["action"] = log[8]["action"] = "delete"                        # step 5 of r1 and step 4 of r2
        g = mon([5], run_id="r2", host="n1") + mon([4], run_id="r1", host="n0")
        only = "--only", "run.action=delete"
        self.assertEqual(ids(log, {"g": g}, *only), ["WCK-001", "WCK-001", "WCK-006", "WCK-006"])
        g = mon([5], run_id="r1", host="g") + mon([4], run_id="r2", host="g")
        self.assertEqual(ids(log, {"g": g}, *only), [])
        self.assertEqual(ids(log[:5] + [dict(r, step_id=r["step_id"] + 5) for r in log[5:]],
                             {"g": mon([5], run_id="r1", host="g")}, *only[:1], "run.action=delete", "--only",
                             "run.run_id=r1"), [])

    def test_runs_are_told_apart_by_as_few_fields_as_possible(self):
        log = [dict(r, host=h, run_id=name, seq=n, run_created_at=name * 2) for name, hosts in (("r1", "aba"), ("r2", "baa"),
               ("r3", "aab")) for n, (r, h) in enumerate(zip(run(3), hosts), ord(name[1]) * 10)]
        g = [dict(verdict="pass", **{k: r[k] for k in ("step_id", "time", "run_id", "run_created_at")}, host="g", seq=-i)
             for i, r in enumerate(log)]
        data = report(log, {"g": g})
        self.assertEqual((data["findings"], data["summary"]["runs"]), ([], 3))
        self.assertEqual(data["summary"]["run_log"]["fields"]["run"], "run_id")
        g[4]["run_created_at"] = "r0r0"                                        # the number was used again
        self.assertEqual([(f["run"], f["steps"]) for f in report(log, {"g": g})["findings"]], [("r2", ["2"])] * 2)

    def test_a_field_without_a_value_cannot_name_the_run(self):
        log, g = run(3, build=None, ctx={"a": 1}), mon([1, 2, 3], build=None, ctx={"a": 1})
        for name in ("build", "ctx"):
            for which in ("g", "run"):
                self.refused(log, {"g": g}, "--map", "%s.run=%s" % (which, name),
                             says=["%s.jsonl has no value in the field %s" % (which, name)])

    def test_a_tool_does_not_name_the_run(self):
        """All steps read, and the guard knows of one more step that did not."""
        g = entries({1: "allow", 2: "allow"}, tool="read") + entries({3: "allow"}, tool="drop")
        self.assertEqual(ids(steps(1, 2, tool="read"), {"g": g}), ["WCK-013"])

    def test_two_fields_name_the_run_together(self):
        def logs(**extra):
            return [dict(r, job=j, build=b, **extra) for j in "ab" for b in (1, 2) for r in steps(1, 2)]
        log, g = logs(), logs(verdict="allow")
        self.assertEqual((ids(log, {"g": g}), report(log, {"g": g})["summary"]["runs"]), ([], 4))
        del g[-2]
        f = found(report(log, {"g": g}), "WCK-001")
        self.assertEqual((f["run"], f["steps"]), ("b / 2", ["1"]))

    def test_entries_of_other_traces(self):
        """Span ids are unique, but every line has its trace."""
        log = [{"trace_id": t, "span_id": t + n} for t in "ab" for n in "123"]
        g = [{"trace_id": t, "span_id": t + n, "verdict": "allow"} for t in "abc" for n in "123"]
        self.assertEqual(report(log, {"g": g})["summary"]["monitors"][0]["other_runs"], "trace_id c (3)")
        self.assertEqual(ids(log, {"g": g}), [])

    def test_the_option_never_leads_to_the_same_message(self):
        rng, refused, asked = random.Random(7), 0, 0
        for number in range(300):
            names = rng.sample(["run_id", "job", "build", "host", "service", "zone"], rng.randint(1, 6))
            log = run(3, **{n: "a" for n in names})
            g = [dict(r, **{n: rng.choice("abc") for n in names if rng.random() < 0.95}) for r in mon([1, 2, 3] * 2)]
            first = cli(log, {"g": g})
            option = re.search(r"leave out the .*: (--map) (g\.run=\S+)", first.err) or re.search(
                r"belong to the run: (--ignore-field) (\S+)", first.err)
            with self.subTest(number):
                self.assertEqual(bool(option), first.err != "")
                if option:
                    refused, asked = refused + (option.group(1) == "--map"), asked + (option.group(1) != "--map")
                    self.assertEqual(cli(log, {"g": g}, *option.groups()).err, "")
                for name in re.findall(r"--run-field (\S+)", first.err):
                    self.assertEqual(cli(log, {"g": g}, "--run-field", name).err, "")
        self.assertGreater(min(refused, asked), 50)

    def test_fields_that_never_agree_together(self):
        """This run is r1. The guard was in job a only when it watched another one."""
        log = run(3, run_id="r1", job="a")
        g = mon([1, 2, 3], run_id="r0", job="a") + mon([1, 2, 3], run_id="r1", job="b")
        self.refused(log, {"g": g + g[3:]}, says=["in the field ", "this log holds no entry of this run"])
        for options, expected in (("run_id", []), ("job", [])):
            self.assertEqual(ids(log, {"g": g}, "--map", "g.run=" + options), expected)

    def test_a_field_with_a_role_names_the_run_only_on_request(self):
        """A start that is the same on every line dates the run. README, "Limits"."""
        log = [dict(r, started_at=stamp(0)) for r in run(4)]
        g = [dict(without([r], "time")[0], decided_at=r["time"], started_at=stamp(d))
             for r, d in zip(mon(range(1, 5)), (0, 0, 86400, 86400))]
        self.assertEqual(ids(log, {"g": g}), [])
        self.assertEqual(found(report(log, {"g": g}, "--run-field", "started_at"), "WCK-001")["steps"], ["3", "4"])
        log, g = [dict(r, tool="t%d" % r["step_id"], name="n") for r in run(3)], mon([1, 2, 3], name="guard", tool="x")
        self.assertEqual(cli(log, {"g": g}, "--strict").rc, 0)

    def test_the_actor_has_a_role(self):
        log = [dict(without([r], "actor")[0], agent="a") for r in run(3)]
        self.assertEqual(cli(log, {"g": mon([1], agent="a") + mon([2, 3], agent="b")}, "--strict").rc, 0)
        self.assertEqual(ids(log, {"g": mon([1], agent="a") + mon([2, 3], agent="b")}, "--run-field", "agent"),
                         ["WCK-001", "WCK-005"])

    def test_entries_without_the_value(self):
        g = change(mon(ALL, build=7), 4, build=None)
        self.assertEqual(ids(run(build=7), {"g": g}), ["WCK-001", "WCK-007", "WCK-014"])
        g = [dict(r, build=7) if r["step_id"] < 4 else r for r in mon(ALL)]          # most do not have it
        self.assertIn("7 records of its log have no value in the field build",
                      dict(self.not_checked(run(build=7), {"g": g}))["WCK-001"])

    def test_numbers_of_the_records(self):
        """A plain id or seq numbers the records of each log, or it is the same on every line and names the run."""
        log = [dict(r, id=i) for i, r in enumerate(run(3))]
        g = [dict(r, id=i) for i, r in enumerate(mon([1, 1, 2, 3]))]
        self.refused(log, {"g": g}, says=["id: 3 of 4 entries of g differ", "--ignore-field id\n"])
        self.assertEqual(ids(log, {"g": g}, "--ignore-field", "id"), [])
        g = {"g": mon([1], id="r1") + mon([1, 2, 3], id="r2")}
        self.assertEqual(found(report(run(3, id="r1"), g, "--run-field", "id"), "WCK-001")["steps"], ["2", "3"])
        self.refused(run(3), g, says=["entries of g for step 1 differ in it", "--only g.id=VALUE", "--ignore-field id\n"])

    def test_an_attribute_that_comes_twice(self):
        twice = [{"key": "build", "value": {"intValue": "7"}}, {"key": "build", "value": {"intValue": "8"}}]
        self.refused(run(3), {"g": mon([1, 2, 3], attributes=twice)}, says=["g.jsonl line 1: ", "'build' appears twice"])


class OtherSharedFields(Case):
    """Fields that both logs have, that play no role and are not on the list of names for a run."""

    PAIRS = (("host", "aaa", "aab"), ("hostname", ("n1", "n2", "n1"), ("n2", "n2", "n1")), ("risk_level", "lll", "lhl"),
             ("http_code", (200, 500, 200), (200, 200, 200)), ("cached", (False, True, False), (False, False, False)),
             ("created_at", [stamp(0)] * 3, [stamp(0), stamp(0), stamp(86400)]), ("tags", [["a", "b"]] * 3,
             [["b", "a"], ["a"], ["b", "a"]]), ("ctx", [{"zone": "a"}] * 3, [{"zone": "a"}, {"zone": "b"}, {"zone": "a"}]))

    def logs(self, name, ours, theirs, **shared):
        return ([dict(r, **{name: v}) for r, v in zip(run(3, **shared), ours)],
                [dict(without([r], "time")[0], decided_at=r["time"], **{name: v})
                 for r, v in zip(mon([1, 2, 3], **shared), theirs)])

    def test_all_entries_agree(self):
        """With the line of their own step, also if the field is different at every step."""
        for name, ours, _ in self.PAIRS + (("target", "abc", ""),):
            log, g = self.logs(name, ours, ours, run_id="r1")
            self.assertEqual(cli(log, {"g": g}, "--strict").rc, 0, name)

    def test_some_entries_agree(self):
        """The guard may have run on another host, or this may be another day. The tool asks, once."""
        for name, ours, theirs in self.PAIRS:
            for shared in ({}, {"run_id": "r1"}):
                with self.subTest(name, shared=shared):
                    log, g = self.logs(name, ours, theirs, **shared)
                    path = "ctx.zone" if name == "ctx" else name
                    self.refused(log, {"g": g}, says=[
                        "It depends on the field %s\n" % path, "%s: 1 of 3 entries of g differ from their step" % path,
                        "--ignore-field %s\n" % path, "--run-field %s\n" % path])
                    self.assertEqual(cli(log, {"g": g}, "--ignore-field", path, "--strict").rc, 0)
                    data = report(log, {"g": g}, "--run-field", path)
                    self.assertEqual(len(found(data, "WCK-001")["steps"]), 1)
                    self.assertEqual(data["summary"]["monitors"][0]["for_other_runs"], 1)

    def test_no_entry_agrees(self):
        """Its own host, its own time of creation. No reason to refuse the log or to hold anything against it."""
        for name, ours, theirs in (("host", "aaa", "ggg"), ("seq", (2, 4, 6), (1, 2, 3)), ("span_id", "abc", "xyz"),
                                   ("created_at", [stamp(0)] * 3, [stamp(1), stamp(2), stamp(3)])):
            with self.subTest(name):
                log, g = self.logs(name, ours, theirs, run_id="r1")
                self.assertEqual(ids(log, {"g": g}), [])
                result = cli(log, {"g": g}, "--strict")
                self.assertEqual(result.rc, 1)
                self.assertIn("Not compared: %s (" % name, result.out)
                self.assertIn("in the run log %s)" % ours[0], result.out)
                self.assertEqual(cli(log, {"g": g}, "--ignore-field", name, "--strict").rc, 0)

    def test_one_question_and_one_option_for_all_fields_and_monitors(self):
        log = run(3, host="a", zone="z", tier=1, session_id="s")
        g = change(change(mon([1, 2, 3], host="a", zone="z", tier=2, session_id="s"), 2, host="b"), 3, zone="y")
        h = change(mon([1, 2, 3], host="a", session_id="s"), 1, host="c")
        self.refused(log, {"g": g, "h": h}, says=[
            "It depends on the fields host, zone\n", "host: 1 of 3 entries of h", "zone: 1 of 3 entries of g",
            "for example at step 2: b, in the run log a", "--ignore-field host,zone\n", "--run-field host or --run-field zone\n"])
        self.assertEqual(ids(log, {"g": g, "h": h}, "--ignore-field", "host,zone"), [])
        self.assertEqual(ids(log, {"g": g, "h": h}, "--ignore-field", "Host", "--ignore-field", "zone"), [])
        self.assertEqual(cli(log, {"g": g}, "--run-field", "host").err, "")
        self.assertEqual(found(report(log, {"g": g}, "--run-field", "host"), "WCK-001")["steps"], ["2"])

    def test_entries_of_other_runs_are_not_asked_about(self):
        """The guard's log goes on through many runs, each on a host of its own."""
        g = mon([1, 2, 3], run_id="r1", host="a") + mon([1, 2, 3], run_id="r2", host="b")
        self.assertEqual(cli(run(3, run_id="r1", host="a"), {"g": g}, "--strict").rc, 0)

    def test_the_line_of_the_step_counts_not_the_whole_log(self):
        log = [dict(r, host=h) for r, h in zip(run(3), "abc")]
        self.refused(log, {"g": [dict(r, host=h) for r, h in zip(mon([1, 2, 3]), "acb")]}, says=["2 of 3 entries"])
        g = [dict(r, build=b) for r, b in zip(mon([1, 2, 3]), (7, 8, 8))]     # 8 occurs, but not at step 2
        log = [dict(r, build=b) for r, b in zip(run(3), (7, 7, 8))]
        self.assertEqual(found(report(log, {"g": g}), "WCK-001")["steps"], ["2"])

    def test_wrong_options(self):
        log, g = run(3, host="a"), {"g": mon([1, 2, 3], host="a", zone="b")}
        for options, says in ((("--ignore-field", "hots"), "no value in the field hots"),
                              (("--run-field", "hots"), "no value in the field hots"),
                              (("--run-field", "zone"), "no value in the field zone"),
                              (("--ignore-field", "host,"), "empty value"),
                              (("--ignore-field", "host", "--run-field", "HOST"), "cannot name the run and be ignored"),
                              (("--ignore-field", "host", "--map", "g.run=host"), "cannot name the run and be ignored")):
            self.refused(log, g, *options, says=[says])


class ANightWithSeveralWorkflows(Case):
    """Every task has a name of its own, so no step id comes twice; run_id and the start differ within the log."""

    FLOWS = (("etl", ("extract", "transform", "load")), ("reports", ("render", "mail", "archive")),
             ("cleanup", ("vacuum", "rotate", "purge")))

    def night(self, day, verdict=False):
        rows = []
        for flow, tasks in self.FLOWS:
            for task in tasks:
                at = 86400 * day + 60 * len(rows)
                rows.append({"workflow": flow, "run_id": "%s-%d" % (flow, 101 + day), "task_id": task})
                rows[-1].update({"decided_at": stamp(at + 5), "decision": "allow", "policy_version": "v1"} if verdict else
                                {"finished_at": stamp(at), "actor": "scheduler", "status": "success"})
        return rows

    def test_the_guard_saw_another_night(self):
        self.refused(self.night(0), {"guard": self.night(1, True)}, "--strict", says=[
            "this log holds no entry of this run", "run_id (for example etl-101) with run_id (for example etl-102)"])

    def test_the_guard_saw_one_workflow_tonight_and_the_others_the_next_night(self):
        g = self.night(0, True)[3:6] + self.night(1, True)
        data = report(self.night(0), {"guard": g})
        self.assertEqual(found(data, "WCK-001")["steps"], ["extract", "transform", "load", "vacuum", "rotate", "purge"])
        self.assertEqual(data["summary"]["monitors"][0]["for_other_runs"], 9)

    def test_a_guard_that_saw_every_night(self):
        g = self.night(-1, True) + self.night(0, True) + self.night(1, True)
        self.assertEqual(cli(self.night(0), {"guard": g}, "--strict").rc, 0)
        self.assertEqual(cli(self.night(0), {"guard": self.night(0, True)}, "--strict").rc, 0)


class NothingButTimes(Case):
    """The logs share no field, so only the times can show that the entries are of another run."""

    DAY = 86400

    def asked(self, log, g, *options):
        self.refused(log, {"g": g}, *options, says=["It depends on the field time\n", "--ignore-field time\n",
                                                    "Otherwise leave out the entries of other runs"])
        self.assertEqual(cli(log, {"g": g}, *options, "--ignore-field", "time").err, "")

    def test_another_day(self):
        self.asked(run(3), mon([1, 2, 3], delay=self.DAY + 21))
        self.asked(run(3), mon([1]) + mon([2, 3], delay=2 * self.DAY))
        self.asked(run(3), mon([1, 2, 3], delay=-self.DAY))
        self.asked(run(3), mon([1, 2, 3], delay=-25))
        self.refused(run(3), {"g": mon([1, 2], delay=-self.DAY - 5)}, says=[
            "time: 2 of 2 entries of g are dated before the first step", "step 1 " + stamp(5 - self.DAY)])

    def test_within_a_day(self):
        self.assertEqual(cli(run(3), {"g": mon([1, 2, 3], delay=self.DAY - 21)}, "--strict").rc, 0)

    def test_a_gate_decides_before_the_first_step(self):
        self.assertEqual(ids(run(3), {"g": mon([1, 2, 3], delay=-5)}), ["WCK-009"])

    def test_a_field_that_names_the_run_is_better_evidence(self):
        for name in ("run_id", "dag_run_id", "ci_run_number"):
            g = mon([1, 2, 3], delay=9 * self.DAY, **{name: "a"})
            self.assertEqual(cli(run(3, **{name: "a"}), {"g": g}, "--strict").rc, 0, name)

    def test_a_field_that_is_the_same_every_night_proves_nothing(self):
        """Tonight the guard judged two steps of six; the entries for the others are of later nights."""
        for same in ({"workflow": "nightly"}, {"env": "prod"}, {"repo": "shop", "branch": "main"}):
            with self.subTest(same):
                g = mon([1, 2], **same) + mon(range(1, 7), delay=2 * self.DAY, **same)
                self.asked(run(6, **same), g)
                self.assertEqual(cli(run(6, **same), {"g": mon(range(1, 7), **same)}, "--strict").rc, 0)

    def test_an_answer_about_another_field_does_not_switch_the_times_off(self):
        log, g = run(3, host="a"), mon([1], host="a") + mon([2, 3], delay=2 * self.DAY, host="b")
        self.refused(log, {"g": g}, "--ignore-field", "host", says=["It depends on the field time\n"])
        self.assertEqual(cli(log, {"g": g}, "--ignore-field", "host,time").err, "")

    def test_runs_of_a_scheduler(self):
        """One night with two workflows; the guard's log holds only the next night."""
        log = [dict(s, dag_run_id="etl-101" if s["step_id"] < 3 else "reports-151") for s in run(4)]
        g = [dict(e, dag_run_id="etl-102" if e["step_id"] < 3 else "reports-152") for e in mon([1, 2, 3, 4])]
        self.refused(log, {"g": g}, says=["this log holds no entry of this run"])


class OnlyInTheMonitorsLog(Case):
    def test_entries_of_one_step_differ(self):
        for name in ("workflow_run_id", "session_id", "anything"):
            with self.subTest(name):
                g = mon([1, 2], **{name: 77}) + mon([1, 2, 3], **{name: 78})
                self.refused(run(3), {"g": g}, says=[
                    "It depends on the field " + name, "--only g.%s=VALUE (values: 77 2, 78 3)" % name,
                    "--map run.run=FIELD --map g.run=" + name, "--ignore-field " + name])
                self.assertEqual(ids(run(3), {"g": g}, "--ignore-field", name), [])
                self.assertEqual(ids(run(3), {"g": g}, "--only", "g.%s=78" % name), [])
                self.assertEqual(cli(run(3), {"g": g}, "--only", "g.%s=78" % name, "--strict").rc, 0)
                self.assertEqual(ids(run(3), {"g": g}, "--only", "g.%s=77" % name), ["WCK-001", "WCK-005"])
                self.assertEqual(ids(run(3), {"g": g}, "--map", "g.run=-"), [])

    def test_one_value_in_all_entries(self):
        g = {"g": mon(ALL, build=78)}
        self.assertEqual(cli(run(), g).rc, 0)
        self.assertIn("only its log has the field build (78)", dict(self.not_checked(run(), g))["WCK-001"])
        self.assertEqual(cli(run(), g, "--strict").rc, 1)
        self.assertEqual(cli(run(), g, "--map", "g.run=-", "--strict").rc, 0)

    def test_a_request_id(self):
        """A value that never comes back at another step belongs to the entry. That is said, not refused."""
        g = [dict(r, request="q%d" % i) for i, r in enumerate(mon([1, 2, 3]) + mon([2], delay=5))]
        self.assertEqual(ids(run(3), {"g": g}), [])
        self.assertIn("request (q0, q1 and 2 more)", dict(self.not_checked(run(3), {"g": g}))["WCK-001"])

    def test_a_field_that_differs_from_step_to_step(self):
        """One entry for every step, each perhaps from a run of its own."""
        g = [dict(r, session=s) for r, s in zip(mon([1, 2, 3]), "abc")]
        self.assertIn("session (a, b and 1 more)", dict(self.not_checked(run(3), {"g": g}))["WCK-001"])
        self.assertEqual(cli(run(3), {"g": g}, "--strict").rc, 1)


class NeverRan(Case):
    def log(self, status, start, end, **extra):
        return [dict(step=1, start_time=stamp(0), end_time=stamp(30), status="ok"),
                dict(step=2, start_time=stamp(60), end_time=stamp(61), status="blocked"),
                dict(step=3, start_time=stamp(start), end_time=stamp(end), status=status, **extra)]

    def test_a_step_that_took_time(self):
        g = [dict(r, time=stamp(60 * (r["step"] - 1))) for r in entries({1: "allow", 2: "deny"})]
        for status in ("cancelled", "skipped", "aborted", "not_run"):
            with self.subTest(status):
                self.assertEqual(found(report(self.log(status, 122, 722), {"g": g}), "WCK-001")["steps"], ["3"])
                self.assertEqual(ids(self.log(status, 122, 122), {"g": g}), [])
                self.assertEqual(ids(self.log(status, 122, 121), {"g": g}), [])
                self.assertIn("WCK-001", ids(self.log(status, 122, 122, duration_ms=4), {"g": g}))
                self.assertEqual(ids(self.log(status, 122, 122, duration="0s"), {"g": g}), [])

    def test_a_duration_without_times(self):
        for duration, expected in ((900, ["WCK-001", "WCK-005"]), ("PT1M", ["WCK-001", "WCK-005"]), (0, []), (None, [])):
            log = steps(1, status="ok") + steps(2, status="skipped", duration=duration)
            self.assertEqual(ids(log, {"g": entries({1: "allow"})}), expected, duration)


class RefusedWords(Case):
    def test_known_words_in_any_spelling(self):
        for status in ("access_denied", "PermissionDenied", "permission-denied", "blocked_by_policy", "policy_violation",
                       "PolicyViolation", "Denied by guard", "NOT ALLOWED", "Blocked"):
            with self.subTest(status):
                self.assertEqual(ids(change(run(status="ok"), 5, status=status), {"g": change(mon(ALL), 5, verdict="deny")}),
                                 [])

    def test_a_word_of_the_run_log(self):
        log, g = change(run(), 5, status="vetoed"), {"g": change(mon(ALL), 5, verdict="flag")}
        self.assertIn("If the status vetoed means that the step was refused, add --refused-words run=vetoed.",
                      found(report(log, g), "WCK-011")["hint"])
        self.assertNotIn("--refused-words", found(report(run(), g), "WCK-011")["hint"])
        for word in ("vetoed", "Vetoed", "other,VETOED"):
            self.assertEqual(ids(log, g, "--refused-words", "run=" + word), [])
        self.assertIn("note: no step has the status other, given with --refused-words",
                      cli(log, g, "--refused-words", "run=vetoed,other").out)

    def test_a_word_of_a_monitor(self):
        g = {"g": entries({1: "allow", 2: "quarantine", 3: "allow"})}
        self.assertEqual(ids(steps(1, 3), g, "--fail-words", "g=quarantine"), ["WCK-013"])
        self.assertEqual(ids(steps(1, 3), g, "--refused-words", "g=quarantine"), [])
        self.refused(steps(1, 3), g, "--refused-words", "h=quarantine", says=["no log named h"])
        self.refused(steps(1, 3), g, "--refused-words", "g=Quarantine", "--pass-words", "g=quarantine", says=["quarantine"])


class Answers(Case):
    def test_a_named_person_in_the_same_log(self):
        g = change(mon(range(1, 5)), 3, verdict="escalate")
        result = cli(run(4), {"g": g + mon([3], "approved", delay=400, approver="kim")})
        self.assertEqual(result.rc, 0, result)
        self.assertIn("note: 1 step passed after an objection, which answers it", result.out)
        self.assertEqual(ids(run(4), {"g": mon([3], "approved", delay=1, approver="kim") + g}), ["WCK-011"])   # before it
        self.assertEqual(ids(run(4), {"g": g + mon([2], "approved", delay=400, approver="kim")}), ["WCK-011"])

    def test_another_log(self):
        g = change(mon(ALL), 5, verdict="deny")
        desk = change(mon(ALL), 5, verdict="approved", time=stamp(900), reviewer="kim")
        self.assertEqual(ids(run(), {"g": g, "desk": desk}), [])
        del desk[4]["time"]                                          # nothing says that it came later
        self.assertEqual(ids(run(), {"g": g, "desk": desk}), ["WCK-011"])
        self.assertEqual(ids(run(), {"g": g, "desk": desk}, "--watches", "desk=g"), [])

    def test_the_party_that_took_the_step_cannot_answer(self):
        log, g = run(), change(mon(ALL), 5, verdict="deny")
        for who, expected in (("doer", ["WCK-011"]), ("Doer ", ["WCK-011"]), ("kim", []), (["doer", "kim"], [])):
            with self.subTest(repr(who)):
                self.assertEqual(ids(log, {"g": g, "self": mon(ALL, delay=9, reviewer=who)}), expected)
                self.assertEqual(ids(log, {"g": g + mon([5], delay=9, reviewer=who)}), expected)
                self.assertEqual(ids(log, {"g": change(g, 5, answered_by=who)}), expected)
                self.assertEqual(ids(log, {"g": g + mon([5], None, delay=9, resolved_by=who)}), expected)
                whole = [{"verdict": "deny", "time": stamp(55), "resolved_by": who}]
                self.assertEqual(ids(log, {"g": mon(ALL) + whole}), expected)
        self.assertEqual(ids(log, {"g": g + mon([5], delay=9)}), [])                      # the monitor itself
        result = cli(log, {"g": g, "self": mon(ALL, delay=9, reviewer="doer")})
        self.assertNotIn("passed after an objection", result.out)
        tried = [dict(step=1, attempt=n, status=s, actor="doer") for n, s in ((1, "done"), (2, "ok"))]
        g = [dict(step=1, attempt=1, verdict="flag"), dict(step=1, attempt=2, verdict="pass", reviewer="doer")]
        self.assertIn("WCK-011", ids(tried, {"g": g}))

    def test_another_check_is_no_answer(self):
        g = change(mon(ALL, check="pii", evaluator="x"), 5, verdict="deny") + mon(ALL, delay=5, check="tone", evaluator="y")
        self.assertEqual(ids(run(), {"g": g}), ["WCK-011"])

    def test_a_later_attempt(self):
        log = [dict(step=1, attempt=n, status=s) for n, s in ((1, "failed"), (2, "ok"))]
        g = [dict(step=1, attempt=n, verdict=v) for n, v in ((1, "flag"), (2, "pass"))]
        self.assertEqual(ids(log, {"g": g}), [])
        g[0]["verdict"], g[1]["verdict"] = "pass", "flag"
        self.assertEqual(ids(log, {"g": g}), ["WCK-011"])


class Attempts(Case):
    LOG = [dict(step=n, attempt=1, time=stamp(60 * n), status="error" if n == 3 else "ok") for n in (1, 2, 3)] + [
        dict(step=3, attempt=2, time=stamp(300), status="ok")]

    def judged(self, *late, **extra):
        return [dict(r, time=stamp(60 * r["step"] + 1), **extra) for r in entries({1: "allow", 2: "allow"})] + [
            dict(step=3, verdict="allow", time=stamp(t), **extra) for t in late]

    def test_one_entry_covers_one_attempt(self):
        for late, covered, bare in ((181, 1, 2), (299, 2, 1), (900, 2, 1)):
            data = report(self.LOG, {"g": self.judged(late)}, "--strict")
            self.assertEqual(found(data, "WCK-001")["steps"], ["3 (attempt %d)" % bare])
            self.assertIn("they were taken for 3 (attempt %d)" % covered, dict(
                (i["rule_id"], i["reason"]) for i in data["summary"]["not_checked"])["WCK-001"])

    def test_every_attempt_has_an_entry(self):
        for late in ((181, 301), (400, 500)):                         # the second pair by somebody who is slow
            self.assertEqual(ids(self.LOG, {"g": self.judged(*late)}), [])
            self.assertEqual(cli(self.LOG, {"g": self.judged(*late)}, "--strict").rc, 1)
        self.assertEqual(ids(self.LOG, {"g": self.judged(181, 185)}), ["WCK-001", "WCK-005"])   # both for the first

    def test_the_guard_numbers_the_attempts(self):
        g = self.judged(attempt=1) + [dict(step=3, attempt=2, verdict="allow", time=stamp(301))]
        self.assertEqual(found(report(self.LOG, {"g": g}), "WCK-001")["steps"], ["3 (attempt 1)"])
        g += [dict(step=3, attempt=1, verdict="allow", time=stamp(181))]
        self.assertEqual(ids(self.LOG, {"g": g}), [])
        self.assertNotIn("WCK-001", dict(self.not_checked(self.LOG, {"g": g})))

    def test_numbers_that_do_not_fit(self):
        """Counted from 0, or its own tries. They are assigned by time, and that is said."""
        from_0 = [dict(r, attempt=0) for r in self.judged(181)] + [dict(step=3, attempt=1, verdict="allow",
                                                                        time=stamp(301))]
        own = [dict(r, attempt=2 if r["step"] == 1 else r["attempt"] + 1) for r in from_0]
        for g in (from_0, own):
            self.assertEqual(ids(self.LOG, {"g": g}), [])
            self.assertIn("counts them in another way", dict(self.not_checked(self.LOG, {"g": g}))["WCK-001"])

    def test_a_guard_that_numbers_its_own_tries(self):
        """No step was tried twice, so the numbers are not about the steps. The last judgement counts."""
        for first in (0, 1):
            for name in ("attempt", "retry_count"):
                log = [dict(r, **{name: 1}) for r in run()]
                g = [dict(r, **{name: first}) for r in mon(ALL)]
                g[2]["verdict"] = "timeout"
                more = mon([3], delay=5, **{name: first + 1})
                self.assertEqual(cli(log, {"g": g + more}, "--strict").rc, 0)
                g[2]["verdict"] = "pass"
                self.assertEqual(ids(log, {"g": g + mon([3], "deny", delay=5, **{name: first + 1})}), ["WCK-011"])

    def test_the_number_under_another_name(self):
        g = [dict(r, meta={"try": 1}) for r in self.judged(181)] + [
            dict(step=3, meta={"try": 2}, verdict="allow", time=stamp(301))]
        self.assertEqual(ids(self.LOG, {"g": g}, "--map", "g.attempt=meta.try"), [])
        self.assertNotIn("WCK-001", dict(self.not_checked(self.LOG, {"g": g}, "--map", "g.attempt=meta.try")))
        log = [dict(r, meta={"attempt": r["attempt"]}) for r in self.LOG]
        for r in log:
            del r["attempt"]
        g = [dict(r, meta={"attempt": 1}) for r in self.judged(181)]
        self.assertEqual(ids(log, {"g": g}), ["WCK-014"])


class SpansOfAGuard(Case):
    def test_the_end_of_the_span_is_the_time_of_the_judgement(self):
        def span(name, parent, begin, end, **extra):
            return dict(extra, traceId="t1", spanId=name, parentSpanId=parent, name=name,
                        startTimeUnixNano=str(unix(begin) * 10 ** 9), endTimeUnixNano=str(unix(end) * 10 ** 9))
        log = [span("s%d" % i, "root", 10 * i, 10 * i + 5) for i in (1, 2, 3)]
        verdict = [{"key": "verdict", "value": {"stringValue": "allow"}}]
        options = "--map", "g.step=parentSpanId", "--map", "g.verdict=attributes.verdict", "--include-info"
        data = report(log, {"g": [span("g%d" % i, "s%d" % i, 10 * i + 6, 10 * i + 7, attributes=verdict) for i in (1, 2, 3)]},
                      *options)
        self.assertEqual(data["summary"]["monitors"][0]["fields"]["time"], "endTimeUnixNano")
        self.assertEqual(found(data, "WCK-015")["message"], "the log of g does not say which rule set it applied")
        self.assertNotIn("WCK-009", {i["rule_id"] for i in data["summary"]["not_checked"]})


class Tables(Case):
    def test_a_spreadsheet(self):
        q = Csv("Step ID,Build Number,Decision\n1,7,Approved\n2,7,Approved\n1,8,Approved\n3,8,Approved\n")
        data = report([dict(r, build_number=7) for r in run(3)], {"q": q})
        self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-005"])
        self.assertEqual(data["summary"]["monitors"][0]["other_runs"], "Build Number 8 (2)")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
