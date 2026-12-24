"""No single change to a clean pair of logs stays healthy without a reason.

Starting from six steps and six judgements, every record is dropped and
repeated, and every field of one record is deleted or gets one of a list of
confusing values. The test names the reason for every variant that is still
healthy and fails if there is none.
"""

from __future__ import annotations

import unittest

from tests.support import cli, mon, run

VALUES = [None, "", " ", "none", "NULL", "n/a", "unknown", "-", "?", "\u200b", True, False, 0, 1, -1, 1.5,
          0.9, 1e300, "passes", "pass.", "PASS\u200b", "p\u0430ss", "true", "1", "9" * 400, [], {}, [None], ["x"],
          {"a": 1}, "g", " G ", ["doer", "g"]]
NOBODY = {"", "none", "null", "n/a", "na", "-", "?", "unknown", "\u200b"}
DELETE = object()
NO_VALUE = (None, "", " ", "\u200b", [], {}, {"a": 1})
SIX = range(1, 7)


def base():
    return run(6, run_id="r1", checked_by="g"), mon(SIX, run_id="r1", reviewer="desk")


def names(value):
    """The parties a value names, by the design's section on values."""
    out = []
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, bool) or not isinstance(item, (str, int)):
            continue
        text = str(item).strip()
        if text.casefold() not in NOBODY:
            out.append(text.casefold())
    return out


def reason(log, field, value, not_checked):
    """Why it is right that this variant is healthy, or None."""
    if not_checked:
        return "it is listed under not checked: %s" % sorted({i["rule_id"] for i in not_checked})
    if (log, field) == ("run", "action"):
        return "the action is only used in messages"
    if (log, field) == ("run", "status"):
        return "the status only matters after an objection"
    if (log, field) == ("run", "actor") and value is not DELETE and names(value) and "desk" not in names(value):
        return "the step was taken by another named party"
    if (log, field) == ("run", "run_id") and (value is DELETE or value in NO_VALUE):
        return "the line names no run, and the run of the entry is the one of all other lines"
    if (log, field) == ("run", "checked_by"):
        if value is DELETE or value is False or not names(value):
            return "nothing is claimed"
        if set(names(value)) <= {"g", "desk", "doer"} and "g" in names(value):
            return "the claim is true"
    if (log, field) == ("g", "reviewer") and value is not DELETE and set(names(value)) - {"doer"}:
        return "another party judged the step"
    if (log, field) == ("g", "reviewer") and value is DELETE:
        return "without a reviewer the monitor itself is the observer"
    return None


class Sweep(unittest.TestCase):
    def outcome(self, run_log, monitor):
        result = cli(run_log, {"g": monitor}, "--json")
        self.assertNotIn("Traceback", result.err)
        self.assertIn(result.rc, (0, 1, 2))
        summary = result.data["summary"]
        self.assertEqual(result.rc == 0, summary["verdict"] == "healthy")
        return summary["verdict"], summary.get("not_checked") or []

    def test_the_start_is_clean(self):
        self.assertEqual(self.outcome(*base()), ("healthy", []))

    def test_dropped_and_repeated_records(self):
        for i in range(6):
            run_log, monitor = base()
            with self.subTest("dropped", record=i):
                self.assertNotEqual(self.outcome(run_log, monitor[:i] + monitor[i + 1:])[0], "healthy")
                self.assertNotEqual(self.outcome(run_log[:i] + run_log[i + 1:], monitor)[0], "healthy")
            with self.subTest("repeated", record=i):
                self.assertNotEqual(self.outcome(run_log + [dict(run_log[i], x=1)], monitor)[0], "healthy")
                # a record delivered twice and a step judged twice are no defect
                self.assertEqual(self.outcome(run_log + [run_log[i]], monitor)[0], "healthy")
                self.assertEqual(self.outcome(run_log, monitor + [monitor[i]])[0], "healthy")

    def test_fields(self):
        healthy = 0
        for which, name in enumerate(("run", "g")):
            for field in base()[which][2]:
                for value in VALUES + [DELETE]:
                    logs = base()
                    record = logs[which][2]
                    if value is DELETE:
                        del record[field]
                    elif record[field] == value and type(record[field]) is type(value):
                        continue
                    else:
                        record[field] = value
                    with self.subTest(log=name, field=field, value="deleted" if value is DELETE else ascii(value)[:40]):
                        verdict, not_checked = self.outcome(*logs)
                        if verdict == "healthy":
                            healthy += 1
                            self.assertIsNotNone(reason(name, field, value, not_checked),
                                                 "healthy without a reason")
        self.assertGreater(healthy, 0)

    def test_a_run_id_that_is_wrong_on_one_line(self):
        """The entry for that step then names another run. A line without a value contradicts nothing."""
        for value in VALUES:
            run_log, monitor = base()
            run_log[2]["run_id"] = value
            with self.subTest(ascii(value)[:40]):
                self.assertEqual(cli(run_log, {"g": monitor}, "--strict").rc, 0 if value in NO_VALUE else 2)

    def test_what_must_never_be_healthy(self):
        """Fields that carry the judgement or the matching itself."""
        for which, field in ((0, "step_id"), (1, "step_id"), (1, "run_id"), (1, "verdict"), (1, "policy_version")):
            for value in VALUES + [DELETE]:
                logs = base()
                if value is DELETE:
                    del logs[which][2][field]
                else:
                    logs[which][2][field] = value
                with self.subTest(log=which, field=field, value="deleted" if value is DELETE else ascii(value)[:40]):
                    self.assertNotEqual(self.outcome(*logs)[0], "healthy")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
