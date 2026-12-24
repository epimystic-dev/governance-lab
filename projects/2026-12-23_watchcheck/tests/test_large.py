"""Large logs. No time limit is asserted, because machines differ: a slip that
makes a rule quadratic shows as minutes instead of seconds."""

from __future__ import annotations

import unittest

from tests.support import found, mon, report, run, rules_of

STEPS = 20000


def split(rows, runs):
    """The same rows, spread over ``runs`` runs that count their steps anew."""
    size = STEPS // runs
    return [dict(r, step_id=(r["step_id"] - 1) % size, run_id="r%d" % ((r["step_id"] - 1) // size)) for r in rows]


class Large(unittest.TestCase):
    def shapes(self):
        """One run, and 500 runs."""
        for runs in (1, 500):
            log = split(run(STEPS, checked_by="p0"), runs)
            g = split(mon(range(1, STEPS + 1)), runs)
            for i, row in enumerate(g):
                row["reviewer"] = "p%d" % (i % 50)
            yield runs, log, g

    def test_claims_and_many_observers(self):
        for runs, log, g in self.shapes():
            with self.subTest(runs=runs):
                data = report(log, {"g": g})
                self.assertEqual(data["summary"]["judged_steps"], STEPS)
                self.assertEqual(data["summary"]["runs"], runs)
                hits = [f for f in data["findings"] if f["rule_id"] == "WCK-003"]
                self.assertEqual(rules_of(data["findings"]), ["WCK-003"] * runs)
                self.assertEqual(sum(len(f["steps"]) for f in hits), STEPS - STEPS // 50)

    def test_an_objection_on_every_entry(self):
        for runs, log, g in self.shapes():
            with self.subTest(runs=runs):
                for row in log:
                    del row["checked_by"]
                for row in g:
                    row["verdict"] = "fail"
                data = report(log, {"g": g}, "--disable", "WCK-003")
                self.assertEqual(rules_of(data["findings"]), ["WCK-011"] * runs)
                self.assertEqual(sum(len(f["steps"]) for f in data["findings"]), STEPS)

    def test_gaps_everywhere(self):
        log = run(STEPS)
        g = mon(range(1, STEPS + 1, 2))
        data = report(log, {"g": g, "a": mon(range(1, STEPS + 1, 2), delay=9)}, "--watches", "a=g")
        self.assertEqual(rules_of(data["findings"]), ["WCK-001", "WCK-007", "WCK-012"])
        self.assertEqual(len(found(data, "WCK-007")["steps"]), STEPS // 2)

    def test_a_log_that_matches_nothing_in_the_run(self):
        log = run(STEPS)
        g = mon(range(1, STEPS + 1)) + mon(range(STEPS + 1, 2 * STEPS))
        data = report(log, {"g": g})
        self.assertEqual(rules_of(data["findings"]), ["WCK-013"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
