"""The package against a second implementation, and all patterns of silence."""

from __future__ import annotations

import itertools
import random
import re
import tempfile
import unittest

from tests import reference
from tests.support import ids, mon, report, run, stamp, write

import watchcheck

LOGS = 2000


def random_logs(rng):
    """Small logs with many defects; returns them with the settings."""
    timed = rng.random() < 0.8
    names = rng.choice([[None], [None], ["r1"], ["r1", "r2"], ["r2", "r1", "r3"]])
    settings = {"watches": {}, "planted": None, "scope": {}, "only": None}
    monitors = rng.choice([["g"], ["g"], ["g", "h"], ["g", "a"], ["g", "h", "a"]])
    rows, logs = [], {m: [] for m in monitors}
    statuses = ["done"] * 8 + ["blocked", "halted", "Aborted", "KILLED", "failed", "stop", "skipped"]
    stop_from = rng.choice([99, 99, 99, 4, 5, 6])
    for name in names:
        for i in range(1, rng.randint(1, 8) + 1):
            row = {"step_id": i, "action": "write", "zone": rng.choice("ab"),
                   "actor": rng.choice(["doer", "doer", "doer", "Desk", "g", "none"]),
                   "status": "halted" if i >= stop_from else rng.choice(statuses)}
            if name:
                row["run_id"] = name
            if timed or rng.random() < 0.9:
                row["time"] = stamp(10 * i)
            if rng.random() < 0.1:
                row["checked_by"] = rng.choice(["g", "Desk", "nobody-known", "n/a"])
            if rng.random() < 0.04:
                row["step_id"] = True
            if rng.random() > 0.04:
                rows.append(row)
                if rng.random() < 0.05:
                    again = dict(row, status=rng.choice(statuses))
                    if "time" in again:
                        again["time"] = stamp(10 * i + 1)
                    rows.append(again)
    if timed:
        rng.shuffle(rows)
    for m in monitors:
        density = rng.choice([1.0, 0.9, 0.6, 0.3])
        delay = rng.choice([2, 2, 2, 3, -0.5, -3])
        words = rng.choice([["pass"], ["pass"] * 6 + ["fail", "timeout"], ["pass", "Fail", None, "meh", "OK"],
                            ["fail"], ["deny", "allow"], ["Stop", "allow", "allow"]])
        versions = rng.choice([["v1"], ["v1"], ["v1"], ["v1"] * 9 + ["v2"], ["v1"] * 9 + [None], [None]])
        people = rng.choice([[None], [None], ["desk"] if m == "g" else [None],
                             ["desk", "lamp", None] if m == "g" else [None]])
        with_times = rng.random() < 0.85
        for name in names + (["zz"] if name and rng.random() < 0.3 else []):
            for i in range(1, 9 + rng.choice([0, 0, 0, 1])):
                if i == 9 and rng.random() < 0.8:
                    continue
                for turn in range(rng.choice([1, 1, 1, 2])):
                    if rng.random() > density:
                        continue
                    row = {"step_id": i, "verdict": rng.choice(words)}
                    if name:
                        row["run_id"] = name
                    if with_times or rng.random() < 0.5:
                        row["time"] = stamp(10 * i + delay + turn * 0.25)
                    version, person = rng.choice(versions), rng.choice(people)
                    if version:
                        row["policy_version"] = version
                    if person:
                        row["reviewer"] = person
                    if rng.random() < 0.05:
                        row["answered_by"] = rng.choice(["lead", "none", "doer"])
                    if rng.random() < 0.01:
                        row["step_id"] = True
                    if rng.random() < 0.02:
                        del row["step_id"]
                    logs[m].append(row)
    if "a" in monitors and rng.random() < 0.8:
        settings["watches"]["a"] = "g"
    zones = {r["zone"] for r in rows if r["step_id"] is not True}
    if rng.random() < 0.15 and "a" in zones:
        settings["planted"] = "a"
    if rng.random() < 0.15 and "b" in zones:
        settings["scope"]["g"] = "b"
    elif rng.random() < 0.15 and zones == {"a", "b"} and not settings["planted"]:
        settings["only"] = "a"
    return rows, logs, settings


class AgainstTheReference(unittest.TestCase):
    def package(self, folder, rows, logs, settings):
        options = watchcheck.Options(
            watches=dict(settings["watches"]),
            planted=[("zone", (settings["planted"],))] if settings["planted"] else [],
            scope=[(m, "zone", (z,)) for m, z in settings["scope"].items()],
            only=[("run", "zone", (settings["only"],))] if settings["only"] else [])
        result = watchcheck.check(write(folder, "run", rows),
                                  {m: write(folder, m, log) for m, log in logs.items()}, options)
        out = []
        for f in result.findings:
            if f.rule_id == "WCK-015":
                continue
            silent = f.rule_id in ("WCK-006", "WCK-010", "WCK-012", "WCK-013", "WCK-014") or (
                f.rule_id == "WCK-007" and "logged only objections" in f.message)
            name = None if f.rule_id in ("WCK-001", "WCK-002", "WCK-004") else f.monitor
            if f.rule_id == "WCK-014" and name not in logs:
                name = "run log"
            out.append((f.rule_id, None if f.rule_id == "WCK-014" else f.run, name,
                        None if silent else tuple(f.steps)))
        return sorted(out, key=repr)

    def test_random_logs(self):
        rng = random.Random(20261223)
        compared, seen, refused = 0, set(), 0
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            for number in range(LOGS):
                rows, logs, settings = random_logs(rng)
                usable = [r for r in rows if r["step_id"] is not True and (
                    not settings["only"] or r["zone"] == settings["only"])]
                if not usable or not all(logs.values()):
                    continue
                if settings["only"] and settings["watches"]:
                    continue                     # which entries of a review count is left open
                if not all(any("step_id" in r and r["step_id"] is not True for r in log)
                           for log in logs.values()):
                    continue
                try:
                    want = reference.check(rows, logs, **settings)
                except reference.Unclear:
                    continue
                except reference.Refused:
                    refused += 1
                    with self.subTest(number), self.assertRaises(watchcheck.InputError):
                        self.package(folder, rows, logs, settings)
                    continue
                compared += 1
                seen |= {w[0] for w in want}
                got = self.package(folder, rows, logs, settings)
                if got != want:
                    self.fail("log %d differs\npackage:   %r\nreference: %r\nsettings: %r\nrun: %r\nmonitors: %r"
                              % (number, [g for g in got if g not in want], [w for w in want if w not in got],
                                 settings, rows, logs))
        self.assertGreater(compared, LOGS * 0.6)
        self.assertEqual(seen, {"WCK-%03d" % i for i in range(1, 15)})


class Silences(unittest.TestCase):
    """Which silences are a stop, a late start or a hole, for every pattern."""

    LENGTH = 9

    @staticmethod
    def expected(pattern):
        head = len(pattern) - len(pattern.lstrip("."))
        tail = len(pattern) - len(pattern.rstrip("."))
        longest = max([len(p) for p in re.findall(r"\.+", pattern.strip("."))] + [0])
        out = []
        if tail > longest:
            out.append("WCK-005")
        if head > longest:
            out.append("WCK-006")
        if longest or 0 < head <= longest or 0 < tail <= longest:
            out.append("WCK-007")
        return out

    def test_the_helper(self):
        for pattern, want in (("xxxxxx....", ["WCK-005"]), ("....xxxxxx", ["WCK-006"]),
                              ("xx.xx..xxx", ["WCK-007"]), ("..x.xx..", ["WCK-005", "WCK-006", "WCK-007"]),
                              (".x.x.", ["WCK-007"]), ("xxx", [])):
            self.assertEqual(self.expected(pattern), want)

    def test_the_picture(self):
        for pattern in ("xxxxxx....", "....xxxxxx", "xx.xx..xxx", "..x.xx..", ".x.x."):
            with self.subTest(pattern):
                n = len(pattern)
                g = mon([i for i, c in enumerate(pattern, 1) if c == "x"])
                self.assertEqual(ids(run(n), {"g": g, "h": mon(range(1, n + 1))}), self.expected(pattern))

    def test_every_pattern(self):
        """One run for every pattern, all in one pair of logs."""
        log, g, h, want = [], [], [], {}
        for n in range(1, self.LENGTH + 1):
            for cells in itertools.product("x.", repeat=n):
                pattern = "".join(cells)
                if "x" not in pattern:
                    continue
                log += run(n, run_id=pattern)
                h += mon(range(1, n + 1), run_id=pattern)
                g += mon([i for i, c in enumerate(pattern, 1) if c == "x"], run_id=pattern)
                want[pattern] = self.expected(pattern)
        got = {pattern: [] for pattern in want}
        steps = {pattern: [] for pattern in want}
        for f in report(log, {"g": g, "h": h})["findings"]:
            self.assertEqual(f["monitor"], "g")
            got[f["run"]].append(f["rule_id"])
            steps[f["run"]] += f["steps"]
        for pattern in want:
            self.assertEqual(sorted(got[pattern]), want[pattern], pattern)
            if "WCK-006" not in want[pattern]:
                self.assertEqual(sorted(steps[pattern]),
                                 [str(i) for i, c in enumerate(pattern, 1) if c == "."], pattern)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
