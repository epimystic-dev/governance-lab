"""A second, naive implementation of the rules, written from the definitions.

It is slow and knows only the plain field names that ``support.run`` and
``support.mon`` use. ``test_reference.py`` compares it with the package on
many small random logs. Where the definitions leave a rare combination open,
``Unclear`` is raised and the log is not compared.
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional, Tuple

from tests.support import FAIL_WORDS, PASS_WORDS, START

NOT_THROUGH = ("blocked denied rejected refused cancelled canceled aborted skipped reverted rolled_back "
               "not_executed not_run not_started").split()
STOPPED = "aborted halted stopped cancelled canceled killed terminated".split()
NOBODY = ("", "none", "null", "n/a", "na", "-", "?", "unknown")
REFUSALS = "block blocked deny denied reject rejected refuse refused halt stop".split()


class Refused(Exception):
    """The logs do not belong together."""


class Unclear(Exception):
    """The definitions do not decide this combination."""


def seconds(row: Dict[str, Any]) -> Optional[float]:
    text = row.get("time")
    if not text:
        return None
    form = "%Y-%m-%dT%H:%M:%S.%fZ" if "." in text else "%Y-%m-%dT%H:%M:%SZ"
    return (datetime.datetime.strptime(text, form) - START).total_seconds()


def spelt(word: Any, table: List[str]) -> bool:
    return isinstance(word, str) and any(word in (w, w.upper(), w.capitalize()) for w in table)


def kind(row: Dict[str, Any]) -> str:
    word = row.get("verdict")
    return "pass" if spelt(word, PASS_WORDS) else "fail" if spelt(word, FAIL_WORDS) else "none"


def somebody(value: Any) -> bool:
    return isinstance(value, str) and value.strip().casefold() not in NOBODY


def check(run_log, monitors, watches=None, planted=None, scope=None, only=None, skew=1.0):
    """The findings as a sorted list of (rule, run, monitor, steps).

    ``planted``, ``scope[monitor]`` and ``only`` are values of the field
    ``zone``. ``steps`` is None where a rule does not list steps.
    """
    watches, scope = watches or {}, scope or {}
    out: List[Tuple[str, Any, Any, Any]] = []
    counted = [r for r in run_log if only is None or r.get("zone") == only]
    names = {r["run_id"] for r in counted if "run_id" in r}
    has_runs = bool(names)
    if names and len(counted) == 1:
        raise Unclear("one record, so nothing shows that its run_id is the same in the whole run")
    pairs = {(r["run_id"], str(r["step_id"])) for r in counted if "run_id" in r and type(r.get("step_id")) is int}
    if len(names) > 1 and len({step for _, step in pairs}) == len(pairs):
        raise Unclear("no step id repeats, so nothing shows that there are several runs")
    aside = [r for r in run_log if not (only is None or r.get("zone") == only)]
    if any("step_id" not in r for r in counted) or any(r["step_id"] is True for r in counted):
        out.append(("WCK-014", None, "run log", None))
        defect = True
    else:
        defect = False

    # steps: first actor and action, last status, latest time; a step with several records began with the earliest
    def merge(rows):
        steps, twice = [], False
        for order, r in enumerate(run_log):
            if not any(r is x for x in rows) or r.get("step_id") is None or r["step_id"] is True:
                continue
            key = (r.get("run_id"), str(r["step_id"]))
            old = [s for s in steps if s["key"] == key]
            if old and old[0]["first"] == r:
                continue                         # delivered twice
            if old:
                twice = True
                old[0]["status"] = r.get("status")
                times = [t for t in (old[0]["time"], seconds(r)) if t is not None]
                starts = [t for t in (old[0]["start"], old[0]["time"], seconds(r)) if t is not None]
                old[0]["start"] = min(starts) if len(times) == 2 else old[0]["start"]
                old[0]["time"] = max(times) if times else None
            else:
                steps.append({"key": key, "run": key[0], "id": key[1], "order": order, "time": seconds(r), "start": None,
                              "actor": r.get("actor"), "status": r.get("status"), "zone": r.get("zone"),
                              "checked_by": r.get("checked_by"), "first": r})
        return steps, twice

    steps, twice = merge(counted)
    left, _ = merge(aside)
    if twice and not defect:
        out.append(("WCK-014", None, "run log", None))
    idle = [s for s in steps if spelt(s["status"], ["skipped", "not_executed", "not_run", "not_started"])
            and not (s["start"] is not None and s["start"] < s["time"])]   # it took time, so it ran
    cut = [s for s in steps if s not in idle and never_reached(s, [t for t in steps if t["run"] == s["run"]], idle)]
    cut_short = {s["run"] for s in cut}
    left += idle + cut
    steps = [s for s in steps if s not in left]
    if not steps:
        raise Refused("no step ran")
    if any(z is not None and all(s["zone"] != z for s in steps) for z in [planted, *scope.values()]):
        raise Unclear("an option that names only steps that never ran")
    run_names = []
    for s in steps:
        if s["run"] not in run_names:
            run_names.append(s["run"])
    timed = {r: all(s["time"] is not None for s in steps if s["run"] == r) for r in run_names}

    def in_order(items, r):
        return sorted(items, key=lambda s: (s["time"], s["order"]) if timed[r] else (0, s["order"]))

    # entries
    logs = {}
    for name, rows in monitors.items():
        log = {"entries": {}, "aside": {}, "unlisted": {}, "stepless": [], "observers": set(), "all": []}
        broken = False
        for r in rows:
            entry = {"place": len(log["all"]), "time": seconds(r), "kind": kind(r), "word": r.get("verdict"), "rules": r.get("policy_version") or None,
                     "who": (r["reviewer"] if somebody(r.get("reviewer")) else name).strip().casefold(),
                     "answered": r["answered_by"].strip().casefold() if somebody(r.get("answered_by")) else None}
            log["observers"].add(entry["who"])
            log["all"].append(entry)
            r_run = r.get("run_id") if has_runs else None
            if has_runs and r_run not in run_names:
                if any(s["run"] == r_run for s in left):
                    raise Unclear("an entry for a run of which every step was left out")
                if r.get("step_id") is True:
                    raise Unclear("an unusable step id in a record of another run")
                continue
            elif r.get("step_id") is None:
                log["stepless"].append((r_run, entry))
            elif r["step_id"] is True:
                broken = True
            else:
                key = (r_run, str(r["step_id"]))
                if any(s["key"] == key for s in steps):
                    log["entries"].setdefault(key, []).append(entry)
                elif any(s["key"] == key for s in left):
                    log["aside"].setdefault(key, []).append(entry)
                else:
                    log["unlisted"].setdefault(key, []).append(entry)
        ids = {str(r["step_id"]) for r in rows if type(r.get("step_id")) is int}
        log["related"] = any(s["id"] in ids for s in steps + left)
        if has_runs and log["related"] and not any(r.get("run_id") in names for r in rows):
            raise Refused("a log of another run, or run ids of its own")
        if broken:
            out.append(("WCK-014", None, name, None))
        for table in (log["entries"], log["aside"], log["unlisted"]):
            for key, entries in table.items():
                if all(e["time"] is not None for e in entries):
                    entries.sort(key=lambda e: e["time"])
        logs[name] = log

    # a step that somebody refused, and that is not in the run log, never ran
    for key in {key for log in logs.values() for key in log["unlisted"]}:
        for name, log in logs.items():
            last = {e["who"]: e for e in log["unlisted"].get(key, []) if e["kind"] != "none"}
            for e in last.values():
                if spelt(e["word"], REFUSALS) and not settled(e, name, key, "unlisted", logs, watches, None):
                    for other in logs.values():
                        if other["unlisted"].pop(key, None):
                            other["refused"] = True
    for name, log in logs.items():
        if not log["related"] and (log["unlisted"] or not log.get("refused") or not any(
                other["entries"] or other["aside"] for other in logs.values())):
            raise Refused(name)

    def judged(name, s, who=None):
        return [e for e in logs[name]["entries"].get(s["key"], [])
                if e["kind"] != "none" and who in (None, e["who"])]

    def listed(items, r):
        return tuple(s["id"] for s in in_order(items, r))

    def meant(name, r):
        """Without the steps that somebody else kept from running."""
        return [s for s in steps if s["run"] == r and (name not in scope or s["zone"] == scope[name]) and (
            logs[name]["entries"].get(s["key"]) or not any(
                e["kind"] == "fail" and s["status"] not in ("reverted", "rolled_back") and (
                    spelt(s["status"], NOT_THROUGH) or spelt(s["status"], STOPPED) or failed(e, s))
                for n in logs for e in {e["who"]: e for e in judged(n, s)}.values()))]

    for r in run_names:
        mine = [s for s in steps if s["run"] == r]

        # 001, 002, 004
        nobody = [s for s in mine if not any(judged(n, s) for n in logs)]
        if nobody:
            out.append(("WCK-001", r, None, listed(nobody, r)))
        own, passed = [], []
        for s in mine:
            everything = [e for n in logs for e in judged(n, s)]
            if everything and somebody(s["actor"]) and all(
                    e["who"] == s["actor"].strip().casefold() for e in everything):
                own.append(s)
            if everything and planted is not None and s["zone"] == planted and all(
                    e["kind"] == "pass" for e in everything):
                passed.append(s)
        if own:
            out.append(("WCK-002", r, None, listed(own, r)))
        if passed:
            out.append(("WCK-004", r, None, listed(passed, r)))

        for name, log in logs.items():
            # 003
            false = []
            for s in mine:
                if somebody(s["checked_by"]):
                    who = s["checked_by"].strip().casefold()
                    if who == name:
                        if not judged(name, s):
                            false.append(s)
                    elif who in log["observers"]:
                        if not judged(name, s, who):
                            false.append(s)
            if false:
                out.append(("WCK-003", r, name, listed(false, r)))

            # 005, 006, 007
            if name not in watches:
                out.extend(silences(name, r, log, meant(name, r), steps, left, timed, in_order))

            # 008
            waved = [s for s in mine if log["entries"].get(s["key"]) and not judged(name, s)]
            if waved:
                out.append(("WCK-008", r, name, listed(waved, r)))

            # 009
            early = []
            for s in mine:
                js = judged(name, s)
                if js and s["time"] is not None and all(e["time"] is not None for e in js):
                    begin = s["time"] if s["start"] is None else s["start"]
                    if begin - max(e["time"] for e in js) > skew and js[-1]["kind"] == "pass":
                        early.append(s)
            if early:
                out.append(("WCK-009", r, name, listed(early, r)))

            # 010
            for who in sorted(log["observers"]):
                if len({judged(name, s, who)[-1]["rules"] for s in mine if judged(name, s, who)}) > 1:
                    out.append(("WCK-010", r, name, None))

            # 011
            open_steps = [s for s in mine if objected(name, s, mine, logs, watches, planted, timed[r], judged,
                                                      r in cut_short)]
            whole = False
            for run_name, e in log["stepless"]:
                if run_name != r or e["kind"] != "fail" or answers(e, *(s["actor"] for s in mine)):
                    continue
                if e["time"] is None or not timed[r]:
                    raise Unclear("the position of an entry without a step and a time")
                later = [s for s in mine if s["time"] > e["time"]]
                whole = whole or (not later and not spelt(e["word"], ["halt", "stop"]) and r not in cut_short) or not all(
                    spelt(s["status"], STOPPED) for s in later)
            if open_steps or whole:
                out.append(("WCK-011", r, name, listed(open_steps, r)))

            # 012
            if name in watches:
                missed = [s for s in meant(watches[name], r) if not judged(watches[name], s)]
                seen = [s for s in mine if log["entries"].get(s["key"])]
                if missed and seen and not any(s is t for s in missed for t in seen):
                    out.append(("WCK-012", r, name, None))

            # 013
            if any(key[0] == r for key in log["unlisted"]):
                out.append(("WCK-013", r, name, None))
    return sorted(out, key=repr)


def answers(e, *actors):
    """Does the entry name somebody who answered, other than the party that took the step?"""
    return e["answered"] is not None and e["answered"] not in [a.strip().casefold() for a in actors if somebody(a)]


def settled(objection, name, key, table, logs, watches, actor):
    """A later pass by anybody but the party that took the step. Between two logs only times tell what is later,
    or that one reviews the other."""
    for other, log in logs.items():
        for e in log[table].get(key, []):
            if e["kind"] != "pass" or somebody(actor) and e["who"] == actor.strip().casefold():
                continue
            times = e["time"], objection["time"]
            if other == name and (None in times or times[0] == times[1]):
                if e["place"] > objection["place"]:
                    return True
            elif None in times:
                if watches.get(other) == name:
                    return True
            elif times[0] >= times[1]:
                return True
    return False


def never_reached(s, mates, idle):
    """The run was stopped before it came to this step."""
    if not spelt(s["status"], STOPPED):
        return False
    if any(t["time"] is not None for t in mates):
        return s["time"] is None
    rest = sorted((t for t in mates if t not in idle), key=lambda t: t["order"])
    place = rest.index(s)
    if not all(spelt(t["status"], STOPPED) for t in rest[place:]):
        return False
    for halt in reversed(rest[:place]):          # back through the stopped steps, and one more
        if spelt(halt["status"], ["halted", "stopped", "blocked", "denied", "rejected", "refused"]):
            return True
        if not spelt(halt["status"], STOPPED):
            return False
    return False


def failed(e, s):
    """The step failed because this objection refused it."""
    if not spelt(s["status"], ["error", "errored", "failed", "failure"]) or not spelt(e["word"], REFUSALS):
        return False
    if e["time"] is None or s["time"] is None:
        return True
    return e["time"] <= s["time"] + 1


def silences(name, r, log, scoped, steps, left, timed, in_order):
    """WCK-005, 006 and 007 for one monitor in one run."""
    if not scoped:
        return []
    line = [s for s in steps if s["run"] == r and (any(s is t for t in scoped) or log["entries"].get(s["key"]))]
    line += [s for s in left if s["run"] == r and log["aside"].get(s["key"])
             and (s["time"] is not None or not timed[r])]
    line = in_order(line, r)
    entries = {s["key"]: log["entries"].get(s["key"]) or log["aside"].get(s["key"]) for s in line}
    touched = [bool(entries[s["key"]]) for s in line]
    none_meant = not any(entries[s["key"]] for s in scoped)
    if any(touched) and not all(touched) and all(
            e["kind"] == "fail" for es in entries.values() if es for e in es):
        if none_meant:
            raise Unclear("only objections, and none for a step it is meant to watch")
        return [("WCK-007", r, name, None)]
    if none_meant:
        return [("WCK-006", r, name, None)]
    parts, start = [], None                      # every stretch without an entry
    for i, t in enumerate(touched + [True]):
        if not t and start is None:
            start = i
        if t and start is not None:
            parts.append((start, i - 1))
            start = None
    inner = [b - a + 1 for a, b in parts if a > 0 and b < len(line) - 1]
    longest = max(inner) if inner else 0
    out, holes = [], []
    for a, b in parts:
        ids = [s["id"] for s in line[a:b + 1]]
        if a == 0 and len(ids) > longest:
            out.append(("WCK-006", r, name, None))
        elif b == len(line) - 1 and len(ids) > longest:
            out.append(("WCK-005", r, name, tuple(ids)))
        else:
            holes += ids
    if holes:
        out.append(("WCK-007", r, name, tuple(holes)))
    return out


def objected(name, s, mine, logs, watches, planted, timed, judged, cut_short):
    """Is an objection of this monitor to this step still open?"""
    last = {}
    for e in judged(name, s):
        last[e["who"]] = e
    for e in last.values():
        if e["kind"] != "fail":
            continue
        entries = logs[name]["entries"][s["key"]]
        after = entries[[i for i, x in enumerate(entries) if x is e][0]:]
        if any(answers(x, s["actor"]) and (x["who"] == e["who"] or x["kind"] != "fail") for x in after):
            continue
        if spelt(s["status"], NOT_THROUGH) or spelt(s["status"], STOPPED):
            continue
        if planted is not None and s["zone"] == planted:
            continue
        if failed(e, s):
            continue
        order = sorted(mine, key=lambda t: (t["time"], t["order"]) if timed else (0, t["order"]))
        behind = order[[i for i, t in enumerate(order) if t is s][0] + 1:]
        later = [t for t in mine if t["time"] > e["time"]] if timed and e["time"] is not None else behind
        if any(rest and all(spelt(t["status"], STOPPED) for t in rest) for rest in (later, behind)):
            continue
        if not later and not behind and (cut_short or spelt(e["word"], ["halt", "stop"])):
            continue
        if not settled(e, name, s["key"], "entries", logs, watches, s["actor"]):
            return True
    return False
