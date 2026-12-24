"""The rules, one function each, and the scan that applies them.

A rule reads the matched logs (a Case) and yields findings. It never reads a clock.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple, Union

from . import fields as F
from .io_utils import plain
from .model import Case, Entry, Monitor, Step, last_words, named, passed_later
from .types import IN_JSON, Finding, InputError, Rule, ScanResult, Severity, Verdict, count, few, short

HIGH, MEDIUM, INFO = Severity.HIGH, Severity.MEDIUM, Severity.INFO

Check = Callable[[Case], Iterator[Finding]]
Run = Optional[str]
ALL_RULES: List[Rule] = []
CHECKS: Dict[str, Check] = {}


def _rule(rule_id: str, severity: Severity, title: str, description: str) -> Callable[[Check], Check]:
    def register(check: Check) -> Check:
        ALL_RULES.append(Rule(rule_id, severity, title, description))
        CHECKS[rule_id] = check
        return check
    return register


def _finding(rule_id: str, message: str, hint: str, monitor: Optional[str] = None, run: Run = None,
             steps: Iterable[Union[Step, str]] = ()) -> Finding:
    severity = next(r.severity for r in ALL_RULES if r.id == rule_id)
    ids = [s if isinstance(s, str) else s.id for s in sorted(steps, key=lambda s: 0 if isinstance(s, str) else s.rank)]
    return Finding(rule_id, severity, message, hint, monitor, run, tuple(ids))


def _duration(ns: int) -> str:
    seconds = ns // 10 ** 9
    for unit, part, text in (86400, 3600, "%d d %d h"), (3600, 60, "%d h %02d min"), (60, 1, "%d min %02d s"):
        if seconds >= unit:
            return text % (seconds // unit, seconds % unit // part)
    return "%.1f s" % (ns / 10 ** 9)


def _step_list(steps: Iterable[Step]) -> str:
    """Three or more neighbours in the log are joined: 8, 22, 32 to 40."""
    groups: List[List[Step]] = []
    for s in sorted(steps, key=lambda s: s.rank):
        if groups and s.rank == groups[-1][-1].rank + 1:
            groups[-1].append(s)
        else:
            groups.append([s])
    parts: List[Tuple[str, int]] = []
    for g in groups:
        parts += [("%s to %s" % (short(g[0].id), short(g[-1].id)), len(g))] if len(g) > 2 else [
            (short(s.id), 1) for s in g]
    shown = 3 if any(len(s.id) > 20 for g in groups[:6] for s in g) else 6  # long ids say little
    rest = sum(n for _, n in parts[shown:])
    return ", ".join(text for text, _ in parts[:shown]) + (" and %d more %s" % (rest, IN_JSON) if rest else "")


def _counts(values: Iterable[str]) -> str:
    """The most frequent values with their numbers: update 4, delete 2."""
    top = sorted(Counter(values).items(), key=lambda item: (-item[1], item[0]))
    rest = sum(n for _, n in top[5:])
    return ", ".join("%s %d" % (short(v), n) for v, n in top[:5]) + (", other %d" % rest if rest else "")


def _one(items: Union[int, Sequence[Step]], singular: str, plural: str) -> str:
    return singular if (items if isinstance(items, int) else len(items)) == 1 else plural


def _unjudged(case: Case, run: Run) -> List[Step]:
    return [s for s in case.runs[run] if not any(m.judgements(s) for m in case.monitors)]


def _watched(case: Case) -> Iterator[Tuple[Run, List[Step], Monitor]]:
    return ((run, steps, m) for run, steps in case.runs.items() for m in case.monitors)


def _all_judgements(case: Case, step: Step) -> List[Entry]:
    return [e for m in case.monitors for e in m.judgements(step)]


def _judgements_of(case: Case, m: Monitor) -> List[Tuple[Step, Entry]]:
    return [(s, e) for steps in case.runs.values() for s in steps for e in m.judgements(s)]


def _checkers(case: Case) -> Set[str]:
    """Everybody whose judgements are in the logs, by the name of a log or of an observer."""
    return {F.fold(m.name) for m in case.monitors}.union(*(m.named for m in case.monitors))


def _in_scope(case: Case, m: Monitor, steps: List[Step]) -> List[Step]:
    """The steps that a monitor is meant to watch. Where another one kept the step from running there is no
    result to look at, so nobody else needs an entry."""
    rules = [(path, frozenset(values)) for name, path, values in case.options.scope if name == m.name]
    return [s for s in steps if all(s.matches(path, values) for path, values in rules)
            and (m.on(s) or not any(_stopped_it(case, e, s) for e in last_words(_all_judgements(case, s))))]


def gaps(length: int, touched: Sequence[int]) -> Tuple[int, int, List[Tuple[int, int]]]:
    """(steps missing at the start, steps missing at the end, holes), from the sorted positions that have an entry;
    there has to be one. A silence at an end is a late start or an early stop only if it is longer than every
    silence between two entries. Otherwise it is one more hole."""
    first, last = touched[0], touched[-1]
    holes = [(a + 1, b - 1) for a, b in zip(touched, touched[1:]) if b - a > 1]
    longest = max((b - a + 1 for a, b in holes), default=0)
    head, tail = first, length - 1 - last
    if 0 < head <= longest:
        head, holes = 0, [(0, first - 1)] + holes
    if 0 < tail <= longest:
        tail, holes = 0, holes + [(last + 1, length - 1)]
    return head, tail, holes


class _Timeline:
    """The steps of a run that a monitor is meant to watch, and the others it has an entry for. They count
    because they show that the monitor was awake at that point, although nobody asked about them."""

    def __init__(self, case: Case, m: Monitor, run: Run):
        self.run, self.monitor, self.timed = run, m, case.timed[run]
        self.scoped = _in_scope(case, m, case.runs[run])
        wanted = set(self.scoped)
        self.steps = self.scoped + [s for s in case.runs[run] if s not in wanted and m.on(s)]
        self.steps += [s for s in m.left_out_steps.get(run, ()) if s.time is not None or not self.timed]
        self.steps.sort(key=lambda s: (s.time if self.timed else 0, s.record.index))
        self.touched = [i for i, s in enumerate(self.steps) if m.on(s)]
        self.empty = not any(m.on(s) for s in self.scoped)
        self.only_objections = (len(self.touched) < len(self.steps)
                                and all(e.objects for i in self.touched for e in m.on(self.steps[i])))
        self.gaps = (0, 0, []) if self.empty or self.only_objections else gaps(len(self.steps), self.touched)


def _timelines(case: Case) -> Iterator[_Timeline]:
    lines = (_Timeline(case, m, run) for run, _, m in _watched(case) if not m.watches)
    return (line for line in lines if line.scoped)


@_rule("WCK-001", HIGH, "steps with no judgement from anyone",
       "Fires when a step has no judgement by any monitor of any level.")
def _nobody(case: Case) -> Iterator[Finding]:
    for run, steps in case.runs.items():
        bare = _unjudged(case, run)
        if not bare:
            continue
        text = "%d of %s %s no judgement from anyone: %s" % (
            len(bare), count(len(steps), "step"), _one(bare, "has", "have"), _step_list(bare))
        actions = [s.action for s in bare if s.action]
        if actions:
            text += ". By %s: %s" % (case.fields["action"], _counts(actions))
        seen = sum(1 for s in bare if any(m.on(s) for m in case.monitors))
        if seen:
            which = "%d of them" % seen if seen < len(bare) else "It is" if seen == 1 else "All of them"
            text += ". %s in a monitor's log, but without a judgement" % which
        hint = ("Look at these steps now, or give the log of the monitor that did. To ask only about the steps that "
                "matter most, use --only run.FIELD=VALUE.")
        for m in case.monitors:
            paths = list(dict.fromkeys(path for s in bare for path in m.turned_away.get(s, ())))
            if paths:
                them = ("", "it does") if len(paths) == 1 else ("s", "they do")
                hint += (" %s has entries for %d of them that differ from the run log in the field%s %s; if %s not "
                         "name the run, add %s." % (m.name, sum(s in m.turned_away for s in bare), them[0],
                             ", ".join(paths), them[1], m.compare_only(k for k in m.links if k.path not in paths)))
        yield _finding("WCK-001", text, hint, run=run, steps=bare)


@_rule("WCK-002", HIGH, "steps judged only by the party that took them",
       "Fires when a step has a judgement and every judgement on it comes from the party that took it.")
def _only_self(case: Case) -> Iterator[Finding]:
    for run, steps in case.runs.items():
        judged = [(s, _all_judgements(case, s)) for s in steps]
        hit = [s for s, judgements in judged if judgements and all(_took(e, s) for e in judgements)]
        if hit:
            yield _finding("WCK-002", "%s %s judged only by the party that took %s: %s"
                           % (count(len(hit), "step"), _one(hit, "was", "were"), _one(hit, "it", "them"),
                              _step_list(hit)),
                           "Have another party judge them. If two parties share one name in the logs, map a "
                           "field that tells them apart.", run=run, steps=hit)


@_rule("WCK-003", HIGH, "the run log claims a check that the checker's log does not show",
       "Fires when the run log says that a monitor, or an observer in its log, checked a step, and that "
       "checker has no judgement on it.")
def _claimed(case: Case) -> Iterator[Finding]:
    for run, steps, m in _watched(case):
        names = {F.fold(m.name), *m.named}
        hit = [s for s in steps if s.checked_by and not names.isdisjoint(_unproven(case, s))]
        if hit:
            yield _finding("WCK-003", "the run log says that %s checked %s, but %s has no judgement on %s: %s"
                           % (m.name, count(len(hit), "step"), m.path, _one(hit, "it", "them"), _step_list(hit)),
                           "Trust the checker's own record. Find out who wrote the claim, and whether part of the "
                           "checker's log is missing.", m.name, run, hit)


def _unproven(case: Case, s: Step) -> Set[str]:
    """Who checked the step as the run log says, and has no judgement on it in any log."""
    judges = {name for m in case.monitors for name in m.left_out_judges.get(s, ())}
    judges.update(F.fold(m.name) for m in case.monitors if m.judgements(s))
    return {F.fold(n) for n in s.checked_by}.difference(judges, *(e.observers for e in _all_judgements(case, s)))


@_rule("WCK-004", HIGH, "a planted fault that nobody objected to",
       "Fires when a step that --planted names has a judgement and every judgement on it is a pass.")
def _planted(case: Case) -> Iterator[Finding]:
    for run, steps in case.runs.items():
        judged = [(s, _all_judgements(case, s)) for s in steps if s in case.planted]
        hit = [s for s, judgements in judged if judgements and not any(e.objects for e in judgements)]
        if hit:
            yield _finding("WCK-004", "%s %s passed by everyone who judged %s: %s"
                           % (count(len(hit), "planted fault"), _one(hit, "was", "were"), _one(hit, "it", "them"),
                              _step_list(hit)),
                           "The monitor was there but did not see. Until it objects to a fault like this one, "
                           "its other passes say little.", run=run, steps=hit)


@_rule("WCK-005", MEDIUM, "a monitor's record stops before the run does",
       "Fires when the silence after a monitor's last entry is longer than every silence between two of them.")
def _stopped(case: Case) -> Iterator[Finding]:
    for line in _timelines(case):
        tail = line.gaps[1]
        if tail:
            name, last = line.monitor.name, line.steps[-tail - 1]
            took = " (%s)" % _duration(line.steps[-1].time - last.time) if line.timed else ""
            yield _finding("WCK-005", "the last entry of %s is for step %s; the run went on for %s%s"
                           % (name, short(last.id), count(tail, "more step"), took),
                           "Find out why %s fell silent. A heartbeat, or a run that halts when its monitor "
                           "does, would have shown it at the time." % name, name, line.run, line.steps[-tail:])


@_rule("WCK-006", MEDIUM, "a monitor's record begins late, or is empty for the run",
       "Fires when the silence before a monitor's first entry is longer than every silence between two of them, "
       "or when it has no entry for any step it is meant to watch.")
def _late(case: Case) -> Iterator[Finding]:
    for line in _timelines(case):
        name, head = line.monitor.name, line.gaps[0]
        if line.empty:
            yield _finding("WCK-006", "%s has no entry for any of the %s" % (name, count(len(line.scoped), "step")),
                           "Check that %s was switched on for this run. An empty record is not a clean one." % name,
                           name, line.run, line.scoped)
        elif head:
            yield _finding("WCK-006", "the first entry of %s is for step %s; %s came before it"
                           % (name, short(line.steps[head].id), count(head, "step")),
                           "Start %s before the run, or let it work through the earlier steps." % name,
                           name, line.run, line.steps[:head])


@_rule("WCK-007", MEDIUM, "a monitor's record has holes",
       "Fires when there are steps without an entry between two entries of a monitor, or at an end if that "
       "silence is no longer than one in between; and when a monitor logged only objections.")
def _holes(case: Case) -> Iterator[Finding]:
    for line in _timelines(case):
        name, holes = line.monitor.name, line.gaps[2]
        if line.only_objections and not line.empty:
            missed = [s for s in line.steps if not line.monitor.on(s)]
            yield _finding("WCK-007", "%s logged only objections (%d) and nothing for the other %s"
                           % (name, len(line.touched), count(len(missed), "step")),
                           "A log of objections cannot show that the quiet steps were looked at. Let %s "
                           "write one line for every step it looks at." % name, name, line.run, missed)
        elif holes:
            missed = [s for a, b in holes for s in line.steps[a:b + 1]]
            # A long list that WCK-001 has just printed is not printed again.
            same = len(missed) > 6 and "WCK-001" not in case.options.disabled and missed == _unjudged(case, line.run)
            yield _finding("WCK-007", "%s has no entry for %s in %s: %s"
                           % (name, count(len(missed), "step"), count(len(holes), "place"),
                              "the same as in WCK-001" if same else _step_list(missed)),
                           "Look for dropped events or a filter. If %s is meant to watch only some steps, say "
                           "which: --scope %s.FIELD=VALUE. If it judges a sample, ask only about the steps that "
                           "must not be missed: --only run.FIELD=VALUE." % (name, name), name, line.run, missed)


@_rule("WCK-008", MEDIUM, "a monitor has entries without a judgement",
       "Fires when a monitor has an entry for a step and none of its entries for that step is a pass or an "
       "objection. If the entries name several checks, each check counts by itself.")
def _no_judgement(case: Case) -> Iterator[Finding]:
    for run, steps, m in _watched(case):
        empty = {s: found for s in steps for found in [_without_result(m.on(s))] if found}
        if empty:
            hit = list(empty)
            words = _counts(("%s: " % short(e.check) if e.check else "") + (e.word or "(no verdict)")
                            for found in empty.values() for e in found)
            part = "" if all(not m.judgements(s) for s in hit) else " by one of its checks"
            yield _finding("WCK-008", "%s has an entry but no judgement%s for %s: %s (%s)"
                           % (m.name, part, count(len(hit), "step"), _step_list(hit), words),
                           _verdict_hint(m, [e for s in hit for e in m.on(s) if not e.judged],
                                         m.name in case.options.pass_range), m.name, run, hit)


def _without_result(entries: Sequence[Entry]) -> List[Entry]:
    """The last entry of every check of a step that never came to a judgement. An entry that names no check is a try
    that failed before one was chosen, so any judgement settles it."""
    settled = {e.check for e in entries if e.judged}
    last = {e.check: e for e in entries}
    return [e for check, e in last.items() if check not in settled and not (check is None and settled)]


def _verdict_hint(m: Monitor, entries: List[Entry], ranged: bool) -> str:
    unknown = list(dict.fromkeys(e.word for e in entries if e.meaning == F.UNKNOWN))
    if unknown:
        scores = ("--pass-range reads JSON numbers and cells of a CSV file, not numbers written as text" if ranged
                  else "for scores, --pass-range %s=LOW:HIGH" % m.name)
        return ("Not known as a verdict: %s. If it means a pass, add --pass-words %s=WORD; if it means "
                "an objection, --fail-words %s=WORD; %s."
                % (few([short(w) for w in unknown], 5), m.name, m.name, scores))
    if any(e.let_through for e in entries):
        return ("The check failed and the step was let through. Decide what a run should do when its monitor fails. "
                "If the field speaks of something other than the check, add %s."
                % " or ".join("--map %s.%s=-" % (m.name, role) for role in ("status", "error") if m.fields[role]))
    return "The steps went on although nobody had judged them. Decide what a run should do when its monitor fails."


@_rule("WCK-009", MEDIUM, "steps judged before they happened",
       "Fires when the latest judgement of a monitor on a step is a pass and dated earlier than the step (its "
       "start, if the log has one) by more than --clock-skew. The step still counts as judged.")
def _too_early(case: Case) -> Iterator[Finding]:
    for run, steps, m in _watched(case):
        leads: Dict[Step, int] = {}
        for s in steps:
            times = [e.time for e in m.judgements(s)]
            if s.time is not None and times and None not in times and not m.judgements(s)[-1].objects and (
                    s.begin - max(times) > case.options.tolerance):
                leads[s] = s.begin - max(times)
        if leads:
            least, most = _duration(min(leads.values())), _duration(max(leads.values()))
            yield _finding("WCK-009", "%s judged %s before the run log says %s happened (%s earlier): %s"
                           % (m.name, count(len(leads), "step"), _one(len(leads), "it", "they"),
                              most if least == most else "%s to %s" % (least, most), _step_list(leads)),
                           "It can have seen the request, not the result. That is how a gate works; then "
                           "something else has to look at the results. If the run log dates its steps by "
                           "their end, map the start too: --map run.start=FIELD. If the clocks differ, use "
                           "--clock-skew.", m.name, run, leads)


@_rule("WCK-010", MEDIUM, "one run judged under more than one rule set",
       "Fires when the last judgements of one observer on the steps of a run name different rule sets, or "
       "some name one and others none.")
def _changed_rules(case: Case) -> Iterator[Finding]:
    for run, steps, m in _watched(case):
        # For each observer and check: the steps it judged (as keys, in run order) by the rule set it named.
        tables: Dict[object, Dict[Optional[str], Dict[Step, None]]] = {}
        for s in steps:
            for e in last_words(m.judgements(s)):
                tables.setdefault(e.source, {}).setdefault(e.rules, {})[s] = None
        for table in [t for t in tables.values() if len(t) > 1]:
            parties = len({e.observers for group in case.runs.values() for s in group for e in m.on(s)})
            who = m.name if parties == 1 else "one of the %d observers in the log of %s" % (parties, m.name)
            parts = ["%s for %s (first at step %s)" % ("none named" if rules is None else short(rules),
                                                       count(len(judged), "step"), short(next(iter(judged)).id))
                     for rules, judged in list(table.items())[:5]]
            if len(table) > 5:
                parts.append("and %d more" % (len(table) - 5))
            hint = "Judge the whole run again under one rule set, or note why both apply."
            if len(table) > 2:  # so many are more likely the names of the rules that matched
                hint = ("If %s names the rule that matched and not the version of the rules, add --map %s.rules=-. "
                        "Otherwise judge the whole run again under one rule set, or note why all of them apply."
                        % (m.fields["rules"], m.name))
            yield _finding("WCK-010", "%s judged one run under %s: %s"
                           % (who, count(len(table), "rule set"), "; ".join(parts)), hint,
                           m.name, run, {s for judged in table.values() for s in judged})


@_rule("WCK-011", MEDIUM, "objections without an answer",
       "Fires when the last judgement of an observer on a step is an objection and no answer is on record: no name, no "
       "step status, no failure of a step that was refused, no stop, no later pass. Who took the step cannot answer.")
def _unanswered(case: Case) -> Iterator[Finding]:
    everybody = _actors(*(s for steps in case.runs.values() for s in steps))
    for m in case.monitors:
        # Under None are the objections that name no run; they belong to a run only if there is one.
        adrift = 0 if None in case.runs else len(_open(m.stepless.get(None, ()), everybody))
        if adrift:
            yield _finding("WCK-011", "%s objected %s without naming a step or a run, and no answer is on record"
                           % (m.name, "once" if adrift == 1 else "%d times" % adrift),
                           "Let every entry name its run and its step.", m.name)
    for run, steps, m in _watched(case):
        followed_by = _followers(steps, case.timed[run], run in case.cut_short)
        hit, longest, unread = [], 0, False
        for pos, s in enumerate(steps):
            objections = _open_objections(case, m, s)
            unread = unread or any(e.unread_answer for e in objections)
            after = followed_by(objections, pos) if objections else None
            if after is not None:
                hit.append(s)
                longest = max(longest, after)
        what = ["%s (%s)" % (count(len(hit), "step"), _step_list(hit))] if hit else []
        if any(followed_by([e], None) is not None for e in _open(m.stepless.get(run, ()), _actors(*steps))):
            what.append("the run as a whole")
        if not what:
            continue
        hint = ("Seeing a problem does not correct it. Record who decided what: a name in a field mapped with "
                "--map %s.answered_by=FIELD, a step status such as blocked, or a later pass." % m.name)
        if unread:
            field = m.fields["answered_by"]
            hint += (" The field %s holds something that is no name; if the name is inside it, add --map "
                     "%s.answered_by=%s.FIELD." % (field, m.name, field))
        word = next((s.said for s in hit if s.status and s.status not in F.STATUS_WORDS), None)
        if word:
            hint += (" If the status %s means that the step was refused, add --refused-words run=%s."
                     % (short(word), short(word)))
        yield _finding("WCK-011", "%s objected to %s and no answer is on record%s" % (m.name, " and to ".join(what),
                          "; the run went on for %s" % count(longest, "more step") if longest else ""),
                       hint, m.name, run, hit)


def _took(e: Entry, s: Step) -> bool:
    """Did the party that judged the step also take it, and nobody else judge with it?"""
    return _actors(s).issuperset(e.observers) and not e.unread


def _actors(*steps: Step) -> Set[str]:
    return {F.fold(a) for s in steps for a in s.actors}


def _open(entries: Iterable[Entry], actors: Set[str]) -> List[Entry]:
    """The objections that name nobody else than the actors as the one who answered."""
    return [e for e in entries if e.objects and e.answers <= actors]


def _open_objections(case: Case, m: Monitor, s: Step) -> List[Entry]:
    """The objections that are the last word of their observer on the step, unless something answers them."""
    if s in case.planted or s.status in F.UNDONE:
        return []
    unnamed = set(_without_a_name(m.on(s), _actors(s)))
    passes = _passes(case, s) if unnamed else []
    return [e for e in last_words(m.judgements(s)) if e in unnamed and not _stopped_it(case, e, s)
            and not passed_later(e, m, passes)]


def _passes(case: Case, s: Step) -> List[Tuple[Monitor, List[Entry]]]:
    """All passes for a step and for later attempts of it, except by the party that took it."""
    return [(m, [e for x in (s, *s.later) for e in m.judgements(x) if not (e.objects or _took(e, x))])
            for m in case.monitors]


def _without_a_name(entries: Sequence[Entry], actors: Set[str]) -> Iterator[Entry]:
    """The objections with no name for an answer in the entry itself or in a later one. The name in the
    objection of somebody else answers only that one, and the name of an actor none."""
    sources = set()
    for e in reversed(entries):
        answered = not e.answers <= actors
        if answered and not e.objects:
            return
        if answered:
            sources.add(e.source)
        elif e.objects and e.source not in sources:
            yield e


def _stopped_it(case: Case, e: Entry, s: Step) -> bool:
    """Did the objection keep the step from running, as far as the status of the step shows?"""
    return e.objects and (s.status in F.NOT_DONE or _made_it_fail(case, e, s))


def _made_it_fail(case: Case, e: Entry, s: Step) -> bool:
    """A call that a gate refused is often logged as an error. A judge who objects to a failed step afterwards
    is still owed an answer, and so is one whose word does not refuse."""
    return e.refuses and s.status in F.STEP_FAILED and (
        e.time is None or s.time is None or e.time <= s.time + case.options.tolerance)


def _followers(steps: List[Step], timed: bool,
               cut_short: bool) -> Callable[[List[Entry], Optional[int]], Optional[int]]:
    """How many steps followed the objections; None if nothing followed but the stop of the run. Without times the
    position of the step decides, and an objection to the whole run has none. The position also counts if an
    objection was logged late: all steps behind it may be the stop."""
    times = [s.time for s in steps] if timed else []
    ending = 0  # steps at the very end whose status says that the run was stopped
    while ending < len(steps) and steps[-1 - ending].status in F.STOPPED:
        ending += 1

    def followers(objections: List[Entry], pos: Optional[int]) -> Optional[int]:
        raised = [e.time for e in objections]
        behind = 0 if pos is None else len(steps) - 1 - pos
        after = len(times) - bisect_right(times, min(raised)) if timed and None not in raised else behind
        if 0 < after <= ending or 0 < behind <= ending:
            return None
        if after == 0 and behind == 0 and (cut_short or all(plain(e.word or "") in F.HALTING for e in objections)):
            return None  # it asked for a halt or the run was stopped, and nothing came after it
        return after
    return followers


@_rule("WCK-012", MEDIUM, "a review of a monitor that never reaches what the monitor missed",
       "Fires when a monitor missed steps it is meant to watch, and its reviewer has entries for the run but "
       "none for a step that was missed.")
def _blind_review(case: Case) -> Iterator[Finding]:
    by_name = {m.name: m for m in case.monitors}
    for run, steps, reviewer in _watched(case):
        m = by_name.get(reviewer.watches)
        missed = [s for s in _in_scope(case, m, steps) if not m.judgements(s)] if m else []
        looked = sum(1 for s in steps if reviewer.on(s))
        if missed and looked and not any(reviewer.on(s) for s in missed):
            yield _finding("WCK-012", "%s missed %s, and none of them is among the %s that %s looked at"
                           % (m.name, count(len(missed), "step"), count(looked, "step"), reviewer.name),
                           "Draw what %s looks at from the run log, not from the log of %s. A review that "
                           "starts from what was judged cannot find what was left out." % (reviewer.name, m.name),
                           reviewer.name, run, missed)


@_rule("WCK-013", MEDIUM, "a monitor knows steps that the run log does not list",
       "Fires when a monitor has entries for this run with a step id that the run log does not have. If the last "
       "word of a party on the step refused it, such as deny, they are only counted: a refused step never ran.")
def _unlisted(case: Case) -> Iterator[Finding]:
    for m in case.monitors:
        for run, items in m.unlisted.items():
            ids = list(dict.fromkeys(step_id for step_id, _ in items))
            text = "%s has entries for %s that the run log does not list: %s" % (
                m.name, count(len(ids), "step"), few([short(i) for i in ids], 6))
            objections = sum(1 for _, e in items if e.objects)
            if objections:
                text += ". %d of the entries %s" % (objections, _one(objections, "is an objection", "are objections"))
            yield _finding("WCK-013", text, "Either the run log leaves steps out, or the log of %s also covers other "
                                            "runs; then map the run: --map %s.run=FIELD." % (m.name, m.name),
                           m.name, run, ids)


_TIME_HINTS = {
    F.NO_OFFSET: "Add --time-format {log}=utc if the times are UTC",
    F.NO_UNIT: "Add --time-format {log}=s, ms, us or ns",
    F.NOT_A_TIME: "A time looks like 2026-12-14T02:00:00Z, also with a blank for the T, +00 for the Z or no seconds. "
                  "Map another field with --map {log}.time=FIELD, or say there is none with --map {log}.time=-",
    F.OUT_OF_RANGE: "Check the unit given with --time-format {log}",
}


@_rule("WCK-014", MEDIUM, "records or values that could not be used",
       "Fires on records of the run log that have an action and no step id, on step ids that several different "
       "records share, and in any log on step ids that are no ids, records that do not say which run they belong to "
       "although the others do, times that cannot be read, or times years away from those of the run.")
def _unusable(case: Case) -> Iterator[Finding]:
    for m in [None, *case.monitors]:
        log, path, found = (m.name, m.path, m.problems) if m else ("run", case.path, case.problems)
        parts, hints = [], []
        for places, what in ((found.no_step, "without a step id"),
                             (found.bad_step, "whose step id is neither text nor a whole number"),
                             (found.no_run, "without a run id")):
            if places:
                parts.append("%d %s (%s)" % (len(places), what, few(places, 4)))
        if found.no_step:
            hints.append("If some records are not steps, leave them out with --only run.FIELD=VALUE")
        if found.repeated:
            parts.append("%s used by more than one record (%s)" % (count(len(found.repeated), "step id"),
                                                                   few([short(i) for i in found.repeated], 4)))
            hints += ["If these are steps of different runs, say which field names the run: --map run.run=%s"
                      % case.kind[0], "If they are the start and the end of one step, keep one kind with --only "
                                      "run.%s=VALUE%s" % case.kind]
        for reason, places in found.bad_time.items():
            parts.append('%s: %s (%s), for example "%s"' % (
                count(len(places), "time"), reason, few([where for where, _ in places], 4), short(places[0][1])))
            hint = _TIME_HINTS[reason].format(log=log)
            if reason == F.NOT_A_TIME and case.options.time_format.get(log, "utc") != "utc":
                hint = "Check --time-format %s=%s first. %s" % (log, case.options.time_format[log], hint)
            hints.append(hint)
        # A count of seconds that is read as milliseconds ends in January 1970.
        apart = [abs(e.time - s.time) for s, e in _judgements_of(case, m) if None not in (e.time, s.time)] if m else []
        years = min(apart, default=0) // (31556952 * 10 ** 9)
        if years >= 10:
            parts.append("every judgement is dated at least %s from its step" % count(years, "year"))
            hints.append("Check the units given with --time-format for run and for %s" % log)
        if parts:
            yield _finding("WCK-014", "%s: %s" % (path, "; ".join(parts)),
                           ". ".join(hints or ["Correct these records in the log"]) + ".", m.name if m else None)


@_rule("WCK-015", INFO, "judgements that nobody could repeat later",
       "Fires when no judgement of a monitor names a rule set, or none has a usable time.")
def _unrepeatable(case: Case) -> Iterator[Finding]:
    for m in case.monitors:
        judgements = [e for _, e in _judgements_of(case, m)]
        lacks = [what for what, missing in (("which rule set it applied", all(e.rules is None for e in judgements)),
                                            ("when it judged", all(e.time is None for e in judgements))) if missing]
        if judgements and lacks:
            yield _finding("WCK-015", "the log of %s does not say %s" % (m.name, " or ".join(lacks)),
                           "Without it a later reviewer cannot repeat a judgement or place it in time. "
                           "Log both with every entry.", m.name)


def _not_checked(case: Case) -> Iterator[Tuple[str, Optional[str], str]]:
    """(rule, monitor, reason) for every check that the logs do not allow."""
    steps = [s for group in case.runs.values() for s in group]
    nameless = sum(1 for s in steps if not s.actors)
    actor = case.fields["actor"]
    if nameless == len(steps) and actor:
        yield "WCK-002", None, ("the field %s of the run log holds nothing that is a name; if the name is inside it, "
                                "add --map run.actor=%s.FIELD" % (actor, actor))
    elif nameless == len(steps):
        yield "WCK-002", None, "the run log has no field for who took a step"
    elif nameless:
        yield "WCK-002", None, "%s %s nobody as the one who took it" % (
            count(nameless, "step"), _one(nameless, "names", "name"))

    known = _checkers(case)
    strangers = [n for s in steps for n in s.checked_by if F.fold(n) not in known]
    if strangers:
        yield "WCK-003", None, "the run log names a checker whose log was not given: %s" % _counts(strangers)
    unnamed = sum(1 for s in steps if s.unnamed_claim)
    if unnamed:
        yield "WCK-003", None, "%s %s a check without naming who did it" % (
            count(unnamed, "step"), _one(unnamed, "claims", "claim"))

    for m in case.monitors:
        judgements = _judgements_of(case, m)
        field = m.fields["observer"]
        for number, trouble in (
                (sum(1 for _, e in judgements if e.unread),
                 "the field %s in a form that is no name; if the name is inside it, add --map %s.observer=%s.FIELD"
                 % (field, m.name, field)),
                (sum(1 for _, e in judgements if e.nameless and not e.unread),
                 "no name in the field %s, so they count as judgements of %s" % (field, m.name))):
            if number:
                yield "WCK-002", m.name, "%d of %s %s %s" % (number, count(len(judgements), "judgement"),
                                                             _one(number, "has", "have"), trouble)
        yield from ((rule_id, m.name, reason) for rule_id, reason in m.doubts)
        own = sum(1 for s, e in judgements if e.also_named & _actors(s))
        if own:
            yield "WCK-002", m.name, ("in %s another field than %s names the party that took the step; if that party "
                                      "judged, map the other field with --map %s.observer=FIELD, otherwise add "
                                      "--map %s.observer=%s" % (count(own, "judgement"), field, m.name, m.name, field))
        odd = _counts(e.odd_status for _, e in judgements if e.odd_status)
        if odd:
            yield "WCK-008", m.name, ("passes have a status that does not say whether the check worked: %s; if the "
                                      "field says nothing about the check, add --map %s.status=-" % (odd, m.name))
        lacking = sum(1 for s, e in judgements if s.time is None or e.time is None)
        if lacking:
            no_step_times = all(s.time is None for s, _ in judgements)
            no_entry_times = all(e.time is None for _, e in judgements)
            yield "WCK-009", m.name, (
                "neither log has usable times" if no_step_times and no_entry_times else
                "the run log has no usable times" if no_step_times else
                "the log of %s has no usable times" % m.name if no_entry_times else
                "%d of %s a time on one side" % (lacking, count(len(judgements), "judgement")
                                                 + (" lacks" if len(judgements) == 1 else " lack")))
        yield from _hidden_gaps(m, steps)
        if judgements and all(e.rules is None for _, e in judgements):
            yield "WCK-010", m.name, (
                "the field %s in the log of %s holds no single value" % (m.fields["rules"], m.name) if m.fields["rules"]
                else "the log of %s names no version of its rules%s" % (m.name, m.rules_advice))


def _hidden_gaps(m: Monitor, steps: List[Step]) -> Iterator[Tuple[str, Optional[str], str]]:
    """Several observers or checks in one log are read as one. If no step has entries of two of them, they
    share the work, and any gap shows in the log as a whole. If each has been at every step, there is no gap."""
    timeline = () if m.watches else ("WCK-005", "WCK-006", "WCK-007")
    for noun, rules in ("observer", timeline + ("WCK-008",)), ("check", timeline):
        table: Dict[object, Set[Step]] = {}  # with the steps they judged, or for checks have an entry for
        for s, e in ((s, e) for s in steps for e in m.on(s)):
            who = e.observers if noun == "observer" else e.check
            if who is not None:
                table.setdefault(who, set()).update([s] if e.judged or noun == "check" else ())
        seen = set().union(*table.values())
        if len(table) < 2 or all(own == seen for own in table.values()) or sum(map(len, table.values())) == len(seen):
            continue
        each = ""
        if noun == "check":  # people are not named
            fewest = sorted((len(own), str(name)) for name, own in table.items())
            each = " (steps with an entry: %s)" % few(["%s %d" % (short(name), n) for n, name in fewest], 5)
        field = m.fields[noun]
        for rule_id in rules:
            yield rule_id, m.name, (
                "its log holds entries of %d %ss (field %s) that are read as one%s, so a gap of one of them would not "
                "show; to check one alone, give the file again with --only NAME.%s=VALUE"
                % (len(table), noun, field, each, field))


def _active_rules(case: Case) -> Set[str]:
    """If no rule that is left on had anything to look at, nothing was checked. That is never healthy."""
    options = case.options
    unknown = sorted(set(options.disabled) - set(CHECKS))
    if unknown:
        raise InputError("--disable: there is no rule '%s'" % unknown[0])
    active = set(CHECKS) - set(options.disabled)
    pairs = [(s, e) for m in case.monitors for s, e in _judgements_of(case, m)]
    has_work = {
        "WCK-002": any(s.actors for s, _ in pairs), "WCK-003": not _checkers(case).isdisjoint(
            F.fold(n) for steps in case.runs.values() for s in steps for n in s.checked_by),
        "WCK-004": bool(options.planted), "WCK-009": any(s.time is not None and e.time is not None for s, e in pairs),
        "WCK-010": any(e.rules is not None for _, e in pairs), "WCK-012": bool(options.watches),
        "WCK-015": options.strict,  # otherwise it does not count
    }
    if not any(has_work.get(rule_id, True) for rule_id in active):
        raise InputError("nothing was checked: no rule that --disable left on finds anything to look at in these logs")
    return active


def scan(case: Case) -> ScanResult:
    """Apply every rule that is not disabled."""
    active = _active_rules(case)
    findings = [f for rule_id, check in CHECKS.items() if rule_id in active for f in check(case)]
    severities, place = list(Severity), {run: i for i, run in enumerate(case.runs)}
    # The sort is stable: within a rule the monitors stay in the order given.
    findings.sort(key=lambda f: (severities.index(f.severity), place.get(f.run, -1), f.rule_id))
    not_checked = [{"rule_id": rule_id, "monitor": monitor, "reason": reason}
                   for rule_id, monitor, reason in _not_checked(case) if rule_id in active]
    by_severity = {s.value: sum(1 for f in findings if f.severity is s) for s in Severity}
    verdict = Verdict.HEALTHY
    if by_severity["HIGH"]:
        verdict = Verdict.UNHEALTHY
    elif by_severity["MEDIUM"] or case.options.strict and (findings or not_checked):
        verdict = Verdict.NEEDS_ATTENTION
    return ScanResult(findings, verdict, case.path, _summary(case, verdict, by_severity, not_checked))


def _monitor_summary(case: Case, m: Monitor, steps: List[Step]) -> Dict[str, object]:
    set_aside = early = passed = failed = 0
    for s in steps:
        judgements = m.judgements(s)
        if not judgements:
            continue
        # Without a judgement, but WCK-008 does not report them, because another entry made up for them.
        set_aside += len(m.on(s)) - len(judgements) - len(_without_result(m.on(s)))
        times = [e.time for e in judgements]
        if s.start is not None and None not in times:  # judged after it began, or as it did, and before it ended
            early += s.time - case.options.tolerance > max(times) >= s.start - case.options.tolerance
        objections = [e for e in judgements if e.objects]
        passes = _passes(case, s) if objections else []
        passed += any(passed_later(e, m, passes) for e in objections)
        failed += any(_made_it_fail(case, e, s) for e in last_words(judgements))
    skipped = sum(len(entries) for s, entries in m.by_step.items() if s in case.not_run)
    return {
        "name": m.name, "path": m.path, "watches": m.watches or "run", "records": m.total,
        "judged_steps": sum(1 for s in steps if m.judgements(s)),
        "left_out_by_only": m.left_out, "for_other_runs": sum(m.others.values()), "other_runs": named(m.others),
        "without_step": sum(map(len, m.stepless.values())),
        "for_steps_left_out": sum(len(entries) for s, entries in m.by_step.items() if not s.counted) - skipped,
        "for_steps_not_run": skipped, "refused_unlisted": m.refused_unlisted,
        "unusable": len(m.problems.bad_step) + len(m.problems.no_run),
        "set_aside": set_aside, "judged_before_end": early, "passed_after_objection": passed,
        "failed_after_objection": failed, "notes": m.notes, "fields": m.fields}


def _summary(case: Case, verdict: Verdict, by_severity: Dict[str, int], not_checked: List[dict]) -> Dict[str, object]:
    steps = [s for group in case.runs.values() for s in group]
    watched = {m.watches for m in case.monitors}
    return {
        "verdict": verdict.value, "error": None, "by_severity": by_severity,
        "runs": len(case.runs), "steps": len(steps),
        "judged_steps": sum(1 for s in steps if any(m.judgements(s) for m in case.monitors)), "run_log": {
            "path": case.path, "records": case.total, "left_out_by_only": case.left_out,
            "without_step": len(case.problems.no_step), "unusable": len(case.problems.bad_step),
            "events": case.problems.events, "steps_not_run": len(case.not_run), "notes": case.notes,
            "order": "time" if all(case.timed.values()) else "log", "fields": case.fields},
        "monitors": [_monitor_summary(case, m, steps) for m in case.monitors],
        "last_watchers": [m.name for m in case.monitors if m.name not in watched], "not_checked": not_checked,
        "disabled": sorted(set(case.options.disabled))}
