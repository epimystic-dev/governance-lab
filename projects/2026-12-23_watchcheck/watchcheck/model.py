"""Matches the records of a run log with those of its monitors: runs, steps and entries."""

from __future__ import annotations

import json
import math
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Container, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from . import fields as F
from .io_utils import MISSING, Log, Record, Refused, plain, read_log
from .types import InputError, Options, count, few, short

DAY = 86400 * 10 ** 9
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")

Fields = Dict[str, Optional[str]]  # role to field
Row = Dict[str, Any]  # the values of a record as F.leaves() gives them, by the name of the field in the form of plain()


@dataclass(eq=False)  # compared and hashed by identity, so that a step can be a key
class Step:
    id: str  # as shown: one of several attempts has its number behind the id
    run: Optional[str]
    attempt: Optional[str]
    record: Record  # the first one, if several name this step
    counted: bool  # False if --only left it out, or if it never ran
    rows: List[Row] = field(default_factory=list)
    time: Optional[int] = None
    start: Optional[int] = None  # never later than time
    undated: bool = True  # no record of it has a time or a start, not even one that cannot be read
    took_time: bool = False
    actors: List[str] = field(default_factory=list)
    action: Optional[str] = None
    said: str = ""  # the status as written
    status: str = ""  # and in the form of plain()
    checked_by: Dict[str, None] = field(default_factory=dict)  # in order, each once
    unnamed_claim: bool = False
    later: Sequence["Step"] = ()  # the attempts after this one
    rank: int = 0  # its place among all steps of its run, those that do not count included

    @property
    def begin(self) -> Optional[int]:
        return self.time if self.start is None else self.start

    def matches(self, path: str, values: Container[str]) -> bool:
        """For --scope and --planted."""
        return F.text_of(self.record.get(path)) in values


@dataclass(eq=False)
class Entry:
    """A record of a monitor's log."""

    record: Record
    row: Row
    meaning: str
    word: Optional[str]
    refuses: bool  # an objection that keeps the step from running, such as deny
    time: Optional[int]
    observers: Tuple[str, ...]  # folded and sorted; the name of the monitor if the entry names nobody
    also_named: FrozenSet[str]  # folded; whom other fields for an observer name
    nameless: bool  # the observer field is there, and names nobody in this entry
    unread: bool  # it holds something that is no name
    check: Optional[str]  # which of several checks of one monitor this is
    rules: Optional[str]
    answers: FrozenSet[str]  # folded; who answered an objection
    unread_answer: bool  # the field for an answer holds something that is no name
    let_through: bool  # the verdict was a pass, but the entry says that the check itself failed
    odd_status: Optional[str]  # beside a pass, a status that says neither that the check worked nor that it failed

    @property
    def judged(self) -> bool:
        return self.meaning in (F.PASS, F.FAIL)

    @property
    def objects(self) -> bool:
        return self.meaning == F.FAIL

    @property
    def source(self) -> Tuple[Tuple[str, ...], Optional[str]]:
        """Who judged, and by which check. A later word of the same source replaces an earlier one."""
        return self.observers, self.check

    def settles(self, objection: "Entry", same_log: bool, untimed: bool) -> bool:
        """A later pass, but not of another check. `untimed` is the answer if a time is missing in one of two logs."""
        if self.meaning != F.PASS or self.check != objection.check and (
                self.observers == objection.observers or None not in (self.check, objection.check)):
            return False
        if self.time is None or objection.time is None:
            return self.record.index > objection.record.index if same_log else untimed
        return self.time > objection.time or self.time == objection.time and (
            not same_log or self.record.index > objection.record.index)


def last_words(judgements: Sequence[Entry]) -> List[Entry]:
    """The last judgement of every source."""
    return list({e.source: e for e in judgements}.values())


@dataclass
class Problems:
    """What was in a log and could not be used; feeds WCK-014. The lists hold places."""

    events: int = 0  # records of a run log without a step id and without an action, such as a start line
    no_step: List[str] = field(default_factory=list)
    bad_step: List[str] = field(default_factory=list)
    no_run: List[str] = field(default_factory=list)
    repeated: List[str] = field(default_factory=list)  # step ids
    bad_time: Dict[str, List[Tuple[str, str]]] = field(default_factory=dict)  # by reason, with the value


# ---- which fields the two logs have to agree in ----------------------------

class _Table:
    """The values of a log by field."""

    def __init__(self, log: Log, used: Iterable[Optional[str]], utc: bool, ignored: Iterable[str] = ()):
        self.ignored = set(map(plain, ignored))  # the user has settled what they mean
        self.paths: Dict[str, str] = {}  # from the name to the field as written
        self.rows: Dict[int, Row] = {}
        self._written: Dict[Any, Any] = {}
        for r in log.records + log.left_out:
            row = self.rows[r.index] = {}
            try:
                for path, form, value in F.leaves(r.data, utc):
                    row.setdefault(plain(path), form)
                    self.paths.setdefault(plain(path), path)
                    if not isinstance(form, str):
                        self._written.setdefault(form, value)
            except Refused as why:
                raise InputError("%s %s: %s" % (r.path, r.where, why))
        self.values: Dict[str, Counter] = {}
        for r in log.records:
            for name, form in self.rows[r.index].items():
                self.values.setdefault(name, Counter())[form] += 1
        self._used = {plain(path) for path in used if path}
        self._log = log

    def given(self, paths: str) -> List[str]:
        """The names of the fields that --map gives for the run."""
        for path in paths.split(","):
            if plain(path) not in self.values:
                raise InputError("%s has no value in the field %s that could name a run" % (self._log.path, path))
        return [plain(path) for path in paths.split(",")]

    def show(self, form: Any) -> str:
        """A value as the log writes it."""
        value = self._written.get(form, form)
        return F.text_of(value) or json.dumps(value)

    def is_used(self, name: str) -> bool:
        """Does the field, or the object that it is in, play a role?"""
        return any(name == u or name.startswith(u + ".") for u in self._used)

    def shared(self, other: "_Table") -> List[str]:
        """The fields that both logs have and that play no role in either."""
        return [n for n in self.values if n in other.values and n not in other.ignored and not (
            F.describes(n) or self.is_used(n) or other.is_used(n))]


@dataclass
class _Link:
    """A field in which an entry has to agree with the run log."""

    ours: str
    theirs: str
    path: str  # as the monitor's log writes it
    needed: bool  # most entries have a value, so one without cannot be placed


def _compared(log: Log, table: _Table, run_table: _Table, run_fields: List[str], opts: Options) -> List[_Link]:
    """The fields that have to agree: what --map names, or else the known names for a run and what the user added."""
    given = opts.fields.get((log.name, "run"))
    pairs = []
    if given is None:
        names = [n for n in run_table.shared(table) if F.names_run(n)]
        names += [n for n in run_fields + [plain(path) for path in opts.run_fields] if n in table.values]
        pairs = [(n, n) for n in dict.fromkeys(names)]
    elif given != "-":
        for i, theirs in enumerate(table.given(given)):
            ours = theirs if theirs in run_fields or i >= len(run_fields) else run_fields[i]
            if ours not in run_table.values:
                raise InputError("%s is no field of the run log; add --map run.run=FIELD" % table.paths[theirs],
                                 "or keep the entries of one run: --only %s.%s=VALUE" % (log.name, table.paths[theirs]))
            pairs.append((ours, theirs))
    return [_Link(ours, theirs, table.paths[theirs], 2 * sum(table.values[theirs].values()) > len(log.records))
            for ours, theirs in pairs]


def _telling_apart(records: List[Record], table: _Table, fields: Fields, names: Iterable[str]) -> List[str]:
    """As few of the fields as are needed to keep equal step ids apart. If a monitor has them too, they name the run."""
    steps = [(F.id_of(r.get(fields["step"])), F.text_of(r.get(fields["attempt"]))) for r in records]
    rows = [table.rows[r.index] for r in records]

    def groups(chosen: List[str]) -> int:
        return len({(step, *map(row.get, chosen)) for step, row in zip(steps, rows)})

    if groups([]) == len(rows):
        return []
    numbers = {n: Counter(row[n] for row in rows if n in row) for n in names}
    # A field that never has the same value twice numbers the records, unless there is only one step.
    chosen = [n for n, values in numbers.items() if len(values) > 1 and (
        max(values.values()) > 1 or len(set(steps)) == 1)]
    for n in sorted(reversed(chosen), key=lambda n: -len(numbers[n])):  # a run has many lines, so few values
        rest = [other for other in chosen if other != n]
        if groups(rest) == groups(chosen):
            chosen = rest
    return chosen


# ---- the run log -----------------------------------------------------------

class Case:
    """The run log, the monitors, and everything else that the rules look at."""

    def __init__(self, log: Log, table: _Table, fields: Fields, run_fields: List[str], name: Optional[str],
                 opts: Options):
        self.path, self.notes, self.fields, self.options = log.path, log.notes, fields, opts
        self.total, self.left_out = len(log.records) + len(log.left_out), len(log.left_out)
        self.problems = Problems()
        self.run_fields, self.name = run_fields, name  # what tells the runs in the log apart, or else its only one
        self.monitors: List[Monitor] = []
        self.planted: Set[Step] = set()
        self.kind = "FIELD", ""  # what tells several records with one step id apart
        self.by_id: Dict[str, Dict[Optional[str], List[Step]]] = {}
        self.table, self._time_format = table, opts.time_format.get("run")
        self._refused = {plain(w): w for w in opts.refused_words.get("run", ())}
        self._durations = [k for k in map(log.key, F.DURATIONS) if k]
        self.copies = self.tried = 0
        groups = self._grouped(log.records, self.problems)
        if self.copies:
            log.notes.append("%s repeated without a change, counted once" % count(self.copies, "record"))
        for (run, step), group in groups.items():
            tries: Dict[Optional[str], List[Record]] = {}
            for r in group:
                tries.setdefault(F.text_of(r.get(fields["attempt"])), []).append(r)
            if None in tries or len(tries) == 1:
                tries = {None: group}
            self.problems.repeated += [step for g in tries.values() if len(g) > 1]
            made = [self._step(step if n is None else "%s (%s %s)" % (step, fields["attempt"], n), run, g,
                               self.problems) for n, g in tries.items()]
            self.tried += len(made) > 1
            _in_order(made)
            for i, s in enumerate(made):
                s.later = made[i + 1:]
            self.by_id.setdefault(step, {})[run] = made
        if self.tried:
            log.notes.append("%s tried more than once (field %s); every attempt counts as a step"
                             % (count(self.tried, "step"), fields["attempt"]))
        if not self.by_id:
            raise InputError("%s: no record names a step in the field %s" % (log.path, fields["step"]))
        for (run, step), group in self._grouped(log.left_out, Problems()).items():
            if (run, step) not in groups:
                self.by_id.setdefault(step, {})[run] = [self._step(step, run, group, Problems(), counted=False)]

        everything: Dict[Optional[str], List[Step]] = {}
        for run, steps in ((run, steps) for by_run in self.by_id.values() for run, steps in by_run.items()):
            everything.setdefault(run, []).extend(steps)
        used = {plain(s.said) for steps in everything.values() for s in steps}
        idle = [w for p, w in self._refused.items() if p not in used]
        if idle:
            log.notes.append("no step has the status %s, given with --refused-words" % ", ".join(map(short, idle)))
        self.not_run: Set[Step] = set()  # their status says that they never ran
        self.cut_short: Set[Optional[str]] = set()  # runs in which steps never began because the run was stopped
        self.runs: Dict[Optional[str], List[Step]] = {}  # counted steps in run order
        self.timed: Dict[Optional[str], bool] = {}  # is that the order of time?
        for run in dict.fromkeys(run for run, _ in groups):
            for s in _never_ran([s for s in everything[run] if s.counted]):
                s.counted = False
                self.not_run.add(s)
                if s.status in F.STOPPED:
                    self.cut_short.add(run)
            steps = [s for s in everything[run] if s.counted]
            if steps:
                self.runs[run], self.timed[run] = steps, _in_order(steps)
                placed = [s for s in everything[run] if s.time is not None or not self.timed[run]]
                placed.sort(key=lambda s: (s.time if self.timed[run] else 0, s.record.index))
                for rank, s in enumerate(placed):
                    s.rank = rank
        if not self.runs:
            raise InputError("%s: the status of every step says that it never ran, so there is nothing to check"
                             % log.path)
        self.only_run = next(iter(self.runs)) if len(self.runs) == 1 else None

    def label(self, row: Row, names: Sequence[str]) -> Optional[str]:
        """The name of a run: the values of the fields that tell the runs apart."""
        return " / ".join(self.table.show(row[n]) for n in names) if all(n in row for n in names) else None

    def _grouped(self, records: List[Record], problems: Problems) -> Dict[Tuple[Optional[str], str], List[Record]]:
        """The records of every step. One that was delivered twice counts once."""
        groups: Dict[Tuple[Optional[str], str], List[Record]] = {}
        texts: Dict[Tuple[Optional[str], str], Set[str]] = {}
        for r in records:
            raw = r.get(self.fields["step"])
            step = F.id_of(raw)
            if step is None:
                action = self.fields["action"]
                if F.is_missing(raw) and action and F.is_missing(r.get(action)):
                    problems.events += 1
                else:
                    (problems.no_step if F.is_missing(raw) else problems.bad_step).append(r.where)
                continue
            run = self.label(self.table.rows[r.index], self.run_fields) if self.run_fields else self.name
            if run is None and self.run_fields:
                problems.no_run.append(r.where)
            known = texts.setdefault((run, step), set())
            if repr(r.data) in known:
                self.copies += 1
            else:
                known.add(repr(r.data))
                groups.setdefault((run, step), []).append(r)
        return groups

    def _step(self, name: str, run: Optional[str], records: List[Record], problems: Problems,
              counted: bool = True) -> Step:
        """Records of one step are read as one: first actor and action, last status, latest time. If the log
        has no field for the start, several records of a step begin with the earliest."""
        s = Step(name, run, F.text_of(records[0].get(self.fields["attempt"])), records[0], counted,
                 [self.table.rows[r.index] for r in records])
        end, start = self.fields["time"], self.fields["start"]
        for r in records:
            s.undated = s.undated and F.is_missing(r.get(end)) and F.is_missing(r.get(start))
            time = _time(r, end, self._time_format, problems)
            if time is not None:
                if s.time is not None and start in (None, end):
                    s.start = min(time, s.time if s.start is None else s.start)
                s.time = time if s.time is None else max(s.time, time)
            # An unreadable start is worth a word only if it is not the same trouble as with the time.
            begin = None if start == end else _time(r, start, self._time_format,
                                                    problems if time is not None else Problems())
            if begin is not None and s.time is not None:
                s.start = min(s.time, begin if s.start is None else min(s.start, begin))
            s.took_time = s.took_time or any(re.search("[1-9]", F.text_of(r.get(k)) or "") for k in self._durations)
            s.actors = s.actors or F.names_of(r.get(self.fields["actor"]))
            s.action = s.action or F.text_of(r.get(self.fields["action"]))
            s.said = F.status_of(r.get(self.fields["status"]), self.fields["status"]) or s.said
            claim = r.get(self.fields["checked_by"])
            s.checked_by.update(dict.fromkeys(F.names_of(claim)))
            s.unnamed_claim = s.unnamed_claim or F.unread(claim)
        s.took_time = s.took_time or (s.start is not None and s.start < s.time)
        s.status = "refused" if plain(s.said) in self._refused else F.step_word(s.said)
        return s


def _in_order(items: List[Any]) -> bool:
    """Sort steps or entries by time if every one has a time, otherwise as in the log. Is it the order of time?"""
    timed = all(x.time is not None for x in items)
    items.sort(key=lambda x: (x.time if timed else 0, x.record.index))
    return timed


def _never_ran(steps: List[Step]) -> Set[Step]:
    """The steps whose status says so, if the log shows no time that they took. "cancelled" and "pending" say it only
    together with a time that is missing or has no length, although other steps have one; in a log without any
    times, if a step before them was stopped or refused."""
    dated = any(not s.undated for s in steps)
    out = {s for s in steps if s.status in F.NOT_RUN or (s.status in F.WAITING and s.undated) or (
        s.status in F.STOPPED and (s.undated if s.time is None else s.start == s.time) and dated)}
    if not dated:
        _in_order(steps)
        rest = [s for s in steps if s not in out]
        tail = len(rest)
        while tail and rest[tail - 1].status in F.STOPPED:
            tail -= 1
        halt = next((i for i in range(max(0, tail - 1), len(rest))
                     if rest[i].status in F.REFUSED or rest[i].status in ("halted", "stopped")), len(rest))
        out.update(rest[halt + 1:])
    return {s for s in out if not s.took_time}


def _time(r: Record, path: Optional[str], time_format: Optional[str], problems: Problems) -> Optional[int]:
    value = r.get(path)
    if F.is_missing(value):
        return None
    if time_format is None and path is not None and plain(path).endswith("unixnano"):
        time_format = "ns"
    time, why = F.time_of(value, time_format)
    if time is None:
        problems.bad_time.setdefault(why, []).append((r.where, F.text_of(value) or "a list or an object"))
    return time


# ---- a monitor's log -------------------------------------------------------

class Monitor:
    """A monitor's log. Every record is put into exactly one group, and counted there."""

    def __init__(self, log: Log, table: _Table, links: List[_Link], roles: Dict[str, List[str]], case: Case):
        opts = case.options
        self.name, self.path, self.watches = log.name, log.path, opts.watches.get(log.name)  # None is the run
        self.total, self.left_out = len(log.records) + len(log.left_out), len(log.left_out)
        self.notes, self.rules_advice = log.notes, F.rules_advice(log)
        self.log, self.table, self.links, self.roles, self.case = log, table, links, roles, case
        self.fields: Fields = {role: found[0] if found else None for role, found in roles.items()}
        self.settled = (log.name, "run") in opts.fields  # the user said which fields to compare
        its, mine = self.fields["attempt"], case.fields["attempt"]
        # Without a second attempt in the run log the numbers in this one count its own tries.
        self._numbered = its if case.tried and its and (
            plain(its) == plain(mine) or (log.name, "attempt") in opts.fields) else None
        self.problems = Problems()
        self.others: Counter = Counter()  # entries that disagree with the run, by field and value
        self.turned_away: Dict[Step, List[str]] = {}  # steps that they name, and the fields
        self.tries: Dict[Tuple[Step, ...], List[Entry]] = {}  # entries by step, or by all attempts of one
        self.doubts: List[Tuple[str, str]] = []  # rule and reason, for "not checked"
        self.by_step: Dict[Step, List[Entry]] = {}  # left-out steps included
        self.left_out_steps: Dict[Optional[str], List[Step]] = {}  # by run, if it has entries
        self.stepless: Dict[Optional[str], List[Entry]] = {}  # by run
        self.unlisted: Dict[Optional[str], List[Tuple[str, Entry]]] = {}  # by run, with step id
        self.refused_unlisted = 0  # entries for a step that was refused and that the run log does not list
        self.named: Set[str] = set()  # whoever the observer field names anywhere in the log
        self.left_out_judges: Dict[Step, Set[str]] = {}  # who judged in records that --only left out

        refusals = opts.refused_words.get(log.name, ())
        self._refusing = F.REFUSING | {plain(w) for w in refusals}
        self._words = F.verdict_words(log.name, opts.pass_words.get(log.name, ()),
                                      (*opts.fail_words.get(log.name, ()), *refusals))
        # The fields in which this log names one of several runs, or none if it does not.
        by_ours = {k.ours: k.theirs for k in links if k.needed}
        self._run_names = [by_ours[n] for n in case.run_fields] if by_ours.keys() >= set(case.run_fields) else []
        self._read()
        self.fields.update({role: ",".join(roles[role]) or None for role in ("status", "error")},
                           run=_paths(links) or None)

    def on(self, step: Step) -> Sequence[Entry]:
        """The entries for a step, in order of time if all have one, otherwise in log order."""
        return self.by_step.get(step, ())

    def judgements(self, step: Step) -> Sequence[Entry]:
        return [e for e in self.by_step.get(step, ()) if e.judged]

    def _read(self) -> None:
        log, observer, verdict = self.log, self.fields["observer"], self.fields["verdict"]
        for r in log.left_out:
            entry = self.entry(r, Problems())
            kind, found = self.place(r)
            for step in found if entry.judged and kind == "step" else ():
                self.left_out_judges.setdefault(step, {F.fold(log.name)}).update(entry.observers)
                self.named.update(F.fold(w) for w in F.names_of(r.get(observer)))
        lacking: Counter = Counter()
        away: List[Tuple[Record, List[_Link]]] = []  # with the fields in which they disagree
        agreed: Set[str] = set()  # fields in which some record agrees
        seldom = [k for k in self.links if not k.needed]
        for r in log.records:
            self.named.update(F.fold(w) for w in F.names_of(r.get(observer)))
            (kind, found), row = self.place(r), self.table.rows[r.index]
            agreed.update(k.theirs for k in self.links if k.theirs in row and not (kind == "other" and k in found))
            if kind == "other":
                self.others[found[0].path, self.table.show(row[found[0].theirs])] += 1
                away.append((r, found))
                continue
            lacking.update(k.path for k in seldom if k.theirs not in row)
            entry = self.entry(r, self.problems)
            if kind == "no run":
                self.problems.no_run.append(r.where)
            elif kind == "no id":
                self.problems.bad_step.append(r.where)
            elif kind == "no step":
                self.stepless.setdefault(found, []).append(entry)
            elif kind == "unlisted":
                self.unlisted.setdefault(found, []).append((F.id_of(r.get(self.fields["step"])), entry))
            else:
                self.tries.setdefault(tuple(found), []).append(entry)
        self._check_agreement(away, agreed)
        self._assign(self.tries)
        for path, n in lacking.items() if not self.settled else ():
            self.doubts.append(("WCK-001", "%s of its log %s no value in the field %s, which names the run, and may "
                                "belong to another run" % (count(n, "record"), "has" if n == 1 else "have", path)))
        for step, entries in self.by_step.items():
            _in_order(entries)
            if not step.counted:
                self.left_out_steps.setdefault(step.run, []).append(step)
        used = {plain(F.text_of(r.get(verdict)) or "") for r in log.records}
        for option in ("pass_words", "fail_words", "refused_words"):
            idle = [w for w in getattr(self.case.options, option).get(log.name, ()) if plain(w) not in used]
            if idle:
                self.notes.append("no entry has the verdict %s, given with --%s"
                                  % (", ".join(map(short, idle)), option.replace("_", "-")))

    def entry(self, r: Record, problems: Problems) -> Entry:
        log, fields, opts = self.log, self.fields, self.case.options
        observer = r.get(fields["observer"])
        who = tuple(sorted({F.fold(w) for w in F.names_of(observer)}))
        others = frozenset(F.fold(w) for f in self.roles["observer"][1:] for w in F.names_of(r.get(f))).difference(who)
        meaning, word = F.classify(r.get(fields["verdict"]), self._words, opts.pass_range.get(log.name), log.is_csv)
        failed, odd = _failed_check(r, self.roles) if meaning == F.PASS else (None, None)
        refuses = meaning == F.FAIL and plain(word or "") in self._refusing
        if failed:
            meaning, word = F.NONE, "%s, but %s" % (short(word or ""), failed)
        answer = r.get(fields["answered_by"])
        return Entry(r, self.table.rows[r.index], meaning, word, refuses,
                     _time(r, fields["time"], opts.time_format.get(log.name), problems),
                     who or (F.fold(log.name),), others, fields["observer"] is not None and not who, F.unread(observer),
                     F.text_of(r.get(fields["check"])), F.text_of(r.get(fields["rules"])),
                     frozenset(map(F.fold, F.names_of(answer))), F.unread(answer), bool(failed), odd)

    def _agrees(self, link: _Link, row: Row, *step: Step) -> bool:
        """Does an entry agree with the lines of its step, or if they do not have the field, with the run log?"""
        return link.theirs not in row or row[link.theirs] in (
            _values(link.ours, step) or self.case.table.values[link.ours])

    def place(self, r: Record) -> Tuple[str, Any]:
        """What a record belongs to: steps (several if they are attempts of one), or why it belongs to none."""
        row, case, raw = self.table.rows[r.index], self.case, r.get(self.fields["step"])
        step = F.id_of(raw)
        run = case.label(row, self._run_names) if self._run_names else case.only_run
        runs = case.by_id.get(step or "", {})
        found = runs.get(run, []) if self._run_names else [s for group in runs.values() for s in group]
        good = [s for s in found if all(self._agrees(k, row, s) for k in self.links)]
        if not good:
            wrong = [k for k in self.links if not (all(self._agrees(k, row, s) for s in found) if found else
                                                   self._agrees(k, row))]
            if wrong:
                self.turned_away.update((s, [k.path for k in wrong]) for s in found or sum(runs.values(), []))
                return "other", wrong
            if self._run_names and run is not None and run not in case.runs:
                return "other", [k for k in self.links if k.ours in case.run_fields]
        if step is None:
            return ("no step", run) if F.is_missing(raw) else ("no id", None)
        if any(k.theirs not in row for k in self.links if k.needed):
            return "no run", None
        if not good:
            return "unlisted", run
        if len({s.run for s in good}) > 1:
            raise InputError("step ids repeat across the runs in %s, and %s names no run. Add --map %s.run=FIELD"
                             % (good[0].record.path, self.log.path, self.log.name))
        return "step", good

    def _assign(self, tries: Dict[Tuple[Step, ...], List[Entry]]) -> None:
        """Entries for a step that was tried once, or for one of its attempts."""
        said = []
        for attempts, entries in tries.items():
            _in_order(entries)
            numbers = [F.text_of(e.record.get(self._numbered)) for e in entries]
            by_number = {s.attempt: s for s in attempts}
            timed = all(e.time is not None for e in entries) and all(s.time is not None for s in attempts)
            sure = None not in numbers and by_number.keys() >= set(numbers)
            if sure:
                chosen = [by_number[n] for n in numbers]
            elif len(entries) == len(attempts) and (not timed or all(
                    e.time >= s.begin - self.case.options.tolerance for s, e in zip(attempts, entries))):
                chosen = list(attempts)
            elif timed:
                chosen = [min(attempts, key=lambda s: max(s.begin - e.time, e.time - s.time, 0)) for e in entries]
            else:
                chosen = [attempts[0]] * len(entries)
            for s, e in zip(chosen, entries):
                self.by_step.setdefault(s, []).append(e)
            if not sure and (len(attempts) > 1 or numbers != [None] * len(numbers)):
                said.append(" and ".join(short(s.id) for s in dict.fromkeys(chosen)))
        if said:
            self.doubts.append(("WCK-001", "its log does not say which attempt of a step an entry is for, or counts "
                                "them in another way; by time or order they were taken for %s" % few(said, 4)))

    def unclear(self) -> List[Tuple[str, bool, str]]:
        """The fields that may name another run, so that only the user knows: the field, whether it could be given
        with --run-field, and what was found. A field that agrees in no entry has another meaning in each log."""
        case, table = self.case, self.table
        asked = [] if self.settled else self._only_here()
        if self.settled or case.options.run_fields or ("run", "run") in case.options.fields:
            return asked
        shared, unlike = case.table.shared(table), {}
        for n in [n for n in shared if n not in {k.theirs for k in self.links}]:
            path = table.paths[n]
            found = [(steps[0], own, e.row[n]) for steps, entries in self.tries.items() for own in [_values(n, steps)]
                     if own for e in entries if n in e.row]
            differ = [item for item in found if item[2] not in item[1]]
            if differ:
                step, own, value = differ[0]
                both = "%s, in the run log %s" % (short(table.show(value)), short(case.table.show(min(own, key=repr))))
                if len(differ) == len(found):
                    unlike[path] = "%s (%s)" % (short(path), both)
                else:
                    asked.append((path, True, "%s: %d of %d entries of %s differ from their step, for example at step "
                                  "%s: %s" % (path, len(differ), len(found), self.name, short(step.id), both)))
        if unlike:
            self.doubts.append(("WCK-001", "a field that agrees in no entry means something else in each log. Not "
                                "compared: %s; if that is right, add --ignore-field %s"
                                % (few(list(unlike.values()), 5), F.quoted(",".join(unlike)))))
        # A field such as workflow agrees on every night, so the times still have to fit.
        if self.links or plain(self.fields["time"] or "") in table.ignored:
            return asked
        return asked + self._out_of_time()

    def _out_of_time(self) -> List[Tuple[str, bool, str]]:
        """If no field that names the run is in both logs, only times can show that entries are of another run. What
        a gate decides just before the first step is of this one. Times that are years away are in a wrong unit."""
        dated = [s for runs in self.case.by_id.values() for g in runs.values() for s in g if s.time is not None]
        first, last = min((s.begin for s in dated), default=0), max((s.time for s in dated), default=0)
        entries = [(steps[0], e) for steps, group in self.tries.items() for e in group]
        path, early = self.fields["time"] or "", first - self.case.options.tolerance
        found = ["step %s %s" % (short(s.id), F.text_of(e.record.get(path))) for s, e in entries
                 if dated and e.time is not None and abs(e.time - first) < 3650 * DAY and (
                     not first - DAY <= e.time <= last + DAY or e.time < early and (s.begin or first) > first)]
        what = "%s: %d of %d entries of %s are dated before the first step of the run or more than a day after its " \
               "last: %s" % (path, len(found), len(entries), self.name, few(found, 4))
        return [(path, False, what)] if found else []

    def _only_here(self) -> List[Tuple[str, bool, str]]:
        """The fields that only this log has may tell runs apart too, and nothing in the run log says which is which."""
        table, asked, unsure = self.table, [], []
        chosen = {plain(path) for name, path, _ in self.case.options.only if name == self.name} | table.ignored
        alone = {n for n, values in table.values.items() if not (
            n in self.case.table.values or n in chosen or F.describes(n, or_role=True) or table.is_used(n)
            or n in F.OWN_NUMBERS and max(values.values()) == 1)}
        where: Dict[str, Dict[Any, Dict[Step, None]]] = {}  # field, value, steps
        looked_at = [s for s in self.by_step if s.counted]
        for s, e in ((s, e) for s in looked_at for e in self.by_step[s]):
            for name in alone.intersection(e.row):
                if not isinstance(e.row[name], (float, tuple)):  # a measurement, or a list of what was found
                    where.setdefault(name, {}).setdefault(e.row[name], {})[s] = None
        for name, at in sorted(where.items(), key=lambda item: table.paths[item[0]]):
            # A value that never comes back at another step belongs to the entry, such as a request id or its time.
            back, is_time = any(len(steps) > 1 for steps in at.values()), any(isinstance(v, int) for v in at)
            values, path = Counter(s for steps in at.values() for s in steps), table.paths[name]
            if max(values.values()) > 1 and (back or len(looked_at) == 1 and not is_time):
                there = few(["%s %d" % (short(table.show(v)), n) for v, n in table.values[name].items()], 5)
                asked.append((path, False, "%s: the run log does not have it, and entries of %s for step %s differ in "
                              "it. If it names the run, keep the entries of one: --only %s.%s=VALUE (values: %s), or "
                              "name the field of the run log that holds the same ids: --map run.run=FIELD --map "
                              "%s.run=%s" % (path, self.name, short(max(looked_at, key=values.__getitem__).id),
                                             self.name, path, there, self.name, path)
                              + ("" if self.fields["check"] else
                                 ". If it names one of several checks: --map %s.check=%s" % (self.name, path))))
            elif back or not is_time:
                unsure.append("%s (%s)" % (short(path), few([short(table.show(v)) for v in at], 2)))
        if unsure:
            self.doubts.append(("WCK-001", "only its log has the field%s %s, so whether its entries belong to this run "
                                "was not compared there; if they all do, add %s"
                                % ("" if len(unsure) == 1 else "s", few(unsure, 5), self.compare_only(self.links))))
        return asked

    def refuse_strangers(self, run_log: Log, others_match: bool) -> None:
        """Logs that share no step do not belong together. But a gate may have written down only what it refused."""
        steps = [step for r in self.log.records for step in [F.id_of(r.get(self.fields["step"]))] if step is not None]
        if self.by_step or any(step in self.case.by_id for step in steps) or (
                others_match and self.refused_unlisted and not self.unlisted):
            return
        suggestion = F.suggest_step(run_log, self.log)
        raise InputError("no entry of %s names a step of %s" % (self.path, run_log.path),
                         "compared: %s (for example %s) with %s (for example %s)"
                         % (self.case.fields["step"], short(next(iter(self.case.by_id))), self.fields["step"],
                            short(next(iter(steps), "nothing"))), *([suggestion] if suggestion else []))

    def _check_agreement(self, away: List[Tuple[Record, List[_Link]]], agreed: Set[str]) -> None:
        """If no entry agrees in what names the run, this is the log of another run, or the field has another meaning
        in each log. With the options offered here some entry agrees in all that is compared."""
        by_id, ours, log = self.case.by_id, self.case.table, self.log
        least = min((found for _, found in away), key=len) if len(away) == len(log.records) else []
        wrong = [k for k in self.links if k.theirs not in agreed or k in least]
        known = len(by_id.keys() & {F.id_of(r.get(self.fields["step"])) for r in log.records})
        if not wrong or not known:  # if the steps do not fit either, refuse_strangers() says so
            return
        fields = "field%s %s" % ("" if len(wrong) == 1 else "s", few([k.path for k in wrong], 5))
        advice = []
        for k in wrong[:5]:
            r = next(r for r, found in away if k in found)
            lines = [s for g in by_id.get(F.id_of(r.get(self.fields["step"])) or "", {}).values() for s in g]
            values = min(_values(k.ours, lines) or ours.values[k.ours], key=repr), self.table.rows[r.index][k.theirs]
            advice.append("compared: %s (for example %s) with %s (for example %s)" % (
                ours.paths[k.ours], short(ours.show(values[0])), k.path, short(self.table.show(values[1]))))
        advice.append("If another field of each log names the run, compare that one: --map run.run=FIELD --map "
                      "%s.run=FIELD" % self.name)
        if {k.ours for k in self.links if k not in wrong}.issuperset(self.case.run_fields):
            advice.append("If all entries belong to this run, leave out the %s: %s"
                          % (fields, self.compare_only(k for k in self.links if k not in wrong)))
        raise InputError("%s: this log holds no entry of this run. None agrees with %s in the %s, but %d of its step "
                         "ids occur%s there" % (self.path, self.case.path, fields, known, "s" if known == 1 else ""),
                         *advice, "Otherwise give the log that holds this run")

    def compare_only(self, links: Iterable[_Link]) -> str:
        return "--map " + F.quoted("%s.run=%s" % (self.name, _paths(links) or "-"))


def _values(name: str, steps: Iterable[Step]) -> Set[Any]:
    return {row[name] for s in steps for row in s.rows if name in row}


def _paths(links: Iterable[_Link]) -> str:
    return ",".join(k.path for k in links)


def named(entries: Mapping[Tuple[str, str], int]) -> str:
    """Field, value and number of the entries that belong to something else."""
    return few(["%s %s (%d)" % (short(path), short(value), n) for (path, value), n in sorted(
        entries.items(), key=lambda item: (-item[1], item[0]))], 4)


def _failed_check(r: Record, roles: Dict[str, List[str]]) -> Tuple[Optional[str], Optional[str]]:
    """What an entry says about a check that came to no result, or None; and a status that is not known.
    A guard that fails open writes allow, and in another field that its check timed out."""
    odd = None
    for path in roles["status"]:
        status = F.status_of(r.get(path), path)
        failed = F.check_failed(status)
        if failed:
            return "%s %s" % (path, short(status)), None
        if failed is None:
            odd = odd or "%s %s" % (path, short(status))
    path = next((path for path in roles["error"] if F.says_error(r.get(path))), None)
    return ("with an entry under %s" % path if path else None), odd


def _set_refused_aside(monitors: List[Monitor]) -> None:
    """A step that was refused never ran, so the run log need not list it. Whoever refused it, all entries
    for it are only counted."""
    table: Dict[Tuple[Optional[str], str], Dict[Monitor, List[Entry]]] = {}
    for m in monitors:
        for run, items in m.unlisted.items():
            for step_id, entry in items:
                table.setdefault((run, step_id), {}).setdefault(m, []).append(entry)

    def refused(found: Dict[Monitor, List[Entry]]) -> bool:
        for entries in found.values():
            _in_order(entries)
        return any(e.refuses and not passed_later(e, m, found.items())
                   for m, entries in found.items() for e in last_words([e for e in entries if e.judged]))

    never_ran = {key for key, found in table.items() if refused(found)}
    for m in monitors:
        before = sum(map(len, m.unlisted.values()))
        left = {run: [item for item in items if (run, item[0]) not in never_ran] for run, items in m.unlisted.items()}
        m.unlisted = {run: items for run, items in left.items() if items}
        m.refused_unlisted = before - sum(map(len, m.unlisted.values()))


def passed_later(objection: Entry, m: Monitor, logs: Iterable[Tuple[Monitor, Sequence[Entry]]]) -> bool:
    """Did anybody pass the step after the objection, in any of the logs? In another log only times show that,
    unless that log is a review of this one."""
    return any(e.settles(objection, other is m, other.watches == m.name) for other, entries in logs for e in entries)


def _step_fields(run: Log, monitors: List[Log], opts: Options) -> Dict[str, str]:
    """The step field of every log, by its name."""
    out = {name: path for (name, role), path in opts.fields.items() if role == "step"}
    unmapped = [m for m in monitors if m.name not in out]
    if "run" not in out:
        common = next((n for n in F.STEP if all(F.find(log, n) for log in [run] + unmapped)), None)
        if common is None:  # the one that does not fit is worth showing, not the first
            raise _no_step_field(run, next((m for m in unmapped if not any(F.find(run, n) and F.find(m, n)
                                                                           for n in F.STEP)), (unmapped + [run])[0]))
        out["run"] = F.find(run, common) or common
    known = plain(out["run"]) in {plain(n) for n in F.STEP}  # an id in both logs need not be the same id
    for m in unmapped:
        found = (F.find(m, out["run"]) if known else None) or next(filter(None, (F.find(m, n) for n in F.STEP)), None)
        if found is None:
            raise _no_step_field(m, m, F.suggest_step(run, m))
        out[m.name] = found
    return out


def _no_step_field(log: Log, other: Log, suggestion: str = "") -> InputError:
    if other is log:
        return InputError("%s has no field that names a step" % log.path, "it has: %s" % F.field_list(log),
                          suggestion or "Say which field holds it: --map %s.step=FIELD" % log.name)
    return InputError(
        "the run log and the monitor log share no field that names a step",
        "%s has: %s" % (log.path, F.field_list(log)), "%s has: %s" % (other.path, F.field_list(other)),
        F.suggest_step(log, other)
        or "Say which fields hold it: --map run.step=FIELD --map %s.step=FIELD. A monitor that judges whole "
           "runs and names no step cannot be checked." % other.name)


def _refuse_wrapper(log: Log, opts: Options) -> None:
    """A document that is one object is one record if it names a step. Otherwise its records are inside. A record
    can hold lists of objects too, such as messages, and a document can have an id of its own, such as task_id;
    then the objects inside have a name for the step that ranks before it."""
    def rank(data: Dict[str, Any]) -> int:
        return next((i for i, n in enumerate(F.STEP) if F.id_of(data.get(n)) is not None), len(F.STEP))

    record = log.records[0]
    if F.id_of(record.get(opts.fields.get((log.name, "step")))) is not None:
        return
    for key, element in log.inner.items():
        if rank(record.data) == len(F.STEP) or rank(element) < rank(record.data):
            raise InputError("%s is one object, not a list of records. If the records are inside it, "
                             "add --records %s=%s" % (log.path, log.name, key))


def _check_options(monitors: Mapping[str, str], opts: Options) -> None:
    def need(condition: bool, message: str, *values: Any) -> None:
        if not condition:
            raise InputError(message % values)

    # The types first: Python would take a word for a list of letters, and "12" for a list that contains "1".
    lists = [*(("only", p, v) for _, p, v in opts.only), *(("scope", p, v) for _, p, v in opts.scope),
             *(("planted", p, v) for p, v in opts.planted)]
    for path in [*opts.fields.values(), *opts.records.values(), *(p for _, p, _ in lists)]:
        need(isinstance(path, str), "the name of a field or a path has to be a text, not %r", path)
    for low, high in opts.pass_range.values():
        need(all(isinstance(side, (int, float, type(None))) and not isinstance(side, bool) for side in (low, high)),
             "the option pass_range needs numbers, not %r and %r", low, high)
    named = ",".join([*opts.run_fields, *(paths for (_, role), paths in opts.fields.items() if role == "run")])
    for path in opts.ignored_fields:
        need(plain(path) not in plain(named).split(","), "the field %s cannot name the run and be ignored", path)
    lists += [(name, "", v) for name in ("pass_words", "fail_words", "refused_words")
              for v in getattr(opts, name).values()]
    lists += [(name, "", getattr(opts, name)) for name in ("disabled", "ignored_fields", "run_fields")]
    for name, path, values in lists:
        need(isinstance(values, (list, tuple)) and all(isinstance(v, str) for v in values),
             "the option %s needs a list or tuple of texts, not %r", name, values)
        need(bool(values) or not path, "the option %s names no value", name)
    need(bool(monitors), "no monitor log was given")
    for name in monitors:
        need(NAME.match(name) is not None and name != "run", "'%s' cannot be the name of a monitor", name)
    for name in [*opts.records, *opts.time_format, *opts.refused_words, *(n for n, _ in opts.fields),
                 *(n for n, _, _ in opts.only)]:
        need(name == "run" or name in monitors, "there is no log named %s", name)
    for name in [*opts.watches, *opts.pass_words, *opts.fail_words, *opts.pass_range, *(n for n, _, _ in opts.scope)]:
        need(name in monitors, "there is no monitor named %s", name)
    for (name, role), path in opts.fields.items():
        need(role in ("step", "run") or role in (F.RUN_ROLES if name == "run" else F.MONITOR_ROLES),
             "%s has no role %s", name, role)
        need(role != "step" or path != "-", "--map %s.step=-: without step ids the logs cannot be matched", name)
    for name, target in opts.watches.items():
        need(target in monitors and target != name, "%s cannot watch %s: there is no such other monitor", name, target)
        need(target not in opts.watches, "%s watches %s, which itself watches %s. Only one level is supported: "
             "a watcher of a monitor of the run", name, target, opts.watches.get(target))
    for name, _, _ in opts.scope:
        need(name not in opts.watches, "--scope %s: it says which steps of the run a monitor watches, and %s watches "
             "%s", name, name, opts.watches.get(name))
    for name, wanted in opts.time_format.items():
        need(wanted in F.TIME_FORMATS, "--time-format %s: '%s' is not one of %s", name, wanted,
             ", ".join(F.TIME_FORMATS))
    for name, (low, high) in opts.pass_range.items():
        need(low is not None or high is not None, "--pass-range %s: at least one side needs a number", name)
        need((-math.inf if low is None else low) <= (math.inf if high is None else high),
             "--pass-range %s: %s is above %s", name, low, high)
    need(0 <= opts.clock_skew < 10 ** 9, "--clock-skew needs a number of seconds, not '%s'", opts.clock_skew)


def _apply_only(log: Log, opts: Options) -> None:
    everything = log.records
    for name, path, values in opts.only:
        if name != log.name:
            continue
        wanted = set(values)
        kept = [r for r in log.records if F.text_of(r.get(path)) in wanted]
        seen = Counter(F.text_of(r.get(path)) or "(nothing)" for r in everything)
        absent = [v for v in values if v not in seen]  # misspelt, it would drop the steps it means
        if absent or not kept:
            what = ("no record matches --only %s.%s=%s" % (name, path, absent[0]) if absent else
                    "no record is left after --only %s.%s=%s" % (name, path, ",".join(values)))
            top = sorted(seen.items(), key=lambda item: (-item[1], item[0]))[:5]
            raise InputError("%s: %s. Values of %s: %s"
                             % (log.path, what, path, ", ".join("%s (%d)" % (short(v), n) for v, n in top)))
        log.records = kept
    counted = {r.index for r in log.records}
    log.left_out = [r for r in everything if r.index not in counted]


def _check_mapped(log: Log, opts: Options) -> None:
    given = [(name, role, path) for (name, role), paths in opts.fields.items()
             for path in (paths.split(",") if role == "run" else [paths])]
    for name, role, path in given:
        if name == log.name and path != "-" and all(r.get(path) is MISSING for r in log.records):
            # JSON often leaves out such a key when there is nothing to say. A CSV file names it in its header.
            if name != "run" and role in ("status", "error", "answered_by") and not log.is_csv:
                log.notes.append("no entry has the field %s, given with --map %s.%s" % (path, name, role))
                continue
            raise InputError("%s has no field %s (given with --map %s.%s)" % (log.path, path, name, role),
                             "it has: %s" % F.field_list(log))


def _check_matched(steps: List[Step], opts: Options) -> None:
    """A --planted or --scope that matches nothing would quietly switch a check off."""
    named = [("--planted run", path, values) for path, values in opts.planted]
    named += [("--scope %s" % name, path, values) for name, path, values in opts.scope]
    for option, path, values in named:
        there = {F.text_of(s.record.get(path)) for s in steps}
        for v in values:
            if v not in there:
                raise InputError("no step matches %s.%s=%s" % (option, path, v))
    for name in {name: None for name, _, _ in opts.scope}:
        rules = [(path, dict.fromkeys(values)) for n, path, values in opts.scope if n == name]
        if not any(all(s.matches(path, values) for path, values in rules) for s in steps):
            raise InputError("no step matches --scope %s" % " and ".join(
                "%s.%s=%s" % (name, path, ",".join(values)) for path, values in rules))


def _ask(run: str, unclear: List[Tuple[str, bool, str]]) -> None:
    """One question for all fields of all monitors, and one option that settles it."""
    paths = list({plain(path): path for path, _, _ in unclear}.values())
    names = ["--run-field " + F.quoted(path) for path in paths if (path, True) in {item[:2] for item in unclear}]
    if unclear:
        raise InputError(
            "some entries for steps of %s may belong to another run, and only you can know. It depends on the "
            "field%s %s" % (run, "" if len(paths) == 1 else "s", ", ".join(paths)), *(text for _, _, text in unclear),
            "If all these entries belong to the run: --ignore-field " + F.quoted(",".join(paths)),
            "If a field names the run, and what differs belongs to another: " + " or ".join(names[:5])
            if names else "Otherwise leave out the entries of other runs")


def build(run: str, monitors: Mapping[str, str], options: Options) -> Case:
    """Read the logs and match them. Raises InputError if that cannot be done exactly."""
    try:
        run, monitors = os.fsdecode(run), {name: os.fsdecode(path) for name, path in monitors.items()}
        _check_options(monitors, options)
    except (TypeError, ValueError, AttributeError) as e:
        raise InputError("an argument or an option has the wrong type (%s)" % e)
    try:
        return _build(run, monitors, options)
    except RecursionError:
        raise InputError("the nesting of a value in the logs is too deep")


def _build(run: str, monitors: Mapping[str, str], options: Options) -> Case:
    narrowed = {name for name, _, _ in options.only}
    run_log = read_log("run", run, options.records.get("run"))
    logs = [read_log(name, path, options.records.get(name)) for name, path in monitors.items()]
    for name, path in monitors.items():
        if name not in narrowed and os.path.samefile(path, run):
            raise InputError("%s and the run log are the same file. What a step says about itself is not a "
                             "judgement; say which records are whose with --only" % name)
    for log in [run_log] + logs:
        if log.inner:
            _refuse_wrapper(log, options)
        _apply_only(log, options)
        _check_mapped(log, options)

    step_fields = _step_fields(run_log, logs, options)
    found = F.find_roles(run_log, F.RUN_ROLES, options.fields)
    fields: Fields = {"step": step_fields["run"], "run": None}
    fields.update((role, paths[0] if paths else None) for role, paths in found.items())
    utc = {name for name, form in options.time_format.items() if form == "utc"}
    # Of several times only the one that is used plays a part, and an actor only if it holds a name.
    used = [path for role, paths in found.items() for path in (paths[:1] if role in ("time", "start") else paths)
            if role != "actor" or any(F.names_of(r.get(path)) for r in run_log.records)]
    run_table = _Table(run_log, [fields["step"], *used], "run" in utc)
    given = options.fields.get(("run", "run"), "-")
    run_fields: List[str] = [] if given == "-" else run_table.given(given)
    roles = [{"step": [step_fields[log.name]], "run": [], **F.find_roles(log, F.MONITOR_ROLES, options.fields)}
             for log in logs]
    only = {name: {plain(path) for log, path, _ in options.only if log == name} for name in ("run", *monitors)}
    tables = [_Table(log, [path for role, found in r.items() for path in (found[:1] if role == "time" else found)],
                     log.name in utc, {*options.ignored_fields} | only["run"] & only[log.name])
              for log, r in zip(logs, roles)]
    for path in (*options.run_fields, *options.ignored_fields):
        ours, *theirs = (plain(path) in table.values for table in (run_table, *tables))
        if not (ours and any(theirs) if path in options.run_fields else ours or any(theirs)):
            raise InputError("%s has no value in the field %s" % (" or ".join([run, *monitors.values()]), path))
    linked = [_compared(log, table, run_table, run_fields, options) for log, table in zip(logs, tables)]
    shared = list(dict.fromkeys(k.ours for links in linked for k in links))
    if ("run", "run") not in options.fields:  # --only does not change what names a run
        run_fields = [n for n in _telling_apart(run_log.records + run_log.left_out, run_table, fields, shared)
                      if len(run_table.values.get(n, ())) > 1]
    names = run_fields or shared
    fields["run"] = ",".join(run_table.paths[n] for n in names) or None
    name = " / ".join(run_table.show(*run_table.values[n]) for n in names if len(run_table.values[n]) == 1) or None
    case = Case(run_log, run_table, fields, run_fields, name, options)
    counted = [s for group in case.runs.values() for s in group]
    _check_matched(counted, options)
    planted = [(path, frozenset(values)) for path, values in options.planted]
    case.planted = {s for s in counted if any(s.matches(path, values) for path, values in planted)}
    if case.problems.repeated:
        words = [n for n, values in run_table.values.items() if n not in run_fields and all(
            isinstance(v, str) for v in values)]
        for n in _telling_apart(run_log.records, run_table, fields, words)[:1]:
            case.kind = run_table.paths[n], " (values: %s)" % few(
                ["%s %d" % (short(v), times) for v, times in sorted(run_table.values[n].items())], 12)
    case.monitors = [Monitor(log, table, group, r, case) for log, table, group, r in zip(logs, tables, linked, roles)]
    _set_refused_aside(case.monitors)
    for m in case.monitors:
        m.refuse_strangers(run_log, any(other.by_step for other in case.monitors))
    _ask(run_log.path, [found for m in case.monitors for found in m.unclear()])
    return case
