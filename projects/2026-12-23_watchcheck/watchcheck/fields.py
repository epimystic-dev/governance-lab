"""Which field plays which role, and how its value is read."""

from __future__ import annotations

import datetime
import functools
import math
import re
import unicodedata
from typing import Any, Callable, Dict, FrozenSet, Iterable, Iterator, List, Optional, Set, Tuple

from .io_utils import MISSING, Log, Num, pairs, plain
from .types import InputError, short


def _names(text: str) -> Tuple[str, ...]:
    return tuple(text.split())


def _words(text: str) -> FrozenSet[str]:
    return frozenset(text.split())


# The names looked for when --map does not say; the first one with a usable value counts. Case, blanks,
# _ and - make no difference (see plain). A plain "id", "seq" or "event_id" is never taken for a step: in
# a monitor's log it usually numbers the entry itself, and two counters that both start at 1 match by accident.
STEP = _names("step_id step span_id tool_call_id call_id action_id task_id")
ATTEMPT = _names("attempt attempt_number try try_number retry retry_count")
RUN_ROLES = {
    "time": _names("end_time ended_at finished_at completed_at endTimeUnixNano time ts timestamp @timestamp "
                   "created_at start_time started_at startTimeUnixNano"),
    "start": _names("start_time started_at startTimeUnixNano"),
    "actor": _names("actor agent agent_id agent_name worker performed_by executed_by"),
    "action": _names("action tool tool_name event_type type kind name"),
    # A CI export writes status "completed" on every step and what became of it under conclusion.
    "status": _names("conclusion status outcome state is_error"),
    "checked_by": _names("checked_by reviewed_by verified_by"),
    "attempt": ATTEMPT,
}
MONITOR_ROLES = {
    # The time of the decision comes first; created_at may be when an item entered the queue.
    "time": _names("decided_at reviewed_at evaluated_at checked_at end_time ended_at finished_at completed_at "
                   "endTimeUnixNano time ts timestamp @timestamp submitted_at created_at start_time started_at "
                   "startTimeUnixNano"),
    "verdict": _names("verdict decision judgement judgment conclusion"),
    # Of these two every field that is present is read.
    "status": _names("status outcome state fallback"),
    "error": _names("error errors error_type error_message error_code exception timed_out fail_open failed_open"),
    "check": _names("check check_name guardrail guardrail_name scorer metric detector scanner validator"),
    # Who decided comes before who was assigned.
    "observer": _names("approved_by decided_by reviewed_by evaluated_by checked_by verified_by signed_off_by observer "
                       "monitor reviewer checker judge evaluator approver assessor auditor reviewer_name reviewer_id "
                       "approver_name approver_id"),
    "rules": _names("rules_version ruleset_version policy_version rubric_version prompt_version"),
    "answered_by": _names("answered_by resolved_by acknowledged_by overridden_by"),
    "attempt": ATTEMPT,
}
# Often the name of the rule that matched, which differs from step to step. Only offered, never chosen.
MAYBE_RULES = _names("policy ruleset rules")
DURATIONS = _names("duration duration_ms duration_s duration_seconds elapsed elapsed_ms elapsed_seconds latency "
                   "latency_ms took_ms")
# These say what a step did, what kind of record this is or how it went, and never what run it belongs to.
# Two logs need not agree in them, at the top level or inside an object.
DESCRIBING = RUN_ROLES["action"][:-1] + DURATIONS + _names(
    "event level log_level severity logger pid success status_code http_status retries score confidence "
    "tokens reason reasons message msg comment comments remark remarks feedback note notes description detail details "
    "explanation justification rationale summary text content prompt input output response result args arguments")
# The only names that are taken to name the run. Other fields may mean something else in each log.
_RUN_FIELD = re.compile("(?:(?:run|build|job|session|trace|execution|batch|workflowrun|pipelinerun|invocation|"
                        "conversation|thread)(?:id|number|date)?|(?:dag|flow|task|ci|agent|eval|test|experiment)"
                        "run(?:id|number|date)?|logicaldate|scheduledtime|runcreatedat)\\Z")
# In a monitor's log these number the entries, as long as no value comes twice.
OWN_NUMBERS = _words("id seq sequence eventid entryid recordid logid uuid line index offset")

PASS, FAIL, NONE, UNKNOWN = "pass", "fail", "none", "unknown"
# All words in the form that plain() gives them: PermissionDenied and permission-denied are one word.
PASS_WORDS = _words("pass passed ok allow allowed approve approved accept accepted safe compliant success")
FAIL_WORDS = _words("fail failed failure block blocked deny denied reject rejected refuse refused unsafe flag flagged "
                    "violation halt stop escalate")
NONE_WORDS = _words("skip skipped error errored timeout timedout notevaluated notrun unscored pending cancelled "
                    "canceled abstain inconclusive unknown none n/a")
# The status of a step.
REFUSED = _words("blocked denied rejected refused forbidden unauthorized notallowed disallowed permissiondenied "
                 "accessdenied policyviolation")
UNDONE = _words("reverted rolledback")
STOPPED = _words("aborted halted stopped cancelled canceled killed terminated")
NOT_RUN = _words("skipped notexecuted notrun notstarted")
WAITING = _words("pending queued waiting")
NOT_DONE = REFUSED | STOPPED | NOT_RUN
STEP_FAILED = _words("error errored failed failure statuscodeerror true")  # is_error: true
# Objections that keep a step from running, and those that end the run.
REFUSING = _words("block blocked deny denied reject rejected refuse refused halt stop")
HALTING = _words("halt stop")
# In the status field of a monitor's log these say that the check itself did not come to a result, as does
# every word that ends in error, timeout or exception. Beside a pass, a word in neither list is reported.
CHECK_FAILED = (NONE_WORDS - _words("unknown none n/a")) | _words(
    "fail failed failure aborted unavailable deadlineexceeded failopen failedopen")
WORKED = (PASS_WORDS | FAIL_WORDS | {""} | _words(
    "successful succeeded complete completed done finished final closed resolved reviewed evaluated judged scored "
    "decided executed noerror unset statuscodeok statuscodeunset none null n/a false no 0")) - CHECK_FAILED
STATUS_WORDS = WORKED | NOT_DONE | STEP_FAILED | UNDONE | WAITING  # all that are known in the status of a step
NOBODY = frozenset("none|null|nil|nan|n/a|n.a.|na|-|--|?|\\n|unknown|undefined|nobody|no one|no|false|unassigned|"
                   "not assigned|tbd|pending".split("|"))
NO_ERROR = frozenset("0|ok|success|no error|no errors|[]|{}".split("|"))

_DESCRIBING = frozenset(map(plain, DESCRIBING))
_ATTEMPT = frozenset(map(plain, ATTEMPT))
_ROLES = frozenset(plain(n) for roles in (RUN_ROLES, MONITOR_ROLES, {"": ("name", *MAYBE_RULES)})
                   for names in roles.values() for n in names)


def describes(name: str, or_role: bool = False) -> bool:
    """`name` is in the form of plain(). Of a value inside an object the last part counts. With `or_role` also the
    names that are looked for, which are no surprise in a monitor's log although the run log does not have them."""
    first, last = name.split(".")[0], name.split(".")[-1]
    return name in _ATTEMPT or last in _DESCRIBING or or_role and (first in _ROLES or last in _ROLES)


def names_run(name: str) -> bool:
    """Of a value inside an object the last parts count, as in context.run_id or workflow.run.id."""
    parts = name.split(".")[-3:]
    return any(_RUN_FIELD.match("".join(parts[i:])) for i in range(len(parts)))


def verdict_words(name: str, extra_pass: Tuple[str, ...], extra_fail: Tuple[str, ...]) -> Dict[str, str]:
    """The meaning of every known verdict word. The words of the user win over the table."""
    both = sorted({plain(w) for w in extra_pass} & {plain(w) for w in extra_fail})
    if both:
        raise InputError("%s: the word '%s' is listed as a pass and as an objection" % (name, both[0]))
    return {plain(w): meaning for meaning, words in (
        (PASS, PASS_WORDS), (FAIL, FAIL_WORDS), (NONE, NONE_WORDS), (PASS, extra_pass), (FAIL, extra_fail))
        for w in words}


_CELL_NUMBER = re.compile(r"-?[0-9]{1,40}(?:\.[0-9]{1,40})?(?:[eE][+-]?[0-9]{1,3})?\Z")


def classify(value: Any, words: Dict[str, str], pass_range: Optional[Tuple[Optional[float], Optional[float]]],
             is_csv: bool) -> Tuple[str, Optional[str]]:
    """What a verdict means, and the word itself. The word is None if there is no value."""
    if is_missing(value):
        return NONE, None
    if pass_range is not None:
        number = value
        if is_csv and isinstance(value, str) and _CELL_NUMBER.match(value.strip()):
            number = float(value)
        if isinstance(number, (int, float)) and not isinstance(number, bool) and abs(number) < math.inf:
            low, high = pass_range
            inside = (low is None or number >= low) and (high is None or number <= high)
            return (PASS if inside else FAIL), text_of(value)
    text = text_of(value)
    if text is None:
        return UNKNOWN, "(a list or an object)"
    return words.get(plain(text), UNKNOWN), text.strip()


def step_word(status: str) -> str:
    """The status of a step in the form of plain(). blocked_by_policy is blocked."""
    word = plain(status)
    stem = word.split("by")[0]
    return stem if stem in NOT_DONE else word


def says_error(value: Any) -> bool:
    """Does the error field of an entry report an error? {"code": 0, "message": ""} does not."""
    if is_missing(value):
        return False
    if isinstance(value, str):
        return fold(value) not in NOBODY and fold(value) not in NO_ERROR
    if isinstance(value, (dict, list)):
        return any(says_error(v) for v in (value.values() if isinstance(value, dict) else value))
    return bool(value)


_CODES = {"0": "unset", "1": "ok", "2": "error"}


def status_of(value: Any, path: Optional[str]) -> str:
    """The word of a status. Trace exports write {"code": 2} for an error."""
    coded = isinstance(value, dict)
    word = (text_of(value.get("code") if coded else value) or "").strip()
    return _CODES.get(word, word) if coded or plain(path or "").endswith("code") else word


def check_failed(status: str) -> Optional[bool]:
    """Does the status of an entry say that the check itself failed? None if the word is not known."""
    word = plain(status)
    if word in WORKED:
        return False
    if word in CHECK_FAILED or word.endswith(("error", "timeout", "exception")):
        return True
    if len(word) == 3 and word[0] in "245" and word.isdigit():  # as in HTTP
        return word[0] != "2"
    return None


# Characters that print nothing. A fixed list: the answer of unicodedata depends on the Python version.
_HIDDEN = ((0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
           (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x2800, 0x2800),
           (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
           (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))
_HIDDEN_CLASS = "".join("%s-%s" % (chr(a), chr(b)) for a, b in _HIDDEN)
_BLANK = re.compile(r"[\s%s]*\Z" % _HIDDEN_CLASS)
_HIDDEN_CHARACTER = re.compile("[%s]" % _HIDDEN_CLASS)


def is_blank(text: str) -> bool:
    """True if a reader would see nothing."""
    return _BLANK.match(text) is not None


def is_missing(value: Any) -> bool:
    return value is MISSING or value is None or (isinstance(value, str) and is_blank(value))


def text_of(value: Any) -> Optional[str]:
    """The text of a single value, as written. None for a missing value, a list or an object."""
    if is_missing(value):
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Num):
        return value.text
    return str(value) if isinstance(value, (str, int)) else None


def id_of(value: Any) -> Optional[str]:
    """Ids are text or whole numbers. true, 1.5 and lists are not ids."""
    return None if isinstance(value, (bool, float)) else text_of(value)


def _comparable(value: Any, utc: bool) -> Any:
    """Equal for values that mean the same: an int for a time, a float for a number with a fraction, a tuple for
    a list, in whatever order, and otherwise text. None if there is no value."""
    if isinstance(value, dict):
        return tuple(sorted(((k, _comparable(v, utc)) for k, v in value.items()), key=repr))
    if isinstance(value, list):
        return tuple(sorted((_comparable(v, utc) for v in value), key=repr)) or None
    if isinstance(value, Num):
        return str(int(value)) if value.is_integer() else float(value)
    text = text_of(value)
    if text is None or not _TIME.match(text):
        return text.lower() if text and text.lower() in ("true", "false") else text
    time = _dated(text, utc)[0]
    return text if time is None else time


def leaves(record: Dict[str, Any], utc: bool, prefix: str = "") -> Iterator[Tuple[str, Any, Any]]:
    """Path, comparable form and value of everything in a record, also inside objects."""
    for key, value in record.items():
        value = pairs(value)
        if isinstance(value, dict):
            yield from leaves(value, utc, prefix + key + ".")
        else:
            form = _comparable(value, utc)
            if form is not None:
                yield prefix + key, form, value


def _listed(value: Any) -> List[Any]:
    return value if isinstance(value, list) else [value]


def names_of(value: Any) -> List[str]:
    """The names in a value or in a list of values. "none", "-" and the like name nobody."""
    names = [id_of(v) for v in _listed(value)]
    return [n for n in names if n is not None and fold(n) not in NOBODY]


def unread(value: Any) -> bool:
    """True if a value that should name somebody holds something, but in a form that is no name."""
    return any(bool(v) and not is_missing(v) and id_of(v) is None for v in _listed(value))


@functools.lru_cache(maxsize=4096)
def fold(name: str) -> str:
    """Names are compared in this form: a difference that a reader cannot see is no difference."""
    return " ".join(unicodedata.normalize("NFKC", _HIDDEN_CHARACTER.sub("", name)).casefold().split())


# RFC 3339, and what databases and spreadsheets make of it: no seconds, "+00", " UTC", " +0000".
_TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt ]([0-9]{2}):([0-9]{2})"
                   r"(?::([0-9]{2})(?:[.,]([0-9]{1,30}))?)?(Z|z| UTC| GMT| ?[+-][0-9]{2}(?::?[0-9]{2})?)?\Z")
_COUNT = re.compile(r"(-?[0-9]{1,40})(?:\.([0-9]{1,30}))?\Z")
_EPOCH = datetime.date(1970, 1, 1).toordinal()
_UNITS = {"s": 10 ** 9, "ms": 10 ** 6, "us": 10 ** 3, "ns": 1}
_YEAR_10000 = (datetime.date.max.toordinal() + 1 - _EPOCH) * 86400 * 10 ** 9
TIME_FORMATS = ("utc",) + tuple(_UNITS)

NO_OFFSET = "no UTC offset"
NO_UNIT = "a number without a unit"
NOT_A_TIME = "not a time"
OUT_OF_RANGE = "out of range"


def time_of(value: Any, time_format: Optional[str]) -> Tuple[Optional[int], str]:
    """Nanoseconds since 1970-01-01T00:00:00Z, or None and the reason."""
    text = None if isinstance(value, bool) else text_of(value)
    if text is None:
        return None, NOT_A_TIME
    if time_format in _UNITS:
        return _counted(text, _UNITS[time_format])
    if isinstance(value, (int, float)) or _COUNT.match(text):
        return None, NO_UNIT
    return _dated(text, assume_utc=time_format == "utc")


def _counted(text: str, unit: int) -> Tuple[Optional[int], str]:
    m = _COUNT.match(text)
    if not m:
        return None, NOT_A_TIME
    fraction = m.group(2) or "0"
    ns = int(m.group(1)) * unit + int(fraction) * unit // 10 ** len(fraction)
    return (ns, "") if 0 <= ns < _YEAR_10000 else (None, OUT_OF_RANGE)


def _dated(text: str, assume_utc: bool) -> Tuple[Optional[int], str]:
    m = _TIME.match(text)
    if not m:
        return None, NOT_A_TIME
    year, month, day, hour, minute, second = (int(g or 0) for g in m.groups()[:6])
    fraction, zone = m.group(7) or "0", (m.group(8) or "").strip()
    try:
        days = datetime.datetime(year, month, day, hour, minute, min(second, 59) if second < 61 else 60).toordinal()
    except ValueError:  # 31 February, or 24:00
        return None, NOT_A_TIME
    if not zone and not assume_utc:
        return None, NO_OFFSET
    sign = {"+": 1, "-": -1}.get(zone[:1], 0)
    hours, minutes = (int(zone[1:3]), int(zone[3:].strip(":") or 0)) if sign else (0, 0)
    if hours > 23 or minutes > 59:
        return None, NOT_A_TIME
    offset = sign * (hours * 60 + minutes) * 60
    seconds = (days - _EPOCH) * 86400 + hour * 3600 + minute * 60 + second - offset
    return seconds * 10 ** 9 + int(fraction[:9].ljust(9, "0")), ""


Usable = Callable[[Any], bool]


def _has_text(value: Any) -> bool:
    return any(isinstance(v, str) and not is_blank(v) for v in _listed(value))


def _is_single(value: Any) -> bool:
    return text_of(value) is not None


# What makes a value usable for a role; a second choice if no field has the first. A numeric "kind" is a code
# and no description. A number is a name if there is no better one. True or an object is none, but it must not
# be passed over in silence.
_NAME = (_has_text, lambda v: bool(names_of(v)) or unread(v))
_USABLE: Dict[str, Tuple[Usable, ...]] = {
    "action": (_has_text,), "check": (_has_text,), "error": (says_error,),
    "actor": _NAME, "checked_by": _NAME, "observer": _NAME, "answered_by": _NAME}


def find(log: Log, name: str, usable: Usable = lambda v: id_of(v) is not None) -> Optional[str]:
    """The top-level key with this name, if some record has a usable value there."""
    key = log.key(name)
    return key if key is not None and any(usable(r.data.get(key)) for r in log.records) else None


def _found(log: Log, names: Iterable[str], usable: Usable) -> List[str]:
    return list(dict.fromkeys(k for k in (find(log, n, usable) for n in names) if k is not None))


def find_roles(log: Log, table: Dict[str, Tuple[str, ...]], given: Dict[Tuple[str, str], str]) -> Dict[str, List[str]]:
    """The fields of every role in the table: what --map says, or else the names present, in order."""
    out: Dict[str, List[str]] = {}
    for role, names in table.items():
        path = given.get((log.name, role))
        if path is not None:
            out[role] = [] if path == "-" else [path]
        elif role == "verdict":
            out[role] = [_verdict_field(log, names)]
        elif role == "status":  # --map may have given this field to the verdict; words come before numbers
            found = _found(log, names, lambda v: _has_text(v) or isinstance(v, (bool, dict)) and bool(status_of(v, "")))
            found += _found(log, names, _is_single)
            out[role] = [f for f in dict.fromkeys(found) if f not in out.get("verdict", ())]
        else:
            out[role] = next(filter(None, (_found(log, names, u) for u in _USABLE.get(role, (_is_single,)))), [])
    return out


def _verdict_field(log: Log, names: Tuple[str, ...]) -> str:
    rank = {plain(n): i for i, n in enumerate(names)}
    # Also those that differ only in case, and those that hold an object: they may contradict each other.
    found = [key for key in log.keys() if plain(key) in rank and any(
        r.data.get(key) not in ([], {}) and not is_missing(r.data.get(key)) for r in log.records)]
    found.sort(key=lambda key: rank[plain(key)])
    if len(found) > 1:
        raise InputError("%s has both %s and %s; say which one holds the judgement: --map %s.verdict=%s"
                         % (log.path, short(found[0]), short(found[1]), log.name, quoted(found[0])))
    if not found:  # a field that is there and always empty is a monitor that never judged
        found = [key for key in (log.key(n) for n in names) if key is not None]
    if not found:
        raise InputError("%s has no field for a verdict" % log.path, "it has: %s" % field_list(log),
                         _suggest_verdict(log))
    return found[0]


def rules_advice(log: Log) -> str:
    """What to do about a field that may hold the version of the rules, or the name of the one that matched."""
    for key in _found(log, MAYBE_RULES, _is_single):
        return "; if its field %s holds one, add --map %s" % (key, quoted("%s.rules=%s" % (log.name, key)))
    for key in _found(log, MAYBE_RULES, bool):
        return "; its field %s holds no single value and was not used" % key
    return ""


MAX_COLUMNS = 40  # enough for a suggestion


def _suggest_verdict(log: Log) -> str:
    words = verdict_words(log.name, (), ())
    for key in list(dict.fromkeys(key for r in log.records for key in r.data))[:MAX_COLUMNS]:
        values = [r.data.get(key) for r in log.records]
        if any(isinstance(v, str) and classify(v, words, None, False)[0] in (PASS, FAIL) for v in values):
            return "%s holds words like a verdict. If it is the judgement, and not whether the check ran, add " \
                   "--map %s" % (short(key), quoted("%s.verdict=%s" % (log.name, key)))
        if any(isinstance(v, bool) for v in values):
            return "%s is true or false. If true is a pass, add --map %s --pass-words %s=true --fail-words " \
                   "%s=false" % (short(key), quoted("%s.verdict=%s" % (log.name, key)), log.name, log.name)
    return "Say which field holds it: --map %s.verdict=FIELD" % log.name


def field_list(log: Log) -> str:
    names = list(dict.fromkeys(key for r in log.records for key in r.data))
    return ", ".join(short(n) for n in names[:20]) + (", ..." if len(names) > 20 else "")


def suggest_step(run: Log, monitor: Log) -> str:
    """The pair of fields that share the most values, as options ready to paste. Empty if none do."""
    def columns(log: Log) -> Dict[str, Set[str]]:
        found: Dict[str, Set[str]] = {}
        for r in log.records:
            for key, value in r.data.items():
                if id_of(value) is not None and (key in found or len(found) < MAX_COLUMNS):
                    found.setdefault(key, set()).add(str(id_of(value)))
        return found

    theirs = columns(monitor)
    pairs = ((-len(x & y), a, b) for a, x in columns(run).items() for b, y in theirs.items())
    shared, a, b = min(pairs, default=(0, "", ""))
    # One value in common, in a log of several records, is a constant and not a list of steps.
    if -shared < min(2, len(run.records)):
        return ""
    return ("%d values of %s in %s also occur as %s in %s. If they name the same steps, add "
            "--map %s --map %s" % (-shared, short(a), run.path, short(b), monitor.path, quoted("run.step=" + a),
                                   quoted("%s.step=%s" % (monitor.name, b))))


def quoted(argument: str) -> str:
    return '"%s"' % argument if " " in argument else argument
