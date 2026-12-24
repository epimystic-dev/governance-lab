"""From bytes to records. Whatever cannot be read exactly is refused with an InputError."""

from __future__ import annotations

import csv
import io
import json
import re
import threading
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .types import InputError, count, short

MISSING = object()
FORMATS = "Accepted are JSON Lines, JSON, and CSV in a file whose name ends in .csv; convert any other log first"


class Num(float):
    """A JSON number with a fraction or an exponent that remembers how it was written."""

    text: str

    def __new__(cls, text: str) -> "Num":
        number = float.__new__(cls, text)
        number.text = text
        return number


class Refused(Exception):
    """Why a text is not accepted. Not a ValueError, or loads() would take it for the digit limit."""


class _NotJson(Refused):
    pass


def plain(key: str) -> str:
    """Reviewed At, reviewedAt and reviewed_at are one name, and Timed-Out and timed_out one word."""
    return re.sub(r"[\s_-]", "", key).lower()


@dataclass(frozen=True)
class Record:
    path: str
    where: str
    index: int  # its place in the log, counted over all records
    data: Dict[str, Any]

    def get(self, field_path: Optional[str]) -> Any:
        """The value at a dotted path, or MISSING. None stands for a role without a field."""
        if field_path is None:
            return MISSING
        try:
            return lookup(self.data, field_path)
        except Refused as why:
            raise InputError("%s %s: %s" % (self.path, self.where, why))


@dataclass
class Log:
    name: str
    path: str
    records: List[Record]
    is_csv: bool = False
    left_out: List[Record] = field(default_factory=list)  # by --only
    notes: List[str] = field(default_factory=list)  # what was passed over while reading; for the report
    inner: Dict[str, Any] = field(default_factory=dict)  # lists of objects inside the only object of the file
    _keys: Optional[Dict[str, str]] = None

    def key(self, name: str) -> Optional[str]:
        """The top-level key with this name; if there is none, one that differs only in case, blanks, _ or -."""
        if self._keys is None:
            self._keys = {}
            for key in self.keys():
                self._keys.setdefault(plain(key), key)
            self._keys.update((key, key) for key in self.keys())
        return self._keys.get(name) or self._keys.get(plain(name))

    def keys(self) -> List[str]:
        """All top-level keys, in the order in which they occur."""
        return list(dict.fromkeys(key for r in self.records for key in r.data))


def _unique(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise Refused("the key '%s' appears twice in one object" % short(key))
        out[key] = value
    return out


def _refuse_constant(name: str) -> Any:
    raise Refused("%s is not a JSON value" % name)


def _number(text: str) -> Num:
    value = Num(text)
    if value in (float("inf"), float("-inf")):
        raise Refused("the number %s is out of range" % short(text))
    return value


def loads(text: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_refuse_constant, parse_float=_number)
    except RecursionError:
        raise Refused("the nesting is too deep")
    except json.JSONDecodeError as e:  # a ValueError, so it has to come first
        place = "column %d" % e.colno if e.lineno == 1 else "line %d column %d" % (e.lineno, e.colno)
        raise _NotJson("not valid JSON (%s, %s)" % (e.msg, place))
    except ValueError:  # the parser's digit limit for whole numbers
        raise Refused("a number has too many digits")


_WHOLE = re.compile(r"-?[0-9]{1,30}\Z")


def _is_pairs(value: Any) -> bool:
    return (isinstance(value, list) and bool(value)
            and all(isinstance(i, dict) and isinstance(i.get("key"), str) for i in value))


def pairs(value: Any) -> Any:
    """A list of {"key": ..., "value": ...} objects, as trace exports write them, read as an object."""
    if not _is_pairs(value):
        return value
    out: Dict[str, Any] = {}
    for item in value:
        if item["key"] in out:
            raise Refused("the attribute '%s' appears twice in one list" % short(item["key"]))
        out[item["key"]] = _unwrap(item.get("value"))
    return out


def _unwrap(value: Any) -> Any:
    if isinstance(value, dict) and len(value) == 1:
        (kind, inner), = value.items()
        if kind == "intValue" and isinstance(inner, str) and _WHOLE.match(inner):
            return int(inner)
        if kind in ("stringValue", "boolValue", "intValue", "doubleValue"):
            return inner
    return value


def lookup(value: Any, path: str) -> Any:
    """The value at a dotted path. A key that itself contains the dots wins over nesting."""
    value = pairs(value)
    if not isinstance(value, dict):
        return MISSING
    if path in value:
        return value[path]
    for i, ch in enumerate(path):
        if ch == "." and path[:i] in value:
            found = lookup(value[path[:i]], path[i + 1:])
            if found is not MISSING:
                return found
    return MISSING


def _expand(values: List[Tuple[str, Any]], path: str) -> Tuple[List[Tuple[str, Any]], List[str]]:
    """The elements that --records names: "a[].b[]" is every element of every b in a. An exporter may leave out a list
    that would be empty. Such places are counted, and refused only if no list is found at that level at all: then
    the path is wrong."""
    parts = path.split("[]")
    items, walked, notes = values, "", []
    for part in parts if parts[-1] else parts[:-1]:
        walked += part + "[]"
        name = part.strip(".")
        lists = []
        for where, item in items:
            try:
                found = lookup(item, name) if name else item
            except Refused as why:
                raise Refused("%s: %s" % (where, why))
            if found is not None and found is not MISSING:
                if not isinstance(found, list):
                    raise Refused("%s: there is no list at %s" % (where, walked))
                lists.append((where, found))
        if not lists:
            raise Refused("%s: there is no list at %s" % (values[0][0], walked))
        if len(lists) < len(items):
            notes.append("%s without a list at %s, read as empty" % (count(len(items) - len(lists), "object"), walked))
        items = [(where, element) for where, found in lists for element in found]
        if not items:
            break
    seen: Dict[str, int] = {}
    rows = []
    for where, item in items:
        seen[where] = seen.get(where, 0) + 1
        rows.append(("%s, record %d" % (where, seen[where]), item))
    return rows, notes


_MARKS = ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"))


def _read_text(path: str) -> str:
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except (OSError, ValueError) as e:  # ValueError: a NUL in the name
        raise InputError("cannot read %s (%s)" % (path, getattr(e, "strerror", None) or type(e).__name__))
    if raw[:4] in (b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff"):
        raise InputError("%s is UTF-32; save it as UTF-8" % path)
    mark, encoding = next((m for m in _MARKS if raw.startswith(m[0])), (b"", "utf-8"))
    try:
        text = raw[len(mark):].decode(encoding)
    except UnicodeDecodeError as e:
        raise InputError("%s is not valid %s (byte %d)" % (path, encoding.upper(), len(mark) + e.start))
    if "\0" in text:
        raise InputError("%s contains NUL characters; if it is UTF-16, save it with a byte order mark" % path)
    if not text.strip():
        raise InputError("%s is empty" % path)
    return text


_CSV_LIMIT = threading.Lock()


def _csv_rows(text: str, path: str) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[str]]:
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    with _CSV_LIMIT:  # the limit belongs to the whole process, and another thread may be here too
        limit = csv.field_size_limit(2 ** 31 - 1)  # the default refuses a cell of more than 128 KiB
        try:
            table = [(reader.line_num, row) for row in reader if row]
        except csv.Error as e:
            raise InputError("%s line %d is not valid CSV (%s)" % (path, reader.line_num, e))
        finally:
            csv.field_size_limit(limit)
    rows = [(number, row) for number, row in table if any(cell.strip() for cell in row)]
    if not rows:
        raise InputError("%s is empty" % path)
    header = rows[0][1]
    if len(header) == 1 and (";" in header[0] or "\t" in header[0]):
        raise InputError("%s: the header has one column; only commas separate columns" % path)
    for name, times in Counter(header).items():
        if times > 1:
            raise InputError("%s: the column name '%s' appears twice in the header" % (path, short(name)))
    if len(rows) == 1:
        raise InputError("%s has a header and no records" % path)
    for number, row in rows[1:]:
        if len(row) != len(header):
            raise InputError("%s line %d has %d columns, the header has %d" % (path, number, len(row), len(header)))
    empty = len(table) - len(rows)
    return ([("line %d" % number, {name: cell or None for name, cell in zip(header, row)}) for number, row in rows[1:]],
            [count(empty, "empty row")] if empty else [])


def _json_values(text: str, path: str) -> List[Tuple[str, Any]]:
    """One value per line, or one document over several lines, each with a label."""
    lines = [("line %d" % n, line) for n, line in enumerate(text.split("\n"), 1) if line.strip(" \t\r")]
    values: List[Tuple[str, Any]] = []
    for where, line in lines:
        try:
            values.append((where, loads(line)))
        except Refused as why:
            if isinstance(why, _NotJson) and not values and len(lines) > 1:
                return [(where, _document(text, path, where, why))]
            raise InputError("%s %s: %s" % (path, where, why), *([FORMATS] if isinstance(why, _NotJson) else []))
    return values


def _document(text: str, path: str, where: str, first_line: Refused) -> Any:
    try:
        return loads(text)
    except _NotJson as why:
        whole = [] if str(why) == str(first_line) else ["read as one document: %s" % why]
        raise InputError("%s %s: %s" % (path, where, first_line), *whole, FORMATS)
    except Refused as why:
        raise InputError("%s: %s" % (path, why))


def _json_rows(text: str, path: str, inside: Optional[str]) -> Tuple[List[Tuple[str, Any]], List[str]]:
    values = _json_values(text, path)
    if inside:
        try:
            return _expand(values, inside)
        except Refused as why:
            raise InputError("%s %s" % (path, why))
    if len(values) == 1 and isinstance(values[0][1], list):
        return [("item %d" % i, v) for i, v in enumerate(values[0][1], 1)], []
    return values, []


def _inner_lists(record: Dict[str, Any]) -> Dict[str, Any]:
    """The first element of every list of objects in a record, by the name of the list."""
    return {key: value[0] for key, value in record.items()
            if isinstance(value, list) and value and isinstance(value[0], dict) and not _is_pairs(value)}


def read_log(name: str, path: str, inside: Optional[str] = None) -> Log:
    """Read a whole log. `inside` is the --records path to the records in a JSON document."""
    text = _read_text(path)
    is_csv = path.lower().endswith(".csv")
    if is_csv and inside:
        raise InputError("--records does not apply to a CSV file (%s)" % path)
    rows, notes = _csv_rows(text, path) if is_csv else _json_rows(text, path, inside)
    if not rows:
        raise InputError("%s has no records" % path)
    for where, value in rows:
        if not isinstance(value, dict):
            raise InputError("%s %s is not an object" % (path, where))
    log = Log(name, path, [Record(path, where, i, data) for i, (where, data) in enumerate(rows)], is_csv, notes=notes)
    if len(rows) == 1 and not is_csv and not inside:
        log.inner = _inner_lists(rows[0][1])
    return log
