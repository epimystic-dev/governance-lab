"""Core ledger: append / verify / digest.

The on-disk format is one JSON object per line (JSONL), UTF-8 encoded,
with a trailing newline after each row. Each row has exactly these
fields:

- ``seq``       integer, zero-based, strictly +1 per row
- ``ts``        RFC3339 UTC timestamp
- ``kind``      user-defined string tag
- ``payload``   arbitrary JSON-serialisable value
- ``prev``      hex SHA-256 of the previous row's ``hash``, or
                64 zeros for seq=0
- ``hash``      hex SHA-256 over canonical({seq, ts, kind,
                payload, prev})

The format is designed to be auditable with a stdlib tool a reviewer
has: ``cat`` to read, ``jq`` to slice, ``sha256sum`` to spot-check.
"""

from __future__ import annotations

import datetime
import hashlib
import io
import os
import re
import tempfile
from typing import Any, Iterable, List, Optional, Tuple

from . import _jsonguard
from .canonical import canonical_bytes
from .rules import ALL_RULES
from .types import (
    Entry,
    Finding,
    LedgerError,
    ScanResult,
    Severity,
    Verdict,
    rollup,
)


ZERO_HASH = "0" * 64

# Use both with fullmatch: "$" would accept a trailing newline.
_HEX_RE = re.compile(r"[0-9a-f]{64}")
_RFC3339_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))?"
    r"(?:Z|([+-])(\d{2}):(\d{2}))",
    re.ASCII,
)

_REQUIRED_FIELDS = ("seq", "ts", "kind", "payload", "prev", "hash")


# ---------------------------------------------------------------------------
# Public functional API.
# ---------------------------------------------------------------------------

def init(path: str) -> None:
    """Create an empty ledger file at ``path``.

    If the file already exists and is non-empty, raise LedgerError
    rather than silently truncating a live ledger.
    """
    if os.path.exists(path) and os.path.getsize(path) > 0:
        raise LedgerError(
            f"ledger already exists and is non-empty: {path}"
        )
    # Ensure the directory exists before touching the file.
    d = os.path.dirname(os.path.abspath(path))
    if d and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
    with open(path, "a", encoding="utf-8"):
        pass  # touch


def append(
    path: str,
    kind: str,
    payload: Any,
    ts: Optional[str] = None,
) -> Entry:
    """Append one row to ``path`` and return the Entry written.

    The caller supplies ``kind`` and ``payload``. ``ts`` defaults to
    the current UTC time in RFC3339 shape. The returned Entry holds
    the payload as it reads back from the file: dictionary keys are
    strings and tuples are lists.

    Raises LedgerError and leaves the file unchanged if the ledger
    does not exist, does not end in a newline, or has a damaged last
    row. The rows before the last one are not checked; call verify()
    for that.
    """
    if not isinstance(kind, str) or not kind:
        raise LedgerError("kind must be a non-empty string")

    if ts is None:
        ts = _now_rfc3339()
    elif not _is_rfc3339(ts):
        raise LedgerError(
            f"ts {_show(ts)} is not RFC3339-shaped")

    if not os.path.isfile(path):
        raise LedgerError(
            f"ledger not found: {path}; create it with init")

    # Compute seq and prev from the last row, which must be sound: a
    # row chained to a damaged one can never be corrected afterwards.
    last_line, complete = _last_line(path)
    if not complete:
        raise LedgerError(
            "ledger does not end in a newline; the last write may be "
            "incomplete")
    last = None if last_line is None else _entry_from_line(last_line)
    if last is not None:
        try:
            intact = _content_hash(last) == last.hash
        except (ValueError, RecursionError):
            intact = False
        if not intact:
            raise LedgerError(
                "last row's hash does not match its content")

    # The round trip through JSON turns the payload into what verify
    # will read. Whole-number keys must become strings before they are
    # sorted, or the hash would cover a different key order.
    try:
        payload = _jsonguard.loads(canonical_bytes(payload))
        entry = Entry(
            seq=0 if last is None else last.seq + 1,
            ts=ts,
            kind=kind,
            payload=payload,
            prev=ZERO_HASH if last is None else last.hash,
            hash="",
        )
        entry.hash = _content_hash(entry)
        line = canonical_bytes(entry.to_dict()) + b"\n"
        # A row nests one level deeper than its payload; make sure it
        # still reads back.
        _jsonguard.loads(line)
    except (TypeError, ValueError, RecursionError) as e:
        raise LedgerError(f"row is not canonically serialisable: {e}")

    _atomic_append(path, line)
    return entry


def verify(
    path: str,
    expect_head: Optional[str] = None,
    expect_entries: Optional[int] = None,
) -> ScanResult:
    """Walk the ledger at ``path`` and return a ScanResult.

    The walk reports every defect it finds, keyed to the row that
    carries it; it does not stop on the first error unless a line
    cannot be read as a row at all.

    ``expect_head`` and ``expect_entries`` are an anchor: the head
    hash and the number of entries from an earlier healthy verify.
    The chain alone cannot show that its newest rows are missing;
    AL-013 fires when the ledger does not extend the anchor.
    """
    if not os.path.isfile(path):
        raise LedgerError(f"ledger not found: {path}")
    with open(path, "rb") as f:
        return _walk(f, expect_head, expect_entries)


def _walk(
    lines: Iterable[bytes],
    expect_head: Optional[str] = None,
    expect_entries: Optional[int] = None,
) -> ScanResult:
    """Verify an iterable of raw byte lines, each with its newline."""
    if expect_head is not None:
        if (not isinstance(expect_head, str)
                or not _HEX_RE.fullmatch(expect_head.lower())):
            raise LedgerError("expected head must be 64 hex digits")
        expect_head = expect_head.lower()
    if expect_entries is not None and not _is_seq(expect_entries):
        raise LedgerError(
            "expected number of entries must be an integer of 0 or more")

    findings: List[Finding] = []
    expected_prev = ZERO_HASH
    expected_seq = 0
    checked = 0
    head_hash: Optional[str] = None
    latest: Optional[datetime.datetime] = None
    # Clean rows are the rows before the first HIGH finding.
    broken = False
    clean = 0
    clean_head: Any = None    # stored hash of row expect_entries - 1
    head_seen = False         # some clean row has the expected hash

    for lineno, raw in enumerate(lines, start=1):
        row_start = len(findings)
        if not raw.strip():
            findings.append(Finding(
                rule_id="AL-017",
                severity=Severity.MEDIUM,
                message="line is blank",
                line_number=lineno,
            ))
            continue
        if not raw.endswith(b"\n"):
            findings.append(Finding(
                rule_id="AL-017",
                severity=Severity.MEDIUM,
                message="last line does not end in a newline",
                line_number=lineno,
            ))
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as e:
            findings.append(Finding(
                rule_id="AL-012",
                severity=Severity.HIGH,
                message=f"line is not valid UTF-8 ({e.reason} at "
                        f"byte {e.start})",
                line_number=lineno,
            ))
            break
        try:
            obj, repeated = parse_json(text)
        except (ValueError, RecursionError) as e:
            findings.append(Finding(
                rule_id="AL-001",
                severity=Severity.HIGH,
                message=f"line is not valid JSON "
                        f"({getattr(e, 'msg', e)})",
                line_number=lineno,
            ))
            # Cannot continue chain-walking past an unparseable
            # row; break so AL-005 does not fire with a wrong
            # expected_prev.
            break

        if not isinstance(obj, dict):
            findings.append(Finding(
                rule_id="AL-002",
                severity=Severity.HIGH,
                message="row is not a JSON object",
                line_number=lineno,
            ))
            break

        # bool is an int subclass in Python; reject it so a row
        # that writes seq=true cannot slip past AL-004 by comparing
        # equal to 1.
        seq = obj.get("seq")
        seq_is_valid_int = _is_seq(seq)
        # Findings carry seq only when it is a number; damage in the
        # field must not reach the report.
        shown_seq = seq if seq_is_valid_int else None

        if repeated:
            findings.append(Finding(
                rule_id="AL-014",
                severity=Severity.HIGH,
                message=f"row repeats key(s): {', '.join(repeated)}",
                seq=shown_seq,
                line_number=lineno,
            ))

        missing = [k for k in _REQUIRED_FIELDS if k not in obj]
        if missing:
            findings.append(Finding(
                rule_id="AL-003",
                severity=Severity.HIGH,
                message=f"row missing required field(s): "
                        f"{', '.join(missing)}",
                seq=shown_seq,
                line_number=lineno,
            ))
            break

        extra = sorted(k for k in obj if k not in _REQUIRED_FIELDS)
        if extra:
            findings.append(Finding(
                rule_id="AL-010",
                severity=Severity.MEDIUM,
                message=f"row has unknown extra field(s): "
                        f"{', '.join(extra)}",
                seq=shown_seq,
                line_number=lineno,
            ))

        ts = obj["ts"]
        kind = obj["kind"]
        payload = obj["payload"]
        prev = obj["prev"]
        h = obj["hash"]

        if not seq_is_valid_int:
            findings.append(Finding(
                rule_id="AL-011",
                severity=Severity.HIGH,
                message=f"seq {_show(seq)} is not a non-negative "
                        f"integer",
                line_number=lineno,
            ))
        elif seq != expected_seq:
            findings.append(Finding(
                rule_id="AL-004",
                severity=Severity.HIGH,
                message=f"expected seq {_show(expected_seq)}, "
                        f"got {seq}",
                seq=shown_seq,
                line_number=lineno,
            ))
            # continue walking at the reported seq+1 so a
            # downstream reviewer still sees downstream defects
            # rather than one blanket "chain broken" that hides
            # them. The expected_prev value we had is still
            # correct relative to the actual stored prev / hash.

        if prev != expected_prev:
            findings.append(Finding(
                rule_id="AL-005",
                severity=Severity.HIGH,
                message="prev does not match previous row's hash",
                seq=shown_seq,
                line_number=lineno,
            ))

        if not isinstance(h, str) or not _HEX_RE.fullmatch(h):
            findings.append(Finding(
                rule_id="AL-008",
                severity=Severity.MEDIUM,
                message="hash field is not a 64-char lowercase "
                        "hex string",
                seq=shown_seq,
                line_number=lineno,
            ))
        if not isinstance(prev, str) or not _HEX_RE.fullmatch(prev):
            findings.append(Finding(
                rule_id="AL-008",
                severity=Severity.MEDIUM,
                message="prev field is not a 64-char lowercase "
                        "hex string",
                seq=shown_seq,
                line_number=lineno,
            ))

        # Hash check.
        core = {
            "seq": seq, "ts": ts, "kind": kind,
            "payload": payload, "prev": prev,
        }
        try:
            recomputed = hashlib.sha256(
                canonical_bytes(core)
            ).hexdigest()
        except (ValueError, RecursionError) as e:
            recomputed = None
            findings.append(Finding(
                rule_id="AL-006",
                severity=Severity.HIGH,
                message=f"row cannot be canonically encoded: "
                        f"{e}",
                seq=shown_seq,
                line_number=lineno,
            ))

        if recomputed is not None and recomputed != h:
            findings.append(Finding(
                rule_id="AL-006",
                severity=Severity.HIGH,
                message="hash does not match canonical "
                        "encoding of row content",
                seq=shown_seq,
                line_number=lineno,
            ))

        if not repeated and not _is_canonical_line(raw, obj):
            findings.append(Finding(
                rule_id="AL-015",
                severity=Severity.MEDIUM,
                message="line is not in canonical form",
                seq=shown_seq,
                line_number=lineno,
            ))

        if not _is_rfc3339(ts):
            findings.append(Finding(
                rule_id="AL-007",
                severity=Severity.MEDIUM,
                message=f"ts {_show(ts)} is not RFC3339-shaped",
                seq=shown_seq,
                line_number=lineno,
            ))
        else:
            when = _parse_ts(ts)
            if when is not None:
                if latest is not None and when < latest:
                    findings.append(Finding(
                        rule_id="AL-016",
                        severity=Severity.MEDIUM,
                        message=f"ts {ts} is earlier than a "
                                f"previous row's",
                        seq=shown_seq,
                        line_number=lineno,
                    ))
                else:
                    latest = when

        if not isinstance(kind, str) or not kind:
            findings.append(Finding(
                rule_id="AL-009",
                severity=Severity.MEDIUM,
                message="kind is empty or not a string",
                seq=shown_seq,
                line_number=lineno,
            ))

        checked += 1
        expected_prev = h if isinstance(h, str) else ZERO_HASH
        # If seq was wrong-typed (AL-011 fired), advance by the
        # expected position instead of attempting seq + 1, which
        # would raise on a string or null seq.
        if seq_is_valid_int:
            expected_seq = seq + 1
        else:
            expected_seq = expected_seq + 1
        head_hash = expected_prev if isinstance(h, str) else head_hash

        broken = broken or any(f.severity == Severity.HIGH
                               for f in findings[row_start:])
        if not broken:
            clean += 1
            if clean == expect_entries:
                clean_head = h
            if h == expect_head:
                head_seen = True

    problem = None
    if expect_entries is not None and clean < expect_entries:
        problem = (f"expected at least {_show(expect_entries)} clean "
                   f"row(s), found {clean}")
    elif expect_head is not None and expect_entries is not None:
        if clean_head != expect_head:
            problem = (f"entry {_show(expect_entries)} does not have "
                       f"the expected head hash")
    elif expect_head is not None and not head_seen:
        problem = "no clean row has the expected head hash"
    if problem is not None:
        findings.append(Finding(
            rule_id="AL-013",
            severity=Severity.HIGH,
            message=f"ledger does not extend the anchor: {problem}",
        ))

    return ScanResult(
        findings=findings,
        verdict=rollup(findings),
        entries_checked=checked,
        head_hash=head_hash,
    )


def digest(path: str) -> Optional[str]:
    """Return the hex SHA-256 of the final row, or None for an empty
    ledger. Does NOT verify the chain; call verify() for that.
    Raises LedgerError if there is no file.
    """
    last = head(path)
    return None if last is None else last.hash


def head(path: str) -> Optional[Entry]:
    """Return the last ledger row as an Entry, or None if the file has
    no rows. Raises LedgerError if there is no file or the last row
    does not have the shape of a row.
    """
    if not os.path.isfile(path):
        raise LedgerError(f"ledger not found: {path}")
    last_line, _ = _last_line(path)
    return None if last_line is None else _entry_from_line(last_line)


class Ledger:
    """Convenience facade. The functional API is the primary
    interface; this class is useful when a caller wants to pass one
    object around.
    """

    def __init__(self, path: str) -> None:
        self.path = path

    def init(self) -> None:
        init(self.path)

    def append(self, kind: str, payload: Any,
               ts: Optional[str] = None) -> Entry:
        return append(self.path, kind, payload, ts=ts)

    def verify(self, expect_head: Optional[str] = None,
               expect_entries: Optional[int] = None) -> ScanResult:
        return verify(self.path, expect_head=expect_head,
                      expect_entries=expect_entries)

    def digest(self) -> Optional[str]:
        return digest(self.path)

    def head(self) -> Optional[Entry]:
        return head(self.path)

    def __repr__(self) -> str:
        return f"Ledger({self.path!r})"


# ---------------------------------------------------------------------------
# Internal helpers.
# ---------------------------------------------------------------------------

def _now_rfc3339() -> str:
    # Explicitly UTC with microseconds; keeps the format stable
    # across runs on hosts whose default timezone varies.
    now = datetime.datetime.now(datetime.timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_json(text: str) -> Tuple[Any, List[str]]:
    """Parse ``text`` and also return the keys that any object in it
    repeats. A repeated key is ambiguous: json.loads keeps the last
    value, other readers keep the first.

    Raises ``ValueError`` (which includes JSONDecodeError) or
    ``RecursionError`` if the text cannot be parsed. Nesting deeper
    than 256 levels is refused on every Python version.
    """
    repeated = {}  # used as an ordered set

    def build(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            seen = set()
            for key, _ in pairs:
                if key in seen:
                    repeated[key] = True
                seen.add(key)
        return obj

    value = _jsonguard.loads(text, object_pairs_hook=build)
    return value, list(repeated)


def _plain(value: Any) -> str:
    """repr() of a JSON value, except that text keeps its characters.
    repr() would escape them, and ascii_safe() could not show them.
    """
    if isinstance(value, str):
        return f"'{value}'"
    if isinstance(value, list):
        return "[" + ", ".join(map(_plain, value)) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(
            f"{_plain(k)}: {_plain(v)}" for k, v in value.items()) + "}"
    return repr(value)


def _show(value: Any) -> str:
    """A value for a message. One deep or long enough to make repr()
    fail must not take the report down with it.
    """
    try:
        return _plain(value)
    except (ValueError, RecursionError):
        return "(too large to show)"


def _is_seq(value: Any) -> bool:
    return (isinstance(value, int)
            and not isinstance(value, bool)
            and value >= 0)


def _is_rfc3339(value: Any) -> bool:
    return (isinstance(value, str)
            and _RFC3339_RE.fullmatch(value) is not None)


def _parse_ts(ts: str) -> Optional[datetime.datetime]:
    """The moment an RFC3339-shaped ``ts`` names, or None if it is not
    on the calendar (month 13) or not in datetime (second 60).

    Not fromisoformat: Python 3.10 rejects "Z" and most fractions.
    """
    m = _RFC3339_RE.fullmatch(ts)
    if m is None:
        return None
    micros = int((m.group(7) or "")[:6].ljust(6, "0"))
    offset = datetime.timedelta(hours=int(m.group(9) or 0),
                                minutes=int(m.group(10) or 0))
    if m.group(8) == "-":
        offset = -offset
    try:
        return datetime.datetime(
            *(int(g) for g in m.group(1, 2, 3, 4, 5, 6)), micros,
            tzinfo=datetime.timezone(offset))
    except ValueError:
        return None


def _is_canonical_line(raw: bytes, obj: Any) -> bool:
    """True if ``raw`` without its LF or CRLF is the canonical encoding
    of ``obj``, or if ``obj`` has none.
    """
    if raw.endswith(b"\r\n"):
        raw = raw[:-2]
    elif raw.endswith(b"\n"):
        raw = raw[:-1]
    try:
        return raw == canonical_bytes(obj)
    except (ValueError, RecursionError):
        return True


def _content_hash(entry: Entry) -> str:
    core = entry.to_dict()
    del core["hash"]
    return hashlib.sha256(canonical_bytes(core)).hexdigest()


def _last_line(path: str) -> Tuple[Optional[bytes], bool]:
    """The last line that is not blank, or None, and whether the file
    is empty or ends in a newline.
    """
    last: Optional[bytes] = None
    complete = True
    with open(path, "rb") as f:
        for raw in f:
            complete = raw.endswith(b"\n")
            if raw.strip():
                last = raw
    return last, complete


def _entry_from_line(line: bytes) -> Entry:
    """Read the last row, or raise LedgerError if it is damaged."""
    try:
        obj, repeated = parse_json(line.decode("utf-8"))
    except UnicodeDecodeError as e:
        raise LedgerError(f"last row is not valid UTF-8: {e.reason}")
    except (ValueError, RecursionError) as e:
        raise LedgerError(
            f"last row is not valid JSON: {getattr(e, 'msg', e)}")
    if not isinstance(obj, dict):
        raise LedgerError("last row is not a JSON object")
    if repeated:
        raise LedgerError(
            f"last row repeats key(s): {', '.join(repeated)}")
    missing = [k for k in _REQUIRED_FIELDS if k not in obj]
    if missing:
        raise LedgerError(
            f"last row missing field(s): {', '.join(missing)}")
    if not _is_seq(obj["seq"]):
        raise LedgerError("last row's seq is not a non-negative integer")
    if (not isinstance(obj["hash"], str)
            or not _HEX_RE.fullmatch(obj["hash"])):
        raise LedgerError(
            "last row's hash is not a 64-char lowercase hex string")
    return Entry(**{k: obj[k] for k in _REQUIRED_FIELDS})


def _atomic_append(path: str, line: bytes) -> None:
    """Append a single JSONL line, newline included, in one write.

    Open-for-append on POSIX and modern Windows is atomic for a
    single write() smaller than the filesystem's atomic-write size,
    which is well above our line sizes. For callers that need stricter
    atomicity under concurrent writers, hold a file lock around the
    append.
    """
    with open(path, "ab") as f:
        f.write(line)
