"""Shared types, and the helpers that put values into messages."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    INFO = "INFO"


class Verdict(str, Enum):
    HEALTHY = "healthy"
    NEEDS_ATTENTION = "needs-attention"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


class InputError(Exception):
    """A log cannot be read or matched, or an option is wrong. Always exit code 2.

    Every argument is a line of the message. They stay apart, so that a line feed inside a
    value from a log cannot pass for a new line.
    """

    def __str__(self) -> str:
        return "\n  ".join(self.args)


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    title: str
    description: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    hint: str = ""
    monitor: Optional[str] = None
    run: Optional[str] = None
    steps: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return dict(asdict(self), severity=self.severity.value, steps=list(self.steps))


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    verdict: Verdict = Verdict.UNKNOWN
    source: str = ""
    summary: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Options:
    """What the command line can say. The options of the same names are described in --help."""

    watches: Dict[str, str] = field(default_factory=dict)
    fields: Dict[Tuple[str, str], str] = field(default_factory=dict)  # (log, role) to field: --map
    records: Dict[str, str] = field(default_factory=dict)
    only: List[Tuple[str, str, Tuple[str, ...]]] = field(default_factory=list)
    scope: List[Tuple[str, str, Tuple[str, ...]]] = field(default_factory=list)
    time_format: Dict[str, str] = field(default_factory=dict)
    pass_words: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    fail_words: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    refused_words: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    pass_range: Dict[str, Tuple[Optional[float], Optional[float]]] = field(default_factory=dict)
    ignored_fields: Tuple[str, ...] = ()  # --ignore-field
    run_fields: Tuple[str, ...] = ()  # --run-field
    planted: List[Tuple[str, Tuple[str, ...]]] = field(default_factory=list)
    clock_skew: float = 1.0
    disabled: Tuple[str, ...] = ()
    strict: bool = False

    @property
    def tolerance(self) -> int:
        """clock_skew in nanoseconds."""
        return int(self.clock_skew * 10 ** 9)


def visible(text: Any) -> str:
    """Printable ASCII stays; every other character becomes <U+XXXX>."""
    return "".join(ch if " " <= ch <= "~" else "<U+%04X>" % ord(ch) for ch in str(text))


def short(text: str) -> str:
    return text if len(text) <= 60 else "%s...(%d characters)" % (text[:40], len(text))


IN_JSON = "(all of them are in the --json report)"


def count(number: int, noun: str) -> str:
    return "%d %s%s" % (number, noun, "" if number == 1 else "s")


def few(items: Sequence[str], limit: int) -> str:
    """The first of the items, and how many more there are."""
    return ", ".join(items[:limit]) + (" and %d more" % (len(items) - limit) if len(items) > limit else "")
