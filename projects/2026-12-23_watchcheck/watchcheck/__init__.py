"""watchcheck: which steps of a run did its monitors really judge?

Public surface: check(), or its two halves build() and scan(); Options, ScanResult, Finding,
Rule, ALL_RULES, Severity, Verdict, InputError and __version__.
"""

from __future__ import annotations

from typing import Mapping, Optional

__version__ = "0.1.0"

from .model import build
from .rules import ALL_RULES, scan
from .types import Finding, InputError, Options, Rule, ScanResult, Severity, Verdict

__all__ = [
    "__version__", "check", "build", "scan", "Options", "Finding", "ScanResult",
    "Rule", "ALL_RULES", "Severity", "Verdict", "InputError",
]


def check(run: str, monitors: Mapping[str, str], options: Optional[Options] = None) -> ScanResult:
    """Compare the log at the path `run` with the logs in `monitors` (name to path).

    Raises InputError if a log cannot be read or matched, or an option is wrong.
    """
    return scan(build(run, monitors, options or Options()))
