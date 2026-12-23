"""Text helpers for values that name somebody or something.

A field can hold a string and still name nothing: a blank, a character
that no screen shows, or a word such as "none". These helpers decide
that the same way on every Python version, so they use a fixed table
of characters and not the Unicode data of the interpreter.
"""

from __future__ import annotations

import re
from typing import Any


# Unicode 17 Default_Ignorable_Code_Point (DerivedCoreProperties.txt)
# plus U+2800 BRAILLE PATTERN BLANK.
HIDDEN_RANGES = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160),
    (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E),
    (0x2060, 0x206F), (0x2800, 0x2800), (0x3164, 0x3164), (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
)
SELF_ROLES = frozenset({"maker", "self", "author", "worker", "same", "me"})
ABSENT_WORDS = frozenset({"none", "null", "n/a", "na", "-", "tbd", "?", "unknown"})

_HIDDEN_RE = re.compile(
    "[" + "".join(f"{chr(lo)}-{chr(hi)}" for lo, hi in HIDDEN_RANGES) + "]"
)


def has_hidden(value: Any) -> bool:
    """True for a string that contains a character from HIDDEN_RANGES."""
    return isinstance(value, str) and _HIDDEN_RE.search(value) is not None


def visible(value: Any) -> str:
    """``value`` without hidden characters and outer whitespace.

    Returns "" for anything that is not a string.
    """
    if not isinstance(value, str):
        return ""
    return _HIDDEN_RE.sub("", value).strip()


def named(value: Any) -> bool:
    """True if ``value`` is text that names something."""
    text = visible(value).lower()
    return bool(text) and text not in ABSENT_WORDS


def is_self_role(value: Any) -> bool:
    """True if ``value`` names the maker of the work, not a second party."""
    return visible(value).lower() in SELF_ROLES
