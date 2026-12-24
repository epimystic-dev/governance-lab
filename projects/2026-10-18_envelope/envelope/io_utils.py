"""File / string loading helpers."""

from __future__ import annotations

import os
from typing import Any, Dict, List, Tuple

from . import _jsonguard
from .types import ValidationError


def load(path_or_text: str) -> Any:
    """Load an envelope from a path, or parse it directly from text.

    If ``path_or_text`` is a path to an existing file, read and parse
    it as UTF-8, with or without a byte order mark. Otherwise, treat
    the argument as the envelope's JSON text.

    Raises ``ValidationError`` if any object repeats a key: readers
    disagree on which of the values counts. Raises ``JSONDecodeError``
    if the text is not JSON or nests deeper than 256 levels.
    """
    if isinstance(path_or_text, str) and os.path.isfile(path_or_text):
        with open(path_or_text, "rb") as f:
            path_or_text = f.read().decode("utf-8-sig")
    return _jsonguard.loads(path_or_text, object_pairs_hook=_unique_keys)


def _unique_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    # json does not tell the hook where the object sits, so the pointer
    # stays empty.
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValidationError([("", f"object repeats the key '{key}'")])
        out[key] = value
    return out
