"""JSON load helper. Standard library only."""

from __future__ import annotations

import os
from typing import Any, Dict, List, Tuple

from . import _jsonguard
from .types import ValidationError


def _unique_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """Build an object, refusing a repeated key.

    JSON readers disagree on which of two equal keys counts, so a bundle
    that repeats one can mean different things to different readers. The
    parser does not say where the object sits; the pointer stays empty.
    """
    obj: Dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValidationError([("", f"object repeats the key '{key}'")])
        obj[key] = value
    return obj


def load(path_or_text: str) -> Any:
    """Load a bundle from a filesystem path, or parse an inline JSON string.

    If ``path_or_text`` is an existing file, read and parse it; otherwise
    treat it as JSON text. A file must be UTF-8; a byte order mark at its
    start is dropped. Raises ``ValidationError`` if an object repeats a key,
    and ``JSONDecodeError`` for text that is not JSON or nests deeper than
    256 levels.
    """
    if isinstance(path_or_text, str) and os.path.isfile(path_or_text):
        with open(path_or_text, "rb") as f:
            text = f.read().decode("utf-8-sig")
        return _jsonguard.loads(text, object_pairs_hook=_unique_keys)
    return _jsonguard.loads(path_or_text, object_pairs_hook=_unique_keys)
