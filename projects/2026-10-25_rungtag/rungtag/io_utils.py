"""Text load helper. Standard library only."""

from __future__ import annotations

import os


def load_path(path) -> str:
    """Load text from a UTF-8 file, with or without a byte order mark.

    Raises OSError when the file cannot be read and UnicodeDecodeError
    when it is not UTF-8.
    """
    with open(path, "r", encoding="utf-8-sig") as f:
        return f.read()


def load(path_or_text: str) -> str:
    """Load text from a filesystem path, or return the string as-is.

    A mistyped path is therefore returned as if it were the transcript.
    Use ``load_path`` when the argument is meant to be a path.
    """
    if isinstance(path_or_text, str) and os.path.isfile(path_or_text):
        return load_path(path_or_text)
    return path_or_text
