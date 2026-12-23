"""Structural checks for trustlabels bundles.

The schema is small enough to hand-roll, no third-party library. A
bundle is either a list of entries, or an object with an ``entries``
list. Every entry must be an object that carries an ``id`` (a string or
an integer) and a ``trust_label`` (a string with visible text). The
source, time and promotion fields may be absent or null; otherwise they
must be strings. Extra fields are allowed.
"""

from __future__ import annotations

from typing import Any, List, Tuple

from .textnorm import visible
from .types import ValidationError


_REQUIRED_ENTRY_FIELDS = ("id", "trust_label")
_TEXT_ENTRY_FIELDS = (
    "source_ref", "entered_at", "promoted_to", "promoted_by", "promotion_gate",
)


def validate(bundle: Any) -> None:
    """Raise ValidationError if the bundle fails structural shape."""
    errors: List[Tuple[str, str]] = []

    if isinstance(bundle, list):
        entries = bundle
        base = ""
    elif isinstance(bundle, dict):
        es = bundle.get("entries")
        if es is None:
            errors.append(("", "bundle object has no 'entries' field"))
            raise ValidationError(errors)
        if not isinstance(es, list):
            errors.append(("entries", "'entries' is not a list"))
            raise ValidationError(errors)
        entries = es
        base = "entries"
    else:
        errors.append(("", f"bundle is not a list or object (got {type(bundle).__name__})"))
        raise ValidationError(errors)

    for i, e in enumerate(entries):
        where = f"{base}/{i}" if base else f"{i}"
        if not isinstance(e, dict):
            errors.append((where, f"entry is not an object (got {type(e).__name__})"))
            continue
        for key in _REQUIRED_ENTRY_FIELDS:
            if key not in e:
                errors.append((f"{where}/{key}", f"required field '{key}' missing"))
            elif e[key] is None:
                errors.append((f"{where}/{key}", f"required field '{key}' is null"))
        eid = e.get("id")
        if eid is not None and (
            isinstance(eid, bool) or not isinstance(eid, (str, int))
        ):
            errors.append((f"{where}/id",
                           f"'id' is not a string or an integer (got {type(eid).__name__})"))
        label = e.get("trust_label")
        if label is not None:
            if not isinstance(label, str):
                errors.append((f"{where}/trust_label",
                               f"'trust_label' is not a string (got {type(label).__name__})"))
            elif not visible(label):
                errors.append((f"{where}/trust_label", "'trust_label' is blank"))
        for key in _TEXT_ENTRY_FIELDS:
            value = e.get(key)
            if value is not None and not isinstance(value, str):
                errors.append((f"{where}/{key}",
                               f"'{key}' is not a string or null (got {type(value).__name__})"))

    if errors:
        raise ValidationError(errors)
