"""Negative-shape tests for trustlabels.

A bundle that is not a list / not an object / missing entries / entry
without id / entry without trust_label / a field of the wrong type must
raise ValidationError at the library layer and return rc 2 at the CLI
layer.
"""

from __future__ import annotations

import json
import os
import unittest

from tests import support  # noqa: F401
from tests.support import run_cli, write_temp

import trustlabels
from trustlabels.structural import validate
from trustlabels.types import ValidationError


class ValidateRaisesOnMalformed(unittest.TestCase):
    def test_bundle_is_not_list_or_object(self):
        with self.assertRaises(ValidationError):
            validate("not a bundle")

    def test_object_without_entries(self):
        with self.assertRaises(ValidationError) as cm:
            validate({"not_entries": []})
        self.assertTrue(any("entries" in msg for _, msg in cm.exception.errors))

    def test_entries_not_a_list(self):
        with self.assertRaises(ValidationError):
            validate({"entries": "not a list"})

    def test_entry_not_an_object(self):
        with self.assertRaises(ValidationError) as cm:
            validate({"entries": [42]})
        self.assertTrue(any("not an object" in msg for _, msg in cm.exception.errors))

    def test_entry_missing_id(self):
        with self.assertRaises(ValidationError) as cm:
            validate({"entries": [{"trust_label": "quarantined:web"}]})
        self.assertTrue(any("'id'" in msg for _, msg in cm.exception.errors))

    def test_entry_missing_trust_label(self):
        with self.assertRaises(ValidationError) as cm:
            validate({"entries": [{"id": "x"}]})
        self.assertTrue(any("'trust_label'" in msg for _, msg in cm.exception.errors))

    def test_valid_list_of_entries(self):
        validate([{"id": "x", "trust_label": "quarantined:web"}])

    def _pointers(self, **fields):
        entry = dict({"id": "x", "trust_label": "quarantined:web"}, **fields)
        try:
            validate({"entries": [entry]})
        except ValidationError as e:
            return [ptr for ptr, _ in e.errors]
        return []

    def test_id_must_be_string_or_integer(self):
        for value in (None, True, False, 1.5, [], ["x"], {}):
            self.assertEqual(self._pointers(id=value), ["entries/0/id"], repr(value))
        for value in ("x", 0, 7):
            self.assertEqual(self._pointers(id=value), [], repr(value))

    def test_trust_label_must_be_visible_text(self):
        for value in (None, True, 1, [], ["quarantined:web"], {}, "", " ",
                      "\t", "\u200b", " \u3164 "):
            self.assertEqual(self._pointers(trust_label=value),
                             ["entries/0/trust_label"], repr(value))

    def test_text_fields_must_be_string_or_null(self):
        for key in ("source_ref", "entered_at", "promoted_to",
                    "promoted_by", "promotion_gate"):
            for value in (True, False, 0, 1, [], ["x"], {}, {"k": "v"}):
                self.assertEqual(self._pointers(**{key: value}),
                                 ["entries/0/" + key], (key, value))
            for value in (None, "", "x"):
                self.assertEqual(self._pointers(**{key: value}), [], (key, value))


class CliOnMalformed(unittest.TestCase):
    def test_rc2_on_entry_missing_id(self):
        d, p = write_temp({"entries": [{"trust_label": "quarantined:web"}]})
        rc, _, _ = run_cli([p])
        self.assertEqual(rc, 2)

    def test_rc2_on_entries_not_list(self):
        d, p = write_temp({"entries": "oops"})
        rc, _, _ = run_cli([p])
        self.assertEqual(rc, 2)

    def test_rc2_on_repeated_key(self):
        d, p = write_temp({})
        with open(p, "w", encoding="utf-8") as f:
            f.write('{"entries": [{"id": "x", "trust_label": "quarantined:web", '
                    '"source_ref": "https://example.com/x", '
                    '"grounds_for_action": true, "grounds_for_action": false}]}')
        with self.assertRaises(ValidationError) as cm:
            trustlabels.load(p)
        self.assertEqual(cm.exception.errors,
                         [("", "object repeats the key 'grounds_for_action'")])
        rc, out, _ = run_cli([p, "--json"])
        self.assertEqual(rc, 2)
        report = json.loads(out)
        self.assertEqual(report["structural_errors"], [
            {"pointer": "", "message": "object repeats the key 'grounds_for_action'"}])
        self.assertEqual(report["verdict"], "unhealthy")

    def test_repeated_key_in_inline_text(self):
        with self.assertRaises(ValidationError):
            trustlabels.load('{"entries": [], "\\u0065ntries": []}')


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
