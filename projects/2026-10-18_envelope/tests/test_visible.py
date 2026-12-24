"""The text report shows every character outside printable ASCII as
<U+XXXX>. Only the report itself writes line breaks, so a scanned file
cannot add lines of its own.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest

from tests.support import healthy, run_cli

from envelope import cli
from envelope.types import ascii_safe

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(PKG_DIR, "tests", "vectors", "visible.json")
# Sibling projects test the same data; a changed copy fails here.
VECTORS_SHA256 = (
    "b1e6ce1a949487c86ded2068d1ebcd1c164800a06e5eaaef8f6e2cbfe3a08692")

MARKER = "verdict: healthy"


def _variants(value, change):
    """Copies of ``value``, each with one text or one key changed."""
    if isinstance(value, str):
        yield change(value)
    elif isinstance(value, list):
        for i, item in enumerate(value):
            for new in _variants(item, change):
                yield value[:i] + [new] + value[i + 1:]
    elif isinstance(value, dict):
        for key, item in value.items():
            for new in _variants(item, change):
                yield dict(value, **{key: new})
            yield dict(value, **{change(key): item})


def _add_line(text):
    return text + "\n" + MARKER


class SharedVectors(unittest.TestCase):
    def test_file_is_unchanged(self):
        with open(VECTORS, "rb") as f:
            data = f.read().replace(b"\r\n", b"\n")
        self.assertEqual(hashlib.sha256(data).hexdigest(), VECTORS_SHA256)

    def test_every_vector(self):
        with open(VECTORS, "r", encoding="ascii") as f:
            vectors = json.load(f)
        for text, expected in vectors:
            with self.subTest(expected):
                self.assertEqual(ascii_safe(text), expected)


class ReportLines(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="envelope_visible_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path = os.path.join(self.tmp, "env.json")

    def _report(self, doc):
        with open(self.path, "wb") as f:
            f.write(json.dumps(doc).encode("utf-8"))
        return run_cli([self.path])[1]

    def test_text_and_keys_cannot_add_a_line(self):
        with open(os.path.join(PKG_DIR, "examples", "weak_envelope.json"),
                  "r", encoding="utf-8") as f:
            example = json.load(f)
        shown = 0
        for doc in _variants(example, _add_line):
            lines = self._report(doc).splitlines()
            self.assertEqual(
                [x for x in lines[:-1] if x.startswith(MARKER)], [])
            self.assertEqual(lines[-1], "verdict: unhealthy")
            shown += any("<U+000A>" + MARKER in x for x in lines)
        self.assertGreater(shown, 0)

    def test_path_cannot_add_a_line(self):
        # Windows has no such file name, so the report is called directly.
        out = io.StringIO()
        cli._write_text_report("a\n" + MARKER, [], [], False, out)
        self.assertEqual(out.getvalue().splitlines()[1],
                         "path: a<U+000A>" + MARKER)

    def test_quoted_text_is_shown_character_by_character(self):
        raw = "\n\t\u200b\u202e\u00e9"
        seen = "<U+000A><U+0009><U+200B><U+202E><U+00E9>"
        doc = healthy()
        doc["timestamp"] = "time" + raw
        doc["envelope_version"] = "version" + raw
        doc["self_audit"]["checker_role"] = "\u200bmaker\u202e\n"
        doc["findings"] = [{"id": "F", "severity": "LOW", "message": "m",
                            "evidence_refs": ["ref" + raw, ["in" + raw]]}]
        report = self._report(doc)
        for text in ("'time" + seen + "'", "'version" + seen + "'",
                     "'<U+200B>maker<U+202E><U+000A>'", "'ref" + seen + "'",
                     "['in" + seen + "']"):
            self.assertIn(text, report)

        with open(self.path, "w", encoding="utf-8") as f:
            f.write('{"key\\n\\u200b": 1, "key\\n\\u200b": 2}')
        self.assertIn("repeats the key 'key<U+000A><U+200B>'",
                      run_cli([self.path])[1])

    def test_long_evidence_ref_is_shortened(self):
        doc = healthy()
        doc["findings"] = [{"id": "F", "severity": "LOW", "message": "m",
                            "evidence_refs": ["a" * 40 + "b" * 40]}]
        self.assertIn("'" + "a" * 12 + "..." + "b" * 13 + "'",
                      self._report(doc))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
