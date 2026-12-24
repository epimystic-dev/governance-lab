"""The text report shows every character outside printable ASCII as <U+XXXX>.

That includes line breaks and tabs: a scanned file must not be able to
write lines of its own into the report.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import unittest
from unittest import mock

from tests import support  # noqa: F401
from tests.support import run_cli

from rungtag import cli
from rungtag.rules import scan
from rungtag.types import ScanResult, ascii_safe


HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "vectors", "visible.json")
WEAK = os.path.join(os.path.dirname(HERE), "examples", "weak.md")
# The same file is copied into several projects; a changed copy fails.
VECTORS_SHA256 = (
    "b1e6ce1a949487c86ded2068d1ebcd1c164800a06e5eaaef8f6e2cbfe3a08692")
MARKER = "INJECTED"
BREAKS = ("\n", "\r", "\t", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e",
          "\x85", "\u2028", "\u2029")


class SharedVectors(unittest.TestCase):
    def test_file_is_the_shared_copy(self):
        with open(VECTORS, "rb") as f:
            # A Windows checkout may turn LF into CRLF.
            data = f.read().replace(b"\r\n", b"\n")
        self.assertEqual(hashlib.sha256(data).hexdigest(), VECTORS_SHA256)

    def test_ascii_safe(self):
        with open(VECTORS, "r", encoding="utf-8") as f:
            for raw, shown in json.load(f):
                self.assertEqual(ascii_safe(raw), shown)


class NoForeignLines(unittest.TestCase):
    def _assert_no_marker_line(self, out, label):
        self.assertTrue(all(c == "\n" or " " <= c <= "~" for c in out), label)
        for line in re.split("[" + "".join(BREAKS) + "]", out):
            self.assertFalse(line.startswith(MARKER), (label, line))

    def test_break_in_each_value_of_the_weak_example(self):
        # Every word of the file, headers and titles included.
        with open(WEAK, "r", encoding="utf-8") as f:
            text = f.read()
        words = [m.end() for m in re.finditer(r"[^\s(),]+", text)]
        for n, pos in enumerate(words):
            brk = BREAKS[n % len(BREAKS)]
            changed = text[:pos] + brk + MARKER + text[pos:]
            with mock.patch.object(cli, "load_path", lambda path: changed):
                rc, out, err = run_cli([WEAK])
            self.assertEqual((rc, err), (2, ""))
            self._assert_no_marker_line(out, (pos, brk))

    def test_break_in_each_reported_text(self):
        # A finding is escaped whatever its message or place holds.
        with open(WEAK, "r", encoding="utf-8") as f:
            findings = scan(f.read()).findings
        for f in findings:
            for name in ("message", "where"):
                for brk in BREAKS:
                    old = getattr(f, name)
                    setattr(f, name, old + brk + MARKER)
                    with mock.patch.object(
                            cli, "scan",
                            lambda *a, **k: ScanResult(findings=findings)):
                        rc, out, err = run_cli([WEAK])
                    setattr(f, name, old)
                    self.assertEqual((rc, err), (2, ""))
                    self.assertIn("<U+", out)
                    self._assert_no_marker_line(out, (f.rule_id, name, brk))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
