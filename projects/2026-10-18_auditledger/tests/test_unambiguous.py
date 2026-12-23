"""Every stored byte has one meaning: edits that keep the parsed row
and its hash intact are still reported."""

from __future__ import annotations

import io
import json
import unittest

from auditledger.ledger import _walk
from tests.support import example_bytes


class Unambiguous(unittest.TestCase):
    def _found(self, data):
        return [(f.rule_id, f.line_number)
                for f in _walk(io.BytesIO(data)).findings]

    def _edit(self, index, old, new):
        lines = example_bytes().splitlines(keepends=True)
        self.assertIn(old, lines[index])
        lines[index] = lines[index].replace(old, new, 1)
        return b"".join(lines)

    def test_AL_014_repeated_key(self):
        # The hash covers the last payload; SQLite's json_extract, for
        # one, returns the first.
        data = self._edit(0, b"{", b'{"payload":{"action":"approve"},')
        self.assertEqual(self._found(data), [("AL-014", 1)])

    def test_AL_014_repeated_key_inside_the_payload(self):
        data = self._edit(2, b'"action":"approve"',
                          b'"action":"deny","action":"approve"')
        self.assertEqual(self._found(data), [("AL-014", 3)])

    def test_AL_014_names_each_key_once(self):
        data = self._edit(0, b"{", b'{"seq":1,"seq":2,"ts":3,')
        finding = _walk(io.BytesIO(data)).findings[0]
        self.assertIn("repeats key(s): seq, ts", finding.message)

    def test_AL_015_same_row_other_bytes(self):
        for old, new in ((b",", b", "), (b"{", b"{ "), (b"}\n", b"}\t\n"),
                         (b"read_record", b"read\\u005frecord")):
            with self.subTest(new):
                self.assertEqual(self._found(self._edit(1, old, new)),
                                 [("AL-015", 2)])

    def test_AL_015_key_order(self):
        lines = example_bytes().splitlines(keepends=True)
        row = json.loads(lines[1])
        lines[1] = json.dumps({k: row[k] for k in reversed(list(row))},
                              separators=(",", ":")).encode() + b"\n"
        self.assertEqual(self._found(b"".join(lines)), [("AL-015", 2)])

    def test_crlf_copy_is_clean(self):
        data = example_bytes().replace(b"\n", b"\r\n")
        self.assertEqual(self._found(data), [])

    def test_AL_017_blank_line(self):
        for blank in (b"\n", b" \t\n", b"\r\n"):
            with self.subTest(blank):
                data = self._edit(1, b"{", blank + b"{")
                self.assertEqual(self._found(data), [("AL-017", 2)])

    def test_AL_017_missing_final_newline(self):
        self.assertEqual(self._found(example_bytes()[:-1]),
                         [("AL-017", 3)])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
