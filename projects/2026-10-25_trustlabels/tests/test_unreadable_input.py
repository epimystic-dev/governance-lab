"""Unreadable input (non-UTF-8 bytes, too deep, too long a number) exits 2 with a message, never a traceback."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests.support import run_cli

from trustlabels import cli

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = {
    "latin1.json": b'{"labels": "caf\xe9"}',
    "binary.json": bytes(range(256)) * 4,
    "utf16.json": '{"entries": []}'.encode("utf-16"),
}
# Whether these parse depends on the Python build; either way they are no bundle.
LIMITS = {
    "deep.json": b"[" * 30000 + b"]" * 30000,
    "digits.json": b'{"entries": ' + b"1" * 5000 + b"}",
}


class UnreadableInput(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="tl_unreadable_")
        for name, data in dict(CASES, **LIMITS).items():
            with open(os.path.join(self.d, name), "wb") as fh:
                fh.write(data)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_in_process_rc2(self):
        for name in CASES:
            rc, out, err = run_cli([os.path.join(self.d, name)])
            self.assertEqual(rc, 2, name)
            self.assertIn("cannot read", err, name)

    def test_message_gives_the_reason(self):
        rc, out, err = run_cli([os.path.join(self.d, "utf16.json")])
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("byte 0xff in position 0", err)
        self.assertNotIn("UnicodeDecodeError", err)

    def test_reason_is_one_line_of_printable_ascii(self):
        # Imitated, because the digit limit depends on the Python build.
        path = os.path.join(self.d, "digits.json")
        for error in (OSError, ValueError, RecursionError):
            with self.subTest(error), \
                    mock.patch.object(cli, "load", side_effect=error("too long\nverdict: \u200b")):
                rc, out, err = run_cli([path])
            self.assertEqual((rc, out), (2, ""))
            self.assertEqual(err, f"trustlabels: cannot read {path!r} as UTF-8 JSON "
                                  "(too long<U+000A>verdict: <U+200B>)\n")

    def test_subprocess_no_traceback(self):
        for name in dict(CASES, **LIMITS):
            p = self._run(name)
            self.assertEqual(p.returncode, 2, name)
            self.assertNotIn("Traceback", p.stdout + p.stderr, name)

    def test_byte_order_mark_is_accepted(self):
        with open(os.path.join(PKG_DIR, "examples", "healthy_bundle.json"), "rb") as fh:
            data = fh.read()
        with open(os.path.join(self.d, "bom.json"), "wb") as fh:
            fh.write(b"\xef\xbb\xbf" + data)
        p = self._run("bom.json")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def _run(self, name):
        env = dict(os.environ, PYTHONPATH=PKG_DIR)
        return subprocess.run([sys.executable, "-m", "trustlabels", os.path.join(self.d, name)],
                              capture_output=True, text=True, env=env, timeout=60)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
