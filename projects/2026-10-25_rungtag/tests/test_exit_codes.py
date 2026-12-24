"""A run that did not finish exits with 2, never with 0 or 1.

1 means "warnings only", so a pipeline that tolerates warnings would
take a crash with exit code 1 for a finished scan.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests import support  # noqa: F401
from tests.support import healthy_text, run_cli

from rungtag import io_utils


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEALTHY = os.path.join(PKG_DIR, "examples", "healthy.md")
WEAK = os.path.join(PKG_DIR, "examples", "weak.md")


def _python(*args):
    env = dict(os.environ, PYTHONPATH=PKG_DIR)
    return subprocess.run([sys.executable, *args], capture_output=True,
                          text=True, env=env, timeout=60)


def _run(*args):
    return _python("-m", "rungtag", *args)


class Crash(unittest.TestCase):
    def test_crash_is_exit_2_with_one_line(self):
        code = (
            "import sys\n"
            "from rungtag import cli\n"
            "def _main(*args, **kwargs):\n"
            "    raise RuntimeError('x\\ny')\n"
            "cli._main = _main\n"
            "sys.exit(cli.main(['input.md']))\n"
        )
        p = _python("-c", code)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(p.stdout, "")
        self.assertEqual(p.stderr.splitlines(), [
            "rungtag: internal error: RuntimeError: x\\ny"])

    def test_help_and_version_still_return_0(self):
        for flag in ("--help", "--version"):
            self.assertEqual(_run(flag).returncode, 0, flag)


class UnreadableInput(unittest.TestCase):
    def test_bytes_that_are_not_utf8(self):
        cases = {
            "latin1.md": b"## a\ntag: (normal)\n\ncaf\xe9\n",
            "ff.md": healthy_text().encode("ascii") + b"\xff",
            "utf16.md": healthy_text().encode("utf-16"),
        }
        with tempfile.TemporaryDirectory() as d:
            for name, data in cases.items():
                path = os.path.join(d, name)
                with open(path, "wb") as f:
                    f.write(data)
                p = _run(path)
                self.assertEqual(p.returncode, 2, name)
                self.assertEqual(p.stdout, "", name)
                self.assertNotIn("Traceback", p.stderr, name)
                self.assertIn("not valid UTF-8", p.stderr, name)

    def test_missing_file_and_directory(self):
        with tempfile.TemporaryDirectory() as d:
            for path in (d, os.path.join(d, "missing.md")):
                rc, out, err = run_cli([path])
                self.assertEqual((rc, out), (2, ""))
                self.assertIn("cannot read", err)

    def test_file_that_may_not_be_opened(self):
        # File permissions differ between systems, so the refusal of the
        # system is imitated.
        def refuse(*args, **kwargs):
            raise PermissionError(13, "Permission denied")

        with mock.patch.object(io_utils, "open", refuse, create=True):
            rc, out, err = run_cli([HEALTHY])
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("cannot read", err)
        self.assertNotIn("internal error", err)
        self.assertEqual(len(err.splitlines()), 1)


class UnknownRuleId(unittest.TestCase):
    def test_unknown_id_is_a_usage_error(self):
        for rule_id in ("NOPE-999", "rt-001", "RT-1", ""):
            p = _run(HEALTHY, "--disable", rule_id)
            self.assertEqual(p.returncode, 2, rule_id)
            self.assertEqual(p.stdout, "", rule_id)
            self.assertIn(rule_id, p.stderr)
            self.assertEqual(len(p.stderr.splitlines()), 1, rule_id)

    def test_one_unknown_id_among_valid_ones(self):
        p = _run(HEALTHY, "--disable", "RT-001", "--disable", "NOPE-999")
        self.assertEqual(p.returncode, 2)
        self.assertIn("NOPE-999", p.stderr)
        self.assertNotIn("RT-001", p.stderr)

    def test_valid_id_works(self):
        p = _run(WEAK, "--disable", "RT-001")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertNotIn("RT-001", p.stdout)
        self.assertIn("RT-002", p.stdout)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
