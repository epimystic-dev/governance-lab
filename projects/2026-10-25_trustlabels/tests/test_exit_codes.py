"""Exit codes a pipeline relies on: a run that did not finish exits with
2, never with 1, which means "warnings only".
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests.support import healthy, run_cli

from trustlabels import cli, load

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# main() with a command that fails, in a process of its own.
CRASH = """\
import sys
from trustlabels import cli

def broken(*args):
    raise RuntimeError("x\\ny")

cli._main = broken
{before}
sys.exit(cli.main(["any"]))
"""


def _python(*args):
    env = os.environ.copy()
    env["PYTHONPATH"] = PKG_DIR + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run([sys.executable, *args], capture_output=True,
                          text=True, env=env, timeout=60)


class InternalError(unittest.TestCase):
    def test_crash_exits_with_two_and_one_line(self):
        r = _python("-c", CRASH.format(before=""))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertEqual(r.stdout, "")
        self.assertEqual(
            r.stderr,
            "trustlabels: internal error: RuntimeError: x\\ny\n")

    def test_crash_without_a_usable_stderr(self):
        # Python sets sys.stderr to None if the shell closed it.
        for before in ("sys.stderr = None",
                       "sys.stderr = open(sys.executable, 'rb')"):
            with self.subTest(before):
                r = _python("-c", CRASH.format(before=before))
                self.assertEqual(r.returncode, 2)

    def test_unreadable_input_when_the_process_cannot_write_stderr(self):
        # Python flushes its own stderr again at exit; a failure there
        # would replace the exit code with 120.
        env = dict(os.environ, PYTHONPATH=PKG_DIR)
        with open(__file__, "rb") as read_only:
            r = subprocess.run(
                [sys.executable, "-m", "trustlabels", "nosuch"],
                stdout=subprocess.DEVNULL, stderr=read_only, env=env,
                timeout=60)
        self.assertEqual(r.returncode, 2)

    def test_output_that_the_process_cannot_write(self):
        # The first two stay in the buffer until the end; the third does
        # not fit into it.
        large = (
            "import sys\n"
            "from trustlabels import cli\n"
            "def _main(*args, **kwargs):\n"
            "    sys.stdout.write('x' * 100000)\n"
            "    return 0\n"
            "cli._main = _main\n"
            "sys.exit(cli.main([]))\n"
        )
        env = dict(os.environ, PYTHONPATH=PKG_DIR)
        env.pop("PYTHONUNBUFFERED", None)  # argparse hides the error of --help
        for args in (("-m", "trustlabels", "--print-rules"),
                     ("-m", "trustlabels", "--help"), ("-c", large)):
            with self.subTest(args), open(__file__, "rb") as read_only:
                r = subprocess.run(
                    [sys.executable, *args], stdout=read_only,
                    stderr=subprocess.PIPE, text=True, env=env, timeout=60)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertTrue(r.stderr.startswith(
                    "trustlabels: internal error: OSError: "), r.stderr)
                self.assertEqual(len(r.stderr.splitlines()), 1, r.stderr)

    def test_usage_error_when_the_process_cannot_write_stderr(self):
        # argparse ignores that its message could not be written.
        env = dict(os.environ, PYTHONPATH=PKG_DIR)
        with open(__file__, "rb") as read_only:
            r = subprocess.run(
                [sys.executable, "-m", "trustlabels", "--bogus"],
                stdout=subprocess.DEVNULL, stderr=read_only, env=env,
                timeout=60)
        self.assertEqual(r.returncode, 2)

    def test_streams_of_the_caller_leave_the_process_streams_alone(self):
        broken = mock.Mock()
        broken.flush.side_effect = OSError("full")
        with mock.patch.object(sys, "stdout", broken), \
                mock.patch.object(sys, "stderr", broken):
            rc, out, err = run_cli(["--print-rules"])
            self.assertIs(sys.stdout, broken)
            self.assertIs(sys.stderr, broken)
        self.assertEqual((rc, err), (0, ""))
        self.assertNotEqual(out, "")

    def test_crash_whose_message_cannot_be_read(self):
        class Unprintable(Exception):
            def __str__(self):
                raise RuntimeError("no text")

        with mock.patch.object(cli, "_main", side_effect=Unprintable):
            rc, out, err = run_cli([])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(
            err, "trustlabels: internal error: Unprintable: (no message)\n")

    def test_message_goes_to_the_given_stream(self):
        with mock.patch.object(cli, "_main", side_effect=OSError("full")):
            rc, out, err = run_cli([])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "trustlabels: internal error: OSError: full\n")

    def test_interrupt_is_not_swallowed(self):
        with mock.patch.object(cli, "_main", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, run_cli, [])


class HostileFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="trustlabels_exit_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path = os.path.join(self.tmp, "bundle.json")

    def _write(self, data):
        with open(self.path, "wb") as f:
            f.write(data)

    def test_deep_nesting_and_bad_bytes(self):
        for data in (b"[" * 20000 + b"]" * 20000, b'{"a": "caf\xe9"}'):
            self._write(data)
            for flags in ((), ("--json",)):
                with self.subTest(data[:9], flags=flags):
                    r = _python("-m", "trustlabels", *flags, self.path)
                    self.assertEqual(r.returncode, 2, r.stderr)
                    self.assertNotIn("Traceback", r.stdout + r.stderr)

    def test_unknown_rule_id(self):
        self._write(json.dumps(healthy()).encode("utf-8"))
        for rule_id in ("NOPE-999", "tl-001"):
            with self.subTest(rule_id):
                r = _python("-m", "trustlabels", "--disable", rule_id,
                            self.path)
                self.assertEqual(r.returncode, 2)
                self.assertIn(rule_id, r.stderr)
        r = _python("-m", "trustlabels", "--disable", "TL-001",
                    self.path)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class NestingLimit(unittest.TestCase):
    """The limit is the tool's own: the same on every Python version."""

    def test_256_levels_are_read_and_257_are_not(self):
        for opening, closing in (("[", "]"), ('{"a":', "}")):
            with self.subTest(opening):
                load(opening * 256 + "1" + closing * 256)
                with self.assertRaises(json.JSONDecodeError) as caught:
                    load(opening * 257 + "1" + closing * 257)
                self.assertEqual(caught.exception.msg,
                                 "nesting deeper than 256 levels")
                self.assertEqual(caught.exception.pos, 256 * len(opening))

    def test_brackets_that_do_not_nest(self):
        for value in ("[{" * 300, '"[' * 300, "\\" + "[" * 300,
                      [[]] * 300, [{}] * 300):
            text = json.dumps(value)
            with self.subTest(text[:9]):
                self.assertEqual(load(text), value)

    def test_command_line(self):
        tmp = tempfile.mkdtemp(prefix="trustlabels_deep_")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        path = os.path.join(tmp, "deep.json")
        for levels, refused in ((256, False), (257, True)):
            with open(path, "w", encoding="utf-8") as f:
                f.write("[" * levels + "]" * levels)
            for flags in ([], ["--json"]):
                rc, out, err = run_cli(flags + [path])
                self.assertEqual(rc, 2)  # a list of a list is no bundle
                self.assertEqual(out == "", refused)
                self.assertEqual("nesting deeper than 256 levels" in err,
                                 refused)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
