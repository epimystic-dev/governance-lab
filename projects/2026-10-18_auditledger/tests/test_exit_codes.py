"""Exit codes a pipeline relies on: a run that did not finish exits with
2, never with 1, which means "warnings only".
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests.support import (
    example_bytes,
    fresh_ledger_path,
    ledger_from,
    read_bytes,
    run_cli,
    sealed_line,
)

from auditledger import LedgerError, append, cli, head, init, verify

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# main() with a command that fails, in a process of its own.
CRASH = """\
import sys
from auditledger import cli

def broken(*args):
    raise RuntimeError("x\\ny")

cli._main = broken
{before}
sys.exit(cli.main(["digest", "any"]))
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
            "auditledger: internal error: RuntimeError: x\\ny\n")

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
                [sys.executable, "-m", "auditledger", "verify", "nosuch"],
                stdout=subprocess.DEVNULL, stderr=read_only, env=env,
                timeout=60)
        self.assertEqual(r.returncode, 2)

    def test_output_that_the_process_cannot_write(self):
        # The first two stay in the buffer until the end; the third does
        # not fit into it.
        large = (
            "import sys\n"
            "from auditledger import cli\n"
            "def _main(*args, **kwargs):\n"
            "    sys.stdout.write('x' * 100000)\n"
            "    return 0\n"
            "cli._main = _main\n"
            "sys.exit(cli.main([]))\n"
        )
        env = dict(os.environ, PYTHONPATH=PKG_DIR)
        env.pop("PYTHONUNBUFFERED", None)  # argparse hides the error of --help
        for args in (("-m", "auditledger", "--print-rules"),
                     ("-m", "auditledger", "--help"), ("-c", large)):
            with self.subTest(args), open(__file__, "rb") as read_only:
                r = subprocess.run(
                    [sys.executable, *args], stdout=read_only,
                    stderr=subprocess.PIPE, text=True, env=env, timeout=60)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertTrue(r.stderr.startswith(
                    "auditledger: internal error: OSError: "), r.stderr)
                self.assertEqual(len(r.stderr.splitlines()), 1, r.stderr)

    def test_row_is_written_although_its_confirmation_is_lost(self):
        # The README tells the caller to look before a second append.
        p = fresh_ledger_path()
        init(p)
        env = dict(os.environ, PYTHONPATH=PKG_DIR)
        with open(__file__, "rb") as read_only:
            r = subprocess.run(
                [sys.executable, "-m", "auditledger", "append", p,
                 "--kind", "k", "--payload", "1"],
                stdout=read_only, stderr=subprocess.DEVNULL, env=env,
                timeout=60)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(head(p).payload, 1)
        self.assertEqual(verify(p).findings, [])

    def test_usage_error_when_the_process_cannot_write_stderr(self):
        # argparse ignores that its message could not be written.
        env = dict(os.environ, PYTHONPATH=PKG_DIR)
        with open(__file__, "rb") as read_only:
            r = subprocess.run(
                [sys.executable, "-m", "auditledger", "--bogus"],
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
            err, "auditledger: internal error: Unprintable: (no message)\n")

    def test_message_goes_to_the_given_stream(self):
        with mock.patch.object(cli, "_main", side_effect=OSError("full")):
            rc, out, err = run_cli([])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "auditledger: internal error: OSError: full\n")

    def test_interrupt_is_not_swallowed(self):
        with mock.patch.object(cli, "_main", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, run_cli, [])


class HostileFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="auditledger_exit_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path = os.path.join(self.tmp, "ledger.jsonl")

    def _write(self, data):
        with open(self.path, "wb") as f:
            f.write(data)

    def test_deep_nesting_and_bad_bytes(self):
        for data in (b"[" * 20000 + b"]" * 20000, b'{"a": "caf\xe9"}'):
            self._write(data)
            for flags in ((), ("--json",)):
                with self.subTest(data[:9], flags=flags):
                    r = _python("-m", "auditledger", "verify", *flags, self.path)
                    self.assertEqual(r.returncode, 2, r.stderr)
                    self.assertNotIn("Traceback", r.stdout + r.stderr)

    def test_unknown_rule_id(self):
        self._write(example_bytes())
        for rule_id in ("NOPE-999", "al-001"):
            with self.subTest(rule_id):
                r = _python("-m", "auditledger", "verify", "--disable", rule_id,
                            self.path)
                self.assertEqual(r.returncode, 2)
                self.assertIn(rule_id, r.stderr)
        r = _python("-m", "auditledger", "verify", "--disable", "AL-001",
                    self.path)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class NestingLimit(unittest.TestCase):
    """The limit is the tool's own: the same on every Python version.
    The row is the first level, so its payload may have 255.
    """

    TS = "2026-10-18T09:00:00Z"

    def _payloads(self, levels):
        array, obj = [], {}
        for _ in range(levels - 1):
            array, obj = [array], {"a": obj}
        return array, obj

    def test_deepest_row(self):
        for payload in self._payloads(255):
            with self.subTest(type(payload).__name__):
                p = fresh_ledger_path()
                init(p)
                e = append(p, "k", payload, ts=self.TS)
                self.assertEqual(verify(p).findings, [])
                self.assertEqual(head(p), e)
                append(p, "k", 1, ts=self.TS)
                for args in (["verify", p], ["verify", "--json", p],
                             ["head", p], ["digest", p]):
                    self.assertEqual(run_cli(args)[0], 0, args)

    def test_append_refuses_a_deeper_row(self):
        for payload in self._payloads(256):
            with self.subTest(type(payload).__name__):
                p = ledger_from(example_bytes())
                with self.assertRaises(LedgerError) as caught:
                    append(p, "k", payload, ts=self.TS)
                self.assertIn("nesting deeper than 256 levels",
                              str(caught.exception))
                self.assertEqual(read_bytes(p), example_bytes())

    def test_verify_and_append_refuse_a_ledger_with_a_deeper_row(self):
        for payload in self._payloads(256):
            with self.subTest(type(payload).__name__):
                p = ledger_from(sealed_line({
                    "seq": 0, "ts": self.TS, "kind": "k",
                    "payload": payload, "prev": "0" * 64}))
                self.assertEqual(
                    [(f.rule_id, f.message) for f in verify(p).findings],
                    [("AL-001", "line is not valid JSON "
                                "(nesting deeper than 256 levels)")])
                self.assertRaises(LedgerError, append, p, "k", 1)
                self.assertRaises(LedgerError, head, p)

    def test_payload_on_the_command_line(self):
        p = fresh_ledger_path()
        init(p)
        for levels, expected in ((255, 0), (256, 2), (257, 2)):
            rc, _, err = run_cli([
                "append", p, "--kind", "k", "--ts", self.TS,
                "--payload", "[" * levels + "]" * levels])
            self.assertEqual(rc, expected, levels)
            self.assertEqual("nesting deeper than 256 levels" in err,
                             expected == 2)

    def test_brackets_that_do_not_nest(self):
        p = fresh_ledger_path()
        init(p)
        for value in ("[{" * 300, '"[' * 300, "\\" + "[" * 300,
                      [[]] * 300, [{}] * 300):
            append(p, "k", value, ts=self.TS)
        self.assertEqual(verify(p).findings, [])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
