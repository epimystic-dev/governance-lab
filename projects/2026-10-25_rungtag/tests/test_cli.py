"""CLI contract tests for rungtag."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

from unittest import mock

from tests import support  # noqa: F401
from tests.support import healthy_text, run_cli, write_temp

import rungtag
from rungtag import cli
from rungtag.types import Finding, ScanResult, Severity


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEALTHY = os.path.join(PKG_DIR, "examples", "healthy.md")


class UnknownFlag(unittest.TestCase):
    def test_unknown_flag_rc2(self):
        rc, _, _ = run_cli(["--definitely-not-a-flag"])
        self.assertEqual(rc, 2)


class ReturnCodes(unittest.TestCase):
    def test_rc0_on_healthy(self):
        d, p = write_temp(healthy_text())
        rc, out, err = run_cli([p])
        self.assertEqual(rc, 0, err)
        self.assertIn("verdict: healthy", out)

    def test_rc2_on_substantive_untagged(self):
        text = "## block\n" + ("word " * 100)
        d, p = write_temp(text)
        rc, out, _ = run_cli([p])
        self.assertEqual(rc, 2)
        self.assertIn("RT-001", out)

    def test_rc1_on_only_low_or_medium(self):
        text = (
            "## block\n"
            "tag: (reasoning)\n"
            "tag: (normal)\n"
            "\n"
            + ("content so RT-001 does not fire. " * 20)
        )
        d, p = write_temp(text)
        rc, out, _ = run_cli([p])
        # RT-006 is MEDIUM; the only HIGH-worthy rules are RT-001 and
        # RT-002, neither of which should fire here.
        self.assertEqual(rc, 1)
        self.assertIn("RT-006", out)

    def test_rc2_on_missing_path(self):
        rc, _, err = run_cli(["./definitely-not-a-path.md"])
        self.assertEqual(rc, 2)


class JsonMode(unittest.TestCase):
    def test_json_report_parses(self):
        d, p = write_temp(healthy_text())
        rc, out, _ = run_cli([p, "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(out)
        self.assertEqual(report["verdict"], "healthy")
        self.assertEqual(report["findings"], [])


class DisableFlag(unittest.TestCase):
    def test_disable_suppresses_rule(self):
        text = (
            "## block\n"
            + ("word " * 100)
        )
        d, p = write_temp(text)
        rc, out, _ = run_cli([p, "--disable", "RT-001"])
        self.assertEqual(rc, 0, out)
        self.assertNotIn("RT-001", out)


class PrintRules(unittest.TestCase):
    def test_print_rules_rc0(self):
        rc, out, _ = run_cli(["--print-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("RT-001", out)


class ThresholdFlags(unittest.TestCase):
    def test_substantive_threshold_tuning(self):
        text = (
            "## block\n"
            + "word " * 10
        )
        d, p = write_temp(text)
        # Default: 10 words < 40 -> no RT-001.
        rc, _, _ = run_cli([p])
        self.assertEqual(rc, 0)
        # With --substantive 5: 10 words >= 5 -> RT-001 fires.
        rc, out, _ = run_cli([p, "--substantive", "5"])
        self.assertEqual(rc, 2)
        self.assertIn("RT-001", out)


class ReadingFiles(unittest.TestCase):
    """The same transcript, as other programs save it."""

    def setUp(self):
        with open(HEALTHY, "rb") as f:
            self.data = f.read().replace(b"\r\n", b"\n")

    def _check(self, data):
        d, p = write_temp("")
        with open(p, "wb") as f:
            f.write(data)
        return run_cli([p])

    def test_healthy_example_in_other_forms(self):
        for name, data in {
            "byte order mark": b"\xef\xbb\xbf" + self.data,
            "CRLF": self.data.replace(b"\n", b"\r\n"),
            "CR": self.data.replace(b"\n", b"\r"),
            "Tag:": self.data.replace(b"\ntag:", b"\nTag:"),
        }.items():
            self.assertNotEqual(data, self.data, name)
            rc, out, err = self._check(data)
            self.assertEqual((rc, err), (0, ""), name + out)

    def test_quoted_heading(self):
        quote = ("## a\ntag: (normal)\n\n~~~md\n## Install\n"
                 + "word " * 60 + "\n")
        rc, out, _ = self._check((quote + "~~~\n").encode("ascii"))
        self.assertEqual(rc, 0, out)
        rc, out, _ = self._check(quote.encode("ascii"))
        self.assertEqual(rc, 2, out)
        self.assertIn("RT-001  [HIGH] @ block[1]", out)

    def test_load_path(self):
        d, p = write_temp("")
        with open(p, "wb") as f:
            f.write(b"\xef\xbb\xbf" + self.data)
        text = self.data.decode("ascii")
        self.assertEqual(rungtag.load_path(p), text)
        self.assertEqual(rungtag.load(p), text)

    def test_load_path_on_a_missing_file_raises(self):
        with self.assertRaises(OSError):
            rungtag.load_path("no/such/file.md")
        # load() is documented to return the string itself.
        self.assertEqual(rungtag.load("no/such/file.md"), "no/such/file.md")


class InfoFindings(unittest.TestCase):
    """No rule is INFO today, so the scan is replaced."""

    def _run(self, *flags):
        result = ScanResult(findings=[
            Finding("RT-001", Severity.INFO, "a note", "block[0]")])
        with mock.patch.object(cli, "scan", lambda *a, **k: result):
            rc, out, _ = run_cli([HEALTHY, "--json", *flags])
        report = json.loads(out)
        return rc, report["verdict"], len(report["findings"])

    def test_hidden_by_default(self):
        self.assertEqual(self._run(), (0, "healthy", 0))

    def test_include_info_changes_neither_rc_nor_verdict(self):
        self.assertEqual(self._run("--include-info"), (0, "healthy", 1))

    def test_strict_counts_them(self):
        self.assertEqual(self._run("--strict"), (1, "needs-attention", 1))


class AsciiSafeReport(unittest.TestCase):
    """A tool that scans text streams must handle non-ASCII without
    crashing or hiding the characters. The text report renders raw
    non-ASCII as <U+XXXX>.
    """

    def test_report_renders_non_ascii_safely(self):
        env = os.environ.copy()
        env["PYTHONPATH"] = PKG_DIR + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTHONIOENCODING"] = "cp1252"

        # Zero-width space inside a tag value - exactly the hidden-
        # character case this tool must report, not re-hide.
        hidden_tag = "(reasoning" + chr(0x200B) + ")"
        text = (
            "## block\n"
            f"tag: {hidden_tag}\n"
            "\n"
            "short.\n"
        )
        d, p = write_temp(text)
        r = subprocess.run(
            [sys.executable, "-m", "rungtag", p],
            capture_output=True, env=env, timeout=30,
        )
        # Any finding we flagged must not have crashed the reporter.
        self.assertNotIn(b"Traceback", r.stderr,
                         r.stderr.decode("ascii", "replace"))
        text_out = r.stdout.decode("ascii", "replace")
        # RT-008 or RT-003 should fire for the hidden-char tag; the
        # text report should contain <U+200B> somewhere.
        self.assertIn("<U+200B>", text_out)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
