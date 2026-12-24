"""Shared contract tests for watchcheck.

Locks:
1. Package-surface invariants (``__version__``, ``Severity``, ``Verdict``,
   ``Finding``, ``ScanResult``, ``ALL_RULES``, ``Rule``, a callable ``main``),
   plus the WCK-* rule-id convention.
2. CLI-consumer invariants from governance-lab/docs/CONVENTIONS.md, locked
   against the ``python -m watchcheck`` subprocess entry.
3. Every rule id in ALL_RULES is documented in the project README.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

from tests.support import (EXAMPLES, PROJECT, README, clean_env, invoke, mon, read_text, run, subprocess_run,
                           write)

import watchcheck
from watchcheck.cli import main
from watchcheck.rules import ALL_RULES

CLEAN = [os.path.join(EXAMPLES, "run.jsonl"), "--monitor",
         "guard=" + os.path.join(EXAMPLES, "guard_complete.jsonl")]
DIRTY = [os.path.join(EXAMPLES, "run.jsonl"), "--monitor", "guard=" + os.path.join(EXAMPLES, "guard.jsonl")]


def _run(*args: str) -> "subprocess.CompletedProcess[str]":
    done = subprocess_run(args)
    return subprocess.CompletedProcess(done.args, done.returncode, done.stdout.decode("ascii"),
                                       done.stderr.decode("ascii"))


def _call(*args: str) -> "subprocess.CompletedProcess[str]":
    """The same without a process of its own, for the longer lists of cases."""
    done = invoke(args)
    return subprocess.CompletedProcess(args, done.rc, done.out, done.err)


class PackageSurfaceTests(unittest.TestCase):
    def test_version_str(self):
        self.assertIsInstance(watchcheck.__version__, str)
        self.assertRegex(watchcheck.__version__, r"\A[0-9]+\.[0-9]+\.[0-9]+\Z")

    def test_all_exports_present(self):
        for name in ("Severity", "Verdict", "Finding", "ScanResult", "ALL_RULES", "Rule", "InputError",
                     "Options", "build", "scan", "check"):
            self.assertTrue(hasattr(watchcheck, name), name)

    def test_all_rules_is_list_of_rule_objects(self):
        self.assertIsInstance(watchcheck.ALL_RULES, list)
        self.assertTrue(watchcheck.ALL_RULES)
        for r in watchcheck.ALL_RULES:
            self.assertIsInstance(r, watchcheck.Rule)
            self.assertRegex(r.id, r"\AWCK-[0-9]{3}\Z")
            self.assertIsInstance(r.severity, watchcheck.Severity)

    def test_cli_main_callable(self):
        self.assertTrue(callable(main))

    def test_rule_ids_are_unique_and_without_gaps(self):
        self.assertEqual([r.id for r in ALL_RULES], ["WCK-%03d" % i for i in range(1, len(ALL_RULES) + 1)])


class SharedContractInvariants(unittest.TestCase):
    def test_version_returns_zero(self):
        r = _run("--version")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "watchcheck " + watchcheck.__version__)

    def test_help_returns_zero(self):
        r = _run("--help")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("watchcheck", r.stdout)
        self.assertEqual(r.stderr, "")

    def test_help_names_every_option_and_its_limits(self):
        text = _run("--help").stdout
        for option in ("--monitor", "--watches", "--map", "--records", "--only", "--scope", "--time-format",
                       "--pass-words", "--fail-words", "--pass-range", "--planted", "--clock-skew", "--json",
                       "--strict", "--include-info", "--disable", "--print-rules", "--version"):
            self.assertIn(option, text)
        self.assertIn("comma", text)
        self.assertIn("equals sign", text)

    def test_unknown_flag_returns_two(self):
        for args in (["--definitely-not-a-flag"], DIRTY + ["--definitely-not-a-flag"]):
            r = _run(*args)
            self.assertEqual(r.returncode, 2)
            self.assertEqual(r.stdout, "")
            self.assertTrue(r.stderr)

    def test_abbreviated_options_are_refused(self):
        for option in ("--stric", "--include", "--js", "--print"):
            self.assertEqual(_call(*(CLEAN + [option])).returncode, 2, option)

    def test_missing_arguments_return_two(self):
        for args in ([], [CLEAN[0]], CLEAN[1:], CLEAN + ["extra"], CLEAN + ["--monitor"]):
            r = _call(*args)
            self.assertEqual((r.returncode, r.stdout), (2, ""), args)
            self.assertTrue(r.stderr)

    def test_known_clean_input_returns_zero(self):
        r = _run(*CLEAN)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stderr, "")

    def test_known_dirty_input_returns_nonzero(self):
        r = _run(*DIRTY)
        self.assertEqual(r.returncode, 2, r.stderr)
        for rule in ("WCK-001", "WCK-005", "WCK-008", "WCK-010", "WCK-011"):
            self.assertIn(rule, r.stdout)

    def test_json_goes_to_stdout_alone(self):
        for args, code in ((CLEAN, 0), (DIRTY, 2)):
            r = _run(*(args + ["--json"]))
            self.assertEqual((r.returncode, r.stderr), (code, ""))
            self.assertEqual(json.loads(r.stdout)["tool"], "watchcheck")

    def test_unreadable_input_returns_two(self):
        r = _run(CLEAN[0], "--monitor", "guard=" + os.path.join(EXAMPLES, "no-such-file.jsonl"))
        self.assertEqual((r.returncode, r.stdout.count("healthy")), (2, 0), r)
        self.assertIn("no-such-file.jsonl", r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        r = _run(CLEAN[0], "--monitor", "guard=" + os.path.join(EXAMPLES, "no-such-file.jsonl"), "--json")
        data = json.loads(r.stdout)
        self.assertEqual((r.returncode, data["findings"], data["summary"]["verdict"]), (2, [], "unknown"))
        self.assertIn(data["summary"]["error"], r.stderr)

    def test_a_reader_that_went_away_returns_two(self):
        """A report that nobody received is not a clean result, and 120 is not a documented exit code."""
        for args in (CLEAN, CLEAN + ["--json"]):
            process = subprocess.Popen([sys.executable, "-m", "watchcheck", *args], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=PROJECT, env=clean_env())
            process.stdout.close()
            with process.stderr:
                err = process.stderr.read().decode("ascii").splitlines()
            self.assertEqual(process.wait(timeout=120), 2, err)
            self.assertEqual(len(err), 1, err)
            self.assertIn("cannot write the report", err[0])

    def test_warnings_only_return_one(self):
        r = _run(*(DIRTY + ["--disable", "WCK-001"]))
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertNotIn("WCK-001 ", r.stdout)

    def test_unknown_rule_id_returns_two(self):
        r = _run(*(CLEAN + ["--disable", "WCK-999"]))
        self.assertEqual(r.returncode, 2)
        self.assertIn("WCK-999", r.stderr)

    def test_print_rules(self):
        r = _run("--print-rules")
        self.assertEqual(r.returncode, 0, r.stderr)
        for rule in ALL_RULES:
            self.assertRegex(r.stdout, r"(?m)^%s\s+%s\s+%s\s*$" % (rule.id, rule.severity.value,
                                                                  re.escape(rule.title)))


class MonitorNames(unittest.TestCase):
    def call(self, *specs):
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            args = [write(folder, "run", run())]
            for file_name, name in specs:
                path = write(folder, file_name, mon(range(1, 11)))
                args += ["--monitor", path if name is None else "%s=%s" % (name, path)]
            return _call(*(args + ["--json"]))

    def test_the_file_name_is_the_default(self):
        r = self.call(("night-guard_2", None))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["summary"]["monitors"][0]["name"], "night-guard_2")

    def test_names_that_are_taken_or_not_allowed(self):
        for specs in ([("g", "run")], [("g", "a"), ("h", "a")], [("g", "")], [("g", "-a")], [("g", "_a")],
                      [("g", "a b")], [("g", "a.b")], [("g", "a" * 65)], [("run2", None), ("g", "run2")]):
            r = self.call(*specs)
            self.assertEqual(r.returncode, 2, specs)
            self.assertTrue(r.stderr)
            self.assertNotIn("Traceback", r.stderr)

    def test_the_longest_name(self):
        self.assertEqual(self.call(("g", "a" * 64)).returncode, 0)


class ReadmeDocumentsEveryRule(unittest.TestCase):
    def test_every_rule_appears_in_readme(self):
        text = read_text(README)
        missing = [r.id for r in ALL_RULES if not re.search(r"\b" + re.escape(r.id) + r"\b", text)]
        self.assertFalse(missing, "the following rule ids are missing from README: " + ", ".join(missing))


class ProjectFile(unittest.TestCase):
    def test_project_json(self):
        data = json.loads(read_text(os.path.join(PROJECT, "project.json")))
        self.assertEqual((data["name"], data["slug"], data["kind"]),
                         ("watchcheck", "2026-12-23_watchcheck", "linter"))
        self.assertEqual(data["test_cmd"], "python -m unittest discover -s tests")
        self.assertEqual((data["deps"], data["license"]), ([], "Apache-2.0"))

    def test_pyproject(self):
        text = read_text(os.path.join(PROJECT, "pyproject.toml"))
        for part in ('license = "Apache-2.0"', 'license-files = ["LICENSE"]', 'requires-python = ">=3.9"',
                     'watchcheck = "watchcheck.cli:main"', 'version = "%s"' % watchcheck.__version__):
            self.assertIn(part, text)
        self.assertRegex(text, r'requires = \["setuptools>=77')
        self.assertNotIn("License ::", text)
        self.assertRegex(text, r"(?m)^dependencies = \[\]$")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
