"""What the files themselves have to look like."""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.support import DERIVATION, EXAMPLES, PACKAGE, PROJECT, README, clean_env, read_text

SKIPPED = {"__pycache__", ".pytest_tmp", ".pytest_cache", "build", "dist"}


def shipped():
    """All files of the project, without build products."""
    for folder, folders, files in os.walk(PROJECT):
        folders[:] = sorted(f for f in folders if f not in SKIPPED and not f.endswith(".egg-info"))
        for name in sorted(files):
            if not name.endswith(".pyc"):
                yield os.path.join(folder, name)


def package_trees():
    for name in sorted(os.listdir(PACKAGE)):
        if name.endswith(".py"):
            yield name, ast.parse(read_text(os.path.join(PACKAGE, name)), name)


class Characters(unittest.TestCase):
    def test_plain_ascii(self):
        count = 0
        for path in shipped():
            with open(path, "rb") as handle:
                data = handle.read()
            with self.subTest(os.path.relpath(path, PROJECT)):
                count += 1
                odd = {b for b in data if b > 126 or (b < 32 and b not in (9, 10, 13))}
                self.assertEqual(odd, set())
                # a checkout may turn every line end into CRLF, but not some of them
                self.assertIn(data.count(b"\r"), (0, data.count(b"\n")))
                self.assertEqual(data.count(b"\r"), data.count(b"\r\n"))
        self.assertGreater(count, 20)

    def test_no_example_is_ignored(self):
        self.assertFalse([p for p in shipped() if p.endswith(".log")])


class Source(unittest.TestCase):
    def test_no_clock_no_chance_no_network(self):
        modules = {"time", "random", "secrets", "uuid", "socket", "ssl", "urllib", "http", "ftplib", "smtplib",
                   "subprocess", "asyncio", "pickle", "tempfile", "locale"}
        calls = {"now", "today", "utcnow", "fromtimestamp", "utcfromtimestamp", "time_ns", "perf_counter",
                 "monotonic", "localtime", "gmtime", "getmtime", "eval", "exec", "system", "popen"}
        for name, tree in package_trees():
            for node in ast.walk(tree):
                with self.subTest(name, line=getattr(node, "lineno", 0)):
                    if isinstance(node, ast.Import):
                        self.assertFalse({a.name.split(".")[0] for a in node.names} & modules)
                    elif isinstance(node, ast.ImportFrom) and not node.level:
                        self.assertNotIn((node.module or "").split(".")[0], modules)
                    elif isinstance(node, ast.Call):
                        called = getattr(node.func, "attr", getattr(node.func, "id", ""))
                        self.assertNotIn(called, calls)

    def test_only_the_standard_library(self):
        known = getattr(sys, "stdlib_module_names", None)
        if known is None:
            self.skipTest("this version does not list its standard library")
        for name, tree in package_trees():
            for node in ast.walk(tree):
                found = []
                if isinstance(node, ast.Import):
                    found = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    found = [node.module.split(".")[0]]
                for module in found:
                    self.assertTrue(module in known or module == "watchcheck", (name, module))

    def test_patterns(self):
        functions = {"compile", "match", "fullmatch", "search", "sub", "subn", "split", "findall", "finditer"}
        count = 0
        for name, tree in package_trees():
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in functions and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "re" and node.args):
                    continue
                count += 1
                for part in ast.walk(node.args[0]):
                    if isinstance(part, ast.Constant) and isinstance(part.value, str):
                        with self.subTest(name, pattern=part.value):
                            self.assertNotIn("\\d", part.value)
                            self.assertFalse(part.value.endswith("$") and not part.value.endswith("\\$"))
        self.assertGreater(count, 0)

    def test_python_3_9_can_parse_it(self):
        for name in sorted(os.listdir(PACKAGE)):
            if name.endswith(".py"):
                ast.parse(read_text(os.path.join(PACKAGE, name)), name, feature_version=(3, 9))


class Examples(unittest.TestCase):
    def test_the_builder_writes_exactly_these_files(self):
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            target = os.path.join(folder, "examples")
            os.mkdir(target)
            shutil.copy(os.path.join(EXAMPLES, "build_examples.py"), target)
            for _ in range(2):                   # a second time over what is there
                done = subprocess.run([sys.executable, "build_examples.py"], cwd=target, env=clean_env(),
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      timeout=120)
                self.assertEqual(done.returncode, 0, done.stderr)
            names = sorted(n for n in os.listdir(EXAMPLES) if n not in SKIPPED)
            self.assertEqual(sorted(n for n in os.listdir(target) if n not in SKIPPED), names)
            for name in names:
                with self.subTest(name):
                    self.assertEqual(read_text(os.path.join(target, name)),
                                     read_text(os.path.join(EXAMPLES, name)))


class Derivation(unittest.TestCase):
    PLACE = re.compile(r"\b([DXU][0-9]{2})\b[^|]*?\b([0-9]{2}\.[0-9]{1,3})\b")

    def quotations(self):
        """The rows of the table of quotations: number, place, text."""
        out = []
        for line in read_text(DERIVATION).split("\n"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if line.startswith("|") and re.match(r"[0-9]+\Z", cells[0]) and len(cells) >= 3:
                out.append(cells)
        return out

    def test_few_and_each_with_its_place(self):
        rows = self.quotations()
        self.assertTrue(0 < len(rows) <= 12, len(rows))
        for cells in rows:
            with self.subTest(cells[0]):
                place = self.PLACE.search(cells[1])
                self.assertTrue(place, cells[1])
                self.assertEqual(place.group(1)[1:], place.group(2)[:2])
                self.assertRegex(cells[2], r'\A".+"\Z')
                self.assertLess(len(cells[2]), 260)

    def test_quotations_stay_in_this_file(self):
        texts = [cells[2].strip('"') for cells in self.quotations()]
        for path in shipped():
            if os.path.abspath(path) == os.path.abspath(DERIVATION):
                continue
            content = " ".join(read_text(path).split())
            for text in texts:
                self.assertNotIn(text, content, os.path.relpath(path, PROJECT))

    def test_the_licence_of_the_quotations_is_named(self):
        text = read_text(DERIVATION)
        self.assertIn("CC BY-NC-ND 4.0", text)
        self.assertRegex(text, r"\(c\) ")

    def test_the_author_is_named_there_and_once_in_the_readme(self):
        name = re.search(r"\(c\) (?:[0-9]{4} )?([A-Z][^,\n]+),", read_text(DERIVATION)).group(1)
        for path in shipped():
            count = " ".join(read_text(path).split()).count(name)
            if os.path.abspath(path) == os.path.abspath(README):
                self.assertLessEqual(count, 1)
            elif os.path.abspath(path) != os.path.abspath(DERIVATION):
                self.assertEqual(count, 0, os.path.relpath(path, PROJECT))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
