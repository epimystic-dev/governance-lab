"""The validator must report a malformed envelope, never crash on one.

The project's own invalid example gives `findings` as a string. The structural
validator flags it, then the cross-field rules run on the same document; before
the fix they raised AttributeError and the user got a traceback instead of the
structural report. Every wrong-typed container is probed here through the real
CLI: each must exit 2 (structural failure) with no traceback.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests import support  # noqa: F401 (import for tempdir redirect)

from envelope import ValidationError, load, scan

PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(PKG_DIR, "examples")


def _run(path):
    env = os.environ.copy()
    env["PYTHONPATH"] = PKG_DIR + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run([sys.executable, "-m", "envelope", path],
                          capture_output=True, text=True, env=env, timeout=30)


def _base():
    with open(os.path.join(EXAMPLES, "healthy_envelope.json"), encoding="utf-8") as fh:
        return json.load(fh)


class MalformedEnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="env_malformed_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _check(self, doc, label):
        p = os.path.join(self.tmp, label + ".json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        r = _run(p)
        self.assertNotIn("Traceback", r.stderr, label + " crashed:\n" + r.stderr)
        self.assertEqual(r.returncode, 2, label + ": expected rc 2, got %d" % r.returncode)

    def test_shipped_invalid_example_is_reported_not_crashed(self):
        r = _run(os.path.join(EXAMPLES, "invalid_envelope.json"))
        self.assertNotIn("Traceback", r.stderr, r.stderr)
        self.assertEqual(r.returncode, 2)

    def test_wrong_typed_containers(self):
        cases = {
            "findings_string": ("findings", "none that I can see"),
            "findings_number": ("findings", 7),
            "findings_object": ("findings", {"severity": "HIGH"}),
            "findings_items_strings": ("findings", ["a", "b"]),
            "self_audit_list": ("self_audit", ["checker_run"]),
            "self_audit_string": ("self_audit", "ok"),
            "evidence_object": ("evidence", {"0": "x"}),
            "scope_string": ("scope", "everything"),
            "scope_in_string": ("scope", {"in": "all", "out": 3}),
            "reasons_string": ("self_audit", {"checker_run": True, "verdict": "ok", "reasons": "fine"}),
        }
        for label, (key, value) in cases.items():
            with self.subTest(label=label):
                doc = _base()
                doc[key] = value
                self._check(doc, label)

    def test_evidence_refs_not_a_list(self):
        doc = _base()
        doc["findings"] = [{"severity": "HIGH", "summary": "x", "evidence_refs": "0"}]
        self._check(doc, "evidence_refs_string")

    def test_deeply_nested_evidence_ref_is_reported(self):
        # On Python 3.15 a value can be shallow enough to load and still
        # too deep for repr(). Built here so every version sees one.
        ref = []
        for _ in range(100000):
            ref = [ref]
        doc = _base()
        doc["findings"] = [{"id": "F", "severity": "LOW", "message": "m",
                            "evidence_refs": [ref]}]
        ids = [f.rule_id for f in scan(doc).findings]
        self.assertEqual(ids, ["ENV-011"])


class UnreadableBytesTests(unittest.TestCase):
    """Through the real CLI: refuse with exit 2, never with a traceback."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="env_bytes_")
        with open(os.path.join(EXAMPLES, "healthy_envelope.json"), encoding="utf-8") as fh:
            self.text = fh.read()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_bytes(self, data):
        p = os.path.join(self.tmp, "env.json")
        with open(p, "wb") as fh:
            fh.write(data)
        r = _run(p)
        self.assertNotIn("Traceback", r.stderr)
        return r

    def test_wrong_typed_version(self):
        text = self.text.replace('"envelope_version": "0.1.0"', '"envelope_version": []')
        r = self._run_bytes(text.encode("utf-8"))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("ENV-019", r.stdout)

    def test_not_utf8_json(self):
        cases = {
            "latin1": self.text.replace("task-001", "t" + chr(0xE4)).encode("latin-1"),
            "utf16": self.text.encode("utf-16"),
            "nested": b"[" * 30000 + b"]" * 30000,
        }
        # Older security-fix levels of Python have no digit limit.
        if hasattr(sys, "get_int_max_str_digits"):
            cases["digits"] = b"1" * 5000
        for label, data in cases.items():
            with self.subTest(label=label):
                r = self._run_bytes(data)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("nesting deeper than 256 levels" if label == "nested"
                              else "as UTF-8 JSON", r.stderr)
                self.assertEqual(r.stdout, "")

    def test_repeated_key(self):
        text = self.text.replace("{", '{"status": "failed",', 1)
        r = self._run_bytes(text.encode("utf-8"))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("object repeats the key 'status'", r.stdout)
        with self.assertRaises(ValidationError) as ctx:
            load(text)
        self.assertEqual(ctx.exception.errors,
                         [("", "object repeats the key 'status'")])

    def test_repeated_nested_key(self):
        text = self.text.replace('"verdict": "ok"', '"verdict": "fail", "verdict": "ok"')
        self.assertEqual(self._run_bytes(text.encode("utf-8")).returncode, 2)

    def test_byte_order_mark_is_accepted(self):
        r = self._run_bytes(self.text.encode("utf-8-sig"))
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
