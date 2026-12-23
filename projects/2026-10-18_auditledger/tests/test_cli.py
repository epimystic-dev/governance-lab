"""CLI behaviour tests (in-process)."""

from __future__ import annotations

import json
import os
import unittest

from auditledger import __version__
from tests.support import (
    example_bytes,
    fresh_ledger_path,
    ledger_from,
    read_bytes,
    run_cli,
    run_module,
)


class InitAndAppend(unittest.TestCase):
    def test_init_then_append(self):
        p = fresh_ledger_path()
        rc, out, err = run_cli(["init", p])
        self.assertEqual(rc, 0, (out, err))
        self.assertTrue(os.path.isfile(p))

        rc, out, err = run_cli([
            "append", p, "--kind", "boot",
            "--payload", '{"x": 1}',
            "--ts", "2026-10-18T09:00:00Z",
        ])
        self.assertEqual(rc, 0, (out, err))
        self.assertIn("appended seq=0", out)

    def test_append_json_output(self):
        p = fresh_ledger_path()
        run_cli(["init", p])
        rc, out, _ = run_cli([
            "append", p, "--kind", "boot",
            "--payload", '{"x": 1}',
            "--ts", "2026-10-18T09:00:00Z",
            "--json",
        ])
        self.assertEqual(rc, 0)
        row = json.loads(out)
        self.assertEqual(row["seq"], 0)
        self.assertEqual(len(row["hash"]), 64)

    def test_append_invalid_json_payload_rc_two(self):
        p = fresh_ledger_path()
        run_cli(["init", p])
        rc, out, err = run_cli([
            "append", p, "--kind", "boot",
            "--payload", "{not valid json",
        ])
        self.assertEqual(rc, 2)
        self.assertIn("not valid JSON", err)

    def test_init_twice_rc_two(self):
        p = fresh_ledger_path()
        run_cli(["init", p])
        run_cli([
            "append", p, "--kind", "boot",
            "--payload", "{}",
            "--ts", "2026-10-18T09:00:00Z",
        ])
        rc, out, err = run_cli(["init", p])
        self.assertEqual(rc, 2)
        self.assertIn("already exists", err)


class VerifyFlow(unittest.TestCase):
    def _two_row_clean(self):
        p = fresh_ledger_path()
        run_cli(["init", p])
        run_cli([
            "append", p, "--kind", "boot",
            "--payload", '{"x": 1}',
            "--ts", "2026-10-18T09:00:00Z",
        ])
        run_cli([
            "append", p, "--kind", "decision",
            "--payload", '{"ok": true}',
            "--ts", "2026-10-18T09:00:01Z",
        ])
        return p

    def test_verify_clean_rc_zero(self):
        p = self._two_row_clean()
        rc, out, err = run_cli(["verify", p])
        self.assertEqual(rc, 0, (out, err))
        self.assertIn("verdict: healthy", out)

    def test_verify_tampered_rc_two(self):
        p = self._two_row_clean()
        with open(p, "r", encoding="utf-8") as f:
            lines = f.readlines()
        row = json.loads(lines[1])
        row["payload"]["ok"] = False
        lines[1] = json.dumps(row, sort_keys=True,
                              separators=(",", ":")) + "\n"
        with open(p, "w", encoding="utf-8") as f:
            f.writelines(lines)

        rc, out, err = run_cli(["verify", p])
        self.assertEqual(rc, 2)
        self.assertIn("AL-006", out)

    def test_verify_json_output_parses(self):
        p = self._two_row_clean()
        rc, out, _ = run_cli(["verify", p, "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(out)
        self.assertEqual(report["verdict"], "healthy")
        self.assertEqual(report["entries_checked"], 2)
        self.assertEqual(len(report["head_hash"]), 64)
        self.assertEqual(report["findings"], [])

    def test_verify_disable_rule(self):
        p = self._two_row_clean()
        # Introduce an AL-007 (MEDIUM, non-blocking) by rewriting ts
        # AND recomputing hash so no AL-006 fires.
        import hashlib
        from auditledger import canonical_bytes
        with open(p, "r", encoding="utf-8") as f:
            lines = f.readlines()
        row = json.loads(lines[0])
        row["ts"] = "yesterday afternoon"
        core = {k: row[k] for k in
                ("seq", "ts", "kind", "payload", "prev")}
        row["hash"] = hashlib.sha256(canonical_bytes(core)).hexdigest()
        lines[0] = json.dumps(row, sort_keys=True,
                              separators=(",", ":")) + "\n"
        # Also need to update row 2's prev to match row 1's new hash,
        # or AL-005 fires. Easier: just test disable on tampered row 1.
        row2 = json.loads(lines[1])
        row2["prev"] = row["hash"]
        core2 = {k: row2[k] for k in
                 ("seq", "ts", "kind", "payload", "prev")}
        row2["hash"] = hashlib.sha256(canonical_bytes(core2)).hexdigest()
        lines[1] = json.dumps(row2, sort_keys=True,
                              separators=(",", ":")) + "\n"
        with open(p, "w", encoding="utf-8") as f:
            f.writelines(lines)

        # Baseline: AL-007 fires -> rc 1.
        rc, out, _ = run_cli(["verify", p])
        self.assertEqual(rc, 1)
        self.assertIn("AL-007", out)

        # Disable: no findings -> rc 0.
        rc, out, _ = run_cli(["verify", p, "--disable", "AL-007"])
        self.assertEqual(rc, 0, out)
        self.assertNotIn("AL-007", out)

    def test_disable_unknown_rule_rc_two(self):
        p = self._two_row_clean()
        rc, out, err = run_cli(["verify", p, "--disable", "AL-999"])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("AL-999", err)


class PayloadIsChecked(unittest.TestCase):
    def _append(self, *args):
        p = ledger_from(example_bytes())
        rc, out, err = run_cli([
            "append", p, "--kind", "k", *args,
            "--ts", "2026-10-18T10:00:00Z"])
        if rc != 0:
            self.assertEqual(rc, 2)
            self.assertEqual(out, "")
            self.assertEqual(read_bytes(p), example_bytes())
        return rc, err

    def _append_file(self, data):
        return self._append("--payload-file", ledger_from(data))

    def test_repeated_key(self):
        text = '{"a": {"b": 1, "b": 2}}'
        for rc, err in (self._append("--payload", text),
                        self._append_file(text.encode())):
            self.assertEqual(rc, 2)
            self.assertIn("repeats key(s): b", err)

    def test_payload_file_not_utf8(self):
        rc, err = self._append_file(b'{"a": "\xff"}')
        self.assertEqual(rc, 2)
        self.assertIn("not valid UTF-8", err)

    def test_payload_file_with_byte_order_mark(self):
        rc, err = self._append_file(b'\xef\xbb\xbf{"a": 1}')
        self.assertEqual(rc, 0, err)

    def test_payload_too_deep_or_too_long(self):
        for data in (b"[" * 100000, b"9" * 5000):
            with self.subTest(data[:4]):
                rc, err = self._append_file(data)
                self.assertEqual(rc, 2)
                self.assertIn("not valid JSON", err)


class DamageNeverCrashes(unittest.TestCase):
    """Exit 1 means "chain intact", so a crash must not produce it."""

    def _exit_two(self, *args):
        r = run_module(*args)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        return r.stdout + r.stderr

    def test_verify(self):
        for line, rule_id in (
                (b'{"kind":"\xff"}', "AL-012"),
                (b"[" * 30000 + b"]" * 30000, "AL-001"),
                (b"9" * 5000, "AL-001")):
            with self.subTest(line[:9]):
                p = ledger_from(example_bytes() + line + b"\n")
                self.assertIn(rule_id, self._exit_two("verify", p))

    def test_append_head_and_digest(self):
        p = ledger_from(example_bytes() + b'{"kind":"\xff"}\n')
        self._exit_two("append", p, "--kind", "k", "--payload", "{}")
        self._exit_two("head", p)
        self._exit_two("digest", p)

    def test_damaged_fields_in_the_report(self):
        # A hash that no terminal can print, and a seq that is not a
        # number, must not break either report.
        lines = example_bytes().splitlines(keepends=True)
        lines[-1] = (b'{"hash":"\\ud800","kind":"k","payload":1,'
                     b'"prev":"x","seq":' + b"[" * 700 + b"]" * 700
                     + b',"ts":"2026-10-18T10:00:00Z"}\n')
        p = ledger_from(b"".join(lines))
        self.assertIn("AL-011", self._exit_two("verify", p))
        self.assertIn("AL-011", self._exit_two("verify", p, "--json"))

    def test_head_of_a_deeply_nested_row(self):
        # Python 3.12 parses this but cannot print it with
        # indentation; 3.15 can do both.
        p = fresh_ledger_path()
        run_cli(["init", p])
        rc, _, _ = run_cli([
            "append", p, "--kind", "k",
            "--payload", "[" * 2000 + "]" * 2000,
            "--ts", "2026-10-18T09:00:00Z"])
        if rc != 0:
            self.skipTest("this Python does not parse 2000 levels")
        r = run_module("head", p)
        self.assertIn(r.returncode, (0, 2))
        self.assertNotIn("Traceback", r.stderr)

    def test_os_error(self):
        # A directory exists but cannot be opened as a ledger.
        self._exit_two("init", os.path.dirname(fresh_ledger_path()))


class DigestAndHead(unittest.TestCase):
    def test_digest_empty_ledger(self):
        p = fresh_ledger_path()
        run_cli(["init", p])
        rc, out, _ = run_cli(["digest", p])
        self.assertEqual(rc, 0)
        self.assertIn("empty", out)

    def test_digest_matches_head_hash(self):
        p = fresh_ledger_path()
        run_cli(["init", p])
        run_cli([
            "append", p, "--kind", "boot",
            "--payload", '{"x": 1}',
            "--ts", "2026-10-18T09:00:00Z",
        ])
        rc, dig_out, _ = run_cli(["digest", p])
        self.assertEqual(rc, 0)
        rc, head_out, _ = run_cli(["head", p])
        self.assertEqual(rc, 0)
        head_row = json.loads(head_out)
        self.assertEqual(dig_out.strip(), head_row["hash"])

    def test_missing_file_rc_two(self):
        p = fresh_ledger_path()
        for command in ("digest", "head"):
            with self.subTest(command):
                rc, out, err = run_cli([command, p])
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertIn("not found", err)


class PrintRules(unittest.TestCase):
    def test_print_rules(self):
        rc, out, _ = run_cli(["--print-rules"])
        self.assertEqual(rc, 0)
        self.assertIn("AL-001", out)
        self.assertIn("AL-009", out)


class AsciiSafety(unittest.TestCase):
    def test_non_ascii_path_rendered_safe(self):
        # If a user passes a path containing a zero-width space the
        # text report must not crash on cp1252 encoding; the
        # character must appear as its codepoint escape.
        zwsp = chr(0x200B)
        p = fresh_ledger_path()
        run_cli(["init", p])
        # Move the ledger to a path containing the zwsp.
        new_p = p.replace("ledger.jsonl", "ledger" + zwsp + ".jsonl")
        os.rename(p, new_p)
        rc, out, err = run_cli(["verify", new_p])
        self.assertEqual(rc, 0)
        self.assertIn("<U+200B>", out)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
