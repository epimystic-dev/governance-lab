"""Anchor tests: a ledger whose newest rows are missing.

A hash chain cannot show that its end was cut off. The entry count and
head hash of an earlier healthy verify, kept elsewhere, can.
"""

from __future__ import annotations

import io
import json
import unittest

from auditledger import Ledger, LedgerError, append, init, verify
from auditledger.ledger import _walk
from auditledger.types import Verdict
from tests.support import (
    example_bytes,
    fresh_ledger_path,
    ledger_from,
    run_cli,
)


HEAD = "f3b349562633d8018b3073b978f0a1c93e919d7942ad6e4f99cf7b513485d3a9"
ANCHORS = (
    {"expect_entries": 3, "expect_head": HEAD},
    {"expect_entries": 3},
    {"expect_head": HEAD},
)


def _rebuilt() -> bytes:
    """The example with another decision, rebuilt as a valid chain."""
    p = fresh_ledger_path()
    init(p)
    rows = [json.loads(line) for line in example_bytes().splitlines()]
    rows[2]["payload"]["action"] = "deny"
    for row in rows:
        append(p, row["kind"], row["payload"], ts=row["ts"])
    with open(p, "rb") as f:
        return f.read()


class Anchor(unittest.TestCase):
    def _ids(self, data, **anchor):
        return [f.rule_id for f in _walk(io.BytesIO(data), **anchor).findings]

    def test_full_ledger_passes(self):
        for anchor in ANCHORS:
            with self.subTest(anchor):
                self.assertEqual(self._ids(example_bytes(), **anchor), [])

    def test_longer_ledger_passes_an_old_anchor(self):
        p = ledger_from(example_bytes())
        append(p, "k", {}, ts="2026-10-18T10:00:00Z")
        for anchor in ANCHORS:
            with self.subTest(anchor):
                self.assertEqual(verify(p, **anchor).findings, [])
                self.assertEqual(Ledger(p).verify(**anchor).findings, [])

    def test_missing_newest_rows(self):
        cut = b"".join(example_bytes().splitlines(keepends=True)[:2])
        for data in (cut, b""):
            # Without an anchor the chain looks complete.
            self.assertEqual(self._ids(data), [])
            for anchor in ANCHORS:
                with self.subTest((len(data), anchor)):
                    self.assertEqual(self._ids(data, **anchor), ["AL-013"])

    def test_rebuilt_chain(self):
        data = _rebuilt()
        self.assertEqual(self._ids(data), [])
        for anchor in ANCHORS:
            with self.subTest(anchor):
                # The count alone cannot tell the two chains apart.
                expected = ["AL-013"] if "expect_head" in anchor else []
                self.assertEqual(self._ids(data, **anchor), expected)

    def test_head_must_be_at_the_expected_entry(self):
        first = json.loads(example_bytes().splitlines()[0])["hash"]
        self.assertEqual(self._ids(
            example_bytes(), expect_entries=1, expect_head=first), [])
        self.assertEqual(self._ids(
            example_bytes(), expect_entries=2, expect_head=first),
            ["AL-013"])

    def test_rows_after_a_high_finding_do_not_count(self):
        data = example_bytes("tampered_ledger.jsonl")
        for anchor in ANCHORS:
            with self.subTest(anchor):
                self.assertEqual(self._ids(data, **anchor),
                                 ["AL-006", "AL-013"])
        self.assertEqual(self._ids(data, expect_entries=1), ["AL-006"])

    def test_medium_findings_do_not_end_the_clean_rows(self):
        data = b"\n" + example_bytes()
        for anchor in ANCHORS:
            with self.subTest(anchor):
                self.assertEqual(self._ids(data, **anchor), ["AL-017"])

    def test_zero_entries(self):
        self.assertEqual(self._ids(b"", expect_entries=0), [])
        self.assertEqual(self._ids(b"", expect_entries=0,
                                   expect_head=HEAD), ["AL-013"])

    def test_upper_case_head(self):
        self.assertEqual(self._ids(example_bytes(),
                                   expect_head=HEAD.upper()), [])

    def test_malformed_anchor_is_refused(self):
        for anchor in ({"expect_head": ""}, {"expect_head": HEAD[:-1]},
                       {"expect_head": HEAD + "\n"}, {"expect_head": 5},
                       {"expect_entries": -1}, {"expect_entries": True},
                       {"expect_entries": 3.0}, {"expect_entries": "3"}):
            with self.subTest(anchor):
                self.assertRaises(LedgerError, _walk, [], **anchor)


class AnchorOnTheCommandLine(unittest.TestCase):
    def test_round_trip_from_the_json_report(self):
        p = ledger_from(example_bytes())
        _, out, _ = run_cli(["verify", p, "--json"])
        report = json.loads(out)
        flags = ["--expect-entries", str(report["entries_checked"]),
                 "--expect-head", report["head_hash"]]
        rc, out, _ = run_cli(["verify", p, *flags])
        self.assertEqual(rc, 0, out)

        cut = b"".join(example_bytes().splitlines(keepends=True)[:2])
        rc, out, _ = run_cli(["verify", ledger_from(cut), *flags, "--json"])
        self.assertEqual(rc, 2)
        report = json.loads(out)
        self.assertEqual(report["verdict"], Verdict.UNHEALTHY.value)
        self.assertEqual([f["rule_id"] for f in report["findings"]],
                         ["AL-013"])

    def test_malformed_anchor_rc_two(self):
        p = ledger_from(example_bytes())
        for flags in (["--expect-entries", "-1"],
                      ["--expect-entries", ""],
                      ["--expect-head", ""],
                      ["--expect-head", "f3b34956"]):
            with self.subTest(flags):
                rc, out, _ = run_cli(["verify", p, *flags])
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
