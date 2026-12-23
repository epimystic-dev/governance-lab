"""Core ledger behavior tests.

Covers: init / append / head / digest round-trip, chain integrity
on a clean ledger, and that verify localises every documented
tamper to the exact seq / line.
"""

from __future__ import annotations

import json
import os
import unittest

from auditledger import (
    Ledger,
    LedgerError,
    append,
    digest,
    head,
    init,
    verify,
)
from auditledger.ledger import ZERO_HASH
from auditledger.types import Severity, Verdict
from tests.support import (
    example_bytes,
    fresh_ledger_path,
    ledger_from,
    read_bytes,
    read_row,
    rewrite_line,
    sealed_line,
)


# ---------------------------------------------------------------------------
# Init.
# ---------------------------------------------------------------------------

class InitTests(unittest.TestCase):
    def test_init_creates_empty_file(self):
        p = fresh_ledger_path()
        init(p)
        self.assertTrue(os.path.isfile(p))
        self.assertEqual(os.path.getsize(p), 0)

    def test_init_refuses_to_overwrite_live_ledger(self):
        p = fresh_ledger_path()
        init(p)
        append(p, "k", {"x": 1})
        self.assertRaises(LedgerError, init, p)

    def test_init_creates_parent_dir(self):
        p = fresh_ledger_path()
        nested = os.path.join(os.path.dirname(p), "a", "b", "c", "l.jsonl")
        init(nested)
        self.assertTrue(os.path.isfile(nested))


# ---------------------------------------------------------------------------
# Append + head + digest.
# ---------------------------------------------------------------------------

class AppendTests(unittest.TestCase):
    def test_first_append_sets_prev_to_zero(self):
        p = fresh_ledger_path()
        init(p)
        e = append(p, "boot", {"host": "a"},
                   ts="2026-10-18T09:00:00Z")
        self.assertEqual(e.seq, 0)
        self.assertEqual(e.prev, ZERO_HASH)
        self.assertEqual(len(e.hash), 64)

    def test_second_append_links_to_first(self):
        p = fresh_ledger_path()
        init(p)
        a = append(p, "a", {"x": 1}, ts="2026-10-18T09:00:00Z")
        b = append(p, "b", {"x": 2}, ts="2026-10-18T09:00:01Z")
        self.assertEqual(b.seq, 1)
        self.assertEqual(b.prev, a.hash)

    def test_head_matches_last_append(self):
        p = fresh_ledger_path()
        init(p)
        append(p, "a", {"x": 1}, ts="2026-10-18T09:00:00Z")
        e = append(p, "b", {"x": 2}, ts="2026-10-18T09:00:01Z")
        self.assertEqual(head(p).hash, e.hash)

    def test_digest_is_head_hash(self):
        p = fresh_ledger_path()
        init(p)
        e = append(p, "k", {"n": 1}, ts="2026-10-18T09:00:00Z")
        self.assertEqual(digest(p), e.hash)

    def test_digest_on_empty_is_none(self):
        p = fresh_ledger_path()
        init(p)
        self.assertIsNone(digest(p))

    def test_head_on_empty_is_none(self):
        p = fresh_ledger_path()
        init(p)
        self.assertIsNone(head(p))

    def test_append_rejects_empty_kind(self):
        p = fresh_ledger_path()
        init(p)
        self.assertRaises(LedgerError, append, p, "", {"x": 1})

    def test_append_rejects_nonstring_kind(self):
        p = fresh_ledger_path()
        init(p)
        self.assertRaises(LedgerError, append, p, 42, {"x": 1})

    def test_append_rejects_malformed_ts(self):
        p = fresh_ledger_path()
        init(p)
        self.assertRaises(LedgerError, append, p, "k", {"x": 1},
                          ts="yesterday afternoon")

    def test_append_rejects_nan_payload(self):
        p = fresh_ledger_path()
        init(p)
        self.assertRaises(LedgerError, append, p, "k",
                          {"x": float("nan")})

    def test_append_rejects_ts_with_trailing_newline(self):
        p = fresh_ledger_path()
        init(p)
        for ts in ("2026-10-18T09:00:00Z\n",
                   "\u0662026-10-18T09:00:00Z", 20261018, b"x"):
            with self.subTest(ascii(ts)):
                self.assertRaises(LedgerError, append, p, "k", {}, ts=ts)
        self.assertEqual(read_bytes(p), b"")

    def test_whole_number_keys_verify(self):
        # Sorted as numbers when hashed but as text when read back,
        # these keys used to produce a row that looked tampered.
        p = fresh_ledger_path()
        init(p)
        e = append(p, "scores", {2: "b", 10: "a"},
                   ts="2026-10-18T09:00:00Z")
        self.assertEqual(e.payload, {"2": "b", "10": "a"})
        self.assertEqual(verify(p).findings, [])
        self.assertEqual(head(p), e)

    def test_append_rejects_what_cannot_be_encoded(self):
        p = fresh_ledger_path()
        init(p)
        deep = []
        for _ in range(100000):
            deep = [deep]
        for kind, payload in (("\ud800", {}), ("k", "\ud800"),
                              ("k", {1: 0, "a": 0}), ("k", {1, 2}),
                              ("k", deep)):
            with self.subTest(ascii(kind) + type(payload).__name__):
                self.assertRaises(LedgerError, append, p, kind, payload)
        self.assertEqual(read_bytes(p), b"")

    def test_nesting_limit_never_yields_an_unreadable_row(self):
        # The row nests one level deeper than the payload.
        p = fresh_ledger_path()
        init(p)
        low, high = 1, 100000  # low is accepted, high is refused
        while high - low > 1:
            mid = (low + high) // 2
            payload = []
            for _ in range(mid):
                payload = [payload]
            try:
                append(p, "k", payload, ts="2026-10-18T09:00:00Z")
                low = mid
            except LedgerError:
                high = mid
        with open(p, "rb") as f:
            for line in f:
                json.loads(line)


# ---------------------------------------------------------------------------
# Append refuses to extend a file that is missing or damaged.
# ---------------------------------------------------------------------------

class AppendRefusesDamage(unittest.TestCase):
    def _refused(self, data):
        p = ledger_from(data)
        self.assertRaises(LedgerError, append, p, "k", {"x": 1},
                          ts="2026-10-18T10:00:00Z")
        self.assertEqual(read_bytes(p), data)

    def _with_last(self, **changes):
        lines = example_bytes().splitlines(keepends=True)
        row = dict(json.loads(lines[-1]), **changes)
        return lines, row

    def test_missing_file_is_not_created(self):
        p = fresh_ledger_path()
        with self.assertRaises(LedgerError) as cm:
            append(p, "k", {"x": 1})
        self.assertIn("create it with init", str(cm.exception))
        self.assertFalse(os.path.exists(p))

    def test_missing_final_newline(self):
        self._refused(example_bytes()[:-1])

    def test_bad_seq_even_with_a_matching_hash(self):
        for seq in ("2", True, 1.0, None, [], -5):
            with self.subTest(repr(seq)):
                lines, row = self._with_last(seq=seq)
                self._refused(b"".join(lines[:-1]) + sealed_line(row))

    def test_edited_row(self):
        for changes in ({"seq": 7}, {"seq": 2.0}, {"prev": None},
                        {"payload": {"action": "deny"}},
                        {"payload": float("inf")}, {"payload": "\ud800"},
                        {"hash": None}, {"hash": "zz"}, {"hash": 5}):
            with self.subTest(repr(changes)):
                lines, row = self._with_last(**changes)
                line = json.dumps(row, sort_keys=True,
                                  separators=(",", ":")) + "\n"
                self._refused(b"".join(lines[:-1]) + line.encode())

    def test_last_row_is_not_a_row(self):
        for line in (b"[]\n", b"{}\n", b"5\n", b"{\n", b'{"k":"\xff"}\n',
                     b"[" * 100000 + b"\n", b"9" * 5000 + b"\n"):
            with self.subTest(line[:12]):
                self._refused(example_bytes() + line)

    def test_last_row_repeats_a_key(self):
        lines = example_bytes().splitlines(keepends=True)
        lines[-1] = lines[-1].replace(b"{", b'{"payload":{},', 1)
        self._refused(b"".join(lines))


# ---------------------------------------------------------------------------
# Verify - clean path.
# ---------------------------------------------------------------------------

class VerifyCleanTests(unittest.TestCase):
    def test_empty_ledger_verifies_clean(self):
        p = fresh_ledger_path()
        init(p)
        res = verify(p)
        self.assertEqual(res.findings, [])
        self.assertEqual(res.verdict, Verdict.HEALTHY)
        self.assertEqual(res.entries_checked, 0)
        self.assertIsNone(res.head_hash)

    def test_three_row_chain_clean(self):
        p = fresh_ledger_path()
        init(p)
        append(p, "a", {"x": 1}, ts="2026-10-18T09:00:00Z")
        append(p, "b", {"x": 2}, ts="2026-10-18T09:00:01Z")
        append(p, "c", {"x": 3}, ts="2026-10-18T09:00:02Z")
        res = verify(p)
        self.assertEqual(res.findings, [])
        self.assertEqual(res.entries_checked, 3)
        self.assertEqual(res.head_hash, digest(p))


# ---------------------------------------------------------------------------
# Verify - defect localisation.
# ---------------------------------------------------------------------------

class VerifyTamperLocalisationTests(unittest.TestCase):

    def _three_row_ledger(self):
        p = fresh_ledger_path()
        init(p)
        append(p, "a", {"x": 1}, ts="2026-10-18T09:00:00Z")
        append(p, "b", {"x": 2}, ts="2026-10-18T09:00:01Z")
        append(p, "c", {"x": 3}, ts="2026-10-18T09:00:02Z")
        return p

    def _ids(self, result):
        return tuple(f.rule_id for f in result.findings)

    def test_AL_001_malformed_json(self):
        p = self._three_row_ledger()
        rewrite_line(p, 1, "{not valid json")
        res = verify(p)
        self.assertIn("AL-001", self._ids(res))
        # The HIGH severity localises to line 2.
        hits = [f for f in res.findings if f.rule_id == "AL-001"]
        self.assertEqual(hits[0].line_number, 2)

    def test_AL_002_row_not_object(self):
        p = self._three_row_ledger()
        rewrite_line(p, 1, '["seq", 1]')
        res = verify(p)
        self.assertIn("AL-002", self._ids(res))

    def test_AL_003_missing_required_field(self):
        p = self._three_row_ledger()
        row = read_row(p, 1)
        del row["hash"]
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        self.assertIn("AL-003", self._ids(res))

    def test_AL_004_seq_gap(self):
        p = self._three_row_ledger()
        row = read_row(p, 1)
        row["seq"] = 99
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        self.assertIn("AL-004", self._ids(res))

    def test_AL_005_prev_mismatch_localises(self):
        p = self._three_row_ledger()
        row = read_row(p, 1)
        row["prev"] = "f" * 64  # legal shape, wrong value
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        ids = self._ids(res)
        self.assertIn("AL-005", ids)
        # Localisation: the tamper lives at seq=1.
        hit = next(f for f in res.findings if f.rule_id == "AL-005")
        self.assertEqual(hit.seq, 1)

    def test_AL_006_payload_edit_detected(self):
        p = self._three_row_ledger()
        row = read_row(p, 1)
        row["payload"]["x"] = 999  # change payload, do not refresh hash
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        self.assertIn("AL-006", self._ids(res))

    def test_AL_007_bad_timestamp_shape(self):
        p = self._three_row_ledger()
        row = read_row(p, 1)
        row["ts"] = "yesterday afternoon"
        # Recompute hash so this is a shape-only defect, not AL-006.
        from auditledger.canonical import canonical_bytes
        import hashlib
        core = {k: row[k] for k in
                ("seq", "ts", "kind", "payload", "prev")}
        row["hash"] = hashlib.sha256(canonical_bytes(core)).hexdigest()
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        self.assertIn("AL-007", self._ids(res))

    def test_AL_008_bad_hash_shape(self):
        p = self._three_row_ledger()
        row = read_row(p, 1)
        row["hash"] = "not-a-hex-digest"
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        self.assertIn("AL-008", self._ids(res))

    def test_AL_009_empty_kind(self):
        p = self._three_row_ledger()
        row = read_row(p, 1)
        row["kind"] = ""
        # Recompute hash so this is a shape-only defect.
        from auditledger.canonical import canonical_bytes
        import hashlib
        core = {k: row[k] for k in
                ("seq", "ts", "kind", "payload", "prev")}
        row["hash"] = hashlib.sha256(canonical_bytes(core)).hexdigest()
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        self.assertIn("AL-009", self._ids(res))

    def test_AL_010_extra_field_detected(self):
        # hash commits only to {seq, ts, kind, payload, prev}, so an
        # extra top-level field is a silent tamper surface the chain
        # alone will not catch. AL-010 closes that gap. The row's
        # existing hash is left intact: this is the exact attack it
        # defends against.
        p = self._three_row_ledger()
        row = read_row(p, 1)
        row["malicious_extra"] = "injected"
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        ids = self._ids(res)
        self.assertIn("AL-010", ids)
        self.assertNotIn("AL-006", ids)  # chain itself is intact
        hit = next(f for f in res.findings if f.rule_id == "AL-010")
        self.assertEqual(hit.seq, 1)
        self.assertEqual(hit.line_number, 2)
        self.assertIn("malicious_extra", hit.message)
        self.assertEqual(res.entries_checked, 3)  # walk continues
        self.assertEqual(res.verdict, Verdict.NEEDS_ATTENTION)

    def test_AL_010_multiple_extras_listed_sorted(self):
        p = self._three_row_ledger()
        row = read_row(p, 0)
        row["zeta"] = 1
        row["alpha"] = 2
        rewrite_line(p, 0, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        hit = next(f for f in res.findings if f.rule_id == "AL-010")
        # Field names appear in sorted order so the message is stable.
        self.assertIn("alpha, zeta", hit.message)

    def test_AL_011_string_seq_does_not_crash_walker(self):
        # Before AL-011, a row with a JSON-string seq crashed verify()
        # with TypeError on seq + 1 at the end of the row loop, taking
        # down the whole walk. The hostile ledger here recomputes the
        # row hash so the chain itself is intact; only the seq-type
        # rule can catch it.
        p = self._three_row_ledger()
        row = read_row(p, 1)
        row["seq"] = "notanint"
        from auditledger.canonical import canonical_bytes
        import hashlib
        core = {k: row[k] for k in
                ("seq", "ts", "kind", "payload", "prev")}
        row["hash"] = hashlib.sha256(canonical_bytes(core)).hexdigest()
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        ids = self._ids(res)
        self.assertIn("AL-011", ids)
        self.assertNotIn("AL-004", ids)  # AL-011 subsumes AL-004 here
        hit = next(f for f in res.findings if f.rule_id == "AL-011")
        self.assertEqual(hit.line_number, 2)
        self.assertIn("notanint", hit.message)
        self.assertEqual(res.verdict, Verdict.UNHEALTHY)
        self.assertEqual(res.entries_checked, 3)  # walk continues

    def test_AL_011_null_seq_does_not_crash_walker(self):
        p = self._three_row_ledger()
        row = read_row(p, 1)
        row["seq"] = None
        from auditledger.canonical import canonical_bytes
        import hashlib
        core = {k: row[k] for k in
                ("seq", "ts", "kind", "payload", "prev")}
        row["hash"] = hashlib.sha256(canonical_bytes(core)).hexdigest()
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        self.assertIn("AL-011", self._ids(res))
        self.assertEqual(res.entries_checked, 3)

    def test_AL_011_negative_seq(self):
        # A negative seq is syntactically an integer and would pass the
        # old guard but still breaks the +1-per-row invariant.
        p = self._three_row_ledger()
        row = read_row(p, 1)
        row["seq"] = -1
        from auditledger.canonical import canonical_bytes
        import hashlib
        core = {k: row[k] for k in
                ("seq", "ts", "kind", "payload", "prev")}
        row["hash"] = hashlib.sha256(canonical_bytes(core)).hexdigest()
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        self.assertIn("AL-011", self._ids(res))

    def test_AL_011_bool_seq_is_rejected(self):
        # bool is an int subclass; without the explicit guard, seq=true
        # compares equal to seq=1 and slips past AL-004. The hash check
        # also fires here (canonical encoding of True is "true", not
        # "1"), but AL-011 is the rule that names the shape defect.
        p = self._three_row_ledger()
        row = read_row(p, 1)
        row["seq"] = True
        rewrite_line(p, 1, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        self.assertIn("AL-011", self._ids(res))


class DamageDoesNotCrashVerify(unittest.TestCase):
    def _hits(self, data, rule_id):
        res = verify(ledger_from(data))
        return [f for f in res.findings if f.rule_id == rule_id]

    def test_AL_012_not_utf8(self):
        lines = example_bytes().splitlines(keepends=True)
        lines[1] = lines[1].replace(b"read", b"re\xffd")
        res = verify(ledger_from(b"".join(lines)))
        self.assertEqual([(f.rule_id, f.line_number)
                          for f in res.findings], [("AL-012", 2)])
        self.assertEqual(res.entries_checked, 1)  # the walk stops
        self.assertEqual(res.verdict, Verdict.UNHEALTHY)

    def test_AL_001_too_deep_or_too_long(self):
        for line in (b"[" * 100000 + b"]" * 100000, b"9" * 5000):
            with self.subTest(line[:4]):
                hits = self._hits(example_bytes() + line + b"\n",
                                  "AL-001")
                self.assertEqual(hits[0].line_number, 4)

    def test_AL_007_trailing_newline_and_other_digits(self):
        row = json.loads(example_bytes().splitlines()[0])
        for ts in ("2026-10-18T09:30:00Z\n",
                   "\u0662026-10-18T09:30:00Z"):
            with self.subTest(ascii(ts)):
                self.assertTrue(self._hits(
                    sealed_line(dict(row, ts=ts)), "AL-007"))

    def test_AL_008_trailing_newline(self):
        row = json.loads(example_bytes().splitlines()[0])
        line = sealed_line(dict(row, prev=ZERO_HASH + "\n"))
        self.assertTrue(self._hits(line, "AL-008"))

    def test_seq_too_long_to_add_one_to(self):
        lines = example_bytes().splitlines(keepends=True)
        lines[0] = lines[0].replace(b'"seq":0', b'"seq":' + b"9" * 4300)
        hits = self._hits(b"".join(lines), "AL-004")
        self.assertEqual([f.line_number for f in hits], [1, 2])


class AL_016_TimeGoesBackwards(unittest.TestCase):
    def _lines(self, *stamps):
        p = fresh_ledger_path()
        init(p)
        for ts in stamps:
            append(p, "k", {}, ts=ts)
        res = verify(p)
        self.assertTrue(all(f.rule_id == "AL-016" for f in res.findings))
        return [f.line_number for f in res.findings]

    def test_fires_against_the_latest_so_far(self):
        self.assertEqual(self._lines(
            "2026-10-18T09:00:05Z", "2026-10-18T09:00:01Z",
            "2026-10-18T09:00:03Z", "2026-10-18T09:00:05Z"), [2, 3])

    def test_offsets_are_compared_as_moments(self):
        self.assertEqual(self._lines(
            "2026-10-18T09:00:00Z", "2026-10-18T10:30:00+01:00",
            "2026-10-18T08:00:00-02:00", "2026-10-18T10:30:00+01:00"),
            [4])

    def test_fraction_of_any_length(self):
        self.assertEqual(self._lines(
            "2026-10-18T09:00:00.1Z", "2026-10-18T09:00:00.1234567Z",
            "2026-10-18T09:00:00.2Z", "2026-10-18T09:00:00.15Z"), [4])

    def test_not_a_calendar_time_is_skipped(self):
        self.assertEqual(self._lines(
            "2026-10-18T09:00:59Z", "2026-10-18T09:00:60Z",
            "2026-13-18T09:00:00Z", "0000-01-01T00:00:00Z",
            "2026-10-18T09:00:00+99:99", "2026-10-18T09:01:00Z"), [])

    def test_ends_of_the_calendar(self):
        self.assertEqual(self._lines(
            "0001-01-01T00:00:00+23:59", "0001-01-01T00:00:00Z",
            "9999-12-31T23:59:59Z", "9999-12-31T23:59:59-23:59"), [])


class HeadAndDigestOnBadFiles(unittest.TestCase):
    def test_missing_file(self):
        p = fresh_ledger_path()
        self.assertRaises(LedgerError, head, p)
        self.assertRaises(LedgerError, digest, p)

    def test_damaged_last_row(self):
        row = json.loads(example_bytes().splitlines()[0])
        for line in (json.dumps(dict(row, hash=None)).encode(),
                     b"[]", b'"\xff"'):
            with self.subTest(line[:8]):
                p = ledger_from(line + b"\n")
                self.assertRaises(LedgerError, head, p)
                self.assertRaises(LedgerError, digest, p)


class LedgerFacade(unittest.TestCase):
    def test_facade_round_trip(self):
        p = fresh_ledger_path()
        L = Ledger(p)
        L.init()
        e1 = L.append("boot", {"x": 1}, ts="2026-10-18T09:00:00Z")
        e2 = L.append("decision", {"ok": True},
                      ts="2026-10-18T09:00:01Z")
        self.assertEqual(L.head().hash, e2.hash)
        self.assertEqual(L.digest(), e2.hash)
        self.assertEqual(L.verify().verdict, Verdict.HEALTHY)


class HighestSeverityIsReported(unittest.TestCase):
    def test_shape_defects_only_leads_to_needs_attention(self):
        p = fresh_ledger_path()
        init(p)
        append(p, "a", {"x": 1}, ts="2026-10-18T09:00:00Z")
        # Introduce a MEDIUM-only defect: rewrite with a bad hash
        # shape AND recompute hash to the right value? That is
        # self-defeating. So: use AL-007 (bad ts shape) with hash
        # repaired.
        row = read_row(p, 0)
        row["ts"] = "yesterday afternoon"
        from auditledger.canonical import canonical_bytes
        import hashlib
        core = {k: row[k] for k in
                ("seq", "ts", "kind", "payload", "prev")}
        row["hash"] = hashlib.sha256(canonical_bytes(core)).hexdigest()
        rewrite_line(p, 0, json.dumps(row, sort_keys=True,
                                      separators=(",", ":")))
        res = verify(p)
        self.assertEqual(res.verdict, Verdict.NEEDS_ATTENTION)
        self.assertTrue(all(f.severity != Severity.HIGH
                            for f in res.findings))


class VerifyOnMissingFile(unittest.TestCase):
    def test_raises_ledger_error(self):
        self.assertRaises(LedgerError, verify,
                          "/no/such/path/does/not/exist.jsonl")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
