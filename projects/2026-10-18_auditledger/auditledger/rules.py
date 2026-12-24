"""Verify-pass rules.

Each verify defect is a Rule with an id of the form AL-XXX. The
registry ALL_RULES is a list of Rule objects (not id strings), so a
caller can inspect ``rule.id`` directly.
"""

from __future__ import annotations

from typing import List

from .types import Rule, Severity


ALL_RULES: List[Rule] = [
    Rule(
        id="AL-001",
        severity=Severity.HIGH,
        title="line is not valid JSON",
        description=(
            "A ledger row must be a single-line JSON object. "
            "A line that fails json.loads cannot be hashed and "
            "cannot be verified. This includes a row nested more than "
            "256 levels deep and integers with more digits than Python "
            "converts."
        ),
    ),
    Rule(
        id="AL-002",
        severity=Severity.HIGH,
        title="row is not a JSON object",
        description=(
            "Each ledger line must deserialise to a JSON object with "
            "the fixed field set. Arrays, numbers, strings and nulls "
            "are rejected at verify time."
        ),
    ),
    Rule(
        id="AL-003",
        severity=Severity.HIGH,
        title="row is missing a required field",
        description=(
            "Every row must carry seq / ts / kind / payload / prev / "
            "hash. A missing field is a corruption or a hand-edit."
        ),
    ),
    Rule(
        id="AL-004",
        severity=Severity.HIGH,
        title="seq is out of order",
        description=(
            "seq is zero-based and strictly monotonically increasing "
            "by one per row. Any gap or reorder localises a tamper "
            "or a lost write."
        ),
    ),
    Rule(
        id="AL-005",
        severity=Severity.HIGH,
        title="prev does not match the previous row's hash",
        description=(
            "The prev field commits to the previous row's hash. "
            "A mismatch localises a reorder, an insertion, or a "
            "deletion that is followed by later rows to the exact "
            "pair of rows involved. Removing the newest rows leaves "
            "no mismatch; AL-013 covers that."
        ),
    ),
    Rule(
        id="AL-006",
        severity=Severity.HIGH,
        title="hash does not match the row's content",
        description=(
            "hash is sha256 over the canonical encoding of "
            "{seq, ts, kind, payload, prev}. A mismatch localises a "
            "payload or metadata edit to exactly this row."
        ),
    ),
    Rule(
        id="AL-007",
        severity=Severity.MEDIUM,
        title="ts is not RFC3339-shaped",
        description=(
            "ts must be an RFC3339-shaped UTC timestamp "
            "(YYYY-MM-DDTHH:MM:SS[.fff]Z or with +HH:MM offset). "
            "A loosely formatted timestamp still verifies "
            "cryptographically but is a human-readability defect."
        ),
    ),
    Rule(
        id="AL-008",
        severity=Severity.MEDIUM,
        title="hash field is not a 64-char lowercase hex string",
        description=(
            "hash and prev are SHA-256 hex digests. A length or "
            "case anomaly flags a hand-edit even before AL-006 fires."
        ),
    ),
    Rule(
        id="AL-009",
        severity=Severity.MEDIUM,
        title="kind is empty or not a string",
        description=(
            "kind is the user-defined tag that lets a verifier "
            "slice the ledger. A missing kind is not a tamper but "
            "it is a defect the author would want to see."
        ),
    ),
    Rule(
        id="AL-010",
        severity=Severity.MEDIUM,
        title="row has unknown extra top-level fields",
        description=(
            "hash commits only to seq / ts / kind / payload / prev; "
            "any extra top-level field is not covered by the chain "
            "and is therefore a silent tamper surface. The row shape "
            "is defined as exactly those six fields plus hash."
        ),
    ),
    Rule(
        id="AL-011",
        severity=Severity.HIGH,
        title="seq is not a non-negative integer",
        description=(
            "seq must be a JSON integer >= 0; booleans and other "
            "numeric subclasses are rejected. A string, null, float "
            "or negative seq cannot carry the +1-per-row invariant "
            "that AL-004 depends on, and would otherwise crash the "
            "walker on seq + 1 arithmetic."
        ),
    ),
    Rule(
        id="AL-012",
        severity=Severity.HIGH,
        title="line is not valid UTF-8",
        description=(
            "A ledger is UTF-8. A line that does not decode cannot "
            "be parsed or hashed, so the walk stops there, as it "
            "does for AL-001."
        ),
    ),
    Rule(
        id="AL-013",
        severity=Severity.HIGH,
        title="ledger does not extend the expected anchor",
        description=(
            "A chain with its newest rows removed is a shorter but "
            "valid chain. An anchor from an earlier healthy verify "
            "(--expect-entries, --expect-head) reveals that, and a "
            "chain that was rebuilt from scratch. Only rows before "
            "the first HIGH finding count towards the anchor."
        ),
    ),
    Rule(
        id="AL-014",
        severity=Severity.HIGH,
        title="an object in the row repeats a key",
        description=(
            "The hash covers the last value of a repeated key, but "
            "other JSON readers return the first one, so a second "
            "value can be read out of a row whose hash matches."
        ),
    ),
    Rule(
        id="AL-015",
        severity=Severity.MEDIUM,
        title="line is not in canonical form",
        description=(
            "append writes each row as its canonical encoding. Added "
            "spaces, another key order or other escapes keep the "
            "hash valid but show that the line was rewritten. CRLF "
            "line endings are tolerated."
        ),
    ),
    Rule(
        id="AL-016",
        severity=Severity.MEDIUM,
        title="ts is earlier than a previous row's",
        description=(
            "Rows are appended in time order. A ts before the latest "
            "one seen so far points to a clock that was set back, a "
            "back-dated row, or event times passed in through --ts. "
            "A ts that is not a calendar time is not compared."
        ),
    ),
    Rule(
        id="AL-017",
        severity=Severity.MEDIUM,
        title="blank line, or no newline at the end of the file",
        description=(
            "append writes one row per line and ends each with a "
            "newline. A blank line was added by something else; a "
            "missing final newline means an incomplete write or an "
            "edit."
        ),
    ),
]


REGISTRY = ALL_RULES  # alias; sibling labs name their rule table REGISTRY
