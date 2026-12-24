"""Cross-field discipline rules.

The structural validator checks shape. The rules below check the
semantic consistency the schema cannot express: a worker that marks
status=ok with no checker run, a HIGH finding with no evidence, an
iterated reasoning tag without a checker role recorded.

Each rule has an id of the form ENV-XXX, a severity, a one-line title
and a documented description. The registry ALL_RULES is a list of
Rule objects so a caller can inspect ``rule.id`` directly.
"""

from __future__ import annotations

import re
import reprlib
from typing import Any, Dict, List, Tuple

from .structural import _py_type, _type_ok
from .textnorm import is_self_role, named
from .types import Finding, Rule, ScanResult, Severity, rollup


# ---------------------------------------------------------------------------
# Rule table. Every id must appear in the README rule table; the shared
# contract test asserts this.
# ---------------------------------------------------------------------------

ALL_RULES: List[Rule] = [
    Rule(
        id="ENV-001",
        severity=Severity.HIGH,
        title="status=ok requires checker_run=true",
        description=(
            "A worker that reports status=ok must have had its output "
            "verified by a role separate from the maker. "
            "status=ok with self_audit.checker_run=false collapses "
            "the maker-checker separation."
        ),
    ),
    Rule(
        id="ENV-002",
        severity=Severity.HIGH,
        title="iterated reasoning tag requires checker_run=true",
        description=(
            "reasoning_tag=iterated or reasoning-iterated is a claim "
            "that a maker-checker loop was executed. "
            "Claiming iterated without checker_run=true is a "
            "self-awarded verification tag."
        ),
    ),
    Rule(
        id="ENV-003",
        severity=Severity.HIGH,
        title="HIGH finding requires at least one evidence item",
        description=(
            "Every HIGH-severity finding should be grounded in at "
            "least one evidence item on the envelope. "
            "An envelope that carries HIGH findings and an empty "
            "evidence array is a bare assertion."
        ),
    ),
    Rule(
        id="ENV-004",
        severity=Severity.MEDIUM,
        title="self_audit.verdict=ok with reasons[] is inconsistent",
        description=(
            "If the checker says ok it should not carry reasons that "
            "a reviewer must infer are nonblocking. Either leave "
            "reasons empty, or report status=partial with verdict "
            "unknown and explain."
        ),
    ),
    Rule(
        id="ENV-005",
        severity=Severity.HIGH,
        title="status=failed requires at least one finding "
              "of severity MEDIUM or HIGH",
        description=(
            "A failed envelope with no findings is undetectable from "
            "an ok envelope by downstream automation. "
            "Record what failed."
        ),
    ),
    Rule(
        id="ENV-006",
        severity=Severity.MEDIUM,
        title="scope.in and scope.out must be non-empty",
        description=(
            "An envelope with empty scope.in has nothing to say about "
            "its inputs; with empty scope.out, nothing to say about "
            "its outputs. In both cases, the envelope is unactionable."
        ),
    ),
    Rule(
        id="ENV-007",
        severity=Severity.HIGH,
        title="self-attestation fields are forbidden",
        description=(
            "An envelope must not carry a field that self-attests "
            "verification (e.g. verified_by_author=true, "
            "safe_to_merge=true). The schema's additionalProperties: "
            "false catches most of these at structural layer; this "
            "rule catches the ones a lax caller allowed in via a "
            "relaxed schema fork."
        ),
    ),
    Rule(
        id="ENV-008",
        severity=Severity.MEDIUM,
        title="evidence array empty while findings have "
              "severity MEDIUM or HIGH",
        description=(
            "A worker that raises MEDIUM or HIGH findings should "
            "carry at least one evidence item on the envelope, "
            "even if no finding explicitly refers to it."
        ),
    ),
    Rule(
        id="ENV-009",
        severity=Severity.MEDIUM,
        title="timestamp is not RFC3339-shaped",
        description=(
            "An envelope's timestamp should be RFC3339-shaped "
            "(YYYY-MM-DDTHH:MM:SS with a timezone suffix of Z or "
            "+HH:MM). The validator does not enforce calendar "
            "validity; it enforces the shape so downstream parsers "
            "agree on what to parse."
        ),
    ),
    Rule(
        id="ENV-010",
        severity=Severity.MEDIUM,
        title="checker_run=true requires checker_role to be named",
        description=(
            "If the envelope claims a checker ran, it should name the "
            "checker's role so an auditor can see which separation "
            "was actually invoked. Text that is empty once whitespace "
            "and invisible characters are removed, and words such as "
            "none, n/a or tbd, name no role and are treated "
            "identically to an absent field."
        ),
    ),
    Rule(
        id="ENV-011",
        severity=Severity.LOW,
        title="finding evidence_refs point outside the evidence array",
        description=(
            "A finding may name evidence indices via evidence_refs. "
            "Indices that fall outside the envelope's evidence array "
            "are stale references."
        ),
    ),
    Rule(
        id="ENV-012",
        severity=Severity.MEDIUM,
        title="envelope_version is not a version this validator "
              "recognises",
        description=(
            "The reference validator knows one envelope version. "
            "A different version may be valid in itself; this rule "
            "signals that THIS validator cannot speak for it. A value "
            "that is not a string is reported by ENV-019."
        ),
    ),
    Rule(
        id="ENV-013",
        severity=Severity.HIGH,
        title="self_audit.verdict ok or fail requires checker_run=true",
        description=(
            "A verdict of ok or fail is a judgement only a checker "
            "can make. If checker_run is false, the only consistent "
            "verdict is unknown. ok or fail with checker_run=false "
            "is a self-awarded verdict with no corresponding check. "
            "Parallel to ENV-002 (iterated reasoning tag) at the "
            "self_audit layer."
        ),
    ),
    Rule(
        id="ENV-014",
        severity=Severity.HIGH,
        title="self_audit.verdict=fail requires at least one reason",
        description=(
            "A checker that reports fail must record what failed. A "
            "fail verdict with an empty or missing reasons array is "
            "undetectable from an ok verdict by downstream automation "
            "(status, severity rollup, downstream gating all look at "
            "the same shape and see nothing). Parallel to ENV-005 "
            "(status=failed requires a MEDIUM or HIGH finding) at the "
            "self_audit layer; ENV-004 handles the inverse (ok with "
            "non-empty reasons)."
        ),
    ),
    Rule(
        id="ENV-015",
        severity=Severity.MEDIUM,
        title="finding evidence_refs contains a boolean value",
        description=(
            "A finding's evidence_refs entry must be a JSON integer. "
            "bool is a subclass of int in Python, so True and False "
            "pass ENV-011's isinstance(_, int) check and - when the "
            "evidence array has enough items - also pass its range "
            "check (True == 1, False == 0). The structural layer "
            "excludes bool from integer; this rule catches the same "
            "value when a lax caller ran a relaxed schema fork or "
            "invoked scan() without validate() first. A Python reader "
            "indexing evidence[True] silently refers to evidence[1]; "
            "a reader in another language errors on the same input. "
            "Parallel to AL-011 (non-integer seq, with the same "
            "bool-is-int-subclass carve-out) and TL-014 "
            "(non-boolean grounds_for_action type-confusion)."
        ),
    ),
    Rule(
        id="ENV-016",
        severity=Severity.HIGH,
        title="status=ok contradicts self_audit.verdict=fail",
        description=(
            "The checker rejected the work and the worker reports ok "
            "anyway. A host that reads only status would accept "
            "output its own checker refused. Report status=partial "
            "or failed instead."
        ),
    ),
    Rule(
        id="ENV-017",
        severity=Severity.MEDIUM,
        title="status=ok although the checker ran and did not agree",
        description=(
            "status=ok with checker_run=true and verdict=unknown "
            "means that a checker ran and reached no agreement. "
            "status=partial says so openly."
        ),
    ),
    Rule(
        id="ENV-018",
        severity=Severity.HIGH,
        title="checker_role names the maker itself",
        description=(
            "With checker_run=true, a checker_role such as maker, "
            "self or author says that the maker checked its own "
            "work. That is no separation of duties (NIST SP 800-53 "
            "AC-5). Case, outer whitespace and invisible characters "
            "are ignored; only whole values match."
        ),
    ),
    Rule(
        id="ENV-019",
        severity=Severity.HIGH,
        title="a field the rules read has the wrong JSON type",
        description=(
            "A value of the wrong type matches none of the values "
            "the other rules compare it with, so it would switch "
            "them off. The structural layer rejects the same values; "
            "this rule catches them when scan() runs without "
            "validate(). null counts as a wrong type. Missing and "
            "additional fields are left to validate()."
        ),
    ),
    Rule(
        id="ENV-020",
        severity=Severity.INFO,
        title="status=ok with a HIGH or MEDIUM finding",
        description=(
            "Findings describe the worker's own output unless the "
            "host decides otherwise, and then ok contradicts a HIGH "
            "or MEDIUM finding. For a review bot such findings are "
            "the normal result of a clean run, and no field tells "
            "the two apart, so this is only a note."
        ),
    ),
]


REGISTRY = ALL_RULES  # alias; sibling labs name their rule table REGISTRY

_RULE_BY_ID = {r.id: r for r in ALL_RULES}


# ---------------------------------------------------------------------------
# Rule bodies.
# ---------------------------------------------------------------------------

# Supported envelope schema versions this validator fully understands.
_KNOWN_VERSIONS = {"0.1.0"}

# A pragmatic RFC3339 shape check. Not a full calendar validator.
_TIMESTAMP_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})",
    re.ASCII,
)

# Field names that look like self-awarded verification tags. Checked
# only if an envelope slipped past structural (additionalProperties:
# false) via a relaxed schema.
_SELF_ATTEST_FIELDS = {
    "verified_by_author",
    "safe_to_merge",
    "author_verified",
    "self_verified",
    "self_approved",
}


# JSON type of every field scan() reads, for ENV-019.
_ROOT_TYPES = (
    ("envelope_version", "string"),
    ("status", "string"),
    ("reasoning_tag", "string"),
    ("timestamp", "string"),
    ("scope", "object"),
    ("self_audit", "object"),
    ("findings", "array"),
    ("evidence", "array"),
)
_SCOPE_TYPES = (("in", "array"), ("out", "array"))
_AUDIT_TYPES = (
    ("checker_run", "boolean"),
    ("checker_role", "string"),
    ("verdict", "string"),
    ("reasons", "array"),
)
_FINDING_TYPES = (("severity", "string"), ("evidence_refs", "array"))


def _type_faults(envelope: Dict[str, Any]) -> List[Tuple[str, str, Any]]:
    """Every present field of the wrong type, as (where, expected, value)."""
    faults: List[Tuple[str, str, Any]] = []

    def check(obj, types, prefix):
        for key, expected in types:
            if key in obj and not _type_ok(obj[key], expected):
                faults.append((prefix + key, expected, obj[key]))

    check(envelope, _ROOT_TYPES, "")
    if isinstance(envelope.get("scope"), dict):
        check(envelope["scope"], _SCOPE_TYPES, "scope/")
    if isinstance(envelope.get("self_audit"), dict):
        check(envelope["self_audit"], _AUDIT_TYPES, "self_audit/")
    if isinstance(envelope.get("findings"), list):
        for i, f in enumerate(envelope["findings"]):
            if isinstance(f, dict):
                check(f, _FINDING_TYPES, f"findings/{i}/")
            else:
                faults.append((f"findings/{i}", "object", f))
    return faults


def scan(envelope: Any) -> ScanResult:
    """Run every cross-field rule on ``envelope`` and return a ScanResult.

    Accepts any JSON value; one that is not an object gives a single
    ENV-019.
    """
    findings: List[Finding] = []

    if not isinstance(envelope, dict):
        findings.append(_hit("ENV-019",
                             "the envelope must be of type object, "
                             f"got {_py_type(envelope)}",
                             "/"))
        return ScanResult(findings=findings, verdict=rollup(findings))

    status = envelope.get("status")
    reasoning_tag = envelope.get("reasoning_tag")
    self_audit = envelope.get("self_audit") or {}
    findings_in = envelope.get("findings") or []
    evidence = envelope.get("evidence") or []
    scope = envelope.get("scope") or {}
    envelope_version = envelope.get("envelope_version")

    # ENV-019 and the structural validator report wrong-typed containers; the
    # other rules still run on the same document and must never crash on it.
    # Coerce each container to its schema type and drop malformed items, so
    # a document that fails the schema gets its structural errors reported
    # (rc 2) rather than a traceback.
    if not isinstance(self_audit, dict):
        self_audit = {}
    if not isinstance(findings_in, list):
        findings_in = []
    findings_in = [f for f in findings_in if isinstance(f, dict)]
    if not isinstance(evidence, list):
        evidence = []
    if not isinstance(scope, dict):
        scope = {}

    checker_run = self_audit.get("checker_run") is True
    checker_role = self_audit.get("checker_role")
    audit_verdict = self_audit.get("verdict")
    audit_reasons = self_audit.get("reasons") or []
    if not isinstance(audit_reasons, list):
        audit_reasons = []

    hi_findings = [f for f in findings_in
                   if f.get("severity") == "HIGH"]
    med_findings = [f for f in findings_in
                    if f.get("severity") == "MEDIUM"]

    # ENV-001
    if status == "ok" and not checker_run:
        findings.append(_hit("ENV-001",
                             "status=ok but self_audit.checker_run is not "
                             "true; no independent check recorded",
                             "status"))

    # ENV-002
    if reasoning_tag in ("iterated", "reasoning-iterated") and not checker_run:
        findings.append(_hit("ENV-002",
                             f"reasoning_tag={reasoning_tag!r} but "
                             "self_audit.checker_run is not true; "
                             "the iterated claim is self-awarded",
                             "reasoning_tag"))

    # ENV-003
    if hi_findings and not evidence:
        findings.append(_hit("ENV-003",
                             f"{len(hi_findings)} HIGH finding(s) with "
                             "no evidence items on the envelope",
                             "findings"))

    # ENV-004
    if audit_verdict == "ok" and audit_reasons:
        findings.append(_hit("ENV-004",
                             "self_audit.verdict=ok but "
                             f"{len(audit_reasons)} reason(s) carried; "
                             "either clear reasons, or report "
                             "status=partial with verdict unknown",
                             "self_audit"))

    # ENV-005
    if status == "failed" and not hi_findings and not med_findings:
        findings.append(_hit("ENV-005",
                             "status=failed but no finding of severity "
                             "MEDIUM or HIGH explains the failure",
                             "status"))

    # ENV-006
    scope_in = scope.get("in") or []
    scope_out = scope.get("out") or []
    if not isinstance(scope_in, list):
        scope_in = []
    if not isinstance(scope_out, list):
        scope_out = []
    if not scope_in or not scope_out:
        findings.append(_hit("ENV-006",
                             "scope.in or scope.out is empty; "
                             "an envelope with no scope is unactionable",
                             "scope"))

    # ENV-007 - any top-level self-attestation key that got past structural.
    for key in envelope.keys():
        if key in _SELF_ATTEST_FIELDS:
            findings.append(_hit("ENV-007",
                                 f"forbidden self-attestation field "
                                 f"'{key}' present at envelope root",
                                 key))

    # ENV-008
    if not evidence and (hi_findings or med_findings):
        # ENV-003 may already have fired on the HIGH side; file this one
        # only when it adds information (MEDIUM-only envelopes, or
        # bundled HIGH+MEDIUM where the broader signal matters).
        if not hi_findings or med_findings:
            findings.append(_hit("ENV-008",
                                 "evidence array empty while findings "
                                 "of severity MEDIUM or HIGH exist",
                                 "evidence"))

    # ENV-009
    ts = envelope.get("timestamp")
    if isinstance(ts, str) and _TIMESTAMP_RE.fullmatch(ts) is None:
        findings.append(_hit("ENV-009",
                             f"timestamp '{ts}' is not RFC3339-shaped",
                             "timestamp"))

    # ENV-010
    if checker_run and not named(checker_role):
        findings.append(_hit("ENV-010",
                             "self_audit.checker_run=true but "
                             "checker_role is absent or names no role",
                             "self_audit"))

    # ENV-011 / ENV-015. bool is a subclass of int in Python, so True
    # and False pass isinstance(_, int) and (because True == 1,
    # False == 0) also pass the range check whenever evidence has
    # enough items; firing ENV-015 before ENV-011 partitions the two
    # defects so a single bad ref is reported exactly once.
    for i, f in enumerate(findings_in):
        refs = f.get("evidence_refs") or []
        if not isinstance(refs, list):
            refs = [refs]
        for r in refs:
            if isinstance(r, bool):
                findings.append(_hit(
                    "ENV-015",
                    f"finding[{i}].evidence_refs contains boolean "
                    f"{r!r}; bool is an int subclass but is not a "
                    f"valid evidence index",
                    f"findings/{i}/evidence_refs"))
            elif not isinstance(r, int) or r < 0 or r >= len(evidence):
                # _BRIEF stops at a fixed depth; repr() of a deeply
                # nested value can raise RecursionError.
                findings.append(_hit(
                    "ENV-011",
                    f"finding[{i}].evidence_refs contains "
                    f"out-of-range index {_BRIEF.repr(r)} "
                    f"(evidence length {len(evidence)})",
                    f"findings/{i}/evidence_refs"))

    # ENV-012
    if (isinstance(envelope_version, str)
            and envelope_version not in _KNOWN_VERSIONS):
        findings.append(_hit("ENV-012",
                             f"envelope_version='{envelope_version}' is not "
                             "recognised by this validator "
                             f"(known: {sorted(_KNOWN_VERSIONS)})",
                             "envelope_version"))

    # ENV-013
    if audit_verdict in ("ok", "fail") and not checker_run:
        findings.append(_hit("ENV-013",
                             f"self_audit.verdict={audit_verdict!r} but "
                             "self_audit.checker_run is not true; "
                             "the verdict is self-awarded with no "
                             "corresponding check",
                             "self_audit"))

    # ENV-014
    if audit_verdict == "fail" and not audit_reasons:
        findings.append(_hit("ENV-014",
                             "self_audit.verdict='fail' but "
                             "self_audit.reasons is empty; "
                             "a fail verdict with no reasons is "
                             "undetectable from an ok verdict",
                             "self_audit"))

    # ENV-016
    if status == "ok" and audit_verdict == "fail":
        findings.append(_hit("ENV-016",
                             "status=ok but self_audit.verdict='fail'; "
                             "the worker overrules its own checker",
                             "status"))

    # ENV-017
    if status == "ok" and checker_run and audit_verdict == "unknown":
        findings.append(_hit("ENV-017",
                             "status=ok but self_audit.verdict='unknown'; "
                             "the checker ran and did not agree",
                             "status"))

    # ENV-018
    if checker_run and is_self_role(checker_role):
        findings.append(_hit("ENV-018",
                             f"self_audit.checker_role='{checker_role}' "
                             "names the maker; a maker cannot check its "
                             "own work",
                             "self_audit"))

    # ENV-019
    for where, expected, value in _type_faults(envelope):
        findings.append(_hit("ENV-019",
                             f"{where} must be of type {expected}, "
                             f"got {_py_type(value)}",
                             where))

    # ENV-020
    if status == "ok" and (hi_findings or med_findings):
        findings.append(_hit("ENV-020",
                             f"status=ok with {len(hi_findings)} HIGH and "
                             f"{len(med_findings)} MEDIUM finding(s)",
                             "findings"))

    return ScanResult(findings=findings, verdict=rollup(findings))


class _Brief(reprlib.Repr):
    """Shortens a value for a message. Text keeps its characters, where
    repr() would escape them, so that ascii_safe() can show them.
    """

    def repr_str(self, x, level):
        if len(x) + 2 > self.maxstring:
            x = x[:12] + "..." + x[-13:]
        return f"'{x}'"


_BRIEF = _Brief()


def _hit(rule_id: str, message: str, where: str) -> Finding:
    rule = _RULE_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        message=message,
        where=where,
    )
