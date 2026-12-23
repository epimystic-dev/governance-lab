"""Cross-field rule tests.

Each rule has: a positive case where the rule fires on a seeded
defect; a negative case where it does not fire on the healthy
envelope; and (where the rule's trigger has internal structure)
boundary cases that distinguish adjacent defects.
"""

from __future__ import annotations

import unittest

from envelope import scan
from envelope.types import Severity, Verdict
from tests.support import deep, healthy, mutate, scan_rule_ids


class HealthyEnvelopeFiresNothing(unittest.TestCase):
    def test_healthy_has_zero_findings(self):
        result = scan(healthy())
        self.assertEqual(result.findings, [])
        self.assertEqual(result.verdict, Verdict.HEALTHY)


class ENV001_StatusOkRequiresCheckerRun(unittest.TestCase):
    def test_fires_when_ok_and_no_checker(self):
        env = healthy()
        env["self_audit"]["checker_run"] = False
        env["self_audit"]["checker_role"] = ""  # not needed when not run
        del env["self_audit"]["checker_role"]  # per schema shape
        env["reasoning_tag"] = "reasoning"  # avoid ENV-002
        self.assertIn("ENV-001", scan_rule_ids(env))

    def test_silent_when_ok_and_checker_ran(self):
        self.assertNotIn("ENV-001", scan_rule_ids(healthy()))

    def test_silent_when_partial_and_no_checker(self):
        env = healthy()
        env["status"] = "partial"
        env["self_audit"]["checker_run"] = False
        del env["self_audit"]["checker_role"]
        env["reasoning_tag"] = "reasoning"
        self.assertNotIn("ENV-001", scan_rule_ids(env))


class ENV002_IteratedRequiresCheckerRun(unittest.TestCase):
    def test_fires_on_iterated_without_checker(self):
        env = healthy()
        env["self_audit"]["checker_run"] = False
        del env["self_audit"]["checker_role"]
        env["status"] = "partial"  # avoid ENV-001
        env["reasoning_tag"] = "iterated"
        self.assertIn("ENV-002", scan_rule_ids(env))

    def test_fires_on_reasoning_iterated_without_checker(self):
        env = healthy()
        env["self_audit"]["checker_run"] = False
        del env["self_audit"]["checker_role"]
        env["status"] = "partial"
        env["reasoning_tag"] = "reasoning-iterated"
        self.assertIn("ENV-002", scan_rule_ids(env))

    def test_silent_on_reasoning_without_checker(self):
        env = healthy()
        env["self_audit"]["checker_run"] = False
        del env["self_audit"]["checker_role"]
        env["status"] = "partial"
        env["reasoning_tag"] = "reasoning"
        self.assertNotIn("ENV-002", scan_rule_ids(env))

    def test_silent_on_iterated_with_checker(self):
        env = healthy()
        env["reasoning_tag"] = "iterated"
        self.assertNotIn("ENV-002", scan_rule_ids(env))


class ENV003_HighFindingRequiresEvidence(unittest.TestCase):
    def test_fires_on_high_finding_with_empty_evidence(self):
        env = healthy()
        env["findings"] = [
            {"id": "F-1", "severity": "HIGH", "message": "boom"}
        ]
        env["evidence"] = []
        env["status"] = "partial"
        self.assertIn("ENV-003", scan_rule_ids(env))

    def test_silent_on_high_finding_with_evidence(self):
        env = healthy()
        env["findings"] = [
            {"id": "F-1", "severity": "HIGH", "message": "boom"}
        ]
        # healthy evidence array is non-empty
        env["status"] = "partial"
        self.assertNotIn("ENV-003", scan_rule_ids(env))

    def test_silent_without_high_findings(self):
        env = healthy()
        env["findings"] = []
        env["evidence"] = []
        self.assertNotIn("ENV-003", scan_rule_ids(env))


class ENV004_SelfAuditOkWithReasons(unittest.TestCase):
    def test_fires(self):
        env = healthy()
        env["self_audit"]["verdict"] = "ok"
        env["self_audit"]["reasons"] = ["minor nit"]
        self.assertIn("ENV-004", scan_rule_ids(env))

    def test_silent_on_ok_without_reasons(self):
        self.assertNotIn("ENV-004", scan_rule_ids(healthy()))

    def test_silent_on_unknown_with_reasons(self):
        env = healthy()
        env["self_audit"]["verdict"] = "unknown"
        env["self_audit"]["reasons"] = ["still checking"]
        self.assertNotIn("ENV-004", scan_rule_ids(env))


class ENV005_FailedRequiresFinding(unittest.TestCase):
    def test_fires_on_failed_with_no_findings(self):
        env = healthy()
        env["status"] = "failed"
        env["findings"] = []
        self.assertIn("ENV-005", scan_rule_ids(env))

    def test_silent_on_failed_with_medium_finding(self):
        env = healthy()
        env["status"] = "failed"
        env["findings"] = [
            {"id": "F-1", "severity": "MEDIUM", "message": "boom"}
        ]
        self.assertNotIn("ENV-005", scan_rule_ids(env))

    def test_silent_on_failed_with_only_low_findings(self):
        # LOW findings do NOT justify a failed status; the rule
        # should still fire.
        env = healthy()
        env["status"] = "failed"
        env["findings"] = [
            {"id": "F-1", "severity": "LOW", "message": "nit"}
        ]
        self.assertIn("ENV-005", scan_rule_ids(env))


class ENV006_ScopeMustBeNonEmpty(unittest.TestCase):
    def test_fires_on_empty_scope_in(self):
        env = healthy()
        env["scope"]["in"] = []
        self.assertIn("ENV-006", scan_rule_ids(env))

    def test_fires_on_empty_scope_out(self):
        env = healthy()
        env["scope"]["out"] = []
        self.assertIn("ENV-006", scan_rule_ids(env))


class ENV007_SelfAttestFieldsForbidden(unittest.TestCase):
    def test_fires_on_verified_by_author(self):
        env = healthy()
        env["verified_by_author"] = True  # bypass structural
        self.assertIn("ENV-007", scan_rule_ids(env))

    def test_fires_on_safe_to_merge(self):
        env = healthy()
        env["safe_to_merge"] = True
        self.assertIn("ENV-007", scan_rule_ids(env))

    def test_silent_on_healthy(self):
        self.assertNotIn("ENV-007", scan_rule_ids(healthy()))


class ENV008_MediumFindingNeedsEvidence(unittest.TestCase):
    def test_fires_on_medium_only_with_empty_evidence(self):
        env = healthy()
        env["findings"] = [
            {"id": "F-1", "severity": "MEDIUM", "message": "note"}
        ]
        env["evidence"] = []
        env["status"] = "partial"
        self.assertIn("ENV-008", scan_rule_ids(env))

    def test_silent_on_medium_with_evidence(self):
        env = healthy()
        env["findings"] = [
            {"id": "F-1", "severity": "MEDIUM", "message": "note"}
        ]
        env["status"] = "partial"
        self.assertNotIn("ENV-008", scan_rule_ids(env))


class ENV009_TimestampShape(unittest.TestCase):
    def test_fires_on_free_text_timestamp(self):
        env = healthy()
        env["timestamp"] = "yesterday afternoon"
        self.assertIn("ENV-009", scan_rule_ids(env))

    def test_silent_on_rfc3339_with_tz(self):
        env = healthy()
        env["timestamp"] = "2026-10-18T09:30:00+05:30"
        self.assertNotIn("ENV-009", scan_rule_ids(env))

    def test_silent_on_rfc3339_z(self):
        env = healthy()
        env["timestamp"] = "2026-10-18T09:30:00Z"
        self.assertNotIn("ENV-009", scan_rule_ids(env))

    def test_fires_without_timezone(self):
        env = healthy()
        env["timestamp"] = "2026-10-18T09:30:00"
        self.assertIn("ENV-009", scan_rule_ids(env))


class ENV010_CheckerRoleRequiredWhenCheckerRan(unittest.TestCase):
    def test_fires_when_role_absent(self):
        env = healthy()
        del env["self_audit"]["checker_role"]
        self.assertIn("ENV-010", scan_rule_ids(env))

    def test_fires_when_role_empty_string(self):
        env = healthy()
        env["self_audit"]["checker_role"] = ""
        self.assertIn("ENV-010", scan_rule_ids(env))

    def test_fires_when_role_whitespace_only(self):
        env = healthy()
        env["self_audit"]["checker_role"] = "   "
        self.assertIn("ENV-010", scan_rule_ids(env))

    def test_fires_when_role_tab_and_newline_only(self):
        env = healthy()
        env["self_audit"]["checker_role"] = "\t\n "
        self.assertIn("ENV-010", scan_rule_ids(env))

    def test_silent_when_role_present(self):
        self.assertNotIn("ENV-010", scan_rule_ids(healthy()))

    def test_silent_when_role_has_leading_trailing_whitespace(self):
        env = healthy()
        env["self_audit"]["checker_role"] = "  reviewer  "
        self.assertNotIn("ENV-010", scan_rule_ids(env))

    def test_silent_when_checker_did_not_run(self):
        env = healthy()
        env["self_audit"]["checker_run"] = False
        del env["self_audit"]["checker_role"]
        env["status"] = "partial"
        env["reasoning_tag"] = "reasoning"
        self.assertNotIn("ENV-010", scan_rule_ids(env))

    def test_silent_when_checker_did_not_run_and_role_whitespace(self):
        env = healthy()
        env["self_audit"]["checker_run"] = False
        env["self_audit"]["checker_role"] = "   "
        env["status"] = "partial"
        env["reasoning_tag"] = "reasoning"
        self.assertNotIn("ENV-010", scan_rule_ids(env))


class ENV011_EvidenceRefsOutOfRange(unittest.TestCase):
    def test_fires_on_out_of_range_ref(self):
        env = healthy()
        env["findings"] = [{
            "id": "F-1", "severity": "LOW", "message": "x",
            "evidence_refs": [5],
        }]
        env["evidence"] = [
            {"claim": "x", "kind": "file", "ref": "y"}
        ]
        self.assertIn("ENV-011", scan_rule_ids(env))

    def test_silent_on_in_range_ref(self):
        env = healthy()
        env["findings"] = [{
            "id": "F-1", "severity": "LOW", "message": "x",
            "evidence_refs": [0],
        }]
        self.assertNotIn("ENV-011", scan_rule_ids(env))


class ENV012_UnknownEnvelopeVersion(unittest.TestCase):
    def test_fires_on_unknown_version(self):
        env = mutate(envelope_version="99.0.0")
        self.assertIn("ENV-012", scan_rule_ids(env))

    def test_silent_on_known_version(self):
        self.assertNotIn("ENV-012", scan_rule_ids(healthy()))


class ENV013_VerdictOkOrFailRequiresCheckerRun(unittest.TestCase):
    def test_fires_on_verdict_ok_without_checker(self):
        # The gap this rule closes: a document with status=partial and
        # reasoning_tag=normal lets ENV-001 and ENV-002 pass, so without
        # ENV-013 a verdict of 'ok' with checker_run=false would score
        # HEALTHY despite the verdict being self-awarded.
        env = healthy()
        env["status"] = "partial"
        env["reasoning_tag"] = "normal"
        env["self_audit"]["checker_run"] = False
        env["self_audit"]["verdict"] = "ok"
        del env["self_audit"]["checker_role"]
        self.assertIn("ENV-013", scan_rule_ids(env))

    def test_fires_on_verdict_fail_without_checker(self):
        env = healthy()
        env["status"] = "failed"
        env["reasoning_tag"] = "normal"
        env["self_audit"]["checker_run"] = False
        env["self_audit"]["verdict"] = "fail"
        del env["self_audit"]["checker_role"]
        env["findings"] = [
            {"id": "F-1", "severity": "HIGH", "message": "boom"}
        ]  # satisfy ENV-005
        self.assertIn("ENV-013", scan_rule_ids(env))

    def test_silent_on_verdict_unknown_without_checker(self):
        env = healthy()
        env["status"] = "partial"
        env["reasoning_tag"] = "normal"
        env["self_audit"]["checker_run"] = False
        env["self_audit"]["verdict"] = "unknown"
        del env["self_audit"]["checker_role"]
        self.assertNotIn("ENV-013", scan_rule_ids(env))

    def test_silent_on_verdict_ok_with_checker(self):
        self.assertNotIn("ENV-013", scan_rule_ids(healthy()))


class ENV014_VerdictFailRequiresReasons(unittest.TestCase):
    def _base_failing_env(self):
        # A reviewer-attested fail: checker ran, verdict=fail. ENV-013
        # is satisfied by checker_run=true; ENV-005 is satisfied by one
        # MEDIUM/HIGH finding; evidence is present so ENV-003/ENV-008
        # are silent. The reasons[] gap is the only remaining defect.
        env = healthy()
        env["status"] = "failed"
        env["reasoning_tag"] = "reasoning"
        env["self_audit"]["verdict"] = "fail"
        env["self_audit"]["reasons"] = []
        env["findings"] = [
            {"id": "F-1", "severity": "HIGH",
             "message": "the checker found something to fail on"}
        ]
        env["evidence"].append({
            "claim": "the artefact under review was inspected",
            "kind": "file", "ref": "outputs/report.md",
        })
        return env

    def test_fires_on_fail_with_empty_reasons(self):
        env = self._base_failing_env()
        self.assertIn("ENV-014", scan_rule_ids(env))

    def test_fires_on_fail_with_missing_reasons_key(self):
        env = self._base_failing_env()
        del env["self_audit"]["reasons"]
        self.assertIn("ENV-014", scan_rule_ids(env))

    def test_fires_on_fail_with_malformed_reasons_container(self):
        # A reasons field that is not a list is coerced to [] by the
        # defensive layer at the top of scan(); the rule should still
        # fire so the gap stays localised.
        env = self._base_failing_env()
        env["self_audit"]["reasons"] = "not a list"
        self.assertIn("ENV-014", scan_rule_ids(env))

    def test_silent_on_fail_with_reasons(self):
        env = self._base_failing_env()
        env["self_audit"]["reasons"] = ["the input was corrupted mid-run"]
        self.assertNotIn("ENV-014", scan_rule_ids(env))

    def test_silent_on_verdict_unknown_with_empty_reasons(self):
        # unknown is an "I did not determine" verdict; reasons may be
        # empty without ENV-014 firing. ENV-004 governs verdict=ok.
        env = healthy()
        env["status"] = "partial"
        env["reasoning_tag"] = "reasoning"
        env["self_audit"]["verdict"] = "unknown"
        env["self_audit"]["reasons"] = []
        self.assertNotIn("ENV-014", scan_rule_ids(env))

    def test_silent_on_verdict_ok_with_empty_reasons(self):
        # Healthy envelope has verdict=ok and reasons=[]. ENV-014 must
        # not fire on that or every healthy envelope would be flagged.
        self.assertNotIn("ENV-014", scan_rule_ids(healthy()))


class VerdictRollup(unittest.TestCase):
    def test_healthy(self):
        self.assertEqual(scan(healthy()).verdict, Verdict.HEALTHY)

    def test_high_leads_to_unhealthy(self):
        env = healthy()
        env["findings"] = [
            {"id": "F-1", "severity": "HIGH", "message": "x"}
        ]
        env["evidence"] = []
        env["status"] = "partial"
        self.assertEqual(scan(env).verdict, Verdict.UNHEALTHY)

    def test_medium_only_leads_to_needs_attention(self):
        env = healthy()
        env["timestamp"] = "not an rfc3339"  # MEDIUM
        self.assertEqual(scan(env).verdict, Verdict.NEEDS_ATTENTION)


class ENV015_EvidenceRefsBoolean(unittest.TestCase):
    """A bool in evidence_refs passes isinstance(_, int) because bool is
    an int subclass in Python. When evidence has enough items the bool
    also lands in range (True == 1, False == 0), so ENV-011 falls
    silent. ENV-015 catches the type-confusion directly.
    """

    def _env_with_refs(self, refs, n_evidence=2):
        env = healthy()
        env["evidence"] = [
            {"claim": f"c{i}", "kind": "file", "ref": f"r{i}"}
            for i in range(n_evidence)
        ]
        env["findings"] = [{
            "id": "F-1", "severity": "LOW", "message": "x",
            "evidence_refs": refs,
        }]
        return env

    def test_fires_on_true_when_in_range(self):
        # True == 1, evidence length 2: in range as int, but a bool.
        env = self._env_with_refs([True], n_evidence=2)
        ids = scan_rule_ids(env)
        self.assertIn("ENV-015", ids)
        self.assertNotIn("ENV-011", ids)

    def test_fires_on_false_when_in_range(self):
        env = self._env_with_refs([False], n_evidence=2)
        ids = scan_rule_ids(env)
        self.assertIn("ENV-015", ids)
        self.assertNotIn("ENV-011", ids)

    def test_mixed_true_and_valid_int_fires_only_env015(self):
        # True is a bool (ENV-015); 0 is a true int in range (silent);
        # neither should fire ENV-011.
        env = self._env_with_refs([True, 0], n_evidence=2)
        ids = scan_rule_ids(env)
        self.assertIn("ENV-015", ids)
        self.assertNotIn("ENV-011", ids)

    def test_mixed_true_and_out_of_range_int_partitions_rules(self):
        # True is a bool (ENV-015); 7 is an out-of-range int (ENV-011).
        # Each defect is reported exactly once by exactly one rule.
        env = self._env_with_refs([True, 7], n_evidence=2)
        found = [(f.rule_id, f.message) for f in scan(env).findings
                 if f.rule_id in ("ENV-011", "ENV-015")]
        self.assertEqual(len(found), 2)
        rule_ids = {rid for rid, _ in found}
        self.assertEqual(rule_ids, {"ENV-011", "ENV-015"})

    def test_silent_on_plain_int_ref(self):
        # Positive control: a true int in range fires neither rule.
        env = self._env_with_refs([1], n_evidence=2)
        ids = scan_rule_ids(env)
        self.assertNotIn("ENV-015", ids)
        self.assertNotIn("ENV-011", ids)

    def test_silent_on_empty_evidence_refs(self):
        env = self._env_with_refs([], n_evidence=2)
        ids = scan_rule_ids(env)
        self.assertNotIn("ENV-015", ids)

    def test_env015_severity_is_medium(self):
        env = self._env_with_refs([True], n_evidence=2)
        hits = [f for f in scan(env).findings if f.rule_id == "ENV-015"]
        self.assertTrue(hits)
        self.assertEqual(hits[0].severity, Severity.MEDIUM)


class ENV009_TimestampWholeAsciiMatch(unittest.TestCase):
    def test_fires_on_trailing_newline(self):
        env = mutate(timestamp="2026-10-18T09:30:00Z\n")
        self.assertEqual(scan_rule_ids(env), ("ENV-009",))

    def test_fires_on_non_ascii_digits(self):
        env = mutate(timestamp="2026-10-18T09:30:0" + chr(0x0660) + "Z")
        self.assertEqual(scan_rule_ids(env), ("ENV-009",))


class CheckerDisagreesOrIsTheMaker(unittest.TestCase):
    """One change to the healthy envelope, exactly the expected ids."""

    def _ids(self, **audit):
        env = healthy()
        env["self_audit"].update(audit)
        return scan_rule_ids(env)

    def test_env016_ok_with_verdict_fail(self):
        self.assertEqual(self._ids(verdict="fail", reasons=["rejected"]),
                         ("ENV-016",))

    def test_env016_silent_on_partial(self):
        env = mutate(status="partial")
        env["self_audit"].update(verdict="fail", reasons=["rejected"])
        self.assertEqual(scan_rule_ids(env), ())

    def test_env017_ok_with_verdict_unknown(self):
        self.assertEqual(self._ids(verdict="unknown"), ("ENV-017",))

    def test_env017_silent_when_checker_did_not_run(self):
        self.assertEqual(self._ids(verdict="unknown", checker_run=False),
                         ("ENV-001",))

    def test_env018_self_roles(self):
        for role in ("maker", "self", "same", "author", "worker", "me",
                     " MAKER ", "ma" + chr(0x200B) + "ker"):
            with self.subTest(role=ascii(role)):
                self.assertEqual(self._ids(checker_role=role), ("ENV-018",))

    def test_env018_silent_when_checker_did_not_run(self):
        env = mutate(status="partial")
        env["self_audit"].update(checker_run=False, verdict="unknown",
                                 checker_role="maker")
        self.assertEqual(scan_rule_ids(env), ())

    def test_env010_roles_that_name_nobody(self):
        for role in ("none", "N/A", "-", "tbd", "?", "unknown",
                     chr(0x200B), chr(0x3164)):
            with self.subTest(role=ascii(role)):
                self.assertEqual(self._ids(checker_role=role), ("ENV-010",))

    def test_whole_values_only(self):
        self.assertEqual(self._ids(checker_role="author-relations"), ())


class ENV019_WrongJsonType(unittest.TestCase):
    def _hits(self, env):
        return [f.where for f in scan(env).findings if f.rule_id == "ENV-019"]

    def test_checker_run_must_be_a_boolean(self):
        for value in ("false", "true", 1, 0, None, []):
            with self.subTest(value=value):
                env = healthy()
                env["self_audit"]["checker_run"] = value
                self.assertEqual(self._hits(env), ["self_audit/checker_run"])
                self.assertIn("ENV-001", scan_rule_ids(env))
                self.assertEqual(scan(env).verdict, Verdict.UNHEALTHY)

    def test_every_root_field(self):
        for key in ("envelope_version", "status", "reasoning_tag",
                    "timestamp", "scope", "self_audit", "findings",
                    "evidence"):
            for value in (None, 1, True):
                with self.subTest(key=key, value=value):
                    self.assertEqual(self._hits(mutate(**{key: value})), [key])

    def test_unhashable_values_do_not_crash(self):
        for key in ("envelope_version", "status", "reasoning_tag"):
            for value in ([], {}):
                with self.subTest(key=key, value=value):
                    self.assertEqual(scan_rule_ids(mutate(**{key: value})),
                                     ("ENV-019",))

    def test_every_nested_field(self):
        for parent, key in (("scope", "in"), ("scope", "out"),
                            ("self_audit", "checker_role"),
                            ("self_audit", "verdict"),
                            ("self_audit", "reasons")):
            for value in (None, 0, {}):
                with self.subTest(key=key, value=value):
                    env = healthy()
                    env[parent][key] = value
                    self.assertEqual(self._hits(env), [f"{parent}/{key}"])

    def test_finding_items_and_fields(self):
        env = mutate(findings=["x", {"severity": ["HIGH"]},
                               {"severity": "LOW", "evidence_refs": 0}])
        self.assertEqual(self._hits(env), ["findings/0", "findings/1/severity",
                                           "findings/2/evidence_refs"])

    def test_missing_and_additional_fields_are_left_to_validate(self):
        env = mutate(host_note=5)
        del env["timestamp"]
        del env["self_audit"]["reasons"]
        self.assertEqual(scan_rule_ids(env), ())

    def test_document_that_is_not_an_object(self):
        for doc in (None, [], ["a"], "ok", 7, True):
            with self.subTest(doc=doc):
                result = scan(doc)
                self.assertEqual([(f.rule_id, f.where)
                                  for f in result.findings],
                                 [("ENV-019", "/")])
                self.assertEqual(result.verdict, Verdict.UNHEALTHY)


class ENV020_OkWithSeriousFinding(unittest.TestCase):
    def _env(self, severity, status="ok"):
        return mutate(status=status, findings=[
            {"id": "F-1", "severity": severity, "message": "m"}])

    def test_fires_as_info_and_keeps_the_verdict(self):
        for severity in ("HIGH", "MEDIUM"):
            with self.subTest(severity=severity):
                result = scan(self._env(severity))
                self.assertEqual([(f.rule_id, f.severity)
                                  for f in result.findings],
                                 [("ENV-020", Severity.INFO)])
                self.assertEqual(result.verdict, Verdict.HEALTHY)

    def test_silent_on_low_finding_or_other_status(self):
        self.assertEqual(scan_rule_ids(self._env("LOW")), ())
        self.assertEqual(scan_rule_ids(self._env("HIGH", "partial")), ())


class ScanDoesNotMutate(unittest.TestCase):
    def test_input_unchanged(self):
        env = healthy()
        snap = deep(env)
        scan(env)
        self.assertEqual(env, snap)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
