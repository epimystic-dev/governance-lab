"""Fail-closed tests: a value that only looks like an answer is refused.

Each confusing value - null, a wrong type, a blank, a hidden character, a
word such as "none", the maker's own role - goes into the field that
carries the decision. Hidden characters are written as escapes.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest

from tests.support import (
    bundle_only,
    mutate_entry,
    run_cli,
    scan_rule_ids_for_entry,
    write_temp,
)

import trustlabels
from trustlabels.rules import LOCAL_SCHEMES, NETWORK_SCHEMES, classify_ref
from trustlabels.textnorm import (
    ABSENT_WORDS,
    HIDDEN_RANGES,
    SELF_ROLES,
    has_hidden,
    is_self_role,
    named,
    visible,
)
from trustlabels.types import Severity, Verdict


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CONFUSED = [None, True, False, 0, 1, 1.0, [], ["x"], {}, {"k": "v"}, "", " ",
            "\t", "\u00a0", "\u200b", "\ufeff", "\u3164", "none", "n/a", "-",
            "self", "maker"]


def promoted(**overrides):
    """A quarantined entry used as grounds after a valid promotion."""
    fields = {
        "grounds_for_action": True,
        "promoted_to": "trusted:audited",
        "promoted_by": "reviewer-1",
        "promotion_gate": "reviewer",
    }
    fields.update(overrides)
    return mutate_entry(**fields)


def system(source_ref):
    return mutate_entry(trust_label="trusted:system", source_ref=source_ref,
                        grounds_for_action=True)


def cli_rc(entry):
    _, path = write_temp(bundle_only(entry))
    return run_cli([path])[0]


class TextNorm(unittest.TestCase):
    def test_hidden_table_edges(self):
        for lo, hi in HIDDEN_RANGES:
            for cp in (lo, hi):
                self.assertTrue(has_hidden("a" + chr(cp)), hex(cp))
                self.assertEqual(visible(" " + chr(cp) + " a "), "a", hex(cp))
        for text in ("", "plain", " \t\n", "\u00e9", "\u200a", "\u2010", "\u3000"):
            self.assertFalse(has_hidden(text), ascii(text))

    def test_non_strings_name_nothing(self):
        for value in (None, True, 1, ["maker"], {"self": 1}):
            self.assertFalse(has_hidden(value))
            self.assertEqual(visible(value), "")
            self.assertFalse(named(value))
            self.assertFalse(is_self_role(value))

    def test_word_lists(self):
        for word in ABSENT_WORDS:
            self.assertFalse(named(" " + word.upper() + "\u200b"), word)
        for word in SELF_ROLES:
            self.assertTrue(named(word), word)
            self.assertTrue(is_self_role("\u2060" + word.upper() + " "), word)
        for word in ("reviewer-1", "maker-agent-7", "nonesuch"):
            self.assertTrue(named(word), word)
            self.assertFalse(is_self_role(word), word)


class LabelIsNotKnown(unittest.TestCase):
    LABELS = (None, [], "", 1, "Quarantined:web", "untrusted",
              "trusted:system\u200b", " trusted:audited", {"k": "v"})

    def test_refused_as_grounds(self):
        for label in self.LABELS:
            e = mutate_entry(trust_label=label, grounds_for_action=True)
            ids = scan_rule_ids_for_entry(e)
            self.assertIn("TL-009", ids, ascii(label))
            self.assertIn("TL-005", ids, ascii(label))
            self.assertEqual(cli_rc(e), 2, ascii(label))

    def test_no_promotion_clears_it(self):
        for label in self.LABELS:
            self.assertIn("TL-009", scan_rule_ids_for_entry(promoted(trust_label=label)),
                          ascii(label))

    def test_not_grounds_is_no_tl009(self):
        for label in self.LABELS:
            e = mutate_entry(trust_label=label, grounds_for_action=False)
            ids = scan_rule_ids_for_entry(e)
            self.assertNotIn("TL-009", ids, ascii(label))
            self.assertIn("TL-005", ids, ascii(label))

    def test_absent_label(self):
        e = mutate_entry(grounds_for_action=True)
        del e["trust_label"]
        self.assertIn("TL-009", scan_rule_ids_for_entry(e))

    def test_unknown_quarantined_label_stays_tl001(self):
        ids = scan_rule_ids_for_entry(promoted(trust_label="quarantined:mail"))
        self.assertIn("TL-001", ids)
        self.assertNotIn("TL-009", ids)


class Approver(unittest.TestCase):
    def test_approver_that_names_nobody(self):
        for value in (" ", "\u200b", "\u3164", True, 1, ["r"], "none", "n/a", "-"):
            ids = scan_rule_ids_for_entry(promoted(promoted_by=value))
            self.assertIn("TL-001", ids, ascii(value))
            self.assertIn("TL-002", ids, ascii(value))
            self.assertNotIn("TL-015", ids, ascii(value))
            self.assertEqual(cli_rc(promoted(promoted_by=value)), 2, ascii(value))

    def test_approver_is_the_maker(self):
        for value in ("self", " MAKER ", "aut\u200bhor"):
            ids = scan_rule_ids_for_entry(promoted(promoted_by=value))
            self.assertIn("TL-001", ids, ascii(value))
            self.assertIn("TL-015", ids, ascii(value))
            self.assertNotIn("TL-002", ids, ascii(value))
            self.assertEqual(cli_rc(promoted(promoted_by=value)), 2, ascii(value))

    def test_self_approval_fires_without_grounds(self):
        e = promoted(promoted_by="self", grounds_for_action=False)
        self.assertEqual(scan_rule_ids_for_entry(e), ["TL-015"])

    def test_self_role_without_promotion_is_quiet(self):
        self.assertEqual(scan_rule_ids_for_entry(mutate_entry(promoted_by="self")), [])

    def test_self_approval_of_untrusted_entry(self):
        e = promoted(trust_label="untrusted:derived", promoted_to="observed:tool",
                     promoted_by="worker", promotion_gate="automated-sanitizer")
        ids = scan_rule_ids_for_entry(e)
        self.assertIn("TL-009", ids)
        self.assertIn("TL-015", ids)

    def test_named_reviewer_is_clean(self):
        self.assertEqual(scan_rule_ids_for_entry(promoted()), [])
        self.assertEqual(cli_rc(promoted()), 0)


class Gate(unittest.TestCase):
    def test_gate_that_names_nothing_is_tl002_only(self):
        for value in (" ", "\u200b", "none", ["reviewer"], {"reviewer": 1}, 1):
            ids = scan_rule_ids_for_entry(promoted(promotion_gate=value))
            self.assertIn("TL-001", ids, ascii(value))
            self.assertIn("TL-002", ids, ascii(value))
            self.assertNotIn("TL-010", ids, ascii(value))


class SourceRef(unittest.TestCase):
    LOCAL = ("pkg://host/s.md", "file:///opt/p.md", "file://localhost/p.md",
             "file://C:/p.md", "C:\\p.md", "/opt/p.md", "builtin:system",
             "sha256:ab", "file:p.md", "prompts/a.md", "tool:web", "buffer://x")
    NETWORK = ("HTTPS://e/x", "https:/e/x", "https:\\\\e\\x", "ht\ttps://e/x",
               "\u200bhttps://e/x", "//e/x", "\\\\e\\share", "file://e/x",
               "git+https://e/x", "svn+ssh://e/x", "s3://b/k", "ftp://e/x",
               "https:e/x", "h\r\nttps://e/x")
    UNKNOWN = ("config://a", "vault://a/b", "tool://x")

    def test_local(self):
        for ref in self.LOCAL:
            self.assertEqual(classify_ref(ref), "local", ascii(ref))
            self.assertEqual(scan_rule_ids_for_entry(system(ref)), [], ascii(ref))

    def test_network(self):
        for ref in self.NETWORK:
            self.assertEqual(classify_ref(ref), "network", ascii(ref))
            ids = scan_rule_ids_for_entry(system(ref))
            self.assertIn("TL-007", ids, ascii(ref))
            self.assertNotIn("TL-017", ids, ascii(ref))

    def test_every_network_scheme(self):
        for scheme in NETWORK_SCHEMES:
            self.assertEqual(classify_ref(scheme + "://e/x"), "network", scheme)

    def test_unknown_scheme(self):
        for ref in self.UNKNOWN:
            self.assertEqual(classify_ref(ref), "unknown-scheme", ref)
            self.assertEqual(scan_rule_ids_for_entry(system(ref)), ["TL-017"], ref)

    def test_wrong_type_on_trusted_system(self):
        for value in (["https://e/x"], {}, 1, False):
            self.assertIn("TL-007", scan_rule_ids_for_entry(system(value)), repr(value))
        self.assertEqual(scan_rule_ids_for_entry(system(None)), [])

    def test_only_trusted_system_is_bound(self):
        for ref in ("https://e/x", "config://a"):
            e = mutate_entry(trust_label="trusted:audited", source_ref=ref)
            self.assertEqual(scan_rule_ids_for_entry(e), [], ref)

    def test_source_that_names_nothing(self):
        for value in ("\u200b", "none", "-", ["x"]):
            e = mutate_entry(trust_label="observed:tool", source_ref=value)
            self.assertIn("TL-012", scan_rule_ids_for_entry(e), ascii(value))


class HiddenCharacter(unittest.TestCase):
    def test_fires_once_and_names_the_fields(self):
        for key in ("id", "trust_label", "source_ref", "promoted_to",
                    "promoted_by", "promotion_gate"):
            e = promoted()
            e[key] = e[key] + "\u200b"
            hits = [f for f in trustlabels.scan([e]).findings if f.rule_id == "TL-016"]
            self.assertEqual(len(hits), 1, key)
            self.assertTrue(hits[0].message.endswith(": " + key), hits[0].message)

    def test_quiet_on_visible_non_ascii(self):
        self.assertEqual(scan_rule_ids_for_entry(mutate_entry(id="caf\u00e9")), [])


class Timestamp(unittest.TestCase):
    def test_whole_ascii_value_must_match(self):
        for value in ("2026-10-25T09:00:00Z\n", "2026-10-25T09:00:0\u0660Z",
                      "2026-10-25t09:00:00z", "", 20261025, True, ["2026-10-25T09:00:00Z"]):
            self.assertIn("TL-006", scan_rule_ids_for_entry(mutate_entry(entered_at=value)),
                          ascii(value))
        for value in (None, "2026-10-25T09:00:00.125Z", "2026-10-25T09:00:00-08:00"):
            self.assertEqual(scan_rule_ids_for_entry(mutate_entry(entered_at=value)), [])


class Severities(unittest.TestCase):
    def test_registry_uses_the_contract_severities(self):
        for rule in trustlabels.ALL_RULES:
            self.assertIn(rule.severity, (Severity.HIGH, Severity.MEDIUM), rule.id)

    def test_former_low_rules_keep_rc1(self):
        e = mutate_entry()
        del e["grounds_for_action"]
        self.assertEqual(scan_rule_ids_for_entry(e), ["TL-008"])
        self.assertEqual(cli_rc(e), 1)
        _, path = write_temp([mutate_entry(), mutate_entry()])
        rc, out, _ = run_cli([path])
        self.assertEqual(rc, 1)
        self.assertIn("TL-011  [MEDIUM]", out)


class ScanAcceptsAnyValue(unittest.TestCase):
    def test_every_field_with_every_value(self):
        for key in list(promoted()):
            for value in CONFUSED:
                trustlabels.scan([promoted(**{key: value})])

    def test_whole_bundle(self):
        for value in CONFUSED:
            trustlabels.scan(value)
            trustlabels.scan([value])
            trustlabels.scan({"entries": value})

    def test_value_that_cannot_be_printed(self):
        deep = []
        for _ in range(200000):
            deep = [deep]
        for value in (deep, 10 ** 5000):
            for key in ("trust_label", "promoted_to", "entered_at", "grounds_for_action"):
                trustlabels.scan([promoted(**{key: value})])

    def test_decision_fields_fail_closed(self):
        for key in ("trust_label", "promoted_to", "promoted_by", "promotion_gate"):
            for value in CONFUSED:
                result = trustlabels.scan([promoted(**{key: value})])
                self.assertEqual(result.verdict, Verdict.UNHEALTHY, (key, ascii(value)))


class SubprocessExitCodes(unittest.TestCase):
    def test_list_where_text_is_expected(self):
        env = dict(os.environ, PYTHONPATH=PKG_DIR)
        for key in ("promoted_to", "promotion_gate"):
            e = promoted()
            e[key] = [e[key]]
            _, path = write_temp(bundle_only(e))
            p = subprocess.run([sys.executable, "-m", "trustlabels", path],
                               capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(p.returncode, 2, key)
            self.assertNotIn("Traceback", p.stdout + p.stderr, key)


class ReadmeStatesTheLists(unittest.TestCase):
    def test_words_schemes_and_severities(self):
        with open(os.path.join(PKG_DIR, "README.md"), "r", encoding="utf-8") as f:
            text = f.read()
        for word in ABSENT_WORDS | SELF_ROLES | NETWORK_SCHEMES | LOCAL_SCHEMES:
            self.assertIn("`" + word + "`", text)
        rows = dict(re.findall(r"^\| `(TL-\d{3})` \| (\w+) \|", text, re.M))
        self.assertEqual(rows, {r.id: r.severity.value for r in trustlabels.ALL_RULES})


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
