"""A checker counts only for the blocks it checked."""

from __future__ import annotations

import os
import re
import unittest

from tests import support  # noqa: F401
from tests.support import scan_rule_ids

from rungtag.rules import scan
from rungtag.textnorm import ABSENT_WORDS, SELF_ROLES


PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES_DIR = os.path.join(PKG_DIR, "examples")
BODY = "\n" + "a plain word or two for the word count " * 3 + "\n\n"
BREAKS = "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"


def block(title, *headers):
    return "## " + title + "\n" + "".join(h + "\n" for h in headers) + BODY


def iterated(title, *headers):
    return block(title, "tag: (reasoning-iterated)", *headers)


THREE = iterated("Analysis") + iterated("Plan") + iterated("Result")


def found(text):
    """The findings as (rule id, block number) pairs, sorted."""
    return sorted(
        (f.rule_id, int(re.match(r"block\[(\d+)\]$", f.where).group(1)))
        for f in scan(text).findings
    )


def example(name):
    with open(os.path.join(EXAMPLES_DIR, name), encoding="utf-8") as f:
        return f.read()


class CheckerElsewhere(unittest.TestCase):
    def test_checker_without_checks_covers_nobody(self):
        for header in ("checker_role: none", "checker_role: reviewer",
                       "checker: bob"):
            text = THREE + block("Review", "tag: (normal)", header)
            self.assertEqual(
                found(text), [("RT-002", 0), ("RT-002", 1), ("RT-002", 2)],
                header)

    def test_title_covers_that_block_only(self):
        text = THREE + block("Review", "checker: bob", "checks: Analysis")
        self.assertEqual(found(text), [("RT-002", 1), ("RT-002", 2)])

    def test_block_numbers(self):
        text = THREE + block(
            "Review", "checker: bob", "checks: block[0], block[1]")
        self.assertEqual(found(text), [("RT-002", 2)])

    def test_several_checks_headers_add_up(self):
        text = THREE + block("Review", "checker: bob", "checks: Analysis",
                             "Checks: Plan,block[2]")
        self.assertEqual(found(text), [])

    def test_review_block_may_come_first(self):
        text = block("Review", "checker_role: reviewer",
                     "checks: Analysis, block[2], Result") + THREE
        self.assertEqual(found(text), [])

    def test_two_blocks_may_check_each_other(self):
        text = (iterated("One", "checks: Two", "checker: ann")
                + iterated("Two", "checks: One", "checker: bob"))
        self.assertEqual(found(text), [])

    def test_blocks_without_a_title(self):
        text = ("tag: (reasoning-iterated)\n" + BODY
                + "---BLOCK---\nchecker: bob\nchecks: block[0]\n" + BODY)
        self.assertEqual(found(text), [])

    def test_checker_must_be_somebody_else(self):
        text = iterated("Analysis") + block(
            "Review", "checker: self", "checks: Analysis")
        self.assertEqual(found(text), [("RT-002", 0), ("RT-012", 1)])

    def test_checks_with_an_absent_checker(self):
        for value in ("none", "-", "\u200b"):
            text = iterated("Analysis") + block(
                "Review", "checker: " + value, "checks: Analysis")
            self.assertEqual(
                found(text), [("RT-002", 0), ("RT-011", 1)], ascii(value))


class UntiedChecker(unittest.TestCase):
    """RT-011. The blocks that stay without a checker keep RT-002."""

    def _review(self, *headers):
        return found(iterated("Analysis") + block("Review", *headers))

    def test_misspelt_title(self):
        for item in ("Analysys", "analysis", "block[7]", "block[00]",
                     "Block[0]", "block[-1]", "block[" + "9" * 5000 + "]"):
            self.assertEqual(
                self._review("checker: bob", "checks: " + item),
                [("RT-002", 0), ("RT-011", 1)], item[:20])

    def test_empty_item(self):
        self.assertEqual(
            self._review("checker: bob", "checks: Analysis,"),
            [("RT-011", 1)])

    def test_empty_item_does_not_match_an_empty_title(self):
        text = ("##    \ntag: (reasoning-iterated)\n" + BODY
                + block("Review", "checker: bob", "checks: ,"))
        self.assertEqual(found(text), [("RT-002", 0), ("RT-011", 1)])

    def test_repeated_title_binds_all_and_is_reported(self):
        text = (iterated("Analysis") + iterated("Analysis")
                + block("Review", "checker: bob", "checks: Analysis"))
        self.assertEqual(found(text), [("RT-011", 2)])

    def test_repeated_title_does_not_bind_the_own_block(self):
        text = (iterated("Analysis")
                + iterated("Analysis", "checks: Analysis"))
        self.assertEqual(found(text), [
            ("RT-002", 0), ("RT-002", 1), ("RT-011", 1), ("RT-011", 1)])

    def test_title_with_a_comma(self):
        first = iterated("Analysis, part 2")
        by_title = block("Review", "checker: bob", "checks: Analysis, part 2")
        by_number = block("Review", "checker: bob", "checks: block[0]")
        self.assertEqual(
            found(first + by_title),
            [("RT-002", 0), ("RT-011", 1), ("RT-011", 1)])
        self.assertEqual(found(first + by_number), [])

    def test_title_that_looks_like_a_number_is_no_number(self):
        text = (iterated("block[1]") + iterated("Plan")
                + block("Review", "checker: bob", "checks: block[1]"))
        self.assertEqual(found(text), [("RT-002", 0)])

    def test_block_that_lists_itself(self):
        for item in ("Analysis", "block[0]"):
            self.assertEqual(
                found(iterated("Analysis", "checks: " + item)),
                [("RT-002", 0), ("RT-011", 0), ("RT-011", 0)], item)
            self.assertEqual(
                found(iterated("Analysis", "checker: bob",
                               "checks: " + item)),
                [("RT-011", 0)], item)

    def test_checks_without_a_checker(self):
        self.assertEqual(self._review("checks: Analysis"),
                         [("RT-002", 0), ("RT-011", 1)])

    def test_bare_checker_block(self):
        for header in ("checker: bob", "checker_role: reviewer",
                       "checker: none"):
            self.assertEqual(self._review(header),
                             [("RT-002", 0), ("RT-011", 1)], header)


class CheckerValue(unittest.TestCase):
    def test_self_role(self):
        for header in ("checker: self", "checker: Maker",
                       "checker_role: AUTHOR", "checker: se\u200blf"):
            self.assertEqual(found(iterated("a", header)), [("RT-012", 0)],
                             ascii(header))

    def test_self_role_next_to_a_checker(self):
        self.assertEqual(
            found(iterated("a", "checker: self", "checker_role: reviewer")),
            [("RT-012", 0)])

    def test_self_role_on_an_ordinary_block(self):
        self.assertEqual(
            found(block("a", "tag: (normal)", "checker: self")), [])

    def test_value_that_names_nobody(self):
        for value in ("", "  ", " \u200b", " none", " N/A", " -", " \u3164"):
            self.assertEqual(found(iterated("a", "checker:" + value)),
                             [("RT-002", 0)], ascii(value))

    def test_own_checker_is_enough(self):
        self.assertEqual(found(iterated("a", "checker: another-reviewer")), [])

    def test_readme_lists_the_words(self):
        with open(os.path.join(PKG_DIR, "README.md"), encoding="utf-8") as f:
            text = f.read()
        section = text.split("## Naming the checker")[1]
        section = section.split("\n## The rules")[0]
        for word in sorted(ABSENT_WORDS | SELF_ROLES):
            self.assertIn("`" + word + "`", section)


class EveryTagHeader(unittest.TestCase):
    def test_second_tag_claims_a_loop(self):
        text = block("a", "tag: (normal)", "tag: (reasoning-iterated)")
        self.assertEqual(found(text), [("RT-002", 0), ("RT-006", 0)])

    def test_each_rule_reads_the_second_tag(self):
        for tag, rule_id in (
            ("reasoning", "RT-003"),
            ("(reasoning, rung-3)", "RT-004"),
            ("(reasoning, rung-4)", "RT-007"),
            ("(deliberated)", "RT-008"),
            ("(iterated)", "RT-009"),
            ("(normal, reasoning)", "RT-010"),
        ):
            text = block("a", "tag: (normal)", "checker: bob", "tag: " + tag)
            self.assertEqual(found(text), [(rule_id, 0), ("RT-006", 0)]
                             if rule_id < "RT-006"
                             else [("RT-006", 0), (rule_id, 0)], tag)

    def test_short_block(self):
        text = "## a\ntag: (normal)\ntag: (reasoning)\n\nshort note\n"
        self.assertEqual(found(text), [("RT-005", 0), ("RT-006", 0)])

    def test_malformed_first_tag_does_not_hide_the_second(self):
        text = block("a", "tag: normal", "tag: (reasoning-iterated)")
        self.assertEqual(
            found(text), [("RT-002", 0), ("RT-003", 0), ("RT-006", 0)])


class HiddenLineBreak(unittest.TestCase):
    """RT-013."""

    def test_checker_behind_the_break_does_not_count(self):
        for ch in BREAKS:
            text = block("a", "tag: (reasoning-iterated)" + ch
                         + "checker: bob")
            self.assertEqual(found(text), [("RT-003", 0), ("RT-013", 0)],
                             ascii(ch))
            text = iterated("a", "checks: b" + ch + "checker: bob")
            self.assertEqual(
                found(text),
                [("RT-002", 0), ("RT-011", 0), ("RT-011", 0), ("RT-013", 0)],
                ascii(ch))

    def test_checker_value_with_a_break_names_nobody(self):
        text = iterated("a", "checker: self\u2028checker: bob")
        self.assertEqual(found(text), [("RT-002", 0), ("RT-013", 0)])

    def test_break_next_to_the_colon_of_a_header(self):
        # The parts are no header, but the whole line is read as one.
        for ch in BREAKS:
            for line in ("checker:%sbob", "checker: %sbob", "checker%s: bob"):
                self.assertEqual(found(iterated("a", line % ch)),
                                 [("RT-013", 0)], ascii((line, ch)))
            for line in ("tag:%s(normal)", "tag%s: (normal)"):
                self.assertEqual(found(block("a", line % ch)),
                                 [("RT-013", 0)], ascii((line, ch)))

    def test_break_at_the_end_of_a_header(self):
        text = iterated("a", "checker: bob\u2028")
        self.assertEqual(found(text), [("RT-013", 0)])

    def test_break_at_the_end_of_a_delimiter_hides_nothing(self):
        for line in ("## b", "---BLOCK---"):
            for ch in BREAKS:
                text = line + ch + "\ntag: (normal)\n\nshort note\n"
                self.assertEqual(found(text), [], ascii((line, ch)))

    def test_break_in_front_of_a_header_or_a_heading(self):
        # The line is not read as a header or a heading, and the report
        # says so instead of dropping the claim in silence.
        text = "## a\n\x0ctag: (reasoning-iterated)\n\nshort note\n"
        self.assertEqual(found(text), [("RT-013", 0)])
        for line in ("## b", "---BLOCK---"):
            text = (block("a", "tag: (normal)") + "\x0c" + line
                    + "\ntag: (reasoning-iterated)\n\nshort note\n")
            self.assertEqual(found(text), [("RT-013", 0)], line)

    def test_break_inside_a_heading(self):
        text = "## a\u2028tag: (reasoning-iterated)\n\nshort note\n"
        self.assertEqual(found(text), [("RT-013", 0)])

    def test_a_tag_behind_other_text_and_a_break_is_reported(self):
        for before in (" ", "\t ", "note", " \x0c "):
            text = "## a\n%s\u2028tag: (reasoning-iterated)\n\nshort\n" % before
            self.assertEqual(found(text), [("RT-013", 0)], repr(before))

    def test_break_below_a_cut_fence_is_reported(self):
        for ch in BREAKS:
            for lines in ("## b" + ch + "tag: (reasoning-iterated)",
                          ch + "## b\ntag: (reasoning-iterated)",
                          "```" + ch + "## b\ntag: (reasoning-iterated)",
                          "## b\n" + ch + "tag: (reasoning-iterated)",
                          "##" + ch + "b\n" + ch + "tag: (reasoning-iterated)"):
                text = ("## a\ntag: (normal)\n\n```python\nx\n\n" + lines
                        + "\n\nshort note\n\n```\nls\n```\n")
                self.assertIn("RT-013", scan_rule_ids(text), ascii(lines))

    def test_report_names_line_and_character(self):
        text = "\n## a\ntag: (normal)\x0b\n" + BODY
        hit, = scan(text).findings
        self.assertEqual((hit.rule_id, hit.where), ("RT-013", "block[1]"))
        self.assertIn("line 3 ", hit.message)
        self.assertIn("U+000B", hit.message)

    def test_quiet_in_content(self):
        text = (block("a", "tag: (normal)") + "page\x0cnext page\u2028more\n"
                + "\x0ctag: not a header here\n"
                + "~~~\nquoted\x0c## heading\n~~~\n")
        self.assertEqual(found(text), [])


class QuotedReview(unittest.TestCase):
    def test_form_indented_by_four_spaces_vouches_for_nobody(self):
        # The advice of the README.
        form = ("## Review", "checker: <your name>", "checks: Analysis")
        for indent, expected in (("", []), ("    ", [("RT-002", 0)])):
            quoted = "".join(indent + line + "\n" for line in form)
            text = iterated("Analysis") + "```\n" + quoted + "```\n"
            self.assertEqual(found(text), expected, repr(indent))


class ManyBlocks(unittest.TestCase):
    def test_lines_that_are_header_and_delimiter_stay_fast(self):
        # In quadratic time this takes hours.
        text = "tag: v1\x0c## b\n" * 50000
        self.assertEqual(scan_rule_ids(text).count("RT-013"), 50000)

    def test_large_file_with_one_shared_title(self):
        # 20,000 checkers that all list the same 20,000 blocks must not
        # take 400 million steps.
        n = 20000
        text = "## a\ntag: (reasoning-iterated)\nchecker: b\nchecks: a\n" * n
        ids = scan_rule_ids(text)
        self.assertEqual(ids.count("RT-011"), n)
        self.assertNotIn("RT-002", ids)


class ShippedExamples(unittest.TestCase):
    def test_healthy(self):
        self.assertEqual(found(example("healthy.md")), [])

    def test_weak(self):
        self.assertEqual(found(example("weak.md")), [
            ("RT-001", 0), ("RT-002", 1), ("RT-003", 2), ("RT-004", 3),
            ("RT-005", 4), ("RT-005", 6), ("RT-006", 7), ("RT-007", 6),
            ("RT-008", 5), ("RT-009", 1)])

    def test_healthy_without_the_checker_of_block_five(self):
        text = example("healthy.md")
        header = "checker: another-reviewer\n"
        self.assertIn(header, text)
        self.assertEqual(found(text.replace(header, "")), [("RT-002", 4)])
        self.assertEqual(
            found(text.replace(header, "checker: self\n")), [("RT-012", 4)])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
