"""Unit tests for rungtag.patterns."""

from __future__ import annotations

import time
import unittest

from tests import support  # noqa: F401

from rungtag.patterns import (
    parse_tag,
    split_blocks,
    unknown_rungs,
    word_count,
)


class TagParser(unittest.TestCase):
    def test_single_primary(self):
        p = parse_tag("(reasoning)")
        self.assertFalse(p.malformed)
        self.assertEqual(p.primary, "reasoning")
        self.assertEqual(p.rungs, ())

    def test_compound(self):
        p = parse_tag("(reasoning, iterated)")
        self.assertFalse(p.malformed)
        self.assertEqual(p.tokens, ("reasoning", "iterated"))

    def test_with_rung(self):
        p = parse_tag("(reasoning, rung-2)")
        self.assertEqual(p.primary, "reasoning")
        self.assertEqual(p.rungs, ("rung-2",))

    def test_whitespace_tolerant(self):
        p = parse_tag("  (  reasoning,  rung-1 )  ")
        self.assertFalse(p.malformed)
        self.assertEqual(p.tokens, ("reasoning", "rung-1"))

    def test_missing_parens(self):
        self.assertTrue(parse_tag("reasoning").malformed)

    def test_empty_tuple(self):
        self.assertTrue(parse_tag("()").malformed)

    def test_trailing_comma(self):
        self.assertTrue(parse_tag("(reasoning,)").malformed)

    def test_unknown_token(self):
        p = parse_tag("(deliberated)")
        self.assertFalse(p.malformed)
        self.assertEqual(p.unknown, ("deliberated",))

    def test_unknown_rung(self):
        p = parse_tag("(reasoning, rung-5)")
        self.assertEqual(unknown_rungs(p), ("rung-5",))


class SplitBlocks(unittest.TestCase):
    def test_single_unnamed_block(self):
        bs = split_blocks("just one chunk of text")
        self.assertEqual(len(bs), 1)
        self.assertIsNone(bs[0].title)

    def test_h2_delim(self):
        bs = split_blocks("## one\nalpha\n## two\nbeta")
        self.assertEqual(len(bs), 2)
        self.assertEqual(bs[0].title, "one")
        self.assertEqual(bs[1].title, "two")

    def test_block_sep_delim(self):
        bs = split_blocks("alpha\n---BLOCK---\nbeta")
        self.assertEqual(len(bs), 2)

    def test_header_parsing(self):
        bs = split_blocks(
            "## block\n"
            "tag: (reasoning)\n"
            "checker_role: reviewer\n"
            "\n"
            "content line\n"
        )
        self.assertEqual(len(bs), 1)
        keys = [h.key for h in bs[0].headers]
        self.assertIn("tag", keys)
        self.assertIn("checker_role", keys)
        self.assertIn("content line", bs[0].content)


    def test_header_key_in_any_case(self):
        for key in ("Tag", "TAG", "Checker", "Checker_Role", "CHECKS"):
            header, = split_blocks("## a\n" + key + ": x\n")[0].headers
            self.assertEqual((header.key, header.value), (key.lower(), "x"))

    def test_look_alike_letter_is_no_header_key(self):
        # U+212A KELVIN SIGN equals "k" when case is ignored.
        bs = split_blocks("## a\nchec\u212aer: bob\n")
        self.assertEqual(bs[0].headers, [])

    def test_lines_end_at_lf_crlf_and_cr(self):
        text = "## a\ntag: (normal)\nchecker: bob\n\nbody\n## b\nmore\n"
        expected = split_blocks(text)
        self.assertEqual([b.title for b in expected], ["a", "b"])
        for end in ("\r\n", "\r"):
            self.assertEqual(split_blocks(text.replace("\n", end)), expected)

    def test_no_other_character_ends_a_line(self):
        for ch in "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029":
            header, = split_blocks(
                "## a\ntag: (normal)" + ch + "checker: bob\n")[0].headers
            self.assertEqual(header.key, "tag")


class FencedCode(unittest.TestCase):
    def _titles(self, *lines):
        return [b.title for b in split_blocks("\n".join(("## a",) + lines))]

    def test_closed_fence_hides_delimiters(self):
        for opening, closing in (
            ("```", "```"), ("~~~md", "~~~"), ("   ```text", "  `````  "),
            ("~~~ a `b` ~~~", "~~~"), ("````", "````\t"),
        ):
            self.assertEqual(
                self._titles("x", opening, "## no", "---BLOCK---", closing,
                             "## b"),
                ["a", "b"], opening)

    def test_shorter_or_other_fence_does_not_close(self):
        self.assertEqual(
            self._titles("````", "```", "## no", "~~~~", "```` x", "## no",
                         "````", "## b"),
            ["a", "b"])

    def test_unclosed_fence_hides_nothing(self):
        self.assertEqual(self._titles("```", "## b", "~~~", "## c"),
                         ["a", "b", "c"])

    def test_closed_fence_after_an_unclosed_one(self):
        self.assertEqual(
            self._titles("````", "## b", "```", "## no", "```", "## c"),
            ["a", "b", "c"])

    def test_a_tagged_block_below_a_cut_fence_is_read(self):
        # The quoted "## no" may start a block too. Nothing in the text
        # tells it from a real heading after a properly closed example,
        # and hiding that one would lose findings.
        block = ("## %s", "tag: (reasoning)", "", "x", "```", "## no", "y", "```")
        blocks = [line % i if "%s" in line else line for i in "bcd" for line in block]
        for cut in (("```",), ("```markdown", "```python", "x = 1", "```", "```"),
                    ("~~~", "```")):
            for tag in ("tag: (reasoning)", "Tag: reasoning", "checker: bob", "checks: a"):
                changed = [tag if line.startswith("tag:") else line for line in blocks]
                with self.subTest(cut=cut, tag=tag):
                    titles = self._titles("x", *cut, *changed)
                    self.assertEqual([t for t in titles if t != "no"], ["a", "b", "c", "d"])

    def test_the_end_of_a_fence_around_a_tagged_block_opens_nothing(self):
        example = ("```", "## form", "tag: (reasoning)", "", "x", "```")
        self.assertEqual(
            self._titles(*example, "## b", *example, "## c", "```", "ls", "```"),
            ["a", "form", "b", "form", "c"])

    def test_a_fence_on_the_line_of_a_list_marker(self):
        for item in ("- ```bash", "1. ```bash", "* ~~~"):
            end = "  " + item.split()[1][:3]
            self.assertEqual(
                self._titles(item, "  x", end, "## b", end[2:], "ls", end[2:]),
                ["a", "b"], item)

    def test_an_indented_fence_closed_without_indent(self):
        self.assertEqual(
            self._titles("  ```", "  x", "```", "## b", "```", "ls", "```"),
            ["a", "b"])

    def test_any_blank_may_follow_a_closing_fence(self):
        for blank in "\u00a0\x0c\u2028\u3000":
            self.assertEqual(
                self._titles("```", "x", "```" + blank, "## b", "```", "ls", "```"),
                ["a", "b"], ascii(blank))
            # The same line inside a fence that is closed further down.
            self.assertEqual(
                self._titles("```", "x", "```" + blank, "y", "```", "## b",
                             "```", "ls", "```"),
                ["a", "b"], ascii(blank))

    def test_odd_tags_below_a_cut_fence(self):
        for tag in ("rung-3", "`(reasoning)`", "'normal'", "**iterated**", "[rung-10]",
                    "reasoning_iterated", "_reasoning_", "__normal__"):
            self.assertEqual(
                self._titles("```python", "x", "## b", "tag: " + tag, "", "y",
                             "```", "ls", "```"),
                ["a", "b"], tag)

    def test_a_transcript_in_a_fence_is_read(self):
        text = "```markdown\n## a\ntag: (normal)\n\nx\n---BLOCK---\n\nchecker: bob\n\ny\n```\n"
        self.assertEqual([b.title for b in split_blocks(text)], [None, "a", None])

    def test_settings_in_a_fence_are_no_block(self):
        for line in ("tag: v1.2.0", "tag: latest", "tag: 'main'", "tag: _main_",
                     "image: x", ""):
            self.assertEqual(self._titles("```yaml", "## image", line, "```", "## b"),
                             ["a", "b"], line)

    def test_not_a_fence(self):
        for line in ("    ```", "``", "```code``` inline", "> ```"):
            self.assertEqual(self._titles(line, "## b", line, "## c"),
                             ["a", "b", "c"], line)

    def test_many_unclosed_fences_stay_fast(self):
        text = "## a\n" + "```x\n## b\n" * 50000
        self.assertEqual(len(split_blocks(text)), 50001)
        # Each opening line is shorter than the one before.
        text = "\n".join("`" * n + "x" for n in range(2000, 3, -1))
        self.assertEqual(len(split_blocks(text + "\n```" * 2001)), 1)


class LongLines(unittest.TestCase):
    def test_lines_of_blanks_are_read_quickly(self):
        # In linear time this takes a moment, in cubic time hours.
        blanks = " " * 50000
        start = time.perf_counter()
        self.assertTrue(parse_tag("(" + blanks + "x").malformed)
        self.assertFalse(parse_tag("(" + blanks + "normal" + blanks + ")").malformed)
        for line in ("##" + blanks + "a" + blanks + "b", "tag:" + blanks + "(x",
                     "---BLOCK---" + blanks + "x"):
            split_blocks(line + "\n")
        self.assertLess(time.perf_counter() - start, 10)


class WordCount(unittest.TestCase):
    def test_counts_whitespace_separated(self):
        self.assertEqual(word_count("one two three"), 3)
        self.assertEqual(word_count("  one \t two \n three "), 3)
        self.assertEqual(word_count(""), 0)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
