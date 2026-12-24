"""Grammar for the reasoning-depth tag discipline.

A tag line in a block header is of the form:

    tag: (TAG(, TAG)*)

Each TAG is one of the primary tokens below, or a rung dimension. The
primary token set is the small vocabulary that appears in several
publicly documented reasoning-depth-tag conventions and in the
parallel reasoning-depth-tag vocabulary in the FaithCoT-Bench public
materials. Any other token is reported as RT-008.

Rung dimensions
---------------
The Pearl ladder extension adds a non-mandatory rung-N dimension:

- ``rung-1``  associative / pattern recognition
- ``rung-2``  interventional / what-if-we-do reasoning
- ``rung-3``  counterfactual / structural-causal-model reasoning

A tag may be ``rung-1`` on its own. ``rung-2`` requires the base
``reasoning`` in the same tuple. ``rung-3`` requires ``iterated`` or
``reasoning-iterated`` (the maker-checker loop) in the same tuple;
rung-3 reasoning without the loop that could cause-check it is the
central failure mode the convention exists to catch.

Block grammar
-------------
A block is one segment of input bounded by a markdown H2 line (``## ``)
or the explicit ``---BLOCK---`` separator or start-of-input.
Within the first consecutive non-blank lines of a block, any line
matching ``^(tag|checker|checker_role|checks):\\s*(.+)$`` is a header
field; the key may be written in any case and is stored in lower case.
Content begins at the first blank line or at the first line that is
not a header field.

A delimiter inside a fenced code block is quoted text and starts no
block. A fence that is never closed hides nothing. Where the fences of a
text can be paired in more than one way, a delimiter counts as quoted only
if every way says so; ``_quoted_lines`` lists them.

Lines end at LF, CRLF or CR and nowhere else. ``str.splitlines()``
also splits at the characters in ``LINE_BREAKS``, so one physical line
could carry both a tag and a checker. A header or delimiter line that
contains such a character is noted in ``Block.odd_breaks``; at the end of
a delimiter line it hides nothing and is not noted.

The parser is intentionally minimal. Apart from fences it does not run
markdown; it reads lines. It does not re-tokenise text; it finds
blocks, counts words, and matches a small set of regular expressions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Set, Tuple


PRIMARY_TOKENS: FrozenSet[str] = frozenset({
    "normal",
    "reasoning",
    "iterated",
    "reasoning-iterated",
})

RUNG_TOKENS: FrozenSet[str] = frozenset({
    "rung-1",
    "rung-2",
    "rung-3",
})

ALL_KNOWN_TOKENS: FrozenSet[str] = PRIMARY_TOKENS | RUNG_TOKENS

# Which rung requires which base in the same tuple.
RUNG_REQUIRES: Dict[str, FrozenSet[str]] = {
    "rung-1": frozenset(),  # no base required
    "rung-2": frozenset({"reasoning", "iterated", "reasoning-iterated"}),
    "rung-3": frozenset({"iterated", "reasoning-iterated"}),
}


# No two neighbouring parts of these patterns can match the same blanks:
# a line of many blanks would then take minutes. The callers strip.
_BLOCK_H2_RE = re.compile(r"^##\s+(.+)$")
_BLOCK_SEP_RE = re.compile(r"^-{3}BLOCK-{3}\s*$")
_HEADER_RE = re.compile(
    r"^(?ai:(tag|checker|checker_role|checks))\s*:\s*(.+)$")
_TAG_SHAPE_RE = re.compile(r"^\(([^)]*)\)$")
# The beginning of a tag of this convention, unlike "tag: v1.2.0".
_TAG_START_RE = re.compile(
    r"\(|[\W_]*(?:normal|reasoning|iterated|rung-\d+)(?:\b|_)", re.I)

# A backtick fence with a backtick in its info string is inline code.
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}(?=[^`]*$)|~{3,})")
_FENCE_CLOSE_RE = re.compile(r"^ {0,3}(?:`{3,}|~{3,})[ \t]*$")
_FENCE_BARE_RE = re.compile(r"^ {0,3}(?:`{3,}|~{3,})\s*$")

# What str.splitlines() takes for a line end besides LF, CRLF and CR:
# vertical tab, form feed, U+001C to U+001E, U+0085, U+2028, U+2029.
LINE_BREAKS = "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
LINE_BREAK_RE = re.compile("[" + LINE_BREAKS + "]")


@dataclass
class HeaderField:
    key: str
    value: str
    line_no: int  # 1-indexed


@dataclass
class ParsedTag:
    raw: str
    tokens: Tuple[str, ...]  # trimmed, lowercased
    primary: Optional[str]   # the primary token found, if any
    rungs: Tuple[str, ...]   # rung tokens found
    unknown: Tuple[str, ...] # tokens not in ALL_KNOWN_TOKENS
    malformed: bool          # True if parens or shape malformed


@dataclass
class Block:
    index: int             # 0-indexed sequence
    title: Optional[str]   # H2 title or None
    header_start_line: int # 1-indexed
    content_start_line: int
    headers: List[HeaderField] = field(default_factory=list)
    content: str = ""
    # (1-indexed line, the distinct LINE_BREAKS characters in it) for
    # each header or delimiter line that contains one.
    odd_breaks: List[Tuple[int, str]] = field(default_factory=list)


def _split_lines(text: str) -> List[str]:
    """Split at LF, CRLF and CR only."""
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _fenced_lines(lines: List[str], lenient: bool) -> Set[int]:
    """Indices of the lines that belong to a closed fenced code block.

    The strict reading follows the markdown rules. In the lenient one any
    blank may follow a closing fence, and an indented fence line without
    a language name opens nothing: it may close a fence that began on the
    line of a list marker.
    """
    closes = _FENCE_BARE_RE if lenient else _FENCE_CLOSE_RE
    # Bottom up, so that each opening line finds its closing line without
    # a search to the end of the text. ``closers`` holds, per character,
    # the (line, length) of the closing lines below, the nearest last;
    # one that is no longer than a nearer one can never be needed.
    closing: Dict[int, int] = {}
    closers: Dict[str, List[Tuple[int, int]]] = {"`": [], "~": []}
    for i in range(len(lines) - 1, -1, -1):
        m = _FENCE_OPEN_RE.match(lines[i])
        if not m:
            continue
        run = m.group(1)
        below = closers[run[0]]
        bare = closes.match(lines[i])
        if not (lenient and bare and lines[i][0] == " "):
            for end, length in reversed(below):
                if length >= len(run):
                    closing[i] = end
                    break
        if bare:
            while below and below[-1][1] <= len(run):
                below.pop()
            below.append((i, len(run)))

    fenced: Set[int] = set()
    i = 0
    while i < len(lines):
        end = closing.get(i, i)
        if end > i:
            fenced.update(range(i, end + 1))
        i = end + 1
    return fenced


def _is_delimiter(line: str) -> bool:
    return bool(_BLOCK_H2_RE.match(line) or _BLOCK_SEP_RE.match(line))


def _views(line: str) -> List[str]:
    """The line itself, and the lines that some programs show for it."""
    if not LINE_BREAK_RE.search(line):
        return [line]
    return [line] + LINE_BREAK_RE.split(line)


def _tagged_blocks(lines: List[str]) -> List[int]:
    """Indices of the delimiters with a tag or checker below them."""
    found: List[int] = []
    # Bottom up. For the lines below: does a header area that begins
    # there, or one that goes on there, hold a tag or checker?
    begins = goes_on = False
    for i in range(len(lines) - 1, -1, -1):
        views = _views(lines[i])
        headers = [m for m in map(_HEADER_RE.match, views) if m]
        tagged = any(
            m.group(1).lower() != "tag" or _TAG_START_RE.match(m.group(2))
            for m in headers)
        if (tagged or begins) and any(map(_is_delimiter, views)):
            found.append(i)
        if lines[i].strip():
            begins = goes_on = tagged or (bool(headers) and goes_on)
        else:
            goes_on = False
    found.reverse()
    return found


def _quoted_lines(lines: List[str]) -> Set[int]:
    """Indices of the lines that every reading puts in a closed code fence.

    An answer that was cut off leaves its fence open, and the fences of
    the blocks below must not be paired with it. So the text is read in
    pieces that end where a tagged block begins. But if that block is
    only quoted, the line that closes the fence around it would open one
    in its piece, so the text is also read as a whole. Both are done
    strictly and leniently. A wrong guess can then show a quoted heading,
    but it takes the same mistake in all four to hide a real one.
    """
    begins = _tagged_blocks(lines)
    quoted = set(range(len(lines)))
    for lenient in (False, True):
        pieces: Set[int] = set()
        for start, end in zip([0] + begins, begins + [len(lines)]):
            pieces.update(
                start + i for i in _fenced_lines(lines[start:end], lenient))
        quoted &= pieces & _fenced_lines(lines, lenient)
    # With a LINE_BREAKS character in it, the line may open a fence too.
    return quoted.difference(begins)


def _breaks_delimiter(line: str) -> bool:
    """True if a LINE_BREAKS character sits inside a delimiter line, or
    if the line would hold a delimiter were the character a line end."""
    if not LINE_BREAK_RE.search(line):
        return False
    if _is_delimiter(line):
        return bool(LINE_BREAK_RE.search(line.strip()))
    return any(_is_delimiter(part) for part in LINE_BREAK_RE.split(line))


def _breaks_header(line: str) -> bool:
    """True if a line in the header area of a block has a LINE_BREAKS
    character in it and is a header, or would hold one were the character
    a line end."""
    return bool(LINE_BREAK_RE.search(line)) and any(
        map(_HEADER_RE.match, _views(line)))


def split_blocks(text: str) -> List[Block]:
    """Split ``text`` into blocks bounded by H2 lines or ---BLOCK---.

    If no delimiter is found at the start, the whole stream is one
    unnamed block starting at line 1.
    """
    lines = _split_lines(text)
    quoted = _quoted_lines(lines)
    starts: List[Tuple[int, Optional[str]]] = []
    odd_lines: List[int] = []
    for i, line in enumerate(lines):
        if i in quoted:
            continue
        if _breaks_delimiter(line):
            odd_lines.append(i)
        m = _BLOCK_H2_RE.match(line)
        if m:
            starts.append((i, m.group(1).strip()))
            continue
        if _BLOCK_SEP_RE.match(line):
            starts.append((i, None))
            continue
    if not starts or starts[0][0] != 0:
        starts.insert(0, (0, None))
        # Remove the duplicate at 0 if the first real delimiter was at 0.
        if len(starts) > 1 and starts[1][0] == 0:
            starts.pop(0)

    blocks: List[Block] = []
    next_odd = 0
    for idx, (li, title) in enumerate(starts):
        end = starts[idx + 1][0] if idx + 1 < len(starts) else len(lines)
        # The delimiter line itself is NOT part of the block content
        # unless the block has no delimiter (unnamed first block).
        body_start = li + 1 if _is_delimiter(lines[li]) else li
        block_lines = lines[body_start:end]

        headers, header_end_rel, odd = _parse_headers(block_lines, body_start)
        while next_odd < len(odd_lines) and odd_lines[next_odd] < end:
            odd.add(odd_lines[next_odd])
            next_odd += 1
        content_start = body_start + header_end_rel
        content_lines = lines[content_start:end]
        content = "\n".join(content_lines).strip()

        blocks.append(Block(
            index=idx,
            title=title,
            header_start_line=body_start + 1,
            content_start_line=content_start + 1,
            headers=headers,
            content=content,
            odd_breaks=[
                (i + 1, "".join(dict.fromkeys(LINE_BREAK_RE.findall(lines[i]))))
                for i in sorted(odd)
            ],
        ))
    return blocks


def _parse_headers(
    body_lines, body_start
) -> Tuple[List[HeaderField], int, Set[int]]:
    """Parse header fields from the top of a block body.

    Returns (headers, relative_offset_of_first_content_line,
    indices_of_header_lines_with_a_LINE_BREAKS_character).
    """
    headers: List[HeaderField] = []
    odd: Set[int] = set()
    i = 0
    seen_non_header = False
    for i, line in enumerate(body_lines):
        if line.strip() == "":
            # Blank line ends headers. Content starts on the NEXT line.
            if headers:
                return headers, i + 1, odd
            # No headers found yet; treat the blank as content-adjacent
            # whitespace and continue scanning.
            continue
        if _breaks_header(line):
            odd.add(body_start + i)
        m = _HEADER_RE.match(line)
        if m:
            if seen_non_header:
                # Headers must be at the top of the block; after
                # content starts, no more headers.
                return headers, _first_nonblank(body_lines), odd
            headers.append(HeaderField(
                key=m.group(1).lower(),
                value=m.group(2).strip(),
                line_no=body_start + i + 1,
            ))
            continue
        # First non-header, non-blank line -> content starts here.
        return headers, i, odd
    return headers, len(body_lines), odd


def _first_nonblank(lines: List[str]) -> int:
    for i, line in enumerate(lines):
        if line.strip() != "":
            return i
    return len(lines)


def parse_tag(raw: str) -> ParsedTag:
    """Parse a tag string. ``raw`` is the value AFTER ``tag:``."""
    stripped = raw.strip()
    m = _TAG_SHAPE_RE.match(stripped)
    if not m:
        return ParsedTag(
            raw=raw, tokens=(), primary=None,
            rungs=(), unknown=(), malformed=True,
        )
    inner = m.group(1).strip()
    if not inner:
        return ParsedTag(
            raw=raw, tokens=(), primary=None,
            rungs=(), unknown=(), malformed=True,
        )
    toks = tuple(t.strip().lower() for t in inner.split(","))
    if any(t == "" for t in toks):
        return ParsedTag(
            raw=raw, tokens=toks, primary=None,
            rungs=(), unknown=(), malformed=True,
        )
    primary: Optional[str] = None
    for t in toks:
        if t in PRIMARY_TOKENS:
            primary = t
            break
    rungs = tuple(t for t in toks if t in RUNG_TOKENS)
    # unknown includes any token that is not a known primary, not a
    # known rung, and not an unknown rung-N (which gets its own RT).
    unknown = tuple(
        t for t in toks
        if t not in ALL_KNOWN_TOKENS and not t.startswith("rung-")
    )
    return ParsedTag(
        raw=raw, tokens=toks, primary=primary,
        rungs=rungs, unknown=unknown, malformed=False,
    )


def unknown_rungs(parsed: ParsedTag) -> Tuple[str, ...]:
    """Rung-N tokens that are not in RUNG_TOKENS."""
    return tuple(
        t for t in parsed.tokens
        if t.startswith("rung-") and t not in RUNG_TOKENS
    )


def word_count(text: str) -> int:
    """Rough word count: whitespace-separated non-empty tokens."""
    return sum(1 for w in text.split() if w)
