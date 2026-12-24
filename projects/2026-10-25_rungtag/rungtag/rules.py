"""Rule registry and scan function for rungtag.

A substantive block in a reasoning transcript should name the depth
of reasoning that produced it, and that name must be internally
consistent: a block that claims ``iterated`` must either name its
checker on the same block or be listed in the ``checks:`` header of
the block that reviewed it; a block that claims ``rung-3`` must claim
``iterated`` so there is a loop that could cause-check the
counterfactual claim.

Rules
-----
Thirteen rules under the prefix ``RT-``. Each one is documented in the
project README; the shared contract test asserts every registry id
appears there.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Set

from .patterns import (
    ALL_KNOWN_TOKENS,
    Block,
    HeaderField,
    LINE_BREAK_RE,
    PRIMARY_TOKENS,
    ParsedTag,
    RUNG_REQUIRES,
    RUNG_TOKENS,
    parse_tag,
    split_blocks,
    unknown_rungs,
    word_count,
)
from .textnorm import is_self_role, named
from .types import Finding, Rule, ScanResult, Severity, rollup


ALL_RULES: List[Rule] = [
    Rule(
        id="RT-001",
        severity=Severity.HIGH,
        title="substantive block has no tag header",
        description=(
            "A block whose content word count is at least the "
            "SUBSTANTIVE threshold (default 40) should declare a "
            "reasoning-depth tag. An untagged substantive block "
            "cannot be reasoned about by downstream honesty checks."
        ),
    ),
    Rule(
        id="RT-002",
        severity=Severity.HIGH,
        title="iterated tag claimed without a checker named",
        description=(
            "A tag that includes ``iterated`` or "
            "``reasoning-iterated`` claims a maker-checker loop "
            "actually ran. The block must therefore name its "
            "checker in a ``checker:`` or ``checker_role:`` header, "
            "or another block that names a checker must list it in "
            "``checks:``. A blank or a word such as ``none`` names "
            "nobody."
        ),
    ),
    Rule(
        id="RT-003",
        severity=Severity.MEDIUM,
        title="malformed tag",
        description=(
            "The tag string does not match the grammar "
            "``( TOKEN (, TOKEN)* )`` with at least one token, "
            "or contains an empty token slot."
        ),
    ),
    Rule(
        id="RT-004",
        severity=Severity.HIGH,
        title="rung dimension without required base",
        description=(
            "``rung-2`` requires ``reasoning`` (or an iterated "
            "variant) in the same tuple. ``rung-3`` requires "
            "``iterated`` or ``reasoning-iterated``. A rung "
            "claim without the base it extends is self-awarded."
        ),
    ),
    Rule(
        id="RT-005",
        severity=Severity.MEDIUM,
        title="short block tagged reasoning or iterated",
        description=(
            "A block below the TRIVIAL word threshold (default 15) "
            "is unlikely to require extended deliberation. A block "
            "that short tagged ``reasoning`` or ``iterated`` is "
            "probably overclaiming."
        ),
    ),
    Rule(
        id="RT-006",
        severity=Severity.MEDIUM,
        title="duplicate tag header in block",
        description=(
            "A block carries more than one ``tag:`` header. The "
            "intent is ambiguous; the convention is one tag per "
            "block."
        ),
    ),
    Rule(
        id="RT-007",
        severity=Severity.MEDIUM,
        title="unknown rung dimension",
        description=(
            "A token of the form ``rung-N`` is present where N is "
            "not in the taxonomy (1, 2, or 3). The Pearl ladder "
            "stops at rung-3."
        ),
    ),
    Rule(
        id="RT-008",
        severity=Severity.MEDIUM,
        title="unknown primary token",
        description=(
            "The tag contains a token that is neither a known "
            "primary (``normal`` / ``reasoning`` / ``iterated`` / "
            "``reasoning-iterated``) nor a rung dimension."
        ),
    ),
    Rule(
        id="RT-009",
        severity=Severity.MEDIUM,
        title="iterated tag without reasoning in the same tuple",
        description=(
            "``iterated`` without ``reasoning`` in the same tuple "
            "is ambiguous; ``reasoning-iterated`` is the single "
            "canonical token for an iterated reasoning pass."
        ),
    ),
    Rule(
        id="RT-010",
        severity=Severity.MEDIUM,
        title="normal combined with a non-trivial depth token",
        description=(
            "``normal`` names a single-pass, routine output and is "
            "mutually exclusive with ``reasoning``, ``iterated``, "
            "and ``reasoning-iterated``. A tuple that pairs "
            "``normal`` with any of those is self-contradictory: "
            "``parse_tag`` picks the first primary so a consumer "
            "reading ``pt.primary`` can see a different reasoning "
            "depth than a consumer reading the raw tag."
        ),
    ),
    Rule(
        id="RT-011",
        severity=Severity.MEDIUM,
        title="checker not tied to the block it checked",
        description=(
            "A ``checks:`` item matches no block, matches several, "
            "or points at its own block; or a block has ``checks:`` "
            "but names no checker; or it has a ``checker:`` or "
            "``checker_role:`` header but neither a tag nor "
            "``checks:``, so nothing says what was checked."
        ),
    ),
    Rule(
        id="RT-012",
        severity=Severity.HIGH,
        title="the maker is named as the checker",
        description=(
            "A ``checker:`` or ``checker_role:`` value such as "
            "``self`` or ``maker`` on a block with an iterated tag "
            "or a ``checks:`` header. A checker is somebody other "
            "than the maker of the work."
        ),
    ),
    Rule(
        id="RT-013",
        severity=Severity.MEDIUM,
        title="hidden line break in a header line",
        description=(
            "A header or delimiter line contains a character that "
            "some programs show as a line break (vertical tab, form "
            "feed, U+001C to U+001E, U+0085, U+2028, U+2029). A "
            "reader may see two lines where this linter reads one."
        ),
    ),
]


REGISTRY = ALL_RULES

_RULE_BY_ID = {r.id: r for r in ALL_RULES}

# A checks: item of this form is a block number, never a title.
_LABEL_RE = re.compile(r"^block\[[0-9]+\]\Z")


# Thresholds (words) for substantive vs trivial blocks. A caller can
# override these when invoking ``scan``.
DEFAULT_SUBSTANTIVE = 40
DEFAULT_TRIVIAL = 15


def _q(value) -> str:
    if value is None:
        return "None"
    return "'" + str(value) + "'"


def _qlist(values) -> str:
    """Render a sequence of strings without Python repr-escaping."""
    return "[" + ", ".join(_q(v) for v in values) + "]"


def _hit(rule_id: str, message: str, where: str) -> Finding:
    rule = _RULE_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        message=message,
        where=where,
    )


def _tag_headers(block: Block) -> List[HeaderField]:
    return [h for h in block.headers if h.key == "tag"]


def _is_iterated(pt: ParsedTag) -> bool:
    return "iterated" in pt.tokens or "reasoning-iterated" in pt.tokens


def _checker_values(block: Block) -> List[str]:
    return [h.value for h in block.headers
            if h.key in ("checker", "checker_role")]


def _checkers_named(block: Block) -> List[str]:
    """The checker values that name somebody, self roles included.

    A value with a hidden line break names nobody: it may be two
    headers on one line, and RT-013 reports it.
    """
    return [v for v in _checker_values(block)
            if named(v) and not LINE_BREAK_RE.search(v)]


def _checks_items(block: Block) -> List[str]:
    """The distinct items of the ``checks:`` headers, in order."""
    return list(dict.fromkeys(
        item.strip() for h in block.headers if h.key == "checks"
        for item in h.value.split(",")
    ))


def _names(block: Block) -> List[str]:
    """The ``checks:`` items that refer to this block."""
    names = [f"block[{block.index}]"]
    if block.title and not _LABEL_RE.match(block.title):
        names.append(block.title)
    return names


def _item_problem(matches: List[int], own: int) -> Optional[str]:
    """Why a ``checks:`` item does not name exactly one other block."""
    if not matches:
        return ("matches no block (a title that contains a comma can be "
                "given only as block[N])")
    if len(matches) > 1:
        return f"matches {len(matches)} blocks; use block[N] to name one"
    if matches[0] == own:
        return "points at its own block"
    return None


def scan(
    text: str,
    substantive: int = DEFAULT_SUBSTANTIVE,
    trivial: int = DEFAULT_TRIVIAL,
) -> ScanResult:
    """Run every rule on ``text`` and return a ScanResult.

    ``text`` is the full input stream (markdown or plain text). The
    parser splits on H2 lines and ``---BLOCK---`` markers.
    """
    blocks = split_blocks(text)
    findings: List[Finding] = []

    # Pass 1: which blocks each checker reviewed. A checker counts only
    # for the blocks that its `checks:` header lists; otherwise one
    # decorative checker block would switch RT-002 off for the whole
    # file.
    blocks_named: Dict[str, List[int]] = {}
    checked_by: Dict[str, List[int]] = {}
    for b in blocks:
        for name in _names(b):
            blocks_named.setdefault(name, []).append(b.index)
        if any(not is_self_role(v) for v in _checkers_named(b)):
            for item in _checks_items(b):
                checked_by.setdefault(item, []).append(b.index)

    for b in blocks:
        where = f"block[{b.index}]"
        tag_headers = _tag_headers(b)
        parsed = [parse_tag(h.value) for h in tag_headers]
        content_words = word_count(b.content)
        checkers = _checkers_named(b)
        checks = _checks_items(b)
        # A block cannot check itself.
        is_checked = any(
            i != b.index
            for name in _names(b) for i in checked_by.get(name, ())
        )

        # RT-006: duplicate tag header
        if len(tag_headers) > 1:
            findings.append(_hit(
                "RT-006",
                f"block has {len(tag_headers)} tag headers; "
                f"the convention is one tag per block",
                where,
            ))

        # RT-013: hidden line break in a header or delimiter line
        for line_no, chars in b.odd_breaks:
            findings.append(_hit(
                "RT-013",
                f"line {line_no} contains "
                f"{_qlist(f'U+{ord(c):04X}' for c in chars)}, which some "
                f"programs show as a line break; here it does not end "
                f"the line",
                where,
            ))

        # RT-011: a checker that is not tied to the block it checked
        for item in checks:
            problem = _item_problem(blocks_named.get(item, []), b.index)
            if problem:
                findings.append(_hit(
                    "RT-011", f"checks: item {_q(item)} {problem}", where,
                ))
        if checks and not checkers:
            findings.append(_hit(
                "RT-011",
                "block has checks: but names no checker (checker: or "
                "checker_role: header)",
                where,
            ))
        if _checker_values(b) and not tag_headers and not checks:
            findings.append(_hit(
                "RT-011",
                "block has a checker header but neither a tag nor "
                "checks:, so nothing says what was checked",
                where,
            ))

        # RT-012: the maker named as the checker
        self_roles = [v for v in checkers if is_self_role(v)]
        if self_roles and (checks or any(map(_is_iterated, parsed))):
            findings.append(_hit(
                "RT-012",
                f"checker {_qlist(self_roles)} is the maker of the work; "
                f"a checker is somebody else",
                where,
            ))

        # If no tag header, RT-001 fires for substantive blocks.
        if not tag_headers:
            if content_words >= substantive:
                findings.append(_hit(
                    "RT-001",
                    f"substantive block (word count {content_words}) "
                    f"has no tag header",
                    where,
                ))
            # No tag to inspect further.
            continue

        # Every tag header is inspected, so that a harmless first one
        # does not hide the claim of a second.
        for tag_h, pt in zip(tag_headers, parsed):
            # RT-003: malformed tag
            if pt.malformed:
                findings.append(_hit(
                    "RT-003",
                    f"malformed tag {_q(tag_h.value)}; expected "
                    f"'(TOKEN(, TOKEN)*)' with non-empty tokens",
                    where,
                ))
                continue

            # RT-008: unknown primary token (any token not in
            # ALL_KNOWN_TOKENS and not a rung-N shape).
            if pt.unknown:
                findings.append(_hit(
                    "RT-008",
                    f"tag contains unknown token(s) {_qlist(pt.unknown)}; "
                    f"known primary tokens: {_qlist(sorted(PRIMARY_TOKENS))}",
                    where,
                ))

            # RT-010: 'normal' alongside a non-trivial depth token in the
            # same tuple. parse_tag picks the FIRST primary, so a reader
            # of pt.primary sees one depth while the raw tag claims
            # another; the semantic contradiction has to fire on either
            # ordering.
            if "normal" in pt.tokens:
                contradictions = tuple(
                    t for t in ("reasoning", "iterated", "reasoning-iterated")
                    if t in pt.tokens
                )
                if contradictions:
                    findings.append(_hit(
                        "RT-010",
                        f"tag contains 'normal' with "
                        f"{_qlist(contradictions)}; 'normal' is mutually "
                        f"exclusive with non-trivial depth tokens",
                        where,
                    ))

            # RT-007: unknown rung dimension (rung-N with N not in 1..3).
            urungs = unknown_rungs(pt)
            if urungs:
                findings.append(_hit(
                    "RT-007",
                    f"unknown rung dimension(s) {_qlist(urungs)}; "
                    f"accepted: {_qlist(sorted(RUNG_TOKENS))}",
                    where,
                ))

            # RT-004: rung dimension without required base.
            # Once per rung: each message lists every token of the tag.
            for r in dict.fromkeys(pt.rungs):
                required = RUNG_REQUIRES.get(r, frozenset())
                if required and not any(t in pt.tokens for t in required):
                    findings.append(_hit(
                        "RT-004",
                        f"rung dimension {_q(r)} requires one of "
                        f"{_qlist(sorted(required))} in the same tuple; "
                        f"got tokens {_qlist(pt.tokens)}",
                        where,
                    ))

            # RT-002: iterated without a checker named.
            is_iterated = _is_iterated(pt)
            if is_iterated and not checkers and not is_checked:
                findings.append(_hit(
                    "RT-002",
                    f"tag claims iterated/reasoning-iterated but no "
                    f"checker is named (checker: or checker_role: "
                    f"header) and no block that names a checker lists "
                    f"this block in checks:",
                    where,
                ))

            # RT-005: short block tagged reasoning/iterated.
            if content_words < trivial and (
                pt.primary in ("reasoning", "iterated", "reasoning-iterated")
                or is_iterated
            ):
                findings.append(_hit(
                    "RT-005",
                    f"short block (word count {content_words}, below "
                    f"trivial threshold {trivial}) tagged "
                    f"{_q(pt.primary)}; probable overclaim",
                    where,
                ))

            # RT-009: iterated present but not reasoning-iterated and
            # without reasoning sibling in tuple.
            if (
                "iterated" in pt.tokens
                and "reasoning" not in pt.tokens
                and "reasoning-iterated" not in pt.tokens
            ):
                findings.append(_hit(
                    "RT-009",
                    f"tag has 'iterated' alone; prefer "
                    f"'reasoning-iterated' or '(reasoning, iterated)'",
                    where,
                ))

    return ScanResult(findings=findings, verdict=rollup(findings))
