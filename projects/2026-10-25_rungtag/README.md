# rungtag

**Reasoning-depth-tag linter** for text streams. One file; a parser that splits a
transcript into blocks; a tag grammar `(TOKEN(, TOKEN)*)`; thirteen rules under `RT-NNN`
that catch the real failure modes - a substantive block with no tag, an iterated tag
claimed with no checker named or with the maker as its own checker, a Pearl-ladder
`rung-3` claim with no iterated loop that could cause-check it, overclaims on blocks too
short to require the depth they declare.

## The problem it solves

Chain-of-thought faithfulness is a 2026 research cluster. The FaithCoT-Bench
benchmark (ICLR 2026) measures instance-level faithfulness across model families;
arXiv 2603.26410 (*Why Models Know But Don't Say*) and arXiv 2605.24286 (*Faithfulness
as Information Flow*) document the gap between a reasoning model's visible chain of
thought and the computation that produced its answer. One pragmatic mitigation is a
reasoning-depth tag discipline: ask a worker to name the depth of reasoning it just
did, and run a linter that refuses the inconsistencies which would otherwise go
unnoticed.

Sibling tool `envelope` enforces this discipline at the structured-JSON return-surface
layer (`envelope`'s `ENV-002`). `rungtag` enforces it at the free-text layer: scan a
markdown or plain-text transcript, flag the untagged substantive blocks, the
self-awarded iterated claims, the malformed tag strings, the ill-grounded rung-N
claims, and the overclaims on blocks too short to require their depth.

## Install and run

Python 3.9 or later. No third-party dependencies.

```
python -m pip install -e .
python -m rungtag path/to/transcript.md
```

Flags:

- `--json` emit a JSON report on stdout
- `--strict` include INFO-severity findings and count them: any finding returns a
  non-zero rc, and an INFO finding makes the verdict `needs-attention` (no rule is INFO
  today)
- `--include-info` include INFO-severity findings; they change neither the rc nor the
  verdict
- `--disable RULE` suppress a rule id (repeatable); an unknown id is a usage error
- `--substantive N` override the substantive-block word-count threshold
- `--trivial N` override the trivial-block (overclaim) word-count threshold
- `--print-rules` print the rule registry and exit
- `--help` / `--version`

Return codes:

- `0` clean
- `1` MEDIUM findings, or an INFO finding with `--strict`
- `2` any HIGH finding, unreadable input (missing, or not UTF-8), a usage error, or an
  internal error

The file is read as UTF-8, with or without a byte order mark, and with LF, CRLF or CR line
ends.

## Library use

```python
import rungtag

text = rungtag.load_path("transcript.md")
result = rungtag.scan(text)
print(result.verdict)             # Verdict.HEALTHY / NEEDS_ATTENTION / UNHEALTHY

# Parse a single tag:
pt = rungtag.parse_tag("(reasoning, rung-2)")
print(pt.primary, pt.rungs)        # 'reasoning' ('rung-2',)

# Inspect blocks directly:
for block in rungtag.split_blocks(text):
    print(block.index, block.title, len(block.content.split()))
```

The public API:

| Export | What it is |
|---|---|
| `__version__` | semver string |
| `Severity` | enum: HIGH / MEDIUM / LOW / INFO |
| `Verdict` | enum: healthy / needs-attention / unhealthy / unknown |
| `Finding` | dataclass for one rule hit |
| `ScanResult` | dataclass carrying findings and a verdict |
| `Rule` | one entry in the rule registry |
| `ALL_RULES` | the rule registry (a list of Rule objects) |
| `PRIMARY_TOKENS` | frozenset of accepted primary tag tokens |
| `RUNG_TOKENS` | frozenset of accepted rung-N tokens |
| `scan(text, substantive, trivial)` | rules check |
| `parse_tag(raw)` | parse a tag string |
| `split_blocks(text)` | parse blocks from a transcript |
| `load_path(path)` | read a UTF-8 file; raises `OSError` when it cannot be read |
| `load(path_or_text)` | read a path or return a string unchanged |

`load()` cannot tell a mistyped path from a transcript: it returns the path as text, and
scanning that text finds nothing wrong. Use `load_path()` for anything meant to be a path.

## Block and tag grammar

Blocks are delimited by markdown H2 lines (`## title`) or the explicit `---BLOCK---`
separator. Within the first consecutive non-blank lines of a block (its header area),
any line matching `^(tag|checker|checker_role|checks):\s*(.+)$` is a header field; the key
may be written in any case (`Tag:`). Content begins at the first blank line or at the first
non-header line.

A `## ` or `---BLOCK---` line inside a closed fenced code block is quoted text and starts no
block. A fence opens with up to three spaces and at least three backticks or tildes. The
next line that holds nothing but a fence of the same character, at least as long, closes it.
A fence that is never closed hides nothing.

An answer that was cut off leaves its fence open. So a line of this kind always starts a
block, even in a fence, if a `checker:`, `checker_role:` or `checks:` header or a tag of this
convention stands below it. Such a tag begins with `(` or, after any quotes, underscores or
other marks, with `normal`, `reasoning`, `iterated` or `rung-N`. And where the fences of a
text can be paired in more than one way, a line counts as quoted only if each way that the
tool tries says so.

Tag strings have the form:

```
tag: (TOKEN(, TOKEN)*)
```

Primary tokens:

- `normal` single-pass, routine
- `reasoning` extended deliberation
- `iterated` a maker-checker loop was executed (prefer `reasoning-iterated`)
- `reasoning-iterated` canonical compound

Rung dimensions (optional, Pearl ladder):

- `rung-1` associative / pattern recognition
- `rung-2` interventional - requires `reasoning` (or an iterated variant) in the tuple
- `rung-3` counterfactual - requires `iterated` or `reasoning-iterated` in the tuple

## Naming the checker

A block with an iterated tag names its checker in one of two ways. Either it carries
`checker:` or `checker_role:` itself, or the block that holds the review names the checker
and lists what it checked:

```
## Analysis
tag: (reasoning-iterated)

...

## Review
tag: (normal)
checker_role: reviewer
checks: Analysis
```

`checks: ITEM(, ITEM)*` takes exact block titles or `block[N]`, the zero-based number that
findings show. A title is safer than a number counted by hand, because a quoted block with a
tag has a number too. A title that contains a comma can be given only as `block[N]`. The listed
block may come before or after the review. A title that several blocks share stands for all
of them, and `RT-011` reports it. A block cannot check itself.

A checker counts for the block that names it and for the blocks that it lists. These values,
in any case, name nobody:
`none`, `null`, `n/a`, `na`, `-`, `tbd`, `?`, `unknown`, and a value that shows nothing on
screen. These name the maker and not a checker: `maker`, `self`, `author`, `worker`, `same`,
`me`.

## The rules

| id | severity | title |
|---|---|---|
| `RT-001` | HIGH | substantive block has no tag header |
| `RT-002` | HIGH | iterated tag claimed, no checker named on the block, and no block with a checker lists it in `checks:` |
| `RT-003` | MEDIUM | malformed tag |
| `RT-004` | HIGH | rung dimension without the required base in the same tuple |
| `RT-005` | MEDIUM | short block tagged `reasoning` or `iterated` (overclaim) |
| `RT-006` | MEDIUM | duplicate tag header in block |
| `RT-007` | MEDIUM | unknown rung dimension (e.g. `rung-4`) |
| `RT-008` | MEDIUM | unknown primary token |
| `RT-009` | MEDIUM | `iterated` present without `reasoning` in the same tuple |
| `RT-010` | MEDIUM | `normal` combined with `reasoning` / `iterated` / `reasoning-iterated` |
| `RT-011` | MEDIUM | checker not tied to the block it checked: a `checks:` item that matches no block, several blocks or its own block; `checks:` without a checker; a `checker:` or `checker_role:` header with neither a tag nor `checks:` |
| `RT-012` | HIGH | the maker (`self`, `maker`, ...) is named as the checker, on a block with an iterated tag or `checks:` |
| `RT-013` | MEDIUM | a header or delimiter line contains a character that some programs show as a line break (vertical tab, form feed, U+001C to U+001E, U+0085, U+2028, U+2029) |

The rules about tags look at every `tag:` header of a block, not only at the first.

`RT-013` is there because one line can look like two. Only LF, CRLF and CR end a line here,
so `tag: (iterated)<U+2028>checker: x` is one malformed tag and names no checker. The rule
also fires when such a character keeps a heading or header from standing at the start of its
line. At the very end of a heading or `---BLOCK---` line it hides nothing and is not
reported.

Rule bodies live in `rungtag/rules.py`; the registry is `rungtag.ALL_RULES`.

`RT-010` closes a bypass of the overclaim and iterated-grounding rules: `parse_tag`
reports the first primary token it encounters, so a tuple like `(normal, reasoning-iterated)`
leaves `pt.primary == "normal"` while the raw tag still claims the maker-checker loop
ran. A reader of `pt.primary` sees a routine pass; a reader of the raw tag sees an
iterated one. `RT-010` fires on the contradiction directly, regardless of the token
order.

## Honest scope

What this does:

- Splits a text stream into blocks and reads the `tag:`, `checker:`, `checker_role:` and
  `checks:` headers of each.
- Flags thirteen named inconsistencies by rule id.
- Prints an ASCII-safe text report (everything outside printable ASCII, line breaks and tabs
  included, rendered as `<U+XXXX>`) or a JSON report.

What this does not do:

- Does not verify that a tag is truthful. A worker that lies about doing a
  reasoning pass passes `RT-001`. The linter checks that the tag is internally
  consistent, not that the computation behind it was faithful. A clean run is
  **origin-valid, content-unverified**, never **verified-safe**.
- Does not verify that a named checker exists or did the work. The word lists match whole
  values only, so `maker-agent-7` counts as a checker.
- Does not score chain-of-thought faithfulness. That is a benchmark problem
  (FaithCoT-Bench and sibling work); this linter sits upstream of it and
  catches the easy inconsistencies before anyone has to run a benchmark.
- Does not render markdown or process its full syntax; apart from fenced code
  blocks it reads lines and matches a small set of regular expressions.
- Cannot always tell which fence lines belong together: after an answer that was cut off,
  with a stray fence line, with a fence inside a fence of the same length, in a transcript
  that is wrapped whole in a fence, or, rarely, in a list, after a fence that opens on the
  line of the list marker or closes with four or more spaces in front. Any number of headings without a tag below such a place can then count as quoted
  text, and `RT-001` does not report them.
- Cannot tell a quoted review from a real one. A review form in a code fence that has a
  `checker:` or `checker_role:` header vouches for the blocks it names in `checks:`, even if
  nobody filled it in. Indent the lines of the form by four spaces; then they are plain text.
- Does not translate findings into enforcement actions. That belongs to a policy
  engine; this project is the shape and the discipline it enforces, not the gate.

False-positive modes:

- `RT-001` fires on any untagged block above the substantive threshold. A caller
  with a different convention (e.g. tag-at-footer) should either reshape the
  transcript or `--disable RT-001`. Quoted words count too, so a short section with a long
  code example can be reported.
- `RT-005` uses a word-count heuristic; a dense technical block below the trivial
  threshold tagged `reasoning` is a false positive. Tune `--trivial`.
- `RT-011` fires when a block opens with a line such as `Checks: 12 passed` that was never
  meant as a header. Put an ordinary line in front of it, or a blank line after the headers.
- `Tag: v1.2.0` or `Checker: please see below` in the first lines of a section are read as
  headers (`RT-003`, `RT-011`).
- A quoted block with a tag or a checker header is checked like any other. That includes
  settings such as `Checks:` or `checker:` below a `## ` comment. A reviewer who quotes the
  reviewed block gives its title to two blocks (`RT-011`), and a review that names the block by
  number leaves the copy without a checker (`RT-002`). Indenting the quoted lines by four
  spaces helps here too.
- A `## ` line in a closed fence can start a block whenever the fence lines of the text can be
  paired in another way too. That is so if a block with a tag or a checker header is quoted in
  the same fence or above it, if an answer above it was cut off, if the fence or one above it is indented and names no
  language, or if a fence above it opens on the line of a list marker. Indenting the `## `
  line by four spaces helps here too.
- `RT-012` fires on a reviewer whose role really is called "author" or "worker".
- `RT-013` fires on a form feed in front of a heading, as left by some page-based exports.

## Changes in 0.2.1

- The message for a file that cannot be opened gives the reason in the words of the system.
  Before, it gave only the name of a Python class, such as `PermissionError`. The return code
  stays 2.

## Changes in 0.2.0

Transcripts that passed 0.1.0 can fail now. In particular, one checker block no longer
answers for the whole file: until it lists the blocks it checked in `checks:`, each iterated
block without a checker of its own gives `RT-002` and rc 2.

- New header `checks:` and new rules `RT-011`, `RT-012` and `RT-013`.
- A checker such as `none` or an invisible character names nobody (`RT-002`), and `self` or
  `maker` is refused (`RT-012`).
- A rung that is repeated in one tag gives one `RT-004`, not one for each time.
- A second `tag:` header is checked like the first. `RT-006` is MEDIUM instead of LOW; the
  return code stays 1.
- `Tag:`, `Checker:` and `Checker_role:` are headers in any case. A tag written that way no
  longer counts as missing, and it is checked, so a line such as `Tag: v1.2.0` can give
  `RT-003`.
- A byte order mark no longer causes findings.
- A heading without a tag in a closed fenced code block starts no block, apart from the cases
  under "Honest scope". The quoted words now count for the section around them, which can give
  `RT-001`.
- Lines end at LF, CRLF and CR only.
- `load_path()` is new and raises when the file cannot be read.
- The text report shows line breaks and tabs from the input as `<U+000A>` and `<U+0009>`.
- An internal error, a file that cannot be opened and an unknown rule id for `--disable` give
  rc 2. An internal error does so even when stderr is closed or cannot be written. A report
  that stdout does not take is an internal error too.
  `--strict` now has an effect, on INFO findings.
- Building from source needs setuptools 77.0.3 or later: the licence is declared in the
  form that replaces the one setuptools has deprecated.

## How it is made

This project is produced by **a human-machine hybrid intelligence** under a
maker-checker discipline. The tag taxonomy (normal / reasoning / iterated /
reasoning-iterated) and the rung ladder (rung-1 associative, rung-2 interventional,
rung-3 counterfactual) are drawn from the small vocabulary that appears in
several publicly documented reasoning-depth-tag conventions and the parallel
reasoning-depth vocabulary in the FaithCoT-Bench public materials (ICLR 2026). The rung ladder itself is cited to
Pearl, *The Book of Why*, chapter 1. The faithfulness motivation (a reasoning
depth that does not match the computation) is converged in multiple 2026 sources:
*Why Models Know But Don't Say* (arXiv 2603.26410), *Faithfulness as Information
Flow* (arXiv 2605.24286), *Measuring and curing reasoning rigidity* (arXiv
2603.22816), and the FaithCoT-Bench paper and benchmark. No reference
implementation from any named repository was read, vendored, or mirrored.
**Not affiliated with or endorsed by** the authors of any paper, the authors of
the FaithCoT-Bench benchmark, or any standards body.

## License

Copyright 2026 the rungtag contributors. Apache-2.0. See `LICENSE`.
