# auditledger

**Append-only, hash-chained JSONL ledger** with `append`, `verify`, `digest`, and
`head`. One file; every row commits to the previous one via SHA-256 over a
canonical serialisation. `verify` localises an edit, a reorder, an insertion, or a
deletion that is followed by later rows to the exact sequence number. Removing the
newest rows leaves a shorter but valid chain; pass an [anchor](#anchors) to detect
that.

## The problem it solves

Governance regimes for AI agents in 2026 (EU AI Act Article 12 logging, OWASP
LLM06, enterprise AI governance playbooks) assume a tamper-evident audit trail of
what an agent decided and did, keyed to the exact row where any tampering happened.
Multiple independent 2026 implementations converge on the same shape - an
append-only JSONL where each line's integrity-hash commits to the previous one
via SHA-256 over a canonical serialisation - because the shape is small enough
to be correct, verifiable with a stdlib tool, and local-filesystem-friendly.

`auditledger` ships the primitive, nothing more: a `Ledger` facade with
`append / verify / digest / head`, a stdlib-only canonical JSON serialiser, and
a CLI that returns `rc 0` clean, `rc 2` on a broken chain, and names the first
row that fails.

## Install and run

Python 3.9 or later. No third-party dependencies.

```
python -m pip install -e .
python -m auditledger init  path/to/ledger.jsonl
python -m auditledger append  path/to/ledger.jsonl --kind decision --payload-file payload.json
python -m auditledger verify  path/to/ledger.jsonl
python -m auditledger digest  path/to/ledger.jsonl
python -m auditledger head    path/to/ledger.jsonl
```

The commands are the same in a POSIX shell and in Windows PowerShell. `payload.json` is a
UTF-8 file with the payload, for example `{"action":"approve"}`. In a POSIX shell you can
also write the payload on the command line: `--payload '{"action":"approve"}'`. Windows
PowerShell 5.1 removes the inner double quotes, so `append` refuses that form there. Its
`>` writes UTF-16, which `append` refuses too; this line writes a file that `append` reads:

```powershell
'{"action":"approve"}' | Set-Content -Encoding utf8 payload.json
```

Verify return codes:

- `0` clean
- `1` MEDIUM / LOW defects (shape only; chain still verifies cryptographically)
- `2` any HIGH defect (chain broken, missing field, bad JSON, bad UTF-8, anchor not
  met), missing or unreadable file, unknown rule id, malformed anchor, internal error

Append / init return codes:

- `0` success
- `2` nothing was written: caller error (invalid JSON payload, repeated key in the
  payload, bad timestamp, ledger already exists and is not empty), or `append` found no
  ledger or a damaged one. One exception: if stdout does not take the confirmation, the
  row or the new file is already there. Look with `head` before you repeat such a command

`init` on an existing empty file leaves it as it is and returns `0`.

`digest` and `head` return `0`, or `2` for a missing file or a damaged last row. An
internal error returns `2` in every command.

Flags:

- `verify`: `--json`, `--disable AL-NNN`, `--include-info`, `--expect-entries N`,
  `--expect-head HEX`
- `append`: `--kind`, `--payload JSON | --payload-file PATH`, `--ts`, `--json`
- global: `--version`, `--help`, `--print-rules`

`append` never creates a ledger; run `init` once. It refuses, and leaves the file as
it is, when the file does not end in a newline or when the last row is damaged: not a
complete row, a repeated key, a bad `seq` or `hash`, or a hash that does not match the
content. It does not check the earlier rows; `verify` does.

## Anchors

A hash chain cannot show that its end is missing: a ledger without its newest rows, or
an emptied one, is still a valid chain. The remedy is an anchor: `entries_checked` and
`head_hash` from a healthy `verify --json`, stored where the writer of the ledger
cannot change them, for example in a CI artifact, a ticket or on another machine. A
later run passes them back:

```
python -m auditledger verify examples/healthy_ledger.jsonl --expect-entries 3 --expect-head f3b349562633d8018b3073b978f0a1c93e919d7942ad6e4f99cf7b513485d3a9
```

A ledger that has grown since still passes against an old anchor. `AL-013` fires when
the ledger has fewer than N clean rows, or when the hash is not that of row N. Clean
rows are the rows before the first HIGH finding. Either flag works alone:
`--expect-entries` alone notices missing rows but not a rebuilt chain of the same
length; `--expect-head` alone accepts the hash on any clean row.

## Library use

```python
import auditledger

L = auditledger.Ledger("agent.jsonl")
L.init()

e = L.append("tool-call", {"tool": "read_record", "args_hash": "sha256:..."})
print(e.seq, e.hash)                 # 0, 64 hex chars

L.append("decision", {"action": "approve"})

result = L.verify()                  # ScanResult
print(result.verdict)                # Verdict.HEALTHY
print(result.head_hash)              # the HEAD digest

print(L.digest())                    # HEAD hash directly

# Later, against an anchor that was stored elsewhere:
L.verify(expect_entries=result.entries_checked, expect_head=result.head_hash)
```

`append` returns the payload as it reads back from the file: dictionary keys are
strings and tuples are lists. `head` and `digest` return `None` only for an existing
ledger without rows; a missing file raises `LedgerError`.

The public API:

| Export | What it is |
|---|---|
| `__version__` | semver string |
| `Severity` | enum: HIGH / MEDIUM / LOW / INFO |
| `Verdict` | enum: healthy / needs-attention / unhealthy / unknown |
| `Finding` | one verify defect (rule, severity, message, seq, line_number) |
| `ScanResult` | findings, verdict, entries_checked, head_hash |
| `Rule` | one entry in the rule registry |
| `ALL_RULES` | the verify rule registry (a list of Rule objects) |
| `Entry` | one ledger row (seq, ts, kind, payload, prev, hash) |
| `LedgerError` | raised on ledger-side errors (bad input, bad shape, I/O) |
| `Ledger` | facade bundling init / append / verify / digest / head |
| `append`, `verify`, `digest`, `head`, `init` | functional API |
| `canonical_bytes(obj)` | canonical JSON encoding used for hashing |

## The row shape

Every row is one JSON object per line, UTF-8, with fixed fields:

| field | type | what it is |
|---|---|---|
| `seq` | integer | zero-based, strictly `+1` per row |
| `ts` | string | RFC3339 UTC timestamp (`2026-10-18T09:30:00.000000Z`) |
| `kind` | string | user-defined row-kind tag |
| `payload` | any | arbitrary JSON-serialisable value, nested at most 255 levels deep |
| `prev` | string | hex SHA-256 of previous row's `hash`; 64 zeros for seq=0 |
| `hash` | string | hex SHA-256 of canonical({seq, ts, kind, payload, prev}) |

The canonical encoding is Python stdlib `json.dumps` with `sort_keys=True`,
`separators=(",", ":")`, `ensure_ascii=False`, `allow_nan=False`, encoded as UTF-8.
The line in the file is the canonical encoding of the whole row plus a newline. For a
verifier in another language:

- keys are sorted by Unicode code point;
- integers are written in full, however large;
- floats are written as Python's float `repr`: `1.0`, `1e+16`, `1e-07`, `-0.0`;
- a string with a lone surrogate, NaN and Infinity have no encoding and are refused.

This is not RFC 8785 (JCS), which writes the same numbers as `1`,
`10000000000000000`, `1e-7` and `0` and sorts keys by UTF-16 code unit. Moving to
RFC 8785 would change the hashes, so it would be a new format version.
`tests/vectors/canonical_vectors.json` holds inputs with the expected bytes and
SHA-256.

## The verify rules

| id | severity | title |
|---|---|---|
| `AL-001` | HIGH | line is not valid JSON |
| `AL-002` | HIGH | row is not a JSON object |
| `AL-003` | HIGH | row is missing a required field |
| `AL-004` | HIGH | `seq` is out of order |
| `AL-005` | HIGH | `prev` does not match the previous row's hash |
| `AL-006` | HIGH | `hash` does not match the row's content |
| `AL-007` | MEDIUM | `ts` is not RFC3339-shaped |
| `AL-008` | MEDIUM | `hash` or `prev` is not a 64-char lowercase hex string |
| `AL-009` | MEDIUM | `kind` is empty or not a string |
| `AL-010` | MEDIUM | row has unknown extra top-level fields |
| `AL-011` | HIGH | `seq` is not a non-negative integer |
| `AL-012` | HIGH | line is not valid UTF-8 |
| `AL-013` | HIGH | ledger does not extend the expected anchor |
| `AL-014` | HIGH | an object in the row repeats a key |
| `AL-015` | MEDIUM | line is not in canonical form |
| `AL-016` | MEDIUM | `ts` is earlier than a previous row's |
| `AL-017` | MEDIUM | blank line, or no newline at the end of the file |

The walk stops at a line that cannot be read as a row (`AL-001`, `AL-002`, `AL-003`,
`AL-012`); later lines are not checked. `AL-013` fires only when an anchor is passed.

## Honest scope

What this does:

- Appends rows to a JSONL file, hashing each row with SHA-256 over its own
  content and the previous row's hash.
- Verifies the chain in one pass and reports every documented defect by rule id,
  localised to the sequence number and the line number.
- Compares the ledger with an anchor you kept, so that missing newest rows and a
  rebuilt chain are found.
- Prints an ASCII-safe text report or a JSON report. In the text report every
  character outside printable ASCII is rendered as `<U+XXXX>`, including line breaks
  and tabs.

What this does not do:

- Does not sign rows. SHA-256 alone catches *tampering by someone who could not
  rewrite the whole chain*; an attacker with write access to the ledger file can
  always rebuild the chain from any seq onwards, or cut off its end. Only an anchor
  reveals that, and only if the writer cannot reach the anchor. If you need signing,
  chain this to an HMAC or an asymmetric signature; this is the primitive, not the
  protocol.
- Does not synchronise concurrent writers. Open-for-append on POSIX and modern
  Windows is atomic for a single small write; two concurrent processes may
  interleave bytes. If you need concurrent writes, hold a file lock around the
  append or route writes through a single-writer queue.
- Does not back-fill or anchor to any external beacon (block chain, timestamp
  authority, witness ledger); storing an anchor is up to you. Framed as an
  **audit substrate for agent systems**, never as a new cryptographic primitive.
- Does not report a carriage return directly before a line feed, because Windows
  checkouts add it.
- Does not accept a row nested more than 256 levels deep; the row itself is the first
  level. `append` refuses it and `verify` reports it as `AL-001`. The number is fixed so
  that a ledger gets the same answer on every Python version.
- Does not set its own limit on the length of integers. It uses the running Python's,
  and a line beyond it is `AL-001`.
- Does not certify safety or correctness of the system that wrote the ledger. A
  clean verify is **origin-valid, content-unverified**, never **verified-safe**.

False-positive modes:

- `AL-007` uses a pragmatic RFC3339 shape (regex, not calendar); exotic-but-
  valid timestamps may fire. Lower-case `t` and `z` are rejected: RFC 3339
  permits them, but common parsers do not.
- `AL-008` fires on mixed-case or non-lowercase hex. A ledger whose hashes were
  written in uppercase also fires `AL-006`: this project writes and expects
  lowercase.
- `AL-015` and `AL-017` fire for a ledger whose content is intact but whose lines
  were reformatted, for example by an editor or a JSON tool.
- `AL-016` fires when the host passes event times through `--ts` rather than the
  time of writing, or when its clock was corrected.

Use `--disable` for a rule that does not suit your ledger.

## Changes in 0.2.1

- A row may be nested 256 levels deep. Before, the limit was that of the running Python.
  A ledger with a deeper row, which 0.2.0 could write, now fails with `AL-001`.
- A line break or a tab in the ledger is shown as `<U+000A>` or `<U+0009>` in the text
  report. Before, a field name could add lines of its own to the report, such as a false
  verdict.
- Messages quote text as it stands in the ledger, so the report shows an invisible
  character as `<U+200B>` and no longer as the Python escape `\u200b`.
- An internal error returns `2` with one line on stderr. Before, it returned `1`, the
  code for MEDIUM or LOW defects. It returns `2` even when stderr is closed or cannot be
  written.
- Output that stdout does not take is an internal error too, and a usage error returns `2`
  also when stderr cannot be written. Before, both could end with 120.
- Building from source needs setuptools 77.0.3 or later: the licence is declared in the
  form that replaces the one setuptools has deprecated.
- The row format and the hashes are unchanged.

## Changes in 0.2.0

- New rules `AL-012` to `AL-017`. A ledger that was healthy under 0.1.0 can now get
  exit code 1 for reformatted lines, blank lines, a missing final newline or a `ts`
  that goes backwards, and 2 for a repeated key.
- `verify` accepts an anchor.
- `append` no longer creates a missing ledger and refuses a damaged one. A script
  that skipped `init` must call it once.
- `digest` and `head` fail on a missing file instead of calling it empty.
- Damaged input gives exit code 2 instead of a crash with 1, and an unknown rule id
  in `--disable` is an error.
- The row format and the hashes are unchanged. A row that 0.1.0 wrote from a Python
  payload with number keys can fail `AL-006` in both versions.

## How it is made

This project is produced by **a human-machine hybrid intelligence** under a
maker-checker discipline. The hash-chain shape is a converged pattern described
in multiple public 2026 sources (topcheer/ggcode PR 2472 abstract, hermes-agent
issue 487, chenhz01/agent-audit-trail README, and the dev.to walk-through
"hash-chained audit logs for AI agent actions, in 40 lines"). The canonical JSON
encoding is the publicly observable Python stdlib `json.dumps` parameterisation.
No reference implementation from any named repository was read, vendored, or
mirrored. **Not affiliated with or endorsed by** any of the named implementations
or any standards body.

## License

Copyright 2026 the auditledger contributors. Apache-2.0. See `LICENSE`.
