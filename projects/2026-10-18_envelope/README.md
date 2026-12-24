# envelope

**Worker output envelope**: a small JSON Schema 2020-12 subset describing what an
autonomous worker returns to its host, plus a stdlib-only reference validator and a
cross-field discipline engine that catches the real failure modes - a worker that
marks `status=ok` with no checker run or against its own checker's verdict, a HIGH
finding with no evidence, an iterated reasoning tag without a checker role recorded.

## The problem it solves

Autonomous workers (agents, pipelines, review bots) write back structured results.
The host decides on that return value alone whether to accept, retry, escalate, or
roll back. Two gaps are consistently named on that return surface:

- **Output contracts are usually unenforced.** Tool-schema contracts validate inputs
  before a call but not outputs after; mismatches propagate through the agent's
  reasoning chain unflagged.
- **Workers routinely mark their own output verified.** That collapses the
  maker-checker separation governance regimes (EU AI Act Article 12 logging,
  OWASP LLM06, enterprise AI governance playbooks) assume exists.

`envelope` ships a small schema for the return value and a rules engine with the
cross-field discipline the schema shape alone cannot express.

## Install and run

Python 3.9 or later. No third-party dependencies.

```
python -m pip install -e .
python -m envelope path/to/envelope.json
```

Flags:

- `--json` emit a JSON report on stdout
- `--strict` include INFO-severity findings and count them: any finding returns a
  non-zero rc, and an INFO finding makes the verdict `needs-attention`
- `--include-info` include INFO-severity findings; they change neither the rc nor the
  verdict
- `--disable RULE` suppress a rule id (repeatable); an unknown id is a usage error
- `--print-rules` print the rule registry and exit
- `--print-schema` print the JSON Schema and exit
- `--help` / `--version`

Return codes:

- `0` clean
- `1` LOW or MEDIUM findings, or an INFO finding with `--strict`
- `2` any HIGH finding, structural (schema) failure including a repeated JSON key,
  unreadable input (not UTF-8, not JSON, nested more than 256 levels deep, a whole number
  with too many digits), a usage error, or an internal error

The file is read as UTF-8, with or without a byte order mark. A UTF-16 file is refused.

## Library use

```python
import envelope

env = envelope.load("env.json")
envelope.validate(env)            # raises ValidationError on shape failure
result = envelope.scan(env)       # ScanResult: findings + verdict
print(result.verdict)             # Verdict.HEALTHY / NEEDS_ATTENTION / UNHEALTHY

# Or just:
result = envelope.check(env)      # validate + scan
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
| `SCHEMA` | the JSON Schema document |
| `ValidationError` | raised on structural failure, carries `.errors` |
| `validate(env)` | structural check |
| `scan(env)` | cross-field rules check |
| `check(env)` | both |
| `load(path_or_text)` | parse a path or an inline JSON string; raises `ValidationError` if an object repeats a key |

`scan(env)` accepts any JSON value and returns every finding, INFO included; the filters
above belong to the command line. An INFO finding leaves `result.verdict` at `healthy`.

## The envelope shape

```json
{
  "envelope_version": "0.1.0",
  "task_id": "example-task-001",
  "status": "ok",
  "scope": {"in": ["inputs/a"], "out": ["outputs/report.md"]},
  "findings": [],
  "evidence": [
    {"claim": "input was present",
     "kind": "file",
     "ref": "inputs/a",
     "hash": "sha256:..."}
  ],
  "reasoning_tag": "reasoning-iterated",
  "self_audit": {
    "checker_run": true,
    "checker_role": "reviewer",
    "verdict": "ok",
    "reasons": []
  },
  "timestamp": "2026-10-18T09:30:00Z"
}
```

Enums:

- `status` is one of `ok` / `partial` / `failed` / `blocked`
- `reasoning_tag` is one of `normal` / `reasoning` / `iterated` / `reasoning-iterated`
- `self_audit.verdict` is one of `ok` / `fail` / `unknown`
- finding `severity` is one of `HIGH` / `MEDIUM` / `LOW` / `INFO`
- evidence `kind` is one of `cite` / `file` / `measure` / `external`

## The rules

| id | severity | title |
|---|---|---|
| `ENV-001` | HIGH | `status=ok` requires `self_audit.checker_run=true` |
| `ENV-002` | HIGH | `reasoning_tag=iterated` or `reasoning-iterated` requires `checker_run=true` |
| `ENV-003` | HIGH | HIGH finding requires at least one evidence item |
| `ENV-004` | MEDIUM | `self_audit.verdict=ok` with non-empty `reasons[]` is inconsistent |
| `ENV-005` | HIGH | `status=failed` requires at least one finding of severity MEDIUM or HIGH |
| `ENV-006` | MEDIUM | `scope.in` and `scope.out` must be non-empty |
| `ENV-007` | HIGH | self-attestation fields (`verified_by_author`, `safe_to_merge`, ...) are forbidden |
| `ENV-008` | MEDIUM | evidence array empty while findings have severity MEDIUM or HIGH |
| `ENV-009` | MEDIUM | timestamp is not RFC3339-shaped |
| `ENV-010` | MEDIUM | `checker_run=true` requires `checker_role` to be named |
| `ENV-011` | LOW | finding `evidence_refs` point outside the `evidence` array |
| `ENV-012` | MEDIUM | `envelope_version` is not a version this validator recognises |
| `ENV-013` | HIGH | `self_audit.verdict=ok` or `fail` requires `checker_run=true` |
| `ENV-014` | HIGH | `self_audit.verdict=fail` requires at least one entry in `reasons[]` |
| `ENV-015` | MEDIUM | finding `evidence_refs` contains a boolean (bool is an int subclass in Python but is not a valid index) |
| `ENV-016` | HIGH | `status=ok` contradicts `self_audit.verdict=fail` |
| `ENV-017` | MEDIUM | `status=ok` although the checker ran and did not agree (`verdict=unknown`) |
| `ENV-018` | HIGH | `checker_role` names the maker itself |
| `ENV-019` | HIGH | a field the rules read has the wrong JSON type |
| `ENV-020` | INFO | `status=ok` with a HIGH or MEDIUM finding |

`ENV-011` and `ENV-015` partition the ways an evidence reference can be bad:
`ENV-015` fires on booleans (which pass `isinstance(_, int)` because bool is
an int subclass, and - because `True == 1` and `False == 0` - also pass the
range check whenever `evidence` has enough items); `ENV-011` fires on any
other non-integer or out-of-range index. The structural validator excludes
bool from integer and so catches both at schema time; these cross-field
rules catch the same values when a lax caller ran `scan()` on a document
the structural layer did not gate.

`ENV-010` and `ENV-018` compare `checker_role` after removing invisible characters and
outer whitespace and lower-casing the rest. Only whole values match:

- names no role (`ENV-010`): empty text, `none`, `null`, `n/a`, `na`, `-`, `tbd`, `?`,
  `unknown`
- names the maker (`ENV-018`): `maker`, `self`, `author`, `worker`, `same`, `me`

`ENV-019` covers every field the rules read, for callers who use `scan()` without
`validate()`. `null` counts as a wrong type; missing and additional fields are left to
`validate()`. The rules treat a checker as run only if `checker_run` is the JSON value
`true`, so a `checker_run` of `1` or `"true"` on an `ok` envelope fires both `ENV-019`
and `ENV-001`.

`ENV-020` is a note, shown with `--include-info` or `--strict`. Findings describe the
worker's own output unless the host decides otherwise. For a review bot, HIGH findings
about the reviewed work are the normal result of a clean run, and the envelope has no
field that tells the two cases apart. A host that reads findings as statements about the
worker's own output should run with `--strict`.

Rule bodies live in `envelope/rules.py`; the registry is `envelope.ALL_RULES`.

## Honest scope

What this does:

- Validates envelope shape against the shipped JSON Schema 2020-12 document.
- Flags twenty named cross-field inconsistencies by rule id.
- Prints an ASCII-safe text report or a JSON report. In the text report every character
  outside printable ASCII is rendered as `<U+XXXX>`, including line breaks and tabs.

What this does not do:

- Does not verify that any field is true. A worker that lies about `checker_run`
  passes `ENV-001`. The rules engine checks internal consistency, not external
  truth; an envelope that passes is **origin-valid, content-unverified**, never
  **verified-safe**.
- Does not flag `status=partial` with `verdict=fail`: that envelope says openly that the
  checker rejected the work. Hosts must read the verdict too.
- Does not certify safety, honesty, or alignment of the system that produced the
  envelope. The schema is a contract on the return value, not a guarantee about
  the worker.
- Does not translate findings into enforcement actions. That belongs to a policy
  engine; this project is the shape and the discipline it enforces, not the gate.

False-positive modes:

- `ENV-009` uses a pragmatic RFC3339 shape (regex, not calendar); exotic-but-valid
  timestamps may still fire. A lower-case `t` or `z` does, although RFC 3339 permits it.
- `ENV-012` fires on any `envelope_version` the shipped validator does not know;
  a newer-than-known version is not necessarily wrong, only unverifiable here.
- `ENV-018` is a word list. It also flags an organisation whose checker role really is
  called "author", and it does not recognise `maker-agent-7` as the maker.

## Changes in 0.2.1

- A line break or a tab in the envelope is shown as `<U+000A>` or `<U+0009>` in the text
  report. Before, a key could add lines of its own to the report, such as a false verdict.
- Messages quote text as it stands in the file, so the report shows an invisible character
  as `<U+200B>` and no longer as the Python escape `\u200b`.
- JSON nested more than 256 levels deep is refused with `2` on every Python version. Before,
  the limit was that of the running Python.
- An internal error returns `2` with one line on stderr. Before, it returned `1`, the code
  for LOW or MEDIUM findings. It returns `2` even when stderr is closed or cannot be written.
- A report that stdout does not take is an internal error too, and a usage error returns `2`
  also when stderr cannot be written. Before, both could end with 120.
- Building from source needs setuptools 77.0.3 or later: the licence is declared in the form
  that replaces the one setuptools has deprecated.

## Changes in 0.2.0

- New rules `ENV-016` to `ENV-020`. An envelope that says `ok` against its own checker, or
  whose checker is the maker, is no longer healthy.
- `ENV-010` also fires on roles such as `none` or an invisible character; `ENV-009` and the
  `envelope_version` pattern reject a trailing newline and non-ASCII digits.
- `scan()` no longer reads `"false"`, `"true"` or `1` in `checker_run` as true, and reports
  wrong types instead of crashing on them.
- A repeated JSON key, text that is not UTF-8, very deep nesting and very long whole numbers
  return `2`. A UTF-8 byte order mark is accepted.
- `--strict` now has an effect, on INFO findings; `--disable` refuses an unknown rule id.

The JSON Schema document is unchanged and stays at 0.1.0.

## How it is made

This project is produced by **a human-machine hybrid intelligence** under a
maker-checker discipline. Rule bodies are derived from the public abstract of
arXiv 2609.28216 (*From Agent Output to Authorized Transition*) and arXiv
2601.20727 (*Audit Trails for Accountability in Large Language Models*), the
publicly observable JSON Schema 2020-12 vocabulary, and reasoning-depth-tag
discipline documented in public reasoning-model literature. No reference
implementation (of any named framework, enterprise platform, or paper companion
code) was read, vendored, or mirrored. **Not affiliated with or endorsed by** the
authors of either paper, any named platform, or any standards body.

## License

Copyright 2026 the envelope contributors. Apache-2.0. See `LICENSE`.
