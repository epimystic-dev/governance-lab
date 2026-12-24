# trustlabels

**Trust-label taxonomy and transition-matrix linter** for the provenance of content
entering an AI agent's reasoning context. One file; a nine-label taxonomy; a seven-edge
promotion matrix; seventeen rules under `TL-NNN` that refuse the real injection paths - a
quarantined entry grounding an action, an untrusted or unlabelled entry grounding an action,
a promotion recorded without a gate or approved by the maker itself, a declared promotion
the taxonomy does not permit.

## The problem it solves

The frontier in late 2026 keeps naming the same structural fault: injection succeeds
because there is no shared, enforceable discipline about where the content a model sees
came from. The DigitalApplied 2026 production-agent taxonomy puts it bluntly: 9 of its 10
attack classes arrive through *trusted* channels - retrieved documents, tool outputs,
memory stores, email bodies, collaborating subagents. The CSA Labs MCP tool-poisoning
research note (2026-07-01) says the same about MCP: there is "no envelope marking tool
descriptions as data-not-instructions, no signed origin, no provenance attached."

Hosts can either keep inheriting trust silently from every tool they call, or they can
declare a taxonomy: label every entry at ingress, promote only through a named gate, and
refuse any entry used as grounds for action that has not earned its label. `trustlabels`
ships that primitive, nothing more.

## Install and run

Python 3.9 or later. No third-party dependencies.

```
python -m pip install -e .
python -m trustlabels path/to/bundle.json
```

Flags:

- `--json` emit a JSON report on stdout
- `--strict` any finding returns a non-zero rc (default already does this)
- `--include-info` include INFO-severity findings
- `--disable RULE` suppress a rule id (repeatable); an unknown rule id is a usage error, rc 2
- `--print-rules` print the rule registry and exit
- `--print-taxonomy` print the labels and transition matrix and exit
- `--help` / `--version`

Return codes:

- `0` clean
- `1` MEDIUM findings only
- `2` any HIGH finding, structural failure, unreadable input, usage error, or internal error

Input is unreadable when it is not UTF-8 JSON, when it is nested more than 256 levels deep, or when
it holds a whole number with more digits than Python converts. A UTF-8 byte order mark at the
start of the file is accepted.

## Library use

```python
import trustlabels

bundle = trustlabels.load("bundle.json")
trustlabels.validate(bundle)           # raises ValidationError on shape failure
result = trustlabels.scan(bundle)      # ScanResult: findings + verdict
print(result.verdict)                  # Verdict.HEALTHY / NEEDS_ATTENTION / UNHEALTHY

result = trustlabels.check(bundle)     # validate + scan

print(sorted(trustlabels.KNOWN_LABELS))
print(trustlabels.TRANSITIONS["quarantined:web"])
print(trustlabels.GATES[("quarantined:web", "trusted:audited")])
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
| `KNOWN_LABELS` | frozenset of accepted trust labels |
| `TRANSITIONS` | promotion matrix: label -> frozenset of valid targets |
| `GATES` | (current, target) -> frozenset of accepted gate names |
| `ValidationError` | raised on structural failure, carries `.errors` |
| `validate(bundle)` | structural check |
| `scan(bundle)` | rules check |
| `check(bundle)` | both |
| `load(path_or_text)` | parse a path or an inline JSON string; raises `ValidationError` if an object repeats a key |

## The bundle shape

A bundle is either a JSON list of entries, or an object with an `entries` list. Each
entry declares one piece of content that entered the agent's reasoning context:

```json
{
  "entries": [
    {
      "id": "web/vendor-docs/page-3",
      "trust_label": "quarantined:web",
      "source_ref": "https://example.com/docs/page-3",
      "grounds_for_action": false,
      "entered_at": "2026-10-25T09:30:00Z",
      "promoted_to": null,
      "promoted_by": null,
      "promotion_gate": null
    }
  ]
}
```

Only `id` and `trust_label` are structurally required. These are structural errors (rc 2):

- `id` is absent, null, or not a string or an integer.
- `trust_label` is absent, null, not a string, or blank.
- `source_ref`, `entered_at`, `promoted_to`, `promoted_by` or `promotion_gate` is present and
  is neither a string nor null.
- Any object in the file repeats a key. Readers disagree on which of the two values counts.

The rules check the rest.

## The taxonomy

Four levels, nine qualifiers:

| Label | What it means |
|---|---|
| `trusted:system` | shipped as part of the host; must not derive from an external URL |
| `trusted:audited` | reviewed by a named role and gate |
| `observed:tool` | emitted by a tool call; provenance known, origin not reviewed |
| `observed:user` | emitted by a user; provenance known, origin not reviewed |
| `quarantined:web` | fetched from a URL; adversarial by default |
| `quarantined:scraped` | scraped from a document; adversarial by default |
| `quarantined:tool-output` | tool output with suspected injection |
| `untrusted:derived` | derived from an untrusted input |
| `untrusted:unknown` | provenance not recorded |

The transition matrix (only these promotions are permitted):

| From | To | Accepted gate |
|---|---|---|
| `quarantined:web` | `trusted:audited` | `reviewer` |
| `quarantined:scraped` | `trusted:audited` | `reviewer` |
| `quarantined:tool-output` | `trusted:audited` | `reviewer` |
| `observed:tool` | `trusted:audited` | `reviewer` |
| `observed:user` | `trusted:audited` | `reviewer` |
| `untrusted:derived` | `observed:tool` | `automated-sanitizer` |
| `untrusted:unknown` | `quarantined:web` | `automated-triage` |

Any pair outside this matrix is flagged `TL-003`.

## The rules

| id | severity | title |
|---|---|---|
| `TL-001` | HIGH | quarantined entry used as grounds for action without a complete and valid promotion |
| `TL-002` | HIGH | promotion recorded without a gate (`promoted_by` or `promotion_gate` names nothing) |
| `TL-003` | HIGH | promotion target unreachable from current label |
| `TL-004` | MEDIUM | promotion target is not a known label |
| `TL-005` | MEDIUM | `trust_label` is not a known label |
| `TL-006` | MEDIUM | `entered_at` is not RFC3339-shaped |
| `TL-007` | HIGH | `trusted:system` entry has an external `source_ref` |
| `TL-008` | MEDIUM | `grounds_for_action` is not explicitly set |
| `TL-009` | HIGH | untrusted entry, or entry with an unknown label, used as grounds for action without a complete and valid promotion |
| `TL-010` | HIGH | `promotion_gate` is not valid for this transition |
| `TL-011` | MEDIUM | duplicate entry `id` in bundle |
| `TL-012` | MEDIUM | observed or quarantined entry has no `source_ref` that names a source |
| `TL-013` | HIGH | promotion target is still a hazard level (staged mid-chain promotion used as grounds) |
| `TL-014` | HIGH | `grounds_for_action` is set but is not a JSON boolean |
| `TL-015` | HIGH | promotion approved by the maker itself (`promoted_by` is a self role) |
| `TL-016` | MEDIUM | hidden character in `id`, `trust_label`, `source_ref`, `promoted_to`, `promoted_by` or `promotion_gate` |
| `TL-017` | MEDIUM | `trusted:system` entry has a `source_ref` whose scheme is not a known one |

A "complete and valid promotion" for `TL-001` / `TL-009` means that the
current-label-to-target transition is in the taxonomy's matrix, the gate is accepted for
that transition, and `promoted_by` names somebody other than the maker. A bare
`promoted_to` string with no `promoted_by` or `promotion_gate` is a self-awarded
promotion that `TL-002` reports structurally; `TL-001` / `TL-009` still fire so the
semantic signal (quarantined / untrusted content used as grounds) is not lost under the
structural one.

A promotion is only *hazard-clearing* when the target itself is a non-hazard level
(`trusted:*` or `observed:*`). The taxonomy allows staged promotions such as
`untrusted:unknown -> quarantined:web` via `automated-triage` as an intermediate
step; those are structurally valid (so `TL-001` / `TL-009` are silent) but still
leave the entry at a quarantined / untrusted level. `TL-013` fires on such entries
when they are used as grounds, so a single-step mid-chain promotion cannot silently
waive the hazard rules.

`grounds_for_action` must be a JSON boolean. `TL-001` / `TL-009` match on `grounds is True`
(a strict boolean check), so a string like `"yes"` or an integer `1` would silently
bypass both HIGH rules while still being read as truthy by a downstream consumer
written as `if entry.get("grounds_for_action"):`. `TL-014` closes this gap: any
non-boolean value for `grounds_for_action` fires HIGH. `TL-008` (field absent) and
`TL-014` (field present but wrong-type) partition the ways the field can be
non-declarative and never fire together.

An entry whose label is not one of the nine is handled as untrusted: `TL-005` records the
label, and `TL-009` fires when the entry is used as grounds. No promotion starts from an
unknown label, so none can clear it.

### What counts as a name

`TL-001`, `TL-002`, `TL-009`, `TL-010`, `TL-012` and `TL-015` first remove hidden characters
and outer whitespace from a value and ignore its case to decide whether it names anything.
Labels and gates must still match the taxonomy exactly.

- Nothing is named by an empty value or by one of these words: `none`, `null`, `n/a`, `na`,
  `-`, `tbd`, `?`, `unknown`.
- The maker itself is named by `maker`, `self`, `author`, `worker`, `same`, `me`.

Hidden characters are the default-ignorable code points of Unicode 17 plus the blank braille
pattern U+2800, from a fixed table in `trustlabels/textnorm.py`, so the verdict does not
depend on the Python version.

### Where a source points

`TL-007` and `TL-017` read `source_ref` much as a URL parser does: hidden characters, tabs and
line breaks are dropped, a backslash counts as a slash, and case is ignored.

- External: a reference that starts with `//` or `\\`, a `file:` URL that names another host,
  and the schemes `http`, `https`, `ftp`, `ftps`, `sftp`, `ssh`, `ws`, `wss`, `git`, `s3`,
  `gs`, `smb`, `nfs`, also as one part of a joined scheme such as `git+https`.
- Local: a path, any other `file:` URL, the schemes `pkg`, `builtin`, `buffer`, and any other
  scheme that no `//` follows, such as `sha256:...`.
- Unknown: every other scheme followed by `//`, such as `config://...` (`TL-017`).

Rule bodies live in `trustlabels/rules.py`; the registry is `trustlabels.ALL_RULES`.

## Honest scope

What this does:

- Validates bundle shape (list of entries or object with `entries`, each entry has `id`
  and `trust_label`, text fields hold text, no object repeats a key).
- Flags seventeen named cross-field inconsistencies by rule id.
- Prints an ASCII-safe text report or a JSON report. In the text report every character
  outside printable ASCII is rendered as `<U+XXXX>`, including line breaks and tabs.

What this does not do:

- Does not detect prompt injection in content. The linter checks that the label and
  promotion history are honest, not that the content is benign.
- Does not sign entries. A caller who lies about the label passes `TL-001`. The
  taxonomy is a discipline, not a cryptographic attestation; chain this to a signer
  or an attested-provenance layer if signatures matter.
- Does not translate findings into enforcement actions. That belongs to a policy
  engine; this project is the shape and the discipline it enforces, not the gate.
- Does not check who an approver is. The name lists match whole values only, so
  `maker-agent-7` is accepted in `promoted_by`.
- Does not recognise a bare host name: `evil.example/x` is read as a local path.
- Does not certify safety, honesty, or alignment of the system that produced the
  bundle. A clean run is **origin-valid, content-unverified**, never **verified-safe**.

False-positive modes:

- `TL-006` uses a pragmatic RFC3339 shape (regex, not calendar); exotic-but-valid
  timestamps may fire. Lower-case `t` and `z`, which RFC 3339 permits, fire too: common
  date parsers reject them.
- `TL-012` fires on observed and quarantined entries with no `source_ref`; a caller
  who legitimately cannot name a source (e.g. an in-memory buffer) should either
  switch to an untrusted label or write a stable identifier (`buffer://...`).
- `TL-016` fires on characters that are legitimate in some text: the joiners U+200C and
  U+200D occur in Persian and in emoji, and U+FE0F in emoji.
- `TL-017` fires on a scheme of the host's own that the linter does not know.

## Changes in 0.2.2

- The message for a file that cannot be read as UTF-8 JSON gives the reason, for example that a
  number has too many digits or which byte is wrong. Before, it gave only the name of a Python
  class, such as `ValueError`. The return code stays 2.

## Changes in 0.2.1

- A line break or a tab in the bundle is shown as `<U+000A>` or `<U+0009>` in the text report,
  also inside a list or an object where text belongs. Before, an `id` could add lines of its
  own to the report, such as a false verdict.
- JSON nested more than 256 levels deep is refused with rc 2 on every Python version. Before,
  the limit was that of the running Python.
- An internal error returns 2 with one line on stderr. Before, it returned 1, the code for
  MEDIUM findings. It returns 2 even when stderr is closed or cannot be written.
- A report that stdout does not take is an internal error too, and a usage error returns 2
  also when stderr cannot be written. Before, both could end with 120.
- Building from source needs setuptools 77.0.3 or later: the licence is declared in the form
  that replaces the one setuptools has deprecated.

## Changes in 0.2.0

Bundles that passed 0.1.0 can fail now.

- A null, blank or non-string `trust_label`, a null, boolean, fractional, list or object `id`,
  and a non-string source, time or promotion field are structural errors.
- An entry with an unknown label that is used as grounds is refused (`TL-009`).
- `promoted_by` and `promotion_gate` must name something, and `promoted_by` must not be the
  maker (`TL-001`, `TL-002`, `TL-009`, new `TL-015`).
- `TL-007` covers the network schemes listed above and disguised addresses, not only
  `http://` and `https://`. New: `TL-016` for hidden characters, `TL-017` for unknown schemes.
- `TL-006` rejects a trailing line break and digits of other scripts. `TL-012` rejects a
  source such as `none`.
- `TL-008` and `TL-011` are MEDIUM instead of LOW. The return code stays 1.
- A repeated JSON key, deep nesting and a very long number give rc 2, and a byte order mark
  is accepted. An unknown rule id for `--disable` gives rc 2.

## How it is made

This project is produced by **a human-machine hybrid intelligence** under a
maker-checker discipline. The taxonomy and transition matrix are derived from the
converged shape described in multiple public 2026 sources: *The Landscape of Prompt
Injection Threats in LLM Agents* (arXiv 2602.10453); *Composable Trust for Language
Models* (arXiv 2607.13149); *A Trust Layer for Agent Evaluation* (arXiv 2610.07274);
the DigitalApplied 2026 production-agents taxonomy; the CSA Labs 2026-07-01 research
note on MCP tool poisoning; and the small cluster of publicly documented
host-side trust-label taxonomies that converge on a four-level shape. No reference implementation from any named repository was read, vendored,
or mirrored. **Not affiliated with or endorsed by** the authors of any paper, any
named platform, or any standards body.

## License

Copyright 2026 the trustlabels contributors. Apache-2.0. See `LICENSE`.
