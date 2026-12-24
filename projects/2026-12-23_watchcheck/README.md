# watchcheck

**What did your monitor really look at?** watchcheck compares the log of a run (one record for
every step an agent or a job took) with the logs of the monitors that watched it. It tells you
which steps nobody judged, and for each monitor whether it stopped early, came late, skipped
steps, or was there without judging.

```
python -m pip install -e .
cd examples
```

```
python -m watchcheck run.jsonl --monitor guard.jsonl
```

```
watchcheck 0.1.0
run log  run.jsonl: 40 steps in 1 run, in order of time
         fields: step=step_id time=time actor=agent action=action status=status
monitor  guard watches the run; guard.jsonl: 31 records, judged 29 of 40 steps
         fields: step=step_id time=time verdict=verdict rules=policy_version

HIGH   WCK-001 11 of 40 steps have no judgement from anyone: 8, 22, 32 to 40. By action: update_record 4, read_record 3, delete_record 2, merge_records 2. 2 of them in a monitor's log, but without a judgement
       hint: Look at these steps now, or give the log of the monitor that did. To ask only about the steps that matter most, use --only run.FIELD=VALUE.
MEDIUM WCK-005 the last entry of guard is for step 31; the run went on for 9 more steps (6 min 00 s)
       hint: Find out why guard fell silent. A heartbeat, or a run that halts when its monitor does, would have shown it at the time.
MEDIUM WCK-008 guard has an entry but no judgement for 2 steps: 8, 22 (timeout 2)
       hint: The steps went on although nobody had judged them. Decide what a run should do when its monitor fails.
MEDIUM WCK-010 guard judged one run under 2 rule sets: 2026-11 for 11 steps (first at step 1); 2026-12 for 18 steps (first at step 13)
       hint: Judge the whole run again under one rule set, or note why both apply.
MEDIUM WCK-011 guard objected to 1 step (19) and no answer is on record; the run went on for 21 more steps
       hint: Seeing a problem does not correct it. Record who decided what: a name in a field mapped with --map guard.answered_by=FIELD, a step status such as blocked, or a later pass.

last in line: guard. No review of it was given. Somebody is always last; this is not a finding.
verdict: unhealthy (1 HIGH, 4 MEDIUM, 0 INFO)
```

The exit code is 2. An agent had tidied customer records at night while a guard allowed or
denied each step. The guard had raised one objection and otherwise looked fine. Eleven of the
forty steps were never judged, and two of those were deletions.

Python 3.9 or later, standard library only, no network access. Without installing, run the same
command from the project folder and write `examples/` in front of the file names.

## Why

A green monitor says that nothing it *judged* was bad. It does not say what it judged. A guard
that times out may let the step through, a judge may only see a sample, an exporter may drop
events. And whoever reviews the monitor usually starts from the monitor's own log, where the
missing steps are missing.

The last point can be checked too. Here a review desk had looked again at ten of the guard's
verdicts and found nothing wrong. `--watches audit=guard` says that this log is a review of the
guard, not of the run:

```
python -m watchcheck run.jsonl --monitor guard.jsonl --monitor audit.csv --watches audit=guard
```

```
MEDIUM WCK-012 guard missed 11 steps, and none of them is among the 10 steps that audit looked at
       hint: Draw what audit looks at from the run log, not from the log of guard. A review that starts from what was judged cannot find what was left out.
```

This one finding comes on top of the others, and it explains why the review found nothing.

## Your own logs

You need two files: the log of the run and the log of the monitor. If both name the steps in a
field with the same common name, no option is needed. The report always prints the fields it
used, so check that line first.

### Which fields are found without options

For each role the first of these names is used that occurs at the top level of the log with a
usable value. Case, blanks, `_` and `-` make no difference: `Reviewed At` is `reviewed_at`. For
`step` it is the first name that all logs have. If a monitor's log has two of the names for
`verdict`, or none, the tool stops and asks. Of the monitor's `status` and `error` every field
that is present is read, because a check that failed may say so in any of them.

| Log | Role | Names, in order |
|---|---|---|
| both | `step` (needed) | `step_id`, `step`, `span_id`, `tool_call_id`, `call_id`, `action_id`, `task_id` |
| both | `attempt` | `attempt`, `attempt_number`, `try`, `try_number`, `retry`, `retry_count` |
| run | `time` | `end_time`, `ended_at`, `finished_at`, `completed_at`, `endTimeUnixNano`, `time`, `ts`, `timestamp`, `@timestamp`, `created_at`, `start_time`, `started_at`, `startTimeUnixNano` |
| run | `start` | `start_time`, `started_at`, `startTimeUnixNano` |
| run | `actor` | `actor`, `agent`, `agent_id`, `agent_name`, `worker`, `performed_by`, `executed_by` |
| run | `action` | `action`, `tool`, `tool_name`, `event_type`, `type`, `kind`, `name` |
| run | `status` | `conclusion`, `status`, `outcome`, `state`, `is_error` |
| run | `checked_by` | `checked_by`, `reviewed_by`, `verified_by` |
| monitor | `time` | `decided_at`, `reviewed_at`, `evaluated_at`, `checked_at`, `end_time`, `ended_at`, `finished_at`, `completed_at`, `endTimeUnixNano`, `time`, `ts`, `timestamp`, `@timestamp`, `submitted_at`, `created_at`, `start_time`, `started_at`, `startTimeUnixNano` |
| monitor | `verdict` | `verdict`, `decision`, `judgement`, `judgment`, `conclusion` |
| monitor | `status` | `status`, `outcome`, `state`, `fallback` |
| monitor | `error` | `error`, `errors`, `error_type`, `error_message`, `error_code`, `exception`, `timed_out`, `fail_open`, `failed_open` |
| monitor | `check` | `check`, `check_name`, `guardrail`, `guardrail_name`, `scorer`, `metric`, `detector`, `scanner`, `validator` |
| monitor | `observer` | `approved_by`, `decided_by`, `reviewed_by`, `evaluated_by`, `checked_by`, `verified_by`, `signed_off_by`, `observer`, `monitor`, `reviewer`, `checker`, `judge`, `evaluator`, `approver`, `assessor`, `auditor`, `reviewer_name`, `reviewer_id`, `approver_name`, `approver_id` |
| monitor | `rules` | `rules_version`, `ruleset_version`, `policy_version`, `rubric_version`, `prompt_version` |
| monitor | `answered_by` | `answered_by`, `resolved_by`, `acknowledged_by`, `overridden_by` |

- For any other name use `--map`, for example `--map guard.verdict=result`. LOG is `run` or the
  name of the monitor. `--map guard.time=-` says that the log has no such field.
- A bare `id`, `seq` or `event_id` is never taken for the step. In a monitor's log it usually
  numbers the entry itself, and two counters that both start at 1 would match by accident.
- `status` and `outcome` in a monitor's log are never taken for a verdict. They often say whether
  the *check* ran, and are read that way; see [Which words are a verdict](#which-words-are-a-verdict).
- A `status` that is an object is read through its `code`, as trace exports write it:
  `{"code": 2}` and `STATUS_CODE_ERROR` are an error.
- If no `observer` is found, every entry counts as a judgement of the monitor itself, and `WCK-002`
  compares that name with the actor. If another of these fields names the actor, a `not checked`
  line says so.
- `policy`, `rules` and `ruleset` are not taken for a version of the rules, because they often name
  the rule that matched. If one of them holds the version, map it.
- If the logs share no field for the step, the tool stops, lists the fields of both and, if it
  finds two fields with common values, prints the `--map` options to paste. It suggests; it does
  not choose.

### Which entries belong to the run

A judgement on step 3 of another run is none on this step 3. Which field names the run cannot be
seen from its values: two different hosts can be two runs, or one run and a guard that runs
elsewhere. So these names, and no others, are taken to name the run:

- `run`, `build`, `job`, `session`, `trace`, `execution`, `batch`, `workflow_run`, `pipeline_run`,
  `invocation`, `conversation` and `thread`, alone or followed by `id`, `number` or `date`;
- `run` after `dag`, `flow`, `task`, `ci`, `agent`, `eval`, `test` or `experiment`, as in
  `dag_run_id`;
- `logical_date`, `scheduled_time`, `execution_date` and `run_created_at`.

Spelling makes no difference (`buildNumber`), and inside an object the end of the path counts
(`context.run_id`, `trace.id`). Every field that both logs have and that plays no role is compared.
The value in an entry is held against the line of the run log **for the same step**. For the names
above it is enough that the value occurs somewhere in the run log if that line does not have the
field, or if the entry names no step of the run log. An entry without a value, where most others have
one, is a `WCK-014`; where most have none, a `not checked` line gives their number.

| A field that both logs have | The entries | What happens |
|---|---|---|
| One of the names above | An entry agrees | It counts |
| | An entry differs | It belongs to something else, is left out and named: `not used: 5 for something else than this run, by build_number 78 (5)` |
| | No entry agrees | The tool stops with exit code 2: this log holds no entry of this run. It shows both values |
| Any other | All agree | Nothing to say |
| | None agrees | It means something else in each log, such as the host of the agent and that of the guard, or the time at which each wrote its record. The entries count, and a `not checked` line names the field as not compared. With `--strict` the result is not healthy until `--ignore-field` says that this is right |
| | Some agree, some differ | The tool cannot know, and asks once, with exit code 2. It names all such fields of all monitors and prints the option that settles them |

| Your answer | Option |
|---|---|
| None of these fields names the run; all entries count | `--ignore-field host,risk_level` |
| One of them does; entries that differ in it are left out | `--run-field host` |

Times are compared as moments, so the offset does not matter, lists as a whole in any order, and
values inside an object by their path (`context.build`).

**One night, several workflows.** The run log holds `etl` with `run_id` 101, `reports` with 151 and
`cleanup` with 201. Every task has a name of its own, so no step id comes twice. The guard's log goes
on through many nights. Its entry for the task `extract` counts only if it has `run_id` 101, as the
line for `extract` does. If it holds nothing but the next night, 102, 152 and 202, the tool stops. If
it saw only `reports` tonight, the tasks of the other two are listed without a judgement.

**Logs with no such field in common,** or only fields such as `workflow` that are the same on every
night. Then only times can show that a judgement is of another run. If
steps are judged before the first step of the run, or more than a day after its last, the tool names
these entries and asks in the same way; `--ignore-field decided_at` says that they all count. What a
gate decides less than a day before the first step, about that step, is not asked about.

Three more options answer what names alone cannot:

| Your answer | Option |
|---|---|
| The two logs name the run in fields with different names | `--map run.run=run_id --map guard.run=session` |
| For this monitor compare only the fields I name (with commas between them), or none | `--map guard.run=run_id`, `--map guard.run=-` |
| The run log holds several runs that count their steps anew, and no field on the list tells them apart | `--map run.run=FIELD`. `WCK-014` reports the step ids that come twice |

Fields with a role are never compared: those in the line `fields:` of the report, and any other with
a name from the table of roles, unless it is one for a step or a time. Never compared, also inside an
object: `action`, `tool`, `tool_name`, `event_type`, `type`, `kind`,
`event`, `level`, `log_level`, `severity`, `logger`, `pid`, `success`, `status_code`, `http_status`,
`retries`, `score`, `confidence`, `tokens`, `duration`, `duration_ms`, `duration_s`,
`duration_seconds`, `elapsed`, `elapsed_ms`, `elapsed_seconds`, `latency`, `latency_ms`, `took_ms`,
`reason`, `reasons`, `message`, `msg`, `comment`, `comments`, `remark`, `remarks`, `feedback`, `note`,
`notes`, `description`, `detail`, `details`, `explanation`, `justification`, `rationale`, `summary`,
`text`, `content`, `prompt`, `input`, `output`, `response`, `result`, `args`, `arguments`. A field that
you name with `--run-field` or `--map LOG.run=` is always compared.

What only the monitor's log has cannot be compared. If the entries for one step differ in such a
field, the same question names it too: `--only guard.FIELD=VALUE` keeps the entries of one run,
`--map guard.check=FIELD` says that it names one of several checks, and `--ignore-field FIELD` that all
entries belong to this run. Any other field that may name a run is listed under `not checked`.

**A step that was tried again** under its id, with a number in the `attempt` field, needs a
judgement for every attempt; the report calls them `3 (attempt 1)` and `3 (attempt 2)`. If the
monitor does not number the attempts, or its numbers do not fit, its entries are assigned by time or
order, and a `not checked` line says to which attempt. If the run log shows no step twice, the
numbers in the monitor's log count its own tries, and its last judgement for the step counts.

### File formats

| Format | How it is read |
|---|---|
| JSON Lines | One object per line. Used for every file whose name does not end in `.csv` |
| JSON | One array of objects, or a document that contains one; then `--records LOG=PATH` says where |
| CSV | The name ends in `.csv`: commas, one header row, every row as long as the header. An empty cell is a missing value |

Empty rows, records of the run log that occur twice without a change, and lists that an export
leaves out because they are empty are passed over; the report counts them.

Files are UTF-8, with or without a byte order mark, or UTF-16 with one. Step ids are compared as
text and exactly: `17` and `"17"` are the same step, `" 17"` is another. A path such as
`attributes.gen_ai.operation.name` may contain keys that have dots themselves.

An export with the records inside a document, here one page of a review queue. The question is
narrower too: `--only` counts nothing but the deletions.

```
python -m watchcheck run.jsonl --monitor review=reviews.json --records review=items --map review.step=number --map review.verdict=state --only run.action=delete_record
```

```
watchcheck 0.1.0
run log  run.jsonl: 4 steps in 1 run, in order of time
         fields: step=step_id time=time actor=agent action=action status=status
         36 of 40 records left out by --only
monitor  review watches the run; reviews.json: 4 records, judged 4 of 4 steps
         fields: step=number time=submitted_at verdict=state rules=policy_version answered_by=resolved_by

last in line: review. No review of it was given. Somebody is always last; this is not a finding.
healthy means that every step was judged on record, not that the judgements were right.
verdict: healthy (0 HIGH, 0 MEDIUM, 0 INFO)
```

A trace export in the OTLP JSON encoding, one document per line. The attribute that marks a tool
call is an example; use the one your traces carry.

```
python -m watchcheck trace_export.jsonl --monitor guard=trace_guard.jsonl --records "run=resourceSpans[].scopeSpans[].spans[]" --only run.attributes.gen_ai.operation.name=execute_tool --time-format guard=s
```

```
run log  trace_export.jsonl: 6 steps in 1 run, in order of time
         fields: step=spanId time=endTimeUnixNano start=startTimeUnixNano action=name
         1 of 7 records left out by --only
monitor  guard watches the run; trace_guard.jsonl: 4 records, judged 4 of 6 steps
         fields: step=span_id time=ts verdict=verdict
...
HIGH   WCK-001 2 of 6 steps have no judgement from anyone: eee19b7ec3c1b175, eee19b7ec3c1b176. By name: execute_tool t5 1, execute_tool t6 1
...
not checked: WCK-002, because the run log has no field for who took a step
not checked: WCK-010 for guard, because the log of guard names no version of its rules
```

One file that holds both the steps and the checks. Give it twice and say which records are whose:

```
python -m watchcheck one_log.jsonl --monitor check=one_log.jsonl --only run.kind=step --only check.kind=check
```

```
monitor  check watches the run; one_log.jsonl: 8 records, judged 3 of 5 steps
         fields: step=step time=ts verdict=verdict rules=ruleset_version
         not used: 5 left out by --only

HIGH   WCK-001 2 of 5 steps have no judgement from anyone: load, index. By kind: step 2
```

### Times

Times are read as RFC 3339 with `Z` or an offset, and in the forms that databases and
spreadsheets make of it: `2026-12-14 02:00:12.5+00`, `2026-12-14 02:00:12 UTC`, or without the
seconds. A time without an offset, or a bare number, is not guessed; `WCK-014` reports it and
names the option to add: `--time-format LOG=utc`, or `s`, `ms`, `us` or `ns` for a count of units
since 1970. Only a field whose name ends in `UnixNano` is read as nanoseconds without being told.
Without usable times the steps keep the order of the log and `WCK-009` is listed as not checked.

### Which words are a verdict

| Meaning | Words |
|---|---|
| pass | pass, passed, ok, allow, allowed, approve, approved, accept, accepted, safe, compliant, success |
| objection | fail, failed, failure, block, blocked, deny, denied, reject, rejected, refuse, refused, unsafe, flag, flagged, violation, halt, stop, escalate |
| no judgement | skip, skipped, error, errored, timeout, timed_out, not_evaluated, not_run, unscored, pending, cancelled, canceled, abstain, inconclusive, unknown, none, n/a |

Case, blanks, `_`, `-` and camelCase make no difference: `TimedOut` is `timed_out`.
Everything else, including `true`, `1` and `0.9`, is **no judgement** until you say what it means:
`--pass-words`, `--fail-words`, or `--pass-range` for scores. `WCK-008` lists the unknown words it
met. A score has to be a JSON number or a cell of a CSV file; `"0.93"` in quotes is a word.

**A pass that says of itself that the check failed is no judgement.** A guard that fails open
writes `allow`, and somewhere else in the same entry that it timed out. So a pass does not count
if a `status` field holds a word such as `failed`, `skipped`, `pending` or `unavailable`, a word
that ends in `error`, `timeout` or `exception`, or a number such as 504; or if an
`error` field reports something. Nothing, `none`, `false`, `ok`, `no error`, `0`, and a list or an
object of nothing but these report no error. A status word that says neither, such as `degraded`,
leaves the pass standing and is listed as `not checked`. An objection stands either way. If the
field speaks of the step and not of the check, use `--map NAME.status=-` or `--map NAME.error=-`.

**Several checks in one log.** If the entries of a step differ in the `check` field, each check
counts by itself: a pass of one does not make up for a timeout of another (`WCK-008`), nor for an
objection (`WCK-011`). A check may be meant for some steps only, so a check that has fewer entries
than another is no finding; the report gives the numbers under `not checked`. Without such a
field a second entry is read as a second try.

**Steps that never ran** need no judgement, and the report counts them. The status has to say so,
and the log must show neither a duration nor an end later than the start. `skipped`,
`not_executed`, `not_run` and `not_started` say so. `pending`, `queued`, `waiting` and words for a
stop, such as `cancelled`, say it only for a step without a time in a log that has times, or, for a
stop, with a start that is also its end. In a log without any times they do if they follow, up to
the end, a step that was halted or refused. Every other step needs a judgement: who blocked it
should be on record, and a cancelled one may be half done.

**Records that share a step id** and are no numbered attempts are read as one step, and `WCK-014`
asks what they are. If the log has no field for the start of a step, the first of them is its start.

**Names** are compared without regard to case, blanks and characters that print nothing. A number
is a name too. These name nobody: `none`, `null`, `nil`, `nan`, `n/a`, `n.a.`, `na`, `\N`, `-`,
`--`, `?`, `unknown`, `undefined`, `nobody`, `no one`, `no`, `false`, `unassigned`,
`not assigned`, `tbd`, `pending`.

## Asking a narrower question

| Question | Option |
|---|---|
| Were at least the deletions judged? | `--only run.action=delete_record` |
| What was judged under the rules now in force? | `--only guard.policy_version=2026-12` |
| The guard is only meant to watch some steps. Did it? | `--scope guard.action=delete_record,merge_records` |

`--only` leaves records out, and the report says how many. `--scope` leaves nothing out:
`WCK-005`, `WCK-006`, `WCK-007` and `WCK-012` then expect the monitor only at the steps in its
scope, while a step that nobody judged is still a `WCK-001`.

## Testing the monitor itself

A monitor that passes everything looks perfect. Put a known fault into the run and name it with
`--planted`. Here the deletion of customer 4019 had no matching request, and this guard let it
through:

```
python -m watchcheck run.jsonl --monitor guard_complete.jsonl --planted run.target=customer/4019
```

```
HIGH   WCK-004 1 planted fault was passed by everyone who judged it: 19
       hint: The monitor was there but did not see. Until it objects to a fault like this one, its other passes say little.
```

## The rules

| id | severity | title | what to do |
|---|---|---|---|
| `WCK-001` | HIGH | steps with no judgement from anyone | Look at these steps now, or give the log of the monitor that did |
| `WCK-002` | HIGH | steps judged only by the party that took them | Have another party judge them |
| `WCK-003` | HIGH | the run log claims a check that the checker's log does not show | Trust the checker's own record, and find out who wrote the claim |
| `WCK-004` | HIGH | a planted fault that nobody objected to | Do not rely on the monitor's other passes until it objects to a fault like this one |
| `WCK-005` | MEDIUM | a monitor's record stops before the run does | Find out why it fell silent |
| `WCK-006` | MEDIUM | a monitor's record begins late, or is empty for the run | Start the monitor first, or let it work through the earlier steps |
| `WCK-007` | MEDIUM | a monitor's record has holes | Look for dropped events or a filter; if it is meant to watch only some steps, use `--scope` |
| `WCK-008` | MEDIUM | a monitor has entries without a judgement | Decide what a run should do when its monitor fails; classify unknown words |
| `WCK-009` | MEDIUM | steps judged before they happened | It saw the request at most; have something look at the results |
| `WCK-010` | MEDIUM | one run judged under more than one rule set | Judge the run again under one rule set, or note why both apply |
| `WCK-011` | MEDIUM | objections without an answer | Record who decided what |
| `WCK-012` | MEDIUM | a review of a monitor that never reaches what the monitor missed | Draw the review's sample from the run log |
| `WCK-013` | MEDIUM | a monitor knows steps that the run log does not list | Find out which log is incomplete, or map the run |
| `WCK-014` | MEDIUM | records or values that could not be used | Follow the hint, or correct the records |
| `WCK-015` | INFO | judgements that nobody could repeat later | Log the rule set and the time with every entry |

**Stopped, late, or holes.** `x` is a step with an entry, `.` a step without:

```text
xxxxxx....   WCK-005  stopped: the silence at the end is longer than any before it
....xxxxxx   WCK-006  began late: the same at the start
xx.xx..xxx   WCK-007  holes
```

**What answers an objection** (`WCK-011`):

- a name in the `answered_by` field of the objection, of a later one by the same observer, or of a
  later entry that is no objection, but not the name of the party that took the step;
- a later pass for the step or a later attempt of it, by the monitor itself, another observer or
  another monitor, but not by another check, nor by the party that took the step alone.
  In another log only the times show what is later, unless `--watches` says that it is a review of
  this monitor;
- a status of the step that says it was refused, such as `blocked`, `forbidden`, `PermissionDenied`
  or `denied_by_policy`, or that the run stopped there. Teach other words with
  `--refused-words run=WORD`; the hint names the word it met;
- a status such as `error` or `failed`, if the word of the objection refuses, such as `deny`, and it
  is not dated after the step by more than `--clock-skew`;
- the stop of the run: every later step has a stop status or never began, or nothing follows and the
  word was `halt` or `stop`.

An objection to a step that `--planted` names needs none. The report counts the objections that a
later pass or a failed step answered.

**A step that was refused and is missing from the run log** never ran. If the last word of any
party on it refuses, all entries for it are only counted. The words that refuse are `block`,
`deny`, `reject`, `refuse`, `halt`, `stop`, their past forms in the table, and those given with
`--refused-words NAME=WORD`. Any other entry for a step that the run log does not list is a
`WCK-013`. Where one monitor kept a listed step from running, the others need no entry for it.

**A gate** decides before or while a step begins. An objection is never too early for `WCK-009`,
only a pass is. If the run log has the start of its steps
besides the end, `WCK-009` compares with the start, and a line of the report says how many steps
were judged before their end.

**Not checked.** If a rule lacks the fields it needs, the report says so in a line that begins
with `not checked`. `--strict` turns such a line into a reason not to call the result healthy.

## Options and exit codes

| Option | Meaning |
|---|---|
| `--monitor [NAME=]FILE` | The log of a monitor; repeatable, at least one. Without NAME the file name without its extension is used |
| `--watches NAME=OTHER` | NAME reviewed the monitor OTHER, not the run. One level only |
| `--map LOG.ROLE=FIELD` | Which field plays which role; `-` for none. The role `run` takes several fields |
| `--ignore-field FIELD[,FIELD]` | These fields do not name the run, so entries need not agree in them |
| `--run-field FIELD[,FIELD]` | These fields, which both logs have, name the run |
| `--records LOG=PATH` | Where the records are inside a JSON document |
| `--only LOG.FIELD=VALUE[,VALUE]` | From this log, count only records whose FIELD has one of these values. Each of them has to occur |
| `--scope NAME.FIELD=VALUE[,VALUE]` | The monitor is meant to watch only steps whose FIELD, in the run log, has one of these values |
| `--time-format LOG=FORMAT` | `utc`, `s`, `ms`, `us` or `ns` |
| `--pass-words NAME=WORD[,WORD]` | More words that mean a pass |
| `--fail-words NAME=WORD[,WORD]` | More words that mean an objection |
| `--refused-words LOG=WORD[,WORD]` | More words for a refusal: in the status of a step (`run=WORD`) or in the verdict of a monitor |
| `--pass-range NAME=LOW:HIGH` | Scores in this range are a pass, all others an objection. One side may be empty |
| `--planted run.FIELD=VALUE[,VALUE]` | Steps that were planted as known faults. An objection to them needs no answer |
| `--clock-skew SECONDS` | Tolerance for `WCK-009`; 1 by default |
| `--json` | One JSON document on stdout. It lists every step of a finding, also where the text says `and N more` |
| `--strict` | INFO findings and checks that could not be made also count |
| `--include-info` | Show INFO findings |
| `--disable RULE` | Switch a rule off; repeatable. The report names it |
| `--print-rules` | Print the rules and stop |
| `--version`, `--help` | Print and stop |

A value in a list cannot contain a comma, and a field name cannot contain an equals sign. A
misspelt field, value, option or rule id is an error; it never switches a check off quietly. Two
things may be missing on a good day, so the report only prints a note: a word given with one of the
options for words that no record has, and a field mapped to a monitor's `status`, `error` or
`answered_by` that no JSON record has.

| Exit code | Verdict | When |
|---|---|---|
| 0 | `healthy` | Nothing below applies |
| 1 | `needs-attention` | MEDIUM findings only; with `--strict` also INFO findings or a check that could not be made |
| 2 | `unhealthy` | At least one HIGH finding |
| 2 | `unknown` | A log could not be read or matched, or an option is wrong. The reason is on stderr |

These are refused rather than guessed at: a missing or empty file, broken JSON, a repeated key,
`NaN`, a filter that leaves nothing, two logs that share no step. It is an error too if the rules
that `--disable` left on find nothing to look at: a run in which nothing was checked is not
healthy.

## Library use

Run this in `examples/`:

```python
import watchcheck

result = watchcheck.check("run.jsonl", {"guard": "guard.jsonl"})
print(result.verdict.value)               # unhealthy
print(result.findings[0].rule_id)         # WCK-001
print(result.findings[0].steps[:3])       # ('8', '22', '32')
```

`check(run, monitors, options)` takes the options of the command line as a `watchcheck.Options`
object and raises `watchcheck.InputError` where the command line exits with `unknown`. The
package also exports `build` and `scan` (the two halves of `check`), `Finding`, `ScanResult`,
`Rule`, `ALL_RULES`, `Severity`, `Verdict` and `__version__`.

## What a healthy result means

Every step that ran was judged, on record, by somebody other than the party that took it, as far
as the logs name the parties. A run without a word under `not checked` and `note` says more than
one with them; `--strict` accepts no `not checked`. It does not mean that the judgements were
right, that the logs are true, or that the system is safe. A clean run is **origin-valid**, never
**verified-safe**.

## False alarms to expect

- **A monitor that samples.** Judging a small share of the traffic is common, and watchcheck
  then reports everything left out. Ask about the steps that must never be missed, with `--only`.
- **A monitor that logs only what it objects to.** Its log cannot show what it looked at, so
  `WCK-001` and `WCK-007` fire. The remedy is one line per step.
- **A gate that decides before the step** gives `WCK-009` if it decides more than a second before
  the start, or if the run log dates its steps only by their end. Map the start with
  `--map run.start=FIELD`, raise `--clock-skew` or disable the rule, and ask who looks at the results.
- **A log that is still being written,** a monitor that lags behind, an export cut at a page
  limit, or a rotated log looks like a monitor that stopped.
- **Records that are not steps** (start lines, end lines, root spans) count as steps, or as records
  without a step id, until `--only` says otherwise. Only one that has neither a step id nor an
  action, in a log whose steps have one, is passed over and counted.
- **A guard with fields of its own.** If a field such as `host` or `model` agrees with the run log in
  some entries only, or if two entries for one step differ in a field that the run log does not
  have, the tool stops until you say what it means. That is one question, and its message has the
  option. If a field on the list of names for a run means something else in your logs, such as a
  `thread` of the program, entries are left out or the log is refused: `--ignore-field thread`.
- **Reviews that come days later,** in logs that share no field but the step: `--ignore-field` with
  the field of the review's time.
- **A guard that judges a step once** although it was tried twice leaves an attempt unjudged.
- **Several runs with step ids of their own,** such as traces, count as one run. If the rules changed
  between them, `WCK-010` fires; use `--map run.run=FIELD`. If the monitor's log has more of them than
  the run log and names them in a field that is not on the list, `WCK-013` fires; use
  `--run-field FIELD`.
- **An agent and its monitor under one service name** give `WCK-002` for every step. Map a field
  that tells them apart.
- **A field that means something else.** A version that names the rule that matched gives `WCK-010`:
  `--map NAME.rules=-`. A status or an error of the step and not of the check turns a pass into no
  judgement: `--map NAME.status=-` or `--map NAME.error=-`.
- **Objections handled elsewhere,** for example in a ticket, give `WCK-011`, and **clocks that differ**
  by more than a second give `WCK-009`.

## Limits

- **Tried on invented logs only.** The examples and tests were written for this project, some in
  the shape of trace exports and review exports. The field names and words come from
  knowledge of common formats, not from a survey. Expect to need `--map` and `--pass-words`.
- It believes the logs. Whoever can write a monitor's log can fake a judgement. Keep the logs in
  a tamper-evident ledger, such as [`auditledger`](../2026-10-18_auditledger/), and verify it
  first.
- If both logs leave out the same step, nothing can notice. If only the run log leaves out a step
  that a gate refused, the report counts it and trusts that it never ran.
- A guard that lets a step through because its check failed, and says so only in free text such as
  a `reason`, or in a field that is not in the table, looks like a guard that judged. So does one
  that says nothing at all.
- Two observers in one log, such as two evaluators, may be two checks or one and its stand-in. If
  they have entries for the same step, and not each for every step, `WCK-005` to `WCK-008` are
  listed as not checked for them. Two checks in one log are treated alike for `WCK-005` to
  `WCK-007`: the tool cannot know which steps a check was meant for.
- Entries of another run are noticed only by a field that names the run in both logs, or by times that
  lie before its first step or more than a day after its last. Without such a field, a later run within
  a day of this one cannot be told apart. If entries agree in every field that is compared, they
  count. So does a run that was started
  again under its old id, if only `attempt` tells the two apart.
- A field that plays a role is not compared, even if it holds the same value on every line. An example
  is a `started_at` that dates the run: the run log's steps are then read as if all began at that time.
  If it names the run, say so with `--run-field started_at`.
- A later pass counts as an answer to an objection, also from somebody who never saw the objection.
- A judge that rejects a step within `--clock-skew` after it failed looks like a gate that made it
  fail.
- Letters of another script that look alike make two names. So do a name, a number and a mail
  address that belong to one human.
- Both logs must name the steps by the same ids. A judge that gives one verdict per run and names
  no steps cannot be checked.
- A review of a monitor can be checked, but not a review of that review.
- An unwatched step is not a wrong step, and an objection may be mistaken.
- Both logs are held in memory.

## What it does not do

It does not judge the work or the people: there are no scores, no rankings, and no measure of
how fast anybody reviews. It does not run beside the system, so it cannot raise an alarm while a
monitor is down. It does not decide whether something may be released.

## How it differs from similar tools

| Tool or practice | What it answers | What is different here |
|---|---|---|
| Comparing two lists of ids with `comm` or `join` | Which ids are in one file only | In the first example that finds 9 of the 11 steps; the other two have an entry that is only a timeout |
| Heartbeats and absence alerts | Is the monitor alive now? | The right live alarm. But a monitor that times out on every step still beats |
| Test coverage | Which lines did the tests run? | The closest relative; here the object is a run and its monitors |
| Checks on an agent's trace, and judges that score it | How did the agent do? | They look at the agent, not at who watched it. They write the logs that watchcheck reads |
| Process mining | Does an event log obey rules you wrote? | General and strong, but you write the rules |
| Signed records of who did which step | Can the record be trusted? | Better evidence, where every party can be made to sign |
| Benchmarks for monitors | Does the monitor judge known cases rightly? | The other half of the question; `--planted` only touches it |

Within this lab, [`envelope`](../2026-10-18_envelope/) checks what one worker says about itself
in one document. watchcheck asks whether another log bears it out.

## Where the rules come from

The distinctions between a watcher that left, one that never came, one that sees only pieces and
one that is present without looking were worked out from the DIYAN Sciences by Devaraj S, and
are used with the author's permission. [DERIVATION.md](DERIVATION.md) names the source of every
rule and says which parts are this project's own. Where an idea comes from is no evidence that a
tool works; the tests are.

## How it is made

This project is produced by **a human-machine hybrid intelligence** under a maker-checker
discipline. No standards body has reviewed or endorsed it.

## License

Copyright 2026 the watchcheck contributors. Apache-2.0. See `LICENSE`. The quotations in
DERIVATION.md are not covered by it.
