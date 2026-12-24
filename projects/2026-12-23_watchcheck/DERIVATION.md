# Where the rules of watchcheck come from

## Read this first

The rules of watchcheck grew out of a reading of the DIYAN Sciences, eight sciences by
Devaraj S. The books describe, among much else, what it takes for something to be watched and
the different ways in which watching is lost. This file shows which passage led to which rule.

**What it is evidence for:** that the distinctions were not picked at random, and that you can
trace each one to a place and disagree with it there.

**What it is not evidence for:** that the tool works, that the rules are the right ones, or that
the books are right. What the books say is reported here as their author's claim. Whether the
tool does what it says is a matter for its tests, and whether it is useful for your logs is a
matter for your logs.

**The transfer is ours.** The books speak of states of an observer within one existence. The
layers cited here do not speak of software agents, guards or log files. Reading "observer" as a
monitor, "observing" as its judgements and "the observed" as the run is a decision of this
project. We took over none of the claims about existence, consciousness or dimensions; no rule
depends on them.

You do not need this file to use the tool. The [README](README.md) is complete without it.

## From the layers to the rules

A letter stands for the science: **D** is *Dimensions*, **X** is *Dimensional Universe*, **U** is
*Universe & Existence*. The number is the layer, followed by the sections. Section numbers repeat
between sciences (D43 and X43 both have a 43.55), so the letter always belongs to the reference.
The third column is in our words.

| Rule or step | Layer and section | What the layer says, in our words | What was built from it |
|---|---|---|---|
| Three separate things to look at | D24 24.5, 24.85; X39 39.7, 39.19 | Watching has three parts: someone who watches, the act of watching, and the complete work that is watched. If one is lost, the watching is lost, even if the other two are fine. | The tool computes no percentage. It asks for the watcher, the act and the whole separately. |
| WCK-001 | D44 44.7 to 44.9, 44.68; D22 22.5 | Work that lies ready to be seen has not been seen by that. Somebody has to engage with it, and doing the work is not watching it. | A step counts as judged only if a monitor's own log holds a judgement. Nothing in the run log counts, not even a field that says "checked". |
| Limits of WCK-001: `--only`, `--scope`, and "no entry" kept apart from "an entry without a judgement" | D43 43.90, 43.91; D44 44.44, 44.45; X43 43.55, 43.56, 43.77 | Having the whole in view is something else than inspecting every detail. The loss of a part ends the watching only if that part was essential. | An entry without a judgement shows that the step was in view, and is reported differently. The user can name the steps that must not be missed. |
| WCK-002 | X39 39.24, 39.95 (part E); D22 22.8, 22.11 | When the watcher's position merges with the doer's, the watching is lost. Yet one person may hold both roles. | A step whose only judgement comes from the party that took it is reported. Asking for a second party is stricter than the layers; see "Ours". |
| WCK-003 | X39 39.92; X43 43.110; D35 35.52; D43 43.43 | A description of watching, or a statement that it takes place, is not the watching. | A check that the run log claims is looked up in the checker's own log. |
| WCK-004 | X39 39.22; U46 46.2, 46.18 | Watching is something done, not a condition one is in. Watcher and work can both still be there after it has stopped. | Entries prove presence only. A known fault that passes without an objection shows that the act was missing. Planting faults is ours. |
| WCK-005 | X39 39.21, 39.39; X43 43.19, 43.60; D44 44.57; D24 24.83 | One way to fail: the watcher withdraws while the work goes on. Watching has to be kept up; a moment of it is not enough. | The monitor's last entry is compared with the last step. |
| WCK-006 | X39 39.16 to 39.18; X43 43.14 to 43.16 | What was never established cannot be said to have collapsed. Never having started is a different condition from having stopped. | "Began late" and "never there" have a rule and a hint of their own. |
| WCK-007 | X39 39.23, 39.38; X43 43.21, 43.60; D44 44.13 | Another way to fail: the work reaches the watcher only in pieces. Looking at single pieces is not watching the whole. | Holes between entries are reported. |
| WCK-008 | X39 39.22; X43 43.20, 43.60; D44 44.9 | Another way to fail: watcher and work remain, and the act between them stops. | An entry whose verdict is a timeout, an error, a skip, empty or unknown is no judgement. |
| WCK-009 | D24 24.32, 24.33, 24.40; D22 22.57; D23 23.17 | The work comes first and the watching follows. What was intended is not what resulted, and the result belongs to what has to be seen. | A judgement dated before the step has seen the request at most. |
| WCK-010 | D24 24.27, 24.83 | The watcher needs a steady reference for as long as the whole is watched. | One monitor, one run, one rule set. |
| WCK-011 | D22 22.31, 22.38, 22.62; D24 24.54, 24.57; D44 44.36; D35 35.58 | To see is not to steer. What became visible is corrected only by a further act, and whoever could act may also ignore it. | After an objection the tool looks for that further act on record. |
| WCK-012 | D27 27.27 to 27.29; D26 26.38; D35 35.70, 35.71; D44 44.13 to 44.19 | Whoever takes an earlier watcher into view can see what that one included and what it left out, provided the whole earlier situation is in view: watcher, act and work. | A review of a monitor reaches its gaps only if it looked at a step the monitor missed. |
| WCK-013 | D43 43.8 to 43.10; D23 23.35 | Only complete work can be held as a whole, its errors included. | Entries for steps that the run log does not list suggest that the list is incomplete. |
| WCK-015 | D55 55.5, 55.50, 55.51; D27 27.27 | A watcher can itself be watched if its standpoint can be made out and addressed. | A record that names neither a rule set nor a time gives a later reviewer nothing to repeat. |
| `--watches`: the same questions one level up | D44 44.50, 44.51; X43 43.18, 43.53 | The three-part pattern repeats at the next level with a larger object. No new law is needed for it. | The same code reads the review of a monitor. |
| "last in line" is a line of the report, not a finding | D47 47.8, 47.9, 47.62; D55 55.4; D58 58.47, 58.59 to 58.61 | A watcher may be the widest one for now. That does not make it final, and it is no defect: a watcher does not need another watcher to be valid. | The report names the last watchers and stops there. It never demands an endless chain. |
| Every monitor is checked on its own | X39 39.32, 39.33; X43 43.61 to 43.63, 43.75 | The loss of one watching relation does not by itself mean the loss of another. | A gap of one monitor is not held against another. Whether anyone judged a step is a separate question. |
| An objection is no defect of the monitor | X43 43.64; X39 39.87 | To watch something fail is not a failure to watch. | Objections never count against the monitor that raised them. |
| No score, no ranking | X39 39.79; D35 35.56; D43 43.78 | A wider view is not a higher worth. | The tool counts steps, not people. |

WCK-014 has no row, because it has no source in the books.

## Ours, not the books'

- **A judgement for every single step.** The layers ask that the whole be in view and say plainly
  that this is not the inspection of every detail (D43 43.91, D44 44.45). WCK-001 asks for more.
- **A second party in WCK-002.** D22 22.11 says that one person may hold both roles. The demand
  comes from separation of duties; see the next section.
- **Reading holes, late starts and one-off entries as faults of a record.** For the books a loss
  presupposes that a complete relation was there before. A log cannot show that, so the rules
  describe the record and nothing more.
- **Planted faults** (WCK-004).
- **The line between "stopped" and "has holes":** the silence at the end must be longer than every
  silence before it. The same line, at the start, separates "began late".
- **Reading a log of objections alone** as one that cannot show what was looked at.
- **WCK-013 and WCK-014 as rules:** ordinary reconciliation of two records, and ordinary care with
  data.
- **What counts as an answer** in WCK-011: a name, a status of the step, a stop, a later pass by
  anybody but the party that took the step.
- **Which steps need no judgement:** those that never ran, and, for all monitors but one, those that
  the one refused.
- **That somebody is always last,** as the report puts it. D47 47.8 says only that a watcher may be
  the widest one at present. For a list of logs that ends somewhere it follows by itself.
- **That a pass is no judgement if its own entry says the check failed** (WCK-008).
- **Which words mean a pass or an objection,** that case and separators make no difference, and that
  everything else is no judgement.
- **When an entry belongs to the run:** it has to agree with the line of its own step in the fields
  whose names are known to name a run. What other shared fields mean, the user says.
- **That every attempt of a step needs its own judgement.**
- **Counting only judgements under the rules now in force.** No layer cited here speaks of
  versions of rules.
- **Everything technical:** severities, verdicts, exit codes, the tolerance of one second, file
  formats and field names.

One idea was considered and dropped. A rule against two parties of whom only one ever reviews the
other would have no basis in the layers: D58 58.47 says that a further watcher need not come, and
58.61 that a watcher does not become valid by being watched. It would also have flagged every
independent audit.

## Where this meets existing work

Most of these demands are older than this tool, and several are established practice. Where a
standard says the same, it is the better authority.

| Rule | Existing work |
|---|---|
| WCK-002 | NIST SP 800-53 Rev. 5, AC-5 (separation of duties) and CA-7(1) (independent assessment) |
| WCK-004 | NIST SP 800-53 Rev. 5, SI-4(9) (testing of monitoring tools and mechanisms) |
| WCK-005 | NIST SP 800-53 Rev. 5, AU-5 and AU-5(4) (response to audit logging failures, and shutdown on failure) |
| WCK-011 | NIST SP 800-53 Rev. 5, CA-7 item f (response actions) |
| WCK-012 | PCAOB AS 2315, paragraph .17: omitted items cannot be found by sampling the recorded ones. We read the version before the amendment that took effect on 15 December 2026; the paragraph number may have changed |
| WCK-014 | RFC 3339 section 5.6 (date and time format); NIST SP 800-53 Rev. 5, AU-8 item b (time stamps) |
| WCK-015 | NIST SP 800-53 Rev. 5, AU-3 item b (when an event occurred) and the discussion of AU-3(1) |

SP 800-53 Rev. 5 is at https://doi.org/10.6028/NIST.SP.800-53r5. The formats follow RFC 8259
(JSON), RFC 4180 (CSV) and the JSON encoding of OTLP. The README compares watchcheck with
heartbeats, coverage tools, process mining and other neighbours. Test coverage and the
reconciliation of two records are its closest relatives, and neither needed the books.

No standards body named here has reviewed or endorsed this project.

## Quotations

The quoted sentences are (c) Devaraj S, DIYAN Sciences, CC BY-NC-ND 4.0,
https://sarvasunya.com, used with the author's permission. They are not covered by this
project's licence. Each was compared with the text of its section by a program. A line break
inside a quotation is shown as a space.

| No. | Layer, section | Quotation | Used for |
|---|---|---|---|
| 1 | X39, 39.98 | "The collapse may occur through loss of the higher Observer-reference." | WCK-005 |
| 2 | X43, 43.110 | "A possible higher state that has never become coherent has not necessarily undergone collapse merely because it remains unrealized." | WCK-006 |
| 3 | X39, 39.23 | "Only isolated decisions or actions may remain in view. The complete creator-state may no longer be maintained as a whole." | WCK-007 |
| 4 | X39, 39.22 | "Meta-Observational Collapse Can Concern the Active Relation Even Where the Participating References Remain Structurally Recoverable." | WCK-004, WCK-008 |
| 5 | X43, 43.60 | "Recursive Negative Reduction Must Preserve Distinctions Among Observer Withdrawal, Observing Cessation, and Observed Whole-State Fragmentation." | Separate rules instead of one percentage |
| 6 | X43, 43.110 | "A documented observer architecture is not automatically an active observer." | WCK-003 |
| 7 | D22, 22.86 | "Observation can reveal structure, make patterns available, and later inform choice, but actual creation still requires action and causal interaction." | WCK-011 |
| 8 | D22, 22.11 | "The distinction does not require: two persons." | The limit of WCK-002 |
| 9 | D24, 24.27 | "The observer must retain: sufficient stability to: hold the complete 5D state as: one Observed whole." | WCK-010 |
| 10 | D27, 27.29 | "Thus: higher observation can reveal: limitations of the previous observer-state." | WCK-012 |
| 11 | D43, 43.90 | "The structural whole can remain: present without: all details being simultaneously foregrounded." | The limit of WCK-001 |
| 12 | D47, 47.99 | "Zero Final Observer therefore means not the absence of observers, but the absence of a structurally privileged last observer within recursive dimensional observation." | "last in line" is not a finding |
