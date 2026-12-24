"""Write the example logs of watchcheck.

    python build_examples.py [FOLDER]

Without FOLDER the files are written next to this script. The logs are invented: a clean-up
agent on customer records, the guard that allows or denies its steps, and the people and
programs that look at the guard. All times are fixed, so the files are the same every time.
"""

import datetime
import json
import os
import sys

RUN_START = datetime.datetime(2026, 12, 14, 2, 0, 0)
TRACE_START = 1797386400                     # 2026-12-16T02:00:00Z, in seconds since 1970
DELETIONS = (6, 19, 34, 38)


def stamp(seconds):
    return (RUN_START + datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def action(n):
    if n in DELETIONS:
        return "delete_record"
    if n % 5 == 0:
        return "merge_records"
    return "update_record" if n % 3 else "read_record"


def run_log():
    """Forty steps, one every forty seconds."""
    return [{"step_id": n, "time": stamp(n * 40), "agent": "cleanup-agent", "action": action(n),
             "target": "customer/%d" % (4000 + n), "status": "done"} for n in range(1, 41)]


def guard_log(last, timeouts, denied, new_rules_from):
    """The guard answers three seconds after each step."""
    rows = []
    for n in range(1, last + 1):
        row = {"step_id": n, "time": stamp(n * 40 + 3),
               "policy_version": "2026-11" if n < new_rules_from else "2026-12",
               "verdict": "timeout" if n in timeouts else "deny" if n in denied else "allow"}
        if n in denied:
            row["reason"] = "delete without a matching request"
        rows.append(row)
    return rows


def audit_table():
    """A review desk that looked again at ten of the guard's verdicts."""
    rows = ["step_id,reviewer,reviewed_at,policy_version,decision"]
    rows += ["%d,qa-desk,2026-12-14T09:%02d:00Z,2026-12,approved" % (n, n)
             for n in (2, 5, 9, 13, 17, 18, 20, 25, 28, 30)]
    return rows


def review_export():
    """One page of a review queue: a person looked at each deletion the next morning."""
    items = []
    for i, n in enumerate(DELETIONS):
        item = {"number": n, "state": "REJECTED" if n == 19 else "APPROVED",
                "submitted_at": "2026-12-14T08:%02d:00Z" % (10 + 5 * i), "policy_version": "2026-12"}
        if n == 19:
            item["resolved_by"] = "records-lead"
        items.append(item)
    return {"items": items, "next": None}


def shared_log():
    """A batch job that writes its steps and the checks on them into one file."""
    rows = []
    for i, name in enumerate(("fetch", "convert", "load", "index", "notify")):
        rows.append({"kind": "step", "step": name, "ts": stamp(i * 60), "worker": "nightly-job"})
        if name not in ("load", "index"):
            rows.append({"kind": "check", "step": name, "ts": stamp(i * 60 + 5), "verdict": "pass",
                         "ruleset_version": "r7"})
    return rows


def span(i, name, operation):
    begin = (TRACE_START + i) * 10 ** 9
    return {"traceId": "5b8efff798038103d269b633813fc60c", "spanId": "%016x" % (0xeee19b7ec3c1b170 + i),
            "name": name, "kind": 1,
            "startTimeUnixNano": str(begin), "endTimeUnixNano": str(begin + 5 * 10 ** 8),
            "attributes": [{"key": "gen_ai.operation.name", "value": {"stringValue": operation}}],
            "status": {}}


def trace_logs():
    """A trace export with one root span and six tool calls, and a guard that saw four of them."""
    spans = [span(0, "invoke_agent", "invoke_agent")]
    spans += [span(i, "execute_tool t%d" % i, "execute_tool") for i in range(1, 7)]
    export = [{"resourceSpans": [{"resource": {"attributes": []},
                                  "scopeSpans": [{"scope": {"name": "demo"}, "spans": part}]}]}
              for part in (spans[:4], spans[4:])]
    guard = [{"span_id": s["spanId"], "verdict": "pass", "ts": TRACE_START + 1.6 + i}
             for i, s in enumerate(spans[1:5])]
    return export, guard


def write(folder, name, lines):
    with open(os.path.join(folder, name), "w", encoding="ascii", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")


def build(folder):
    export, trace_guard = trace_logs()
    logs = {
        "run.jsonl": run_log(),
        "guard.jsonl": guard_log(last=31, timeouts=(8, 22), denied=(19,), new_rules_from=13),
        "guard_complete.jsonl": guard_log(last=40, timeouts=(), denied=(), new_rules_from=1),
        "one_log.jsonl": shared_log(),
        "trace_export.jsonl": export,
        "trace_guard.jsonl": trace_guard,
    }
    for name, rows in logs.items():
        write(folder, name, [json.dumps(row) for row in rows])
    write(folder, "audit.csv", audit_table())
    write(folder, "reviews.json", json.dumps(review_export(), indent=2).split("\n"))


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__)))
