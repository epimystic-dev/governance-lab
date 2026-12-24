"""The report, as text and as JSON."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .types import IN_JSON, Finding, ScanResult, Severity, Verdict, count, short, visible

MAX_PER_RULE = 20


def as_text(result: ScanResult, show_info: bool) -> str:
    summary = result.summary
    lines = _head(summary) + [""]
    findings = _shown(result, show_info)
    if findings:
        lines += _findings(findings, several_runs=summary["runs"] > 1) + [""]
    lines += _not_checked(summary["not_checked"])
    if summary["disabled"]:
        lines.append("disabled: " + ", ".join(summary["disabled"]))
    last = summary["last_watchers"]
    lines.append("last in line: %s. No review of %s was given. Somebody is always last; this is not a finding."
                 % (", ".join(last), "it" if len(last) == 1 else "them"))
    if result.verdict is Verdict.HEALTHY:
        lines.append(_what_healthy_means(summary))
    numbers = ", ".join("%d %s" % (n, severity) for severity, n in summary["by_severity"].items())
    hidden = "" if show_info or not summary["by_severity"]["INFO"] else ", INFO not shown"
    lines.append("verdict: %s (%s%s)" % (result.verdict.value, numbers, hidden))
    return "".join(visible(line) + "\n" for line in lines)


def _shown(result: ScanResult, show_info: bool) -> List[Finding]:
    return [f for f in result.findings if show_info or f.severity is not Severity.INFO]


def _fields(fields: Dict[str, Optional[str]]) -> str:
    return "         fields: " + " ".join("%s=%s" % (role, name) for role, name in fields.items() if name)


def _head(summary: Dict[str, Any]) -> List[str]:
    run = summary["run_log"]
    lines = ["watchcheck " + __version__,
             "run log  %s: %s in %s, in order of %s" % (run["path"], count(summary["steps"], "step"),
                                                        count(summary["runs"], "run"), run["order"]),
             _fields(run["fields"])]
    if run["left_out_by_only"]:
        lines.append("         %d of %s left out by --only"
                     % (run["left_out_by_only"], count(run["records"], "record")))
    if run["steps_not_run"]:
        lines.append("         %s never ran, by the field %s, and needed no judgement"
                     % (count(run["steps_not_run"], "more step"), run["fields"]["status"]))
    lines += _unused([(run["without_step"], "without a step id"), (run["unusable"], "without a usable step id"),
                      (run["events"], "without a step id and an action")])
    lines += ["         note: " + note for note in run["notes"]]
    for m in summary["monitors"]:
        lines.append("monitor  %s watches %s; %s: %s, judged %d of %s"
                     % (m["name"], "the run" if m["watches"] == "run" else m["watches"], m["path"],
                        count(m["records"], "record"), m["judged_steps"], count(summary["steps"], "step")))
        lines.append(_fields(m["fields"]))
        lines += _unused([(m["left_out_by_only"], "left out by --only"),
                          (m["for_other_runs"], "for something else than this run, by %s" % m["other_runs"]),
                          (m["without_step"], "without a step id"),
                          (m["unusable"], "without a usable step id or run id"),
                          (m["for_steps_left_out"], "for steps left out by --only"),
                          (m["for_steps_not_run"], "for steps that did not run"),
                          (m["refused_unlisted"], "for a step that was refused and is not in the run log"),
                          (m["set_aside"], "without a judgement, where another entry made up for it")])
        lines += ["         note: %s %s" % (count(m[key], "step"), what) for key, what in (
            ("judged_before_end", "judged before the end, so the result was not seen"),
            ("passed_after_objection", "passed after an objection, which answers it"),
            ("failed_after_objection", "failed after an objection, read as its effect")) if m[key]]
        lines += ["         note: " + note for note in m["notes"]]
    return lines


def _unused(groups: List[Tuple[int, str]]) -> List[str]:
    shown = ", ".join("%d %s" % (n, why) for n, why in groups if n)
    return ["         not used: " + shown] if shown else []


def _findings(findings: List[Finding], several_runs: bool) -> List[str]:
    lines: List[str] = []
    seen: Dict[str, int] = {}
    for f in findings:
        seen[f.rule_id] = seen.get(f.rule_id, 0) + 1
        if seen[f.rule_id] <= MAX_PER_RULE:
            where = "run %s: " % short(f.run) if several_runs and f.run is not None else ""
            lines.append("%-6s %s %s%s" % (f.severity.value, f.rule_id, where, f.message))
            lines.append("       hint: " + f.hint)
    for rule_id, n in seen.items():
        if n > MAX_PER_RULE:
            lines.append("       and %s of %s %s" % (count(n - MAX_PER_RULE, "more finding"), rule_id, IN_JSON))
    return lines


def _not_checked(items: List[Dict[str, Optional[str]]]) -> List[str]:
    """Rules that could not be checked for the same reason share a line."""
    grouped: Dict[Tuple[Optional[str], Optional[str]], List[str]] = {}
    for item in items:
        grouped.setdefault((item["monitor"], item["reason"]), []).append(str(item["rule_id"]))
    return ["not checked: %s%s, because %s" % (", ".join(rules), " for " + monitor if monitor else "", reason)
            for (monitor, reason), rules in grouped.items()]


def _what_healthy_means(summary: Dict[str, Any]) -> str:
    unjudged = summary["steps"] - summary["judged_steps"]
    if unjudged:  # possible only with WCK-001 disabled
        return ("healthy means here that the rules left on found nothing; %d of %s have no judgement."
                % (unjudged, count(summary["steps"], "step")))
    nameless = summary["run_log"]["without_step"] + summary["run_log"]["unusable"]
    if nameless:  # possible only with WCK-014 disabled
        return ("healthy means here that the rules left on found nothing; %s of the run log %s no usable step id."
                % (count(nameless, "record"), "has" if nameless == 1 else "have"))
    return "healthy means that every step was judged on record, not that the judgements were right."


def as_json(result: ScanResult, show_info: bool) -> str:
    return _document(result.source, [f.to_dict() for f in _shown(result, show_info)], result.summary)


def error_as_json(source: str, message: str) -> str:
    return _document(source, [], {"verdict": Verdict.UNKNOWN.value, "error": message})


def _document(source: str, findings: List[Dict[str, Any]], summary: Dict[str, Any]) -> str:
    return json.dumps({"tool": "watchcheck", "version": __version__, "source": source,
                       "findings": findings, "summary": summary}, indent=2, allow_nan=False) + "\n"
