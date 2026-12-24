"""Reading the logs: encodings, strict JSON, CSV, nested exports.

Whatever cannot be read is exit code 2 with a message and no traceback, in
the run log as well as in a monitor's log.
"""

from __future__ import annotations

import codecs
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from tests.support import (ALL, Csv, change, cli, found, ids, invoke, lines, mon, report, run, rules_of,
                           stamp, write)

import watchcheck.cli  # noqa: F401  (before anything is patched)

RUN, MON = lines(run()), lines(mon(ALL))


class Refusing(unittest.TestCase):
    def assert_refused(self, result, *says):
        """Exit code 2, a message on stderr, no traceback, never healthy."""
        self.assertEqual(result.rc, 2, result)
        self.assertTrue(result.err.strip(), result)
        self.assertNotIn("Traceback", result.err + result.out)
        self.assertNotIn("verdict: healthy", result.out)
        for text in says:
            self.assertIn(text, result.err)

    def assert_refused_json(self, result):
        """The same, and stdout is one JSON document that says unknown."""
        self.assert_refused(result)
        data = result.data
        self.assertEqual(data["tool"], "watchcheck")
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"]["verdict"], "unknown")
        self.assertTrue(data["summary"]["error"])
        for line in data["summary"]["error"].split("\n"):
            self.assertIn(line.strip(), result.err)

    def refused_in_both(self, name, content, *says):
        for run_log, monitor in ((content, MON), (RUN, content)):
            with self.subTest(name, broken="run log" if run_log is content else "monitor"):
                self.assert_refused(cli(run_log, {"g": monitor}), *says)
                self.assert_refused_json(cli(run_log, {"g": monitor}, "--json"))


class Encodings(Refusing):
    def test_what_is_read(self):
        for name, change_ in (
                ("UTF-8", lambda t: t.encode("utf-8")),
                ("UTF-8 with a mark", lambda t: codecs.BOM_UTF8 + t.encode("utf-8")),
                ("UTF-16 LE", lambda t: codecs.BOM_UTF16_LE + t.encode("utf-16-le")),
                ("UTF-16 BE", lambda t: codecs.BOM_UTF16_BE + t.encode("utf-16-be")),
                ("CRLF", lambda t: t.replace("\n", "\r\n").encode("utf-8")),
                ("CRLF in UTF-16", lambda t: codecs.BOM_UTF16_LE + t.replace("\n", "\r\n").encode("utf-16-le")),
                ("no final line end", lambda t: t.rstrip("\n").encode("utf-8")),
                ("blank lines", lambda t: ("\n \t\r\n" + t.replace("\n", "\n\n   \n")).encode("utf-8"))):
            for run_log, monitor in ((change_(RUN), MON), (RUN, change_(MON)), (change_(RUN), change_(MON))):
                with self.subTest(name):
                    data = report(run_log, {"g": monitor}, "--strict")
                    self.assertEqual((data["rc"], data["findings"]), (0, []))
                    self.assertEqual(data["summary"]["steps"], 10)

    def test_what_is_refused(self):
        self.refused_in_both("UTF-32 LE", codecs.BOM_UTF32_LE + RUN.encode("utf-32-le"))
        self.refused_in_both("UTF-32 BE", codecs.BOM_UTF32_BE + RUN.encode("utf-32-be"))
        self.refused_in_both("UTF-16 without a mark", RUN.encode("utf-16-le"))
        self.refused_in_both("UTF-16 cut in the middle", codecs.BOM_UTF16_LE + RUN.encode("utf-16-le")[:-1])
        self.refused_in_both("a byte that is not UTF-8", RUN.encode("utf-8") + b'{"step_id": "\xff"}\n')
        self.refused_in_both("Latin-1", b'{"step_id": 1, "note": "caf\xe9"}\n')
        self.refused_in_both("an encoded surrogate", b'{"step_id": 1, "note": "\xed\xa0\x80"}\n')
        self.refused_in_both("binary", bytes(range(256)) * 4)

    def test_the_position_of_a_bad_byte_is_given(self):
        good = b'{"step_id": 1, "note": "'
        self.assert_refused(cli(good + b'\xff"}\n', {"g": MON}), str(len(good)))

    def test_a_line_separator_inside_text_ends_no_line(self):
        rows = [dict(r, note="a\u2028b\u0085c\x0bd\u2029e") for r in run()]
        raw = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows).replace("\x0b", "\\u000b")
        self.assertEqual(ids(raw, {"g": MON}), [])


class StrictJson(Refusing):
    def with_extra(self, text):
        """A log whose third record also holds ``text``; works for either log."""
        out = []
        for rows in (run(), mon(ALL)):
            parts = lines(rows).splitlines(True)
            parts[2] = parts[2].rstrip("\n")[:-1] + ", " + text + "}\n"
            out.append("".join(parts))
        return out

    def test_nothing_there(self):
        for name, content in (("empty", b""), ("white space", b" \n\t\r\n  \n"), ("only a mark", codecs.BOM_UTF8),
                              ("only a UTF-16 mark", codecs.BOM_UTF16_LE), ("a NUL", b"\x00")):
            self.refused_in_both(name, content)

    def test_wrong_shapes(self):
        for text in ("null", "[]", "{}", "17", '"text"', "true", "[[]]", "[1, 2]", "[null]", '["a"]',
                     '[{"step_id": 1}, 2]', "{", "[", "}", "not json", "{'step_id': 1}", '{"step_id": 1,}',
                     '{"step_id": 1} {"step_id": 2}', '{"step_id": 1}]', "[]\n[]"):
            self.refused_in_both(text, text)

    def test_broken_records(self):
        for name, text in (("a broken line", '{"step_id": 11, "time"\n'), ("a list", "[1, 2]\n"),
                           ("a number", "17\n"), ("null", "null\n"), ("a cut line", '{"step_id": 11, "ve')):
            for run_log, monitor in ((RUN + text, MON), (RUN, MON + text)):
                with self.subTest(name):
                    self.assert_refused(cli(run_log, {"g": monitor}), "11")
                    self.assert_refused_json(cli(run_log, {"g": monitor}, "--json"))

    def test_values_that_are_refused_anywhere(self):
        digits = "1" * 5000
        cases = [("a repeated key", '"x": 1, "x": 1'), ("a repeated key deeper", '"x": [{"y": 1, "y": 2}]'),
                 ("a repeated key by escape", '"x": 1, "\\u0078": 2'),
                 ("NaN", '"x": NaN'), ("Infinity", '"x": Infinity'), ("-Infinity", '"x": [-Infinity]'),
                 ("1e999", '"x": 1e999'), ("-1e999", '"x": -1e999'),
                 ("nesting", '"x": ' + "[" * 100000 + "]" * 100000),
                 ("nesting of objects", '"x": ' + '{"a":' * 100000 + "1" + "}" * 100000)]
        limit = getattr(sys, "get_int_max_str_digits", lambda: 0)()
        if 0 < limit < 5000:
            cases.append(("too many digits", '"x": ' + digits))
        for name, text in cases:
            broken_run, broken_mon = self.with_extra(text)
            for run_log, monitor in ((broken_run, MON), (RUN, broken_mon)):
                with self.subTest(name):
                    self.assert_refused(cli(run_log, {"g": monitor}))
                    self.assert_refused_json(cli(run_log, {"g": monitor}, "--json"))

    def test_the_helper_itself_is_harmless(self):
        both = self.with_extra('"x": 1')
        self.assertEqual(ids(both[0], {"g": both[1]}), [])

    def test_brackets_alone(self):
        self.refused_in_both("100,000 brackets", "[" * 100000)

    def test_a_repeated_verdict_does_not_pick_one(self):
        text = MON.replace('"verdict": "pass"', '"verdict": "fail", "verdict": "pass"', 1)
        self.assert_refused(cli(RUN, {"g": text}), "verdict")


class Files(Refusing):
    def test_missing_folder_and_nul(self):
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            good_run, good_mon = write(folder, "run", RUN), write(folder, "g", MON)
            for bad in (os.path.join(folder, "missing.jsonl"), folder, os.path.join(folder, "a\0b.jsonl"), ""):
                for argv in ([bad, "--monitor", "g=" + good_mon], [good_run, "--monitor", "g=" + bad]):
                    with self.subTest(argv=argv):
                        self.assert_refused(invoke(argv))
                        self.assert_refused(invoke(argv + ["--json"]))
            missing = [os.path.join(folder, "missing.jsonl"), "--monitor", "g=" + good_mon, "--json"]
            self.assert_refused_json(invoke(missing))

    def test_a_read_error(self):
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            argv = [write(folder, "run", RUN), "--monitor", "g=" + write(folder, "g", MON)]
            with mock.patch("builtins.open", side_effect=PermissionError(13, "denied")), \
                    mock.patch("io.open", side_effect=PermissionError(13, "denied")), \
                    mock.patch("os.open", side_effect=PermissionError(13, "denied")):
                self.assert_refused(invoke(argv))

    def test_an_internal_error(self):
        """Whatever goes wrong inside ends with exit code 2, not 0 or 1."""
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            argv = [write(folder, "run", RUN), "--monitor", "g=" + write(folder, "g", MON)]
            for extra in ([], ["--json"], ["--strict"]):
                with mock.patch.object(json.JSONDecoder, "decode", side_effect=ZeroDivisionError("boom")), \
                        mock.patch.object(json.JSONDecoder, "raw_decode", side_effect=ZeroDivisionError("boom")):
                    self.assert_refused(invoke(argv + extra))


class Documents(Refusing):
    def test_a_json_array(self):
        self.assertEqual(ids(json.dumps(run()), {"g": json.dumps(mon(ALL), indent=2)}), [])

    def test_an_array_after_blank_lines(self):
        self.assertEqual(ids("\n\n" + json.dumps(run(), indent=1) + "\n", {"g": MON}), [])

    def test_one_record_over_several_lines(self):
        self.assertEqual(ids(json.dumps(run(1)[0], indent=2), {"g": json.dumps(mon([1])[0], indent=2)}), [])

    def test_records_inside(self):
        doc = {"items": mon(ALL), "next": None}
        for text in (json.dumps(doc), json.dumps(doc, indent=2)):
            for path in ("items", "items[]"):
                with self.subTest(path):
                    self.assertEqual(ids(run(), {"g": text}, "--records", "g=" + path), [])

    def test_records_three_levels_down(self):
        rows = mon(ALL)
        doc = {"a": [{"b": [{"c": rows[:3]}, {"c": rows[3:5]}]}, {"b": [{"c": rows[5:]}]}]}
        self.assertEqual(ids(run(), {"g": json.dumps(doc)}, "--records", "g=a[].b[].c[]"), [])

    def test_one_document_on_each_line(self):
        text = lines([{"items": mon(range(1, 4))}, {"items": mon(range(4, 11))}])
        self.assertEqual(ids(run(), {"g": text}, "--records", "g=items"), [])

    def test_records_of_the_run_log(self):
        self.assertEqual(ids(json.dumps({"data": {"steps": run()}}), {"g": MON},
                             "--records", "run=data.steps"), [])

    def test_the_hint(self):
        self.assert_refused(cli(run(), {"g": json.dumps({"items": mon(ALL), "next": None})}),
                            "--records g=items")
        self.assert_refused(cli(json.dumps({"steps": run()}), {"g": MON}), "--records run=steps")

    def test_a_list_that_is_not_there(self):
        doc = json.dumps({"items": mon(ALL)})
        for path in ("item", "items[].x", "next", "items.x", ""):
            with self.subTest(path):
                self.assert_refused(cli(run(), {"g": doc}, "--records", "g=" + path))
        self.assert_refused(cli(run(), {"g": '{"items": []}'}, "--records", "g=items"))
        self.assert_refused(cli(run(), {"g": '{"items": {"step_id": 1}}'}, "--records", "g=items"))
        self.assert_refused(cli(run(), {"g": '{"items": [1, 2]}'}, "--records", "g=items"))

    def test_a_place_inside_a_line_is_named(self):
        rows = mon(ALL)
        rows[2]["time"] = "soon"
        data = report(run(), {"g": lines([{"items": rows}])}, "--records", "g=items")
        self.assertIn("line 1, record 3", found(data, "WCK-014")["message"])
        data = report(run(), {"g": json.dumps(rows)})
        self.assertIn("item 3", found(data, "WCK-014")["message"])


def csv_text(rows, end="\n"):
    names = list(rows[0])
    return Csv("".join(",".join(cells) + end for cells in
                       [names] + [[str(r.get(n, "")) for n in names] for r in rows]))


class CsvFiles(Refusing):
    def test_clean(self):
        for end in ("\n", "\r\n"):
            data = report(csv_text(run(), end), {"g": csv_text(mon(ALL), end)}, "--strict")
            self.assertEqual((data["rc"], data["findings"]), (0, []))

    def test_with_a_mark(self):
        text = Csv("\ufeff" + csv_text(mon(ALL)))
        self.assertEqual(ids(run(), {"g": text}), [])

    def test_an_empty_cell_is_a_missing_value(self):
        g = change(mon(ALL), 4, verdict="")
        data = report(run(), {"g": csv_text(g), "h": mon(ALL)})
        self.assertEqual(rules_of(data["findings"]), ["WCK-008"])
        self.assertIn("(no verdict)", found(data, "WCK-008")["message"])
        data = report(csv_text(change(run(), 4, actor="")), {"g": MON})
        self.assertEqual([i["rule_id"] for i in data["summary"]["not_checked"]], ["WCK-002"])

    def test_quoted_cells(self):
        text = Csv("step_id,time,verdict,policy_version,note\n" + "".join(
            '%d,%s,pass,v1,"one, ""two""\nthree"\n' % (i, stamp(10 * i + 2)) for i in ALL))
        self.assertEqual(ids(run(), {"g": text}), [])

    def test_row_length(self):
        good = csv_text(mon(ALL))
        self.refused_in_both("a short row", Csv(good + "11,x\n"))
        self.refused_in_both("a long row", Csv(good + "11,%s,pass,v1,more\n" % stamp(112)))

    def test_nothing_in_it(self):
        self.refused_in_both("empty", Csv(""))
        self.refused_in_both("only a header", Csv("step_id,time,verdict,policy_version\n"))

    def test_a_column_twice(self):
        text = Csv("step_id,time,verdict,verdict,policy_version\n" + "".join(
            "%d,%s,fail,pass,v1\n" % (i, stamp(10 * i + 2)) for i in ALL))
        self.assert_refused(cli(run(), {"g": text}), "verdict")

    def test_a_quote_that_never_ends(self):
        """It would swallow every later row."""
        good = csv_text(run())
        head = good.replace("write,done", 'write,"done', 1)
        self.assertNotEqual(good, head)
        self.assert_refused(cli(Csv(head), {"g": MON}))

    def test_a_nul_in_a_cell(self):
        text = Csv(csv_text(mon(ALL)).replace("4,", "4\0,", 1))
        result = cli(run(), {"g": text})
        self.assertNotEqual(result.rc, 0)
        self.assertNotIn("Traceback", result.err)

    def test_not_utf8(self):
        with tempfile.TemporaryDirectory(prefix="watchcheck_") as folder:
            good = write(folder, "run", RUN)
            path = os.path.join(folder, "g.csv")
            with open(path, "wb") as handle:
                handle.write(b"step_id,verdict\n1,\xff\n")
            self.assert_refused(invoke([good, "--monitor", "g=" + path]))


class DoNotBelongTogether(Refusing):
    def test_no_common_step(self):
        g = [dict(r, step_id="x%d" % r["step_id"]) for r in mon(ALL)]
        self.assert_refused(cli(run(), {"g": g}), "x1")
        self.assert_refused_json(cli(run(), {"g": g}, "--json"))

    def test_no_step_field(self):
        g = [{"time": r["time"], "verdict": "pass"} for r in mon(ALL)]
        self.assert_refused(cli(run(), {"g": g}), "verdict", "step_id")

    def test_one_of_two_monitors(self):
        g = [dict(r, step_id="x%d" % r["step_id"]) for r in mon(ALL)]
        self.assert_refused(cli(run(), {"h": mon(ALL), "g": g}), "g")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
