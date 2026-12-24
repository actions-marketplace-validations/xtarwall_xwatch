/**
 * CARD XW22 (25 Dec 2026): PR #32 FIX-LIST-XW21 items 1-2 (automatic review 01:19, 2 MEDIUM).
 * Principle (Rules.md 1): never silent.
 * 1. After a hole that never closes, every language walks from the read window's end (fail closed; the C# resume at
 *    the end of the enclosing literal was removed with the C# hole work on 25 Dec, freeze decision 01:25): a Kotlin raw string with CRLF line breaks and a Python f-string
 *    with nested same-kind quotes stop the walk early, so walking from the opener would emit text without the input.
 * 2. (removed 25 Dec, dispatcher freeze decision 01:25: C# interpolation holes behave as on main;
 *    multi-dollar raw strings stay listed, see xw13-lastround test 2; reading them moves to 0.2.9)
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { prepareJvm } from "../src/mapper/lang/jvm/source.ts";
import { preparePy } from "../src/mapper/lang/python/source.ts";
import { prepareCs } from "../src/mapper/lang/dotnet/source.ts";

function run(src: string, marker: string, lang: "jvm" | "python" | "dotnet") {
  const p = lang === "jvm" ? prepareJvm(src, true) : lang === "python" ? preparePy(src) : prepareCs(src);
  const at = src.indexOf(marker);
  assert.ok(at >= 0, "marker missing");
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), lang, { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const LISTED = (src: string, marker: string, lang: "jvm" | "python" | "dotnet") => {
  const r = run(src, marker, lang);
  assert.ok(r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${JSON.stringify(r)}`);
};

test("1: a CRLF Kotlin raw string whose hole runs past 2,000 chars, input after a line break, is listed", () => {
  const pad = '            "pad",\r\n'.repeat(130);
  const k = 'fun Route.routes() {\r\n    get("/x") {\r\n        val h = call.parameters["h"]\r\n' +
    '        call.respondText("""a $' + '{listOf(\r\n            h,\r\n' + pad + '            "end").joinToString()}\r\n        """)\r\n    }\r\n}\r\n';
  assert.ok(k.length > 2300);
  LISTED(k, 'get("/x")', "jvm");
});

test("1: a Python f-string with nested same-kind quotes whose hole runs past 2,000 chars is listed", () => {
  const pad = ' + "pad"'.repeat(300);
  const py = '@app.route("/x")\ndef show():\n    h = request.args.get("h")\n    d = {}\n' +
    '    return f"a {d["k"] + h' + pad + '}"\n';
  assert.ok(py.length > 2300);
  LISTED(py, "@app.route", "python");
});
