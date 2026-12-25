/**
 * CARD XW21 (25 Dec 2026): PR #32 last fix round (automatic review 01:08). Principle (Rules.md 1): never silent.
 * a, c: (removed 25 Dec, dispatcher freeze decision 01:25: C# interpolation holes behave as on main; comments inside
 *    holes and resuming after an unclosed hole move to 0.2.9 with a proper C# lexer pass)
 * b. Unsure template text fails closed even with no visible input: if it names ANY same-file helper or reads the
 *    request, the route is listed (an argument-less helper that reads Request.Query itself). Shown here on a C#
 *    multi-dollar raw string the lexer is unsure of (XW24: a well-formed `$$` hole is read, not listed).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { prepareCs } from "../src/mapper/lang/dotnet/source.ts";

function run(src: string, marker: string) {
  const p = prepareCs(src);
  const at = src.indexOf(marker);
  assert.ok(at >= 0, "marker missing");
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), "dotnet", { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const svc = `public class Svc\n{\n    public static string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n    public static string Ping()\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + Request.Query["h"] + "\\"");\n        return "";\n    }\n}\n\n`;
const cs = (lit: string, params = "[FromQuery] string h") => svc + `public class C\n{\n    [HttpGet("/x")]\n    public IActionResult Handler(${params})\n    {\n        return Ok(${lit});\n    }\n}\n`;
const MK = '[HttpGet("/x")]';
const LISTED = (src: string) => {
  const r = run(src, MK);
  assert.ok(r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${src}\n${JSON.stringify(r)}`);
};
const NONE = (src: string) => assert.deepEqual(run(src, MK), { kinds: [], skipped: undefined }, src);

// 0.2.9 item 9 (XW24) SUPERSEDES the $$ form here: the C# lexer reads `$$"""` holes (xw24-cs-lexer: `{{Svc.Ping()}}`
// is a hit). Item b is shown on a literal the lexer is unsure of: a hole closed by a short brace run C# rejects.
test("b: an argument-less helper that reads Request.Query, named in an unsure hole, is listed", () => {
  LISTED(cs(`$$"""\n            out: {{Svc.Ping()} x\n            """`, ""));
  LISTED(cs(`$$"""\n            out: {{Ping()} x\n            """`, ""));
  // the same hole with no helper and no input: quiet
  NONE(cs(`$$"""\n            out: {{DateTime.Now.ToString()} x\n            """`, ""));
});
