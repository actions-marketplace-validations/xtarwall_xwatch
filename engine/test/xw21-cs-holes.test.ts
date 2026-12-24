/**
 * CARD XW21 (25 Dec 2026): PR #32 last fix round (automatic review 01:08, C# interpolation holes with comments).
 * Principle (Rules.md 1): never silent.
 * a. A block comment that closes inside the hole (and holds no brace) is jumped, so the call after it is read (hit);
 *    a line comment, a block comment that never closes, or one holding a brace (a format specifier such as
 *    {d:yyyy//MM} cannot be told from a comment) makes the hole unsure: the rest of the literal is listed.
 * b. Unsure template text fails closed even with no visible input: if it names ANY same-file helper or reads the
 *    request, the route is listed (an argument-less helper that reads Request.Query itself).
 * c. After a hole that never closes, reading resumes at the end of the enclosing literal (never past the read window
 *    and never past text that was not emitted), so a tainted hole in a SEPARATE literal after a long raw string is hit.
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
const CMD = (src: string) => assert.deepEqual(run(src, MK), { kinds: ["cmd_injection"], skipped: undefined }, src);
const NONE = (src: string) => assert.deepEqual(run(src, MK), { kinds: [], skipped: undefined }, src);
const LISTED = (src: string) => {
  const r = run(src, MK);
  assert.ok(r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${src}\n${JSON.stringify(r)}`);
};
const HIT_OR_LISTED = (src: string) => {
  const r = run(src, MK);
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${src}\n${JSON.stringify(r)}`);
};

test("a: a block comment that closes inside the hole is jumped (hit); its constant twin stays quiet", () => {
  CMD(cs(`$"{ /* note */ RunPing(h) }"`));
  CMD(cs(`$$"""\n            out: {{RunPing(h) /* note */}}\n            """`));
  NONE(cs(`$"{ /* note */ RunPing("8.8.8.8") } {h}"`));
});
test("a: a line comment, an unclosed block comment or a brace inside one is listed, never silent", () => {
  HIT_OR_LISTED(cs(`$"{d:yyyy//MM} {Svc.RunPing(h)}"`));
  HIT_OR_LISTED(cs(`$"{x:/*}" + $"{RunPing(h)}" + $"{y:*/}"`));
  HIT_OR_LISTED(cs(`$$"""\n            out: {{ /* }} */ RunPing(h) }}\n            """`));
  // a format specifier with no call and no input stays quiet
  NONE(cs(`$"{DateTime.Now:yyyy//MM} done"`, ""));
});

test("b: an argument-less helper that reads Request.Query, called from a hole holding a line comment, is listed", () => {
  LISTED(cs(`$"""\n            out: { Svc.Ping() // note\n            }\n            """`, ""));
  LISTED(cs(`$"""\n            out: { Ping() // note\n            }\n            """`, ""));
  // the same hole with no helper and no input: quiet
  NONE(cs(`$"""\n            out: { DateTime.Now.ToString() // note\n            }\n            """`, ""));
});

test("c: after two unclosed holes in a raw string over 2,000 chars, a tainted hole in a separate literal is hit", () => {
  const fill = "lorem ipsum dolor sit amet ".repeat(100);
  const raw = `$"""\n            a: { DateTime.Now // one\n            }\n            ${fill}\n            b: { DateTime.Now // two\n            }\n            """`;
  assert.ok(raw.length > 2000);
  CMD(cs(`${raw} + $"{RunPing(h)}"`));
  // quiet twin: the separate literal holds a constant
  NONE(cs(`${raw} + $"{RunPing("8.8.8.8")}" + h`));
});
test("c: a short literal with an unclosed hole never makes the next literal silent", () => {
  // the line comment runs over the closing quote (C# reads the rest of the line as comment): hit or listed
  HIT_OR_LISTED(cs(`$"{DateTime.Now // x}" + $"{RunPing(h)}"`));
});
