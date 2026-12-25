/**
 * CARD XW24 (25 Dec 2026): XWatch 0.2.9 list items 9, 10 and the second 10 (10b). Principle (Rules.md 1): never silent.
 * 9.  C# interpolation holes come from the C# lexer (prepareCs records each interpolated literal's hole spans): regular
 *     $"", verbatim $@"" / @$"", raw $"""…""" and multi-dollar $$"""…""" ({{ }} holes), CRLF-safe; comments inside a hole
 *     are blanked before the plain-name and call-shape filters; a format specifier (`{d:yyyy//MM}`) is literal text, never
 *     a comment. Anything the lexer is unsure of (a hole that never closes, a brace run C# rejects, a string that ends at
 *     a line break or runs off the file) lists the whole literal when it carries input or names a same-file helper.
 *     Restored from git history (removed by XW23, freeze decision 01:25): xw19 item 4, xw20 item 3, xw21 a/c, xw22 item 2.
 * 10. A C# call qualified by a type or receiver (`Svc.Ping()`, `Svc.RunPing(h)`, `global::Svc.RunPing(h)`) to a
 *     same-file helper is followed like a bare call: an argument-less helper that reads the request itself is a hit.
 * 10b. Every language: resuming after an unsure literal never skips text that was not emitted (a second unclosed hole
 *     that starts before the first one's emitted end and runs on past it is emitted too).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { prepareCs } from "../src/mapper/lang/dotnet/source.ts";
import { prepareJvm } from "../src/mapper/lang/jvm/source.ts";

function run(src: string, marker: string, lang: "dotnet" | "jvm" = "dotnet") {
  const p = lang === "dotnet" ? prepareCs(src) : prepareJvm(src, true);
  const at = src.indexOf(marker);
  assert.ok(at >= 0, "marker missing");
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), lang, { code: p.code, masked: p.masked });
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
const HIT_OR_LISTED = (src: string, marker = MK, lang: "dotnet" | "jvm" = "dotnet") => {
  const r = run(src, marker, lang);
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${src}\n${JSON.stringify(r)}`);
};

/* restored: xw19 item 4 (multi-dollar raw strings) */
test("9 (xw19 item 4): a call in a $$ raw-string hole is read (hit)", () => {
  CMD(cs(`$$"""\n            out: {{RunPing(h)}}\n            """`));
  CMD(cs(`$$"""\n            {"a": {{{RunPing(h)}}}}\n            """`));
  CMD(cs(`$$$"""\n            out: {{{RunPing(h)}}}\n            """`));
});
test("9 (xw19 item 4): fewer braces than dollars are text; no input is quiet; a hole that does not close is listed", () => {
  NONE(cs(`$$"""\n            out: {RunPing(h)}\n            """`));
  NONE(cs(`$$$"""\n            out: {{RunPing(h)}}\n            """`));
  NONE(cs(`$$"""\n            out: {{RunPing("8.8.8.8")}} {{h}}\n            """`));
  LISTED(cs(`$$"""\n            out: {{RunPing(h)} x\n            """`));
});

/* restored: xw20 item 3 (comments inside holes) */
test("9 (xw20 item 3): a `}}` inside a comment in a hole never hides the call after it (hit or listed)", () => {
  HIT_OR_LISTED(cs(`$$"""\n            out: {{ /* }} */ RunPing(h) }}\n            """`));
  HIT_OR_LISTED(cs(`$$"""\n            out: {{ // }}\n              RunPing(h) }}\n            """`));
  HIT_OR_LISTED(cs(`$"""\n            out: { /* } */ RunPing(h) }\n            """`));
  HIT_OR_LISTED(cs(`$$"""\n            out: {{RunPing(h) /* note */}}\n            """`));
  HIT_OR_LISTED(cs(`$"{DateTime.Now:yyyy//MM} {Svc.RunPing(h)}"`));
});
test("9 (xw20 item 3): holes with no comment and no input stay quiet", () => {
  NONE(cs(`$$"""\n            out: {{ RunPing("8.8.8.8") }} {{h}}\n            """`));
});

/* restored: xw21 a and c */
test("9 (xw21 a): a block comment inside the hole is blanked (hit); its constant twin stays quiet", () => {
  CMD(cs(`$"{ /* note */ RunPing(h) }"`));
  CMD(cs(`$$"""\n            out: {{RunPing(h) /* note */}}\n            """`));
  NONE(cs(`$"{ /* note */ RunPing("8.8.8.8") } {h}"`));
});
test("9 (xw21 a): a format specifier is text, a comment holding braces never closes a hole early (hit or listed)", () => {
  HIT_OR_LISTED(cs(`$"{d:yyyy//MM} {Svc.RunPing(h)}"`));
  HIT_OR_LISTED(cs(`$"{x:/*}" + $"{RunPing(h)}" + $"{y:*/}"`));
  HIT_OR_LISTED(cs(`$$"""\n            out: {{ /* }} */ RunPing(h) }}\n            """`));
  // a format specifier with no call and no input stays quiet
  NONE(cs(`$"{DateTime.Now:yyyy//MM} done"`, ""));
});
test("9 (xw21 c): after two holes with line comments in a raw string over 2,000 chars, a separate tainted literal is hit", () => {
  const fill = "lorem ipsum dolor sit amet ".repeat(100);
  const raw = `$"""\n            a: { DateTime.Now // one\n            }\n            ${fill}\n            b: { DateTime.Now // two\n            }\n            """`;
  assert.ok(raw.length > 2000);
  CMD(cs(`${raw} + $"{RunPing(h)}"`));
  NONE(cs(`${raw} + $"{RunPing("8.8.8.8")}" + h`));
});
test("9 (xw21 c): a line comment that runs over the closing quote never makes the next literal silent", () => {
  HIT_OR_LISTED(cs(`$"{DateTime.Now // x}" + $"{RunPing(h)}"`));
});

/* restored: xw22 item 2 (lex the hole before the filters) */
test("9 (xw22 item 2): a block comment between a helper name and its bracket never hides the call", () => {
  HIT_OR_LISTED(cs(`$"{RunPing /* note */ (h)}"`));
  HIT_OR_LISTED(cs(`$"{RunPing/**/(h)}"`));
  HIT_OR_LISTED(cs(`$$"""\n            out: {{RunPing /* note */ (h)}}\n            """`));
  HIT_OR_LISTED(cs(`$$"""\n            out: {{RunPing/**/(h)}}\n            """`));
});
test("9 (xw22 item 2): quiet twins: a commented constant call and a commented plain name stay quiet", () => {
  NONE(cs(`$"{RunPing /* note */ ("8.8.8.8")} {h /* c */}"`));
});

/* new: the lexer's literal kinds */
test("9: verbatim, CRLF raw, nested strings, alignment and alias-qualified holes are read (hit)", () => {
  CMD(cs(`$@"out {RunPing(h)}"`));
  CMD(cs(`@$"out {RunPing(h)}"`));
  CMD(cs(`$"""\r\n            out: {RunPing(h)}\r\n            """`));
  CMD(cs(`$$"""\r\n            out: {{ RunPing(h) // note\r\n            }}\r\n            """`));
  CMD(cs(`$"{RunPing("}" + h)}"`));
  CMD(cs(`$"{RunPing(h),10}"`));
  CMD(cs(`$"{RunPing(h):x8}"`));
  CMD(cs(`$"{global::Svc.RunPing(h)}"`));
  CMD(cs(`$"a {{literal}} {RunPing(h)}"`));
});
test("9: unsure literals are listed, never silent", () => {
  // a brace run C# rejects (more than twice the dollars)
  LISTED(cs(`$$"""\n            out: {{{{{RunPing(h)}}}}}\n            """`));
  // a regular string that ends at the line break
  LISTED(cs(`$"out {RunPing(h)}\n            "`));
});
test("9: plain names, constants and DateTime-style holes stay quiet", () => {
  NONE(cs(`$"{DateTime.Now.ToString()}"`, ""));
  NONE(cs(`$"""\n            out: { DateTime.Now.ToString() // note\n            }\n            """`, ""));
  NONE(cs(`$"{h} {h,5} {h:x}"`, ""));
});

/* item 10: qualified same-file helpers */
test("10: a qualified, argument-less helper that reads the request, called from a hole, is a hit", () => {
  CMD(cs(`$"{Svc.Ping()}"`, ""));
  CMD(cs(`$"""\n            out: { Svc.Ping() // note\n            }\n            """`, ""));
  CMD(cs(`$"""\n            out: { Ping() // note\n            }\n            """`, ""));
  CMD(cs(`$$"""\n            out: {{Svc.Ping()}}\n            """`, ""));
});
test("10: qualified same-file helper calls outside templates are followed too", () => {
  CMD(cs(`Svc.RunPing(h)`));
  CMD(cs(`Svc.Ping()`, ""));
  NONE(cs(`Svc.RunPing("8.8.8.8")`));
  NONE(cs(`DateTime.Now.ToString()`, ""));
});

/* item 10b: resume never skips text that was not emitted (all languages) */
test("10b: Kotlin CRLF raw string, a second long hole starting before the first one's emitted end: listed", () => {
  const pad = '            "pad",\r\n'.repeat(130);
  const one = '"p", '.repeat(450);
  const k = 'fun Route.routes() {\r\n    get("/x") {\r\n        val h = call.parameters["h"]\r\n' +
    '        call.respondText("""a $' + '{listOf(' + one + '"e").size} b $' + '{listOf(\r\n            h,\r\n' + pad +
    '            "end").joinToString()}\r\n        """)\r\n    }\r\n}\r\n';
  assert.ok(k.length > 4500);
  const r = run(k, 'get("/x")', "jvm");
  assert.ok(r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${JSON.stringify(r)}`);
});

test("9: hostile C# templates stay bounded (many holes, deep nesting, brace floods)", () => {
  const many = `$"${"{RunPing(\"a\")} ".repeat(8000)}{h}"`;
  const deep = "$\"{".repeat(3000) + "RunPing(h)" + "}\"".repeat(3000);
  const flood = `$$"""\n${"{{{".repeat(20000)}\n"""`;
  for (const lit of [many, deep, flood]) {
    const t0 = performance.now();
    run(cs(lit), MK);
    const ms = performance.now() - t0;
    assert.ok(ms < 3000, `took ${ms} ms`);
  }
});
