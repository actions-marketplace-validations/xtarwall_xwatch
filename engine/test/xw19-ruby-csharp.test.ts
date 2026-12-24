/**
 * CARD XW19 (25 Dec 2026): XWatch 0.2.9 Ruby + C# items from XWATCH-0.2.8-LIST.md. Principle (Rules.md 1): never
 * silent; when a case is ambiguous the route is listed as not fully checked rather than parsed further.
 * 3. Ruby keyword arguments to a method with no keyword parameter and no **opts arrive as one hash in the next free
 *    positional slot: `f(host: h)` to `def f(host, opts = {})` puts the hash in `host` (read, not listed). A layout
 *    where Ruby fills slots out of order (a required parameter after an optional one or a splat) stays listed.
 * 4. C# multi-dollar raw strings (`$$"""..{{Ping(h)}}.."""`) are read: n `$` = n braces open and close a hole; fewer
 *    braces are literal text. A hole that does not close with n braces is listed.
 * 7. Ruby bare calls after another word: `if run_ping h`, `puts run_ping h`, `x = 1 if run_ping h`.
 * 8. Ruby bare-call continuation: a trailing `/` is a regex end only when the lexer closed a regex literal there; an
 *    unspaced `/` or `?` after `)` / `]` / `}` (or a `/` after a word) is an operator; when it cannot be told and the
 *    next line carries input, the route is listed.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import type { SinkLang } from "../src/mapper/sinks.ts";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { prepareRb } from "../src/mapper/lang/ruby/source.ts";
import { prepareCs } from "../src/mapper/lang/dotnet/source.ts";

function run(src: string, marker: string, lang: SinkLang) {
  const p = lang === "ruby" ? prepareRb(src) : prepareCs(src);
  const at = src.indexOf(marker);
  assert.ok(at >= 0, "marker missing");
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), lang, { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const CMD = (src: string, marker: string, lang: SinkLang) => assert.deepEqual(run(src, marker, lang), { kinds: ["cmd_injection"], skipped: undefined }, src);
const NONE = (src: string, marker: string, lang: SinkLang) => assert.deepEqual(run(src, marker, lang), { kinds: [], skipped: undefined }, src);
const LISTED = (src: string, marker: string, lang: SinkLang) => {
  const r = run(src, marker, lang);
  assert.deepEqual(r.kinds, [], src);
  assert.ok(r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${src}\n${JSON.stringify(r)}`);
};

/* 3. Ruby keyword hash into the next free positional slot */
const hashDef = (sink: string) => `def run_ping(host, opts = {})\n  system("ping -c 1 " + ${sink})\nend\n\n`;
test("3: f(host: h) to def f(host, opts = {}) puts the hash in host (read, hit)", () => {
  CMD(hashDef("host[:host]") + `def show\n  run_ping(host: params[:h])\nend\n`, "def show", "ruby");
  CMD(hashDef("host.values.join") + `def show\n  run_ping host: params[:h]\nend\n`, "def show", "ruby");
  // a splat after the positional arguments still takes the hash
  CMD(`def run_ping(host, *rest)\n  system("ping -c 1 " + rest.join)\nend\n\ndef show\n  run_ping("x", target: params[:h])\nend\n`, "def show", "ruby");
});
test("3: the hash in host leaves opts empty (quiet); out-of-order or too many slots stay listed", () => {
  NONE(hashDef("opts.to_s") + `def show\n  run_ping(host: params[:h])\nend\n`, "def show", "ruby");
  NONE(hashDef("host[:host]") + `def show\n  run_ping(host: "8.8.8.8")\nend\n`, "def show", "ruby");
  // Ruby fills the required `host` first: which slot takes the hash is not read here, so listed
  LISTED(`def run_ping(a = 1, host)\n  system("ping -c 1 " + host.to_s)\nend\n\ndef show\n  run_ping(target: params[:h])\nend\n`, "def show", "ruby");
  // more arguments than slots (Ruby raises): listed, never passed
  LISTED(hashDef("opts.to_s") + `def show\n  run_ping("a", "b", target: params[:h])\nend\n`, "def show", "ruby");
});

/* 4. C# multi-dollar raw strings */
const svc = `public class Svc\n{\n    public static string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n}\n\n`;
const cs = (lit: string) => svc + `public class C\n{\n    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        return Ok(${lit});\n    }\n}\n`;
const MK = '[HttpGet("/x")]';
test("4: a call in a $$ raw-string hole is read (hit)", () => {
  CMD(cs(`$$"""\n            out: {{RunPing(h)}}\n            """`), MK, "dotnet");
  CMD(cs(`$$"""\n            {"a": {{{RunPing(h)}}}}\n            """`), MK, "dotnet");
  CMD(cs(`$$$"""\n            out: {{{RunPing(h)}}}\n            """`), MK, "dotnet");
});
test("4: fewer braces than dollars are literal text; no input stays quiet; a hole that does not close is listed", () => {
  NONE(cs(`$$"""\n            out: {RunPing(h)}\n            """`), MK, "dotnet");
  NONE(cs(`$$$"""\n            out: {{RunPing(h)}}\n            """`), MK, "dotnet");
  NONE(cs(`$$"""\n            out: {{RunPing("8.8.8.8")}} {{h}}\n            """`), MK, "dotnet");
  LISTED(cs(`$$"""\n            out: {{RunPing(h)} x\n            """`), MK, "dotnet");
});

/* 7. Ruby bare calls after another word */
const rrun = `def run_ping(host)\n  system("ping -c 1 " + host)\nend\n\n`;
test("7: a bare call after another word is read (hit)", () => {
  CMD(rrun + `def show\n  if run_ping params[:h]\n    puts "ok"\n  end\nend\n`, "def show", "ruby");
  CMD(rrun + `def show\n  puts run_ping params[:h]\nend\n`, "def show", "ruby");
  CMD(rrun + `def show\n  x = 1 if run_ping params[:h]\nend\n`, "def show", "ruby");
  CMD(rrun + `def show\n  unless run_ping params[:h]\n    puts "ok"\n  end\nend\n`, "def show", "ruby");
  CMD(rrun + `def show\n  return puts run_ping params[:h]\nend\n`, "def show", "ruby");
});
test("7: the same shapes with no input, or a word that is not a same-file method, stay quiet", () => {
  NONE(rrun + `def show\n  if run_ping "8.8.8.8"\n    puts params[:h]\n  end\nend\n`, "def show", "ruby");
  NONE(rrun + `def show\n  puts run_ping "8.8.8.8"\nend\n`, "def show", "ruby");
  NONE(rrun + `def show\n  puts other_ping params[:h]\nend\n`, "def show", "ruby");
});

/* 8. Ruby bare-call continuation: regex end vs operator */
test("8: an unspaced `/` or `?` after a bracket, or `/` after a word, continues the arguments (hit)", () => {
  CMD(rrun + `def show\n  run_ping "8.8.8.8" + pad(1)/\n    params[:h]\nend\n`, "def show", "ruby");
  CMD(rrun + `def show\n  run_ping quiet(1)?\n    params[:h] : "x"\nend\n`, "def show", "ruby");
  CMD(rrun + `def show\n  run_ping "8.8.8.8" + a/\n    params[:h]\nend\n`, "def show", "ruby");
  CMD(rrun + `def show\n  run_ping "8.8.8.8" + x/\n    params[:h]\nend\n`, "def show", "ruby");
  CMD(rrun + `def show\n  run_ping "8.8.8.8" + h/x/\n    params[:h]\nend\n`, "def show", "ruby");
});
test("8: a regex literal ends the arguments (quiet); an ambiguous end with input next is listed", () => {
  NONE(rrun + `def show\n  run_ping "8.8.8.8", /ab/\n  y = params[:h]\nend\n`, "def show", "ruby");
  NONE(rrun + `def show\n  run_ping "8.8.8.8", quiet?\n  y = params[:h]\nend\n`, "def show", "ruby");
  // a regex body that reads like a name (`/x/`) after a comma is still a regex
  NONE(rrun + `def show\n  run_ping "8.8.8.8", /x/\n  y = params[:h]\nend\n`, "def show", "ruby");
  // `foo /x/`: Ruby guesses between a regex argument and two divisions; input on the next line lists the route
  LISTED(rrun + `def show\n  run_ping "8.8.8.8", foo /x/\n    params[:h]\nend\n`, "def show", "ruby");
  NONE(rrun + `def show\n  run_ping "8.8.8.8", foo /x/\n    2\nend\n`, "def show", "ruby");
});
