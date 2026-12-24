/**
 * CARD XW20 (25 Dec 2026): PR #32 fix round (automatic review, 3 MEDIUM). Principle (Rules.md 1): never silent.
 * 1. The Ruby bare-call chain walk (`puts run_ping h`) charges the work budget on every hop, and a chain start inside
 *    text an earlier chain already walked is skipped: a long line of bare words with many overlapping chains
 *    (`a not a not ...`) stays linear and under budget.
 * 2. Ruby keyword hash: an argument with a top-level `=>` (`"a" => 1`, `:host => h`) or a quoted-symbol key (`"a": 1`)
 *    belongs to the keyword hash, never to the positional arguments; a key that cannot be told goes to **opts or is
 *    listed.
 * 3. C# interpolation holes skip block and line comments: a `}}` inside a comment never closes a `$$` hole early, so a
 *    call after it is read.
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

/* 1. Ruby chain walk: every hop charged, each character walked once */
const rrun = `def run_ping(host)\n  system("ping -c 1 " + host)\nend\n\n`;
const flood = (n: number) => rrun + `def show\n  ${"a not ".repeat(n)}run_ping params[:h]\nend\n`;
test("1: a long line of overlapping bare-word chains is read once (hit, under budget)", { timeout: 60_000 }, () => {
  CMD(flood(4000), "def show", "ruby");
  NONE(rrun + `def show\n  ${"a not ".repeat(4000)}run_ping "8.8.8.8"\n  y = params[:h]\nend\n`, "def show", "ruby");
  // the chains still reach a call after the skipped starts
  CMD(rrun + `def show\n  puts not run_ping params[:h]\nend\n`, "def show", "ruby");
});
test("1: the chain walk stays linear (hostile)", { timeout: 60_000 }, () => {
  const time = (n: number) => { const src = flood(n), t0 = performance.now(); run(src, "def show", "ruby"); return performance.now() - t0; };
  time(200);
  const small = time(1000), big = time(4000);
  // 4x the input: a linear walk takes about 4x; a quadratic one about 16x
  assert.ok(big < Math.max(50, small) * 10, `${small.toFixed(1)} ms -> ${big.toFixed(1)} ms`);
});

/* 2. Ruby keyword hash: `=>` pairs and quoted-symbol keys are part of the hash */
const hashDef = (sink: string) => `def run_ping(host, opts = {})\n  system("ping -c 1 " + ${sink})\nend\n\n`;
test("2: a `=>` pair or a quoted-symbol key joins the keyword hash in the next free slot (hit)", () => {
  CMD(hashDef("host[:host]") + `def show\n  run_ping("a" => 1, host: params[:h])\nend\n`, "def show", "ruby");
  CMD(hashDef("host[:target]") + `def show\n  run_ping("a": 1, target: params[:h])\nend\n`, "def show", "ruby");
  CMD(hashDef("host[:target]") + `def show\n  run_ping :a => 1, target: params[:h]\nend\n`, "def show", "ruby");
  CMD(hashDef("host[\"t\"]") + `def show\n  run_ping("t" => params[:h])\nend\n`, "def show", "ruby");
  CMD(hashDef("opts[:t].to_s") + `def show\n  run_ping(a <=> b, t: params[:h])\nend\n`, "def show", "ruby");
});
test("2: the same calls with no input stay quiet", () => {
  NONE(hashDef("host[:host]") + `def show\n  run_ping("a" => 1, host: "8.8.8.8")\n  y = params[:h]\nend\n`, "def show", "ruby");
  NONE(hashDef("host[:target]") + `def show\n  run_ping("a": 1, target: "8.8.8.8")\n  y = params[:h]\nend\n`, "def show", "ruby");
  // the spaceship operator `<=>` is a positional argument, never a hash pair
  NONE(hashDef("host.to_s") + `def show\n  run_ping(a <=> b, host: params[:h])\nend\n`, "def show", "ruby");
  // the hash sits in host, so opts stays empty
  NONE(hashDef("opts.to_s") + `def show\n  run_ping("a" => 1, host: params[:h])\nend\n`, "def show", "ruby");
});
const kwDef = (extra: string, sink: string) => `def run_ping(host, target: nil${extra})\n  system("ping -c 1 " + ${sink})\nend\n\n`;
test("2: a method with keyword parameters: a symbol key is a keyword (hit); a key that cannot be told is listed or goes to **opts", () => {
  CMD(kwDef("", "target.to_s") + `def show\n  run_ping("x", :target => params[:h])\nend\n`, "def show", "ruby");
  CMD(kwDef("", "target.to_s") + `def show\n  run_ping("x", "target": params[:h])\nend\n`, "def show", "ruby");
  NONE(kwDef("", "target.to_s") + `def show\n  run_ping("x", :target => "8.8.8.8")\n  y = params[:h]\nend\n`, "def show", "ruby");
  NONE(kwDef("", "host.to_s") + `def show\n  run_ping("x", :target => params[:h])\nend\n`, "def show", "ruby");
  // a string key with no **opts: Ruby raises; never passed
  LISTED(kwDef("", "host.to_s") + `def show\n  run_ping("x", "target" => params[:h])\nend\n`, "def show", "ruby");
  LISTED(kwDef("", "host.to_s") + `def show\n  run_ping("x", "#{k}": params[:h])\nend\n`, "def show", "ruby");
  NONE(kwDef("", "host.to_s") + `def show\n  run_ping("x", "target" => "8.8.8.8")\n  y = params[:h]\nend\n`, "def show", "ruby");
  // with **opts the pair lands there AND the route is listed (the key could bind a named keyword: fail closed)
  { const r = run(kwDef(", **o", "o.to_s") + `def show\n  run_ping("x", "t" => params[:h])\nend\n`, "def show", "ruby");
    assert.ok(r.kinds.includes("cmd_injection") && r.skipped !== undefined, JSON.stringify(r)); }
});

/* 3. C# comments inside a `$$` hole */
const svc = `public class Svc\n{\n    public static string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n}\n\n`;
const cs = (lit: string) => svc + `public class C\n{\n    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        return Ok(${lit});\n    }\n}\n`;
const MK = '[HttpGet("/x")]';
const HIT_OR_LISTED = (src: string) => {
  const r = run(src, MK, "dotnet");
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${src}\n${JSON.stringify(r)}`);
};
test("3: a `}}` inside a comment in a $$ hole never hides the call after it (hit or listed)", () => {
  HIT_OR_LISTED(cs(`$$"""\n            out: {{ /* }} */ RunPing(h) }}\n            """`));
  HIT_OR_LISTED(cs(`$$"""\n            out: {{ // }}\n              RunPing(h) }}\n            """`));
  HIT_OR_LISTED(cs(`$"""\n            out: { /* } */ RunPing(h) }\n            """`));
  // a closed block comment with no brace is jumped (hit, XW21); a line comment or a format specifier like
  // {d:yyyy//MM} lists the rest: never silent
  HIT_OR_LISTED(cs(`$$"""\n            out: {{RunPing(h) /* note */}}\n            """`));
  HIT_OR_LISTED(cs(`$"{DateTime.Now:yyyy//MM} {Svc.RunPing(h)}"`));
});
test("3: holes with no comment and no input stay quiet", () => {
  NONE(cs(`$$"""\n            out: {{ RunPing("8.8.8.8") }} {{h}}\n            """`), MK, "dotnet");
});
