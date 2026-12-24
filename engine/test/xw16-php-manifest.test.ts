/**
 * XWatch 0.2.8 list items 10-12 (card XW16, 24 Dec 2026):
 * 10. FIX-LIST-XW14 item 4: PHP `"${q['h']}"` (an indexed brace variable) and `"${_GET['h']}"` were never read; the same
 *     root cause left `"ping $_GET[h]"` / `"{$_GET['h']}"` silent (a superglobal read inside interpolated text is input).
 *     FIX-LIST-XW14 item 5: the interpolation brace walker jumps backtick strings; an interpolation that is unsure once
 *     lexed (a comment holding `}`) runs its unsure text on to the end of the enclosing literal (fail closed).
 * 11. `$c .= $h` (and the other compound writes) taints `$c`: `$c = 'ping'; $c .= $h;` then a closure's
 *     shell_exec("ping $c") was silent.
 * 12. The pom.xml block reader is one linear scan (the lazy `{0,4000}?` regex tried 4,000 characters per opener): same
 *     blocks as the old regex on ordinary and edge input.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { preparePhp } from "../src/mapper/lang/php/source.ts";
import { prepare } from "../src/mapper/source.ts";
import { pomBlocks } from "../src/mapper/lang/jvm/manifest.ts";

const D = "$", BT = "`";
/** a controller with a same-file helper; `$h` and `$q` hold request input unless `seed` is false. */
function run(body: string, seed = true) {
  const pre = seed ? `${D}h = ${D}request->query('h');\n        ${D}q = ${D}request->all();\n        ` : "";
  const src = `<?php\nclass C {\n    private function runPing(${D}host) {\n        return shell_exec('ping -c 1 ' . ${D}host);\n    }\n\n`
    + `    public function show(Request ${D}request) {\n        ${pre}${body}\n    }\n}\n`;
  const p = preparePhp(src);
  const at = src.indexOf("public function show"), end = src.lastIndexOf("\n}") + 1;
  const r = handlerSinks(p.code.slice(at, end), p.masked.slice(at, end), "php", { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const QUIET = { kinds: [], skipped: undefined };
const HIT = ["cmd_injection"];
const listedOrHit = (r: { kinds: string[]; skipped: unknown }) => r.kinds.includes("cmd_injection") || !!r.skipped;

test("item 10 (XW14 fix 4): an indexed brace variable ${q['h']} in double quotes and backticks is read", () => {
  assert.deepEqual(run(`return shell_exec("ping ${D}{q['h']}");`).kinds, HIT);
  assert.deepEqual(run(`return ${BT}ping ${D}{q['h']}${BT};`).kinds, HIT);
  assert.deepEqual(run(`return shell_exec("ping ${D}{ q [0]}");`).kinds, HIT);
  // quiet twin: the indexed array holds no input
  assert.deepEqual(run(`${D}z = ['h' => 'example.com'];\n        return shell_exec("ping ${D}{z['h']}");`), QUIET);
});

test("item 10 (XW14 fix 4): a superglobal read inside interpolated text is request input (no other input in the handler)", () => {
  for (const g of ["_GET", "_POST", "_REQUEST", "_COOKIE"]) {
    assert.deepEqual(run(`return shell_exec("ping ${D}{${g}['h']}");`, false).kinds, HIT, g);
    assert.deepEqual(run(`return ${BT}ping ${D}{${g}['h']}${BT};`, false).kinds, HIT, g);
  }
  assert.deepEqual(run(`return shell_exec("ping ${D}_GET[h]");`, false).kinds, HIT);
  assert.deepEqual(run(`return shell_exec("ping {${D}_GET['h']}");`, false).kinds, HIT);
  assert.deepEqual(run(`${D}cmd = "ping ${D}{_GET['h']}";\n        return shell_exec(${D}cmd);`, false).kinds, HIT);
  // quiet twins: not a request superglobal; a single-quoted (never interpolated) mention is not judged here either way
  assert.deepEqual(run(`return shell_exec("ping ${D}{_SERVER['SERVER_NAME']}");`, false), QUIET);
  assert.deepEqual(run(`return shell_exec("uptime");`, false), QUIET);
});

test("item 10 (XW14 fix 5): the brace walker jumps a backtick string holding } inside an interpolation (hit)", () => {
  assert.deepEqual(run(`return "out: {${D}this->runPing(${BT}echo }${BT} . ${D}h)}";`).kinds, HIT);
  assert.deepEqual(run(`return "out: {${D}this->runPing(${BT}echo }${BT})}";`), QUIET);
});

test("item 10 (XW14 fix 5): an interpolation unsure once lexed lists input written after its early close, never silent", () => {
  for (const body of [`return "out: {${D}this->runPing(/* } */ ${D}h)}";`, `return "out: {${D}this->runPing(# }\n${D}h)}";`, `return "out: {${D}this->runPing(// }\n${D}h)}";`]) {
    const r = run(body);
    assert.ok(listedOrHit(r), `${body} -> ${JSON.stringify(r)}`);
  }
  // quiet twin: nothing carries input
  // XW21 item b SUPERSEDES the quiet twin here: unsure template text that names a same-file helper lists the route
  // (the helper may read the request itself), even with no visible input: listed, never claimed
  { const r = run(`return "out: {${D}this->runPing(/* } */ 'example.com')}";`); assert.deepEqual(r, { kinds: [], skipped: "over_budget" }, JSON.stringify(r)); }
});

test("item 11: a compound write ($c .= $h) carries input into $c (closure, interpolation, bare argument)", () => {
  assert.deepEqual(run(`${D}c = 'ping'; ${D}c .= ${D}h; ${D}f = function () use (${D}c) { return shell_exec("ping ${D}c"); }; return ${D}f();`).kinds, HIT);
  assert.deepEqual(run(`${D}c = 'ping '; ${D}c .= ${D}h; return shell_exec("${D}c");`).kinds, HIT);
  assert.deepEqual(run(`${D}c = 'ping '; ${D}c .= ${D}h; return shell_exec(${D}c);`).kinds, HIT);
  assert.deepEqual(run(`${D}c = null; ${D}c ??= ${D}_GET['h']; return shell_exec("ping ${D}c");`, false).kinds, HIT);
  // quiet twin: only literals appended
  assert.deepEqual(run(`${D}c = 'ping '; ${D}c .= 'example.com'; return shell_exec("${D}c");`), QUIET);
});

test("item 11: compound writes carry input in the other packs too (JavaScript +=; quiet twin with a literal)", () => {
  const js = `function h(req, res) {\n  let c = "ping ";\n  c += req.query.h;\n  const f = () => require("child_process").execSync(\`\${c}\`);\n  return f();\n}`;
  const pj = prepare(js);
  assert.ok(handlerSinks(pj.code, pj.masked, "js").hits.some((x) => x.kind === "cmd_injection"));
  const jsQuiet = js.replace("req.query.h", '"example.com"');
  const pq = prepare(jsQuiet);
  assert.deepEqual(handlerSinks(pq.code, pq.masked, "js").hits, []);
});

/* ---------------- item 12: pom.xml blocks, one linear scan ---------------- */

const OLD = (xml: string) => [...xml.matchAll(/<(dependency|parent|plugin)>([\s\S]{0,4000}?)<\/\1>/g)].map((m) => [m[1], m[2]]);

test("item 12: pomBlocks gives the same blocks as the old lazy regex", () => {
  const body = (n: number) => "x".repeat(n);
  for (const s of [
    "<dependency><groupId>a</groupId><artifactId>b</artifactId></dependency>",
    "<dependency><dependency>a</dependency></dependency>",
    `<dependency>${body(4000)}</dependency>`, `<dependency>${body(4001)}</dependency><dependency>y</dependency>`,
    "<plugin><dependency>a</dependency></plugin>", "<plugin>a</dependency></plugin>",
    "<dependency>unterminated <parent>p</parent>", "<parent>a</parent><plugin>b</plugin><dependency>c</dependency>",
    "<dependency></dependency>", "</dependency><dependency>", "<dependency>" + "<dependency>".repeat(50) + "</dependency>",
    `<dependency>${body(3990)}<dependency>z</dependency>`, "plain", "",
  ]) assert.deepEqual(pomBlocks(s), OLD(s), s.slice(0, 80));
});

test("item 12: pomBlocks floods (no close, a close only at the very end, <parent> flood) stay linear", () => {
  const KB512 = 512 * 1024;
  for (const [name, text] of [
    ["dependency", "<dependency>".repeat(KB512 / 12)],
    ["dependency + end close", "<dependency>".repeat(KB512 / 12) + "</dependency>"],
    ["parent", "<parent>".repeat(KB512 / 8)],
    ["mixed", "<plugin><parent><dependency>".repeat(KB512 / 28)],
  ] as const) {
    const t0 = performance.now();
    pomBlocks(text);
    const ms = performance.now() - t0;
    assert.ok(ms < 1000, `${name} took ${ms.toFixed(0)} ms (budget 1000 ms)`);
  }
});
