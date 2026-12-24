/**
 * XWatch 0.2.9 list items 1-2 (card XW18, 25 Dec 2026):
 * 1. One continuation predicate shared by stmtEnd() (compound writes) and span() (the SQL walk): a multi-line ternary
 *    (`x ?\n a :\n b`, `x\n ? a\n : b`) and `??` / trailing operators continue the statement; PHP ends a statement only
 *    at a top-level `;` or a `?>` close tag (preparePhp writes the tag as `;`), never at a line break.
 * 2. stmtEnd() returns {end, cut}: a compound write cut by the 30-line / 4000-char cap on continued lines leaves the
 *    name it writes unsure; when such a name reaches a sink (direct, helper, template) the route is listed as not fully
 *    checked (calls_unread), never passed as clean.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { preparePhp } from "../src/mapper/lang/php/source.ts";
import { prepareRb } from "../src/mapper/lang/ruby/source.ts";
import { prepare } from "../src/mapper/source.ts";

const D = "$";
/** a controller with a same-file helper; `$h` holds request input unless `seed` is false. */
function run(body: string, seed = true) {
  const pre = seed ? `${D}h = ${D}request->query('h');\n        ` : "";
  const src = `<?php\nclass C {\n    private function runPing(${D}host) {\n        return shell_exec('ping -c 1 ' . ${D}host);\n    }\n`
    + `    public function show(Request ${D}request) {\n        ${pre}${body}\n    }\n}\n`;
  const p = preparePhp(src);
  const at = src.indexOf("public function show"), end = src.lastIndexOf("\n}") + 1;
  const r = handlerSinks(p.code.slice(at, end), p.masked.slice(at, end), "php", { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const QUIET = { kinds: [], skipped: undefined };
const CMD = ["cmd_injection"], SQL = ["sql_concat"];
function js(src: string) {
  const p = prepare(src);
  const r = handlerSinks(p.code, p.masked, "js");
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
function rb(body: string) {
  const src = `def show\n${body}\nend\n`;
  const p = prepareRb(src);
  const r = handlerSinks(p.code, p.masked, "ruby");
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const jsFn = (body: string) => `function h(req, res) {\n  let c = "ping ";\n${body}\n  return require("child_process").execSync(c);\n}`;

/* ---------------- item 1: the shared continuation predicate ---------------- */

test("item 1: a PHP compound write with a multi-line ternary or ?? carries input written on a later line", () => {
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .= ${D}x ?\n            'a' :\n            ${D}h;\n        return shell_exec(${D}c);`).kinds, CMD);
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .= ${D}x\n            ? 'a'\n            : ${D}h;\n        return shell_exec(${D}c);`).kinds, CMD);
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .= ${D}x ??\n            ${D}h;\n        return shell_exec(${D}c);`).kinds, CMD);
  // PHP ends only at `;`: a trailing operator the old list did not hold (`-`, `*`) continues too
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .= ${D}x -\n            ${D}h;\n        return shell_exec(${D}c);`).kinds, CMD);
  // quiet twins: only literals in the arms; the next statement's input does not leak in
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .= ${D}x ?\n            'a' :\n            'b';\n        ${D}z = ${D}h;\n        return shell_exec(${D}c);`), QUIET);
});

test("item 1: the SQL walk (span) reads a multi-line PHP ternary to its `;`", () => {
  assert.deepEqual(run(`${D}sql = ${D}x ?\n            "SELECT * FROM users WHERE id = " . ${D}h :\n            "SELECT 1";\n        return DB::select(${D}sql);`).kinds, SQL);
  assert.deepEqual(run(`${D}sql = ${D}x\n            ? "SELECT 1"\n            : "SELECT * FROM users WHERE id = " . ${D}h;\n        return DB::select(${D}sql);`).kinds, SQL);
  // quiet twin: a placeholder in both arms
  assert.deepEqual(run(`${D}sql = ${D}x ?\n            "SELECT * FROM users WHERE id = ?" :\n            "SELECT 1";\n        return DB::select(${D}sql, [${D}h]);`), QUIET);
});

test("item 1: a PHP close tag ends the statement (the blanked HTML and the next block never join it)", () => {
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .= 'x' ?>\n<p>hi</p>\n<?php ${D}d = ${D}h;\n        return shell_exec(${D}c);`), QUIET);
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .= ${D}h ?>\n<p>hi</p>\n<?php\n        return shell_exec(${D}c);`).kinds, CMD);
});

test("item 1: a JavaScript compound write with a multi-line ternary or ?? carries input (quiet twins)", () => {
  assert.ok(js(jsFn(`  c += x ?\n    "a" :\n    req.query.h;`)).kinds.includes("cmd_injection"));
  assert.ok(js(jsFn(`  c += x\n    ? "a"\n    : req.query.h;`)).kinds.includes("cmd_injection"));
  assert.ok(js(jsFn(`  c += x ??\n    req.query.h;`)).kinds.includes("cmd_injection"));
  assert.ok(js(jsFn(`  c += x ||\n    req.query.h;`)).kinds.includes("cmd_injection"));
  assert.deepEqual(js(jsFn(`  c += x ?\n    "a" :\n    "b";\n  let z = req.query.h;`)).kinds, []);
  // a plain line break still ends the statement
  assert.deepEqual(js(jsFn(`  c += "a"\n  let z = req.query.h;`)).kinds, []);
});

test("item 1: a Ruby method name ending in ? never continues the statement", () => {
  assert.deepEqual(rb(`  c = "ping "\n  c += x.empty?\n  z = params[:h]\n  system(c)`).kinds, []);
  assert.ok(rb(`  c = "ping "\n  c += x ? "a" :\n    params[:h]\n  system(c)`).kinds.includes("cmd_injection"));
});

/* ---------------- item 2: a cut compound write leaves its name unsure ---------------- */

const JS_LONG = (tail: string) => jsFn(`  c += "a" +\n` + `    "a" +\n`.repeat(35) + `    ${tail};`);
const PHP_LONG = (tail: string) => `${D}c = 'ping ';\n        ${D}c .= 'a' .\n` + `            'a' .\n`.repeat(35) + `            ${tail};\n        `;

test("item 2: a compound write cut at the line cap lists the sink it reaches (never silent)", () => {
  const r = js(JS_LONG("req.query.h"));
  assert.equal(r.kinds.includes("cmd_injection"), false);
  assert.equal(r.skipped, "calls_unread");
  assert.deepEqual(run(PHP_LONG(`${D}h`) + `return shell_exec(${D}c);`), { kinds: [], skipped: "calls_unread" });
  // through a same-file helper too
  assert.deepEqual(run(PHP_LONG(`${D}h`) + `return ${D}this->runPing(${D}c);`), { kinds: [], skipped: "calls_unread" });
});

test("item 2: a compound write cut at the char cap on a continued line lists the sink it reaches", () => {
  const pad = '"' + "a".repeat(5000) + '"';
  assert.equal(js(jsFn(`  c += "a" +\n    ${pad} + req.query.h;`)).skipped, "calls_unread");
});

test("item 2: quiet twins: a cut name that reaches no sink, a handler with no input, a short write", () => {
  assert.deepEqual(run(PHP_LONG(`${D}h`) + `return ${D}c;`), QUIET);
  assert.deepEqual(run(PHP_LONG(`'b'`) + `return shell_exec(${D}c);`, false), QUIET);
  assert.deepEqual(js(jsFn(`  c += "a" +\n    "b";\n  let z = req.query.h;`)), { kinds: [], skipped: undefined });
  // input read before the cut is still a certain finding
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .= ${D}h .\n` + `            'a' .\n`.repeat(35) + `            'b';\n        return shell_exec(${D}c);`).kinds, CMD);
});

/* ---------------- floods ---------------- */

test("items 1-2: floods stay linear (PHP lines with no `;`, ternary lines, close tags, cut writes)", () => {
  for (const [name, f] of [
    ["php no ;", () => run(`${D}c .= 'x'\n`.repeat(15_000) + `${D}h;`)],
    ["php ternary", () => run(`${D}c .= ${D}x ?\n`.repeat(15_000) + `${D}h;`)],
    ["php close tags", () => run(`${D}c .= 'x' ?>\n<?php `.repeat(10_000) + `${D}h;`)],
    ["php cut writes", () => run((`${D}c .= 'a' .\n` + `'a' .\n`.repeat(31) + `'b';\n`).repeat(1000) + `shell_exec(${D}c);`)],
    ["js ternary", () => js(jsFn(`  c += x ?\n`.repeat(20_000) + `req.query.h;`))],
    ["js colon", () => js(jsFn(`  c += x\n  : `.repeat(20_000) + `req.query.h;`))],
  ] as const) {
    const t0 = performance.now();
    const r = f();
    const ms = performance.now() - t0;
    assert.notEqual(r.skipped, "too_large", name);
    assert.ok(ms < 2000, `${name} took ${ms.toFixed(0)} ms (budget 2000 ms)`);
  }
});
