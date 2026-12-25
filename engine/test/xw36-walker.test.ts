/**
 * XWatch 0.2.9 list items 1-8 (card XW36, 25 Dec 2026): one statement walker.
 * Items 1-2 (one continuation predicate; {end, cut} with cut writes listed) landed with XW18 (d1bb4d0,
 * xw18-continuation.test.ts); this card finishes them:
 * 1/5. walkStmt() is the ONE walker behind stmtEnd() (compound writes), the SQL walk's span() and HandlerCtx.stmtEnd
 *      (the statement holding each use of an argv variable). The per-use walk now follows continued lines (it ended at
 *      every line break), and a use read only in part that carries nothing in the part read lists the route.
 * 3. A chained compound write (`$a .= $b .= $h;`) writes every target, linearly.
 * 4. The next compound write is looked for inside the last right-hand side, so a write nested in a multi-line
 *    callback is recorded (the fix-2b test in xw17 passed only through the argv `touched` path; it now asserts a
 *    template sink, which only the recorded write reaches).
 * 6. PHP cut coverage in the SQL walk (span): a continued PHP statement past the 4000-char cap is listed.
 * 7. Ruby: a top-level `=>` from `case .. in X => y` / `rescue => e` inside a call argument is not a hash pair.
 * 8. The Ruby bare-call chain walk's over_budget branch has a direct test.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { preparePhp } from "../src/mapper/lang/php/source.ts";
import { prepareRb } from "../src/mapper/lang/ruby/source.ts";
import { prepare } from "../src/mapper/source.ts";

const D = "$", BT = "`";
const kinds = (r: { hits: { kind: string; weak?: boolean }[]; skipped?: string }) =>
  ({ kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped });
/** a PHP controller with a same-file helper; `$h` holds request input unless `seed` is false. */
function php(body: string, seed = true) {
  const pre = seed ? `${D}h = ${D}request->query('h');\n        ` : "";
  const src = `<?php\nclass C {\n    private function runPing(${D}host) {\n        return shell_exec('ping -c 1 ' . ${D}host);\n    }\n`
    + `    public function show(Request ${D}request) {\n        ${pre}${body}\n    }\n}\n`;
  const p = preparePhp(src);
  const at = src.indexOf("public function show"), end = src.lastIndexOf("\n}") + 1;
  return kinds(handlerSinks(p.code.slice(at, end), p.masked.slice(at, end), "php", { code: p.code, masked: p.masked }));
}
function go(src: string) { const p = prepare(src); return kinds(handlerSinks(p.code, p.masked, "go", { code: p.code, masked: p.masked })); }
function js(src: string) { const p = prepare(src); return kinds(handlerSinks(p.code, p.masked, "js", { code: p.code, masked: p.masked })); }
function rb(src: string) {
  const p = prepareRb(src), at = src.indexOf("def show");
  return kinds(handlerSinks(p.code.slice(at), p.masked.slice(at), "ruby", { code: p.code, masked: p.masked }));
}
const QUIET = { kinds: [], skipped: undefined };
const CMD = { kinds: ["cmd_injection"], skipped: undefined };
const SQL = { kinds: ["sql_concat"], skipped: undefined };
/** time a run; returns ms */
const time = (f: () => unknown) => { const t0 = performance.now(); f(); return performance.now() - t0; };
/** 4x the input must take under 10x the time (linear ~4x, quadratic ~16x) */
function linear(name: string, make: (n: number) => () => unknown, n: number) {
  time(make(n / 8));
  const small = time(make(n)), big = time(make(4 * n));
  assert.ok(big < Math.max(40, small) * 10, `${name}: ${small.toFixed(1)} ms -> ${big.toFixed(1)} ms`);
}

/* ---------------- item 3: chained compound writes ---------------- */

test("item 3: a chained compound write taints every target (PHP and JavaScript)", () => {
  // `$b` is the inner target: before, only `$a` was recorded and these were silent
  assert.deepEqual(php(`${D}a = ''; ${D}b = 'ping ';\n        ${D}a .= ${D}b .= ${D}h;\n        return ${D}this->runPing(${D}b);`), CMD);
  assert.deepEqual(php(`${D}a = ''; ${D}b = 'ping ';\n        ${D}a .= ${D}b .= ${D}h;\n        return shell_exec("x {${D}b}");`), CMD);
  assert.deepEqual(php(`${D}a = ''; ${D}b = 'ping ';\n        ${D}a .= ${D}b ??= ${D}h;\n        return ${D}this->runPing(${D}b);`), CMD);
  // the outer target takes the inner one's new value
  assert.deepEqual(php(`${D}a = ''; ${D}b = 'ping ';\n        ${D}a .= ${D}b .= ${D}h;\n        return ${D}this->runPing(${D}a);`), CMD);
  assert.deepEqual(js(`function f(req) { let a = "", b = "ping ";\n  a += b += req.query.h;\n  require("child_process").execSync(${BT}${D}{b}${BT});\n}`).kinds, ["cmd_injection"]);
  // a longer chain: input written at the end reaches the first target in one pass (the SQL walk reads each `.=` link
  // to the statement end on its own budget: a chain of hundreds is listed there as over_budget, never silent)
  const chain = Array.from({ length: 20 }, (_, i) => `${D}v${i} .= `).join("");
  assert.deepEqual(php(`${D}b = 'ping ';\n        ${chain}${D}b .= ${D}h;\n        return ${D}this->runPing(${D}v0);`), CMD);
  // a chain of hundreds: the hit stays, the SQL walk lists the rest (as on main)
  const long = Array.from({ length: 200 }, (_, i) => `${D}v${i} .= `).join("");
  const r = php(`${D}b = 'ping ';\n        ${long}${D}b .= ${D}h;\n        return ${D}this->runPing(${D}v0);`);
  assert.deepEqual(r.kinds, ["cmd_injection"]);
  assert.ok(r.skipped !== undefined, JSON.stringify(r));
});

test("item 3: quiet twins: a chain of literals; input read elsewhere", () => {
  assert.deepEqual(php(`${D}a = ''; ${D}b = 'ping ';\n        ${D}a .= ${D}b .= 'x';\n        ${D}z = ${D}h;\n        return ${D}this->runPing(${D}b);`), QUIET);
  assert.deepEqual(php(`${D}a = ''; ${D}b = 'ping ';\n        ${D}a .= ${D}b .= 'x';\n        ${D}z = ${D}h;\n        return ${D}this->runPing(${D}a);`), QUIET);
  assert.deepEqual(js(`function f(req) { let a = "", b = "ping ";\n  a += b += "x";\n  let z = req.query.h;\n  require("child_process").execSync(${BT}${D}{b}${BT});\n}`), QUIET);
});

/* ---------------- item 4: the resume point (a write nested in a right-hand side) ---------------- */

const nested = (feed: string, sink: string) => `function run(x) { require("child_process").execSync(x); }\n`
  + `function f(req) { let out = "";\n  out += [1].map(function () {\n    let c = "ping ";\n    c += ${feed};\n    ${sink};\n    return 1;\n  }).join("");\n  return out;\n}`;

test("item 4: a compound write nested in a multi-line callback on a compound right-hand side is recorded", () => {
  // a template sink and a helper call: only the recorded write `c += ..` makes `c` input (no argv `touched` path)
  assert.deepEqual(js(nested("req.query.h", `require("child_process").execSync(${BT}${D}{c}${BT})`)).kinds, ["cmd_injection"]);
  assert.deepEqual(js(nested("req.query.h", "run(c)")).kinds, ["cmd_injection"]);
  // PHP: the same nesting in a closure
  assert.deepEqual(php(`${D}out = '';\n        ${D}out .= implode('', array_map(function () use (${D}h) {\n            ${D}c = 'ping ';\n            ${D}c .= ${D}h;\n            return ${D}this->runPing(${D}c);\n        }, [1]));\n        return ${D}out;`).kinds, ["cmd_injection"]);
});

test("item 4: quiet twins: the nested write feeds a literal", () => {
  assert.deepEqual(js(nested(`"8.8.8.8"`, `require("child_process").execSync(${BT}${D}{c}${BT})`)), QUIET);
  assert.deepEqual(js(nested(`"8.8.8.8"`, "run(c)")), QUIET);
});

/* ---------------- items 1 / 5: the one walker, per-use statements ---------------- */

const shArgs = (stmt: string) => `function f(req, res) {\n  const args = ["-c", "ping"];\n  let z = req.query.z;\n  ${stmt}\n  execFile("sh", args);\n}`;
test("item 5: an argv variable touched by a continued statement carries the input written on a later line", () => {
  // before: the per-use statement ended at the line break after `+` (silent: the literal list was all it saw)
  assert.deepEqual(js(shArgs(`args[1] = "ping " +\n    req.query.h;`)).kinds, ["cmd_injection"]);
  assert.deepEqual(js(shArgs(`args[1] = "ping "\n    + req.query.h;`)).kinds, ["cmd_injection"]);
  // quiet twin: the continued line is a literal
  assert.deepEqual(js(shArgs(`args[1] = "ping " +\n    "8.8.8.8";`)), QUIET);
});

test("item 5: a use statement read only in part (past the line cap) is listed, never passed as clean", () => {
  const long = (tail: string) => shArgs(`args[1] = "a" +\n` + `    "a" +\n`.repeat(35) + `    ${tail};`);
  assert.deepEqual(js(long(`"b"`)), { kinds: [], skipped: "calls_unread" });
  assert.deepEqual(js(long("req.query.h")), { kinds: [], skipped: "calls_unread" });
  // quiet twin: the same statement under the cap
  assert.deepEqual(js(shArgs(`args[1] = "a" +\n    "b";`)), QUIET);
});

test("item 5: quiet twins: a use in a control header with a block body (short in PHP, long in JavaScript)", () => {
  // the per-use statement ends at the line break after a block's `}` (PHP included), and a long block body after the
  // use is not a cut (the use's own expression was read whole): both quiet on main, kept quiet
  assert.deepEqual(php(`${D}cmd = 'uptime';\n        if (${D}cmd !== '') {\n            ${D}n = 1;\n        }\n        ${D}z = ${D}h;\n        return shell_exec(${D}cmd);`), QUIET);
  assert.deepEqual(php(`${D}args = ['ping', 'x'];\n        if (${D}args) {\n            ${D}n = 1;\n        }\n        ${D}z = ${D}h;\n        return proc_open(${D}args, [], ${D}p);`), QUIET);
  const body = '      console.log("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");\n'.repeat(110);
  assert.deepEqual(js(`function f(req, res) {\n  const args = ["-c", "1", "example.com"];\n  const z = req.query.z;\n  for (const a of args) {\n${body}  }\n  execFile("ping", args);\n}`), QUIET);
  assert.deepEqual(js(`function f(req, res) {\n  const args = ["-c", "uptime"];\n  const z = req.query.z;\n  for (const a of args) {\n${body}  }\n  execFile("sh", args);\n}`), QUIET);
});

test("items 1, 3-5: floods stay linear (chains, nested writes, comma writes, per-use statements)", { timeout: 120_000 }, () => {
  linear("php chain", (n) => () => php(`${D}c .= `.repeat(n) + `${D}h;\n        return ${D}this->runPing(${D}c);`), 4000);
  linear("js chain", (n) => () => js(`function f(req) { let c = ""; ` + "c += ".repeat(n) + "req.query.h; }"), 4000);
  linear("nested one line", (n) => () => js(`function f(req) { let c = ""; ` + "c += f(function () { ".repeat(n) + "req.query.h; }"), 3000);
  linear("nested lines", (n) => () => js(`function f(req) { let c = "";\n` + "c += f(function () {\n".repeat(n) + "req.query.h; }"), 3000);
  linear("comma writes", (n) => () => js(`function f(req) { let c = ""; ` + "c += x, ".repeat(n) + "req.query.h; }"), 3000);
  linear("argv uses one line", (n) => () => js(`function f(req) { const args = ["a"]; ` + "args.length + ".repeat(n) + `1; require("child_process").execFile("ping", args); }`), 3000);
  linear("argv uses php", (n) => () => php(`${D}args = ['a'];\n        ` + `${D}args\n        `.repeat(n) + `;\n        return proc_open(['ping', ...${D}args], [], ${D}p);`), 3000);
});

/* ---------------- item 6: PHP cut in the SQL walk ---------------- */

test("item 6: a continued PHP statement past the 4000-char cap in the SQL walk is listed (quiet twins)", () => {
  const pad = "'" + "a".repeat(5000) + "'";
  assert.deepEqual(php(`${D}sql = "SELECT * FROM users WHERE a = " .\n            ${pad} . ${D}h;\n        return DB::select(${D}sql);`), { kinds: [], skipped: "calls_unread" });
  // under the cap: a certain finding; no input anywhere: quiet
  assert.deepEqual(php(`${D}sql = "SELECT * FROM users WHERE a = " .\n            ${D}h;\n        return DB::select(${D}sql);`), SQL);
  assert.deepEqual(php(`${D}sql = "SELECT * FROM users WHERE a = " .\n            ${pad} . 'x';\n        return DB::select(${D}sql);`, false), QUIET);
});

/* ---------------- item 7: Ruby `=>` that is not a hash pair ---------------- */

const def2 = `def run_ping(host, n, opts = {})\n  system("ping -c 1 " + host.to_s)\nend\n\n`;
test("item 7: `case .. in X => y` / `rescue => e` inside a call argument is positional, not the keyword hash", () => {
  // before: read as a hash pair, so the hash took slot 1 and `host` (slot 0) was never fed: silent
  assert.deepEqual(rb(def2 + `def show\n  run_ping(case params[:h] in String => y then y end, 1)\nend\n`), CMD);
  assert.deepEqual(rb(def2 + `def show\n  run_ping(begin; params[:h]; rescue => e; "x"; end, 1)\nend\n`), CMD);
  assert.deepEqual(rb(def2 + `def show\n  run_ping(begin; params[:h]; rescue StandardError => e; "x"; end, 1)\nend\n`), CMD);
});
test("item 7: quiet twins: no input in the argument; a real `=>` pair still joins the hash", () => {
  assert.deepEqual(rb(def2 + `def show\n  run_ping(case x in String => y then "8.8.8.8" end, 1)\n  z = params[:h]\nend\n`), QUIET);
  assert.deepEqual(rb(def2 + `def show\n  run_ping(begin; "8.8.8.8"; rescue => e; "x"; end, 1)\n  z = params[:h]\nend\n`), QUIET);
  // `:in => h` and `"case" => h` are pairs (a symbol / string key, not the keyword): the hash goes to slot 0 = host
  assert.deepEqual(rb(`def run_ping(host, opts = {})\n  system("ping -c 1 " + host[:in].to_s)\nend\n\ndef show\n  run_ping(:in => params[:h])\nend\n`), CMD);
  assert.deepEqual(rb(`def run_ping(host, opts = {})\n  system("ping -c 1 " + opts.to_s)\nend\n\ndef show\n  run_ping("case" => params[:h])\nend\n`), QUIET);
});

/* ---------------- item 8: the chain walk's over_budget branch ---------------- */

const rrun = `def run_ping(host)\n  system("ping -c 1 " + host)\nend\n\n`;
/** bare calls whose argument never lines up (an unclosed `[`): each start is charged up to MULTI_CHARS; no input on
 *  those lines, so only the work budget can list the route */
const unaligned = (n: number) => rrun + `def show\n  z = params[:h]\n` + "  run_ping [\n".repeat(n) + "end\n";
test("item 8: the bare-call chain walk lists the route once the helper work budget is spent", { timeout: 60_000 }, () => {
  assert.deepEqual(rb(unaligned(2000)), { kinds: [], skipped: "over_budget" });
  // twin: a few such lines stay under the budget (not listed: nothing carries input)
  assert.deepEqual(rb(unaligned(20)), QUIET);
});

/* ---------------- XW36B (REVIEW-AUTO-XW36 item 1): a cut chain still records every link ---------------- */

const tpl = (v: string) => `require("child_process").execSync(${BT}${D}{${v}}${BT})`;
test("XW36B item 1: a chain longer than the line cap writes its last target (JavaScript, a template sink)", () => {
  const links = Array.from({ length: 40 }, (_, i) => `a${i} +=\n    `).join("");
  // before: the chain was walked from its first link, cut at line 31, and every later link was skipped (silent)
  assert.deepEqual(js(`function f(req) {\n  ${links}b += req.query.h;\n  ${tpl("b")};\n}`).kinds, ["cmd_injection"]);
  // the first target still takes the input through the chain
  assert.deepEqual(js(`function f(req) {\n  ${links}b += req.query.h;\n  ${tpl("a0")};\n}`).kinds, ["cmd_injection"]);
  // quiet twin: the chain ends in a literal, input is read elsewhere
  assert.deepEqual(js(`function f(req) {\n  ${links}b += "x";\n  let z = req.query.h;\n  ${tpl("b")};\n}`), QUIET);
});

test("XW36B item 1: a chain longer than the character cap writes its last target (PHP, a template sink)", () => {
  const pad = "x".repeat(120);
  const links = Array.from({ length: 40 }, (_, i) => `${D}v${i}_${pad} .=\n            `).join("");
  // (the SQL walk reads each `.=` link on its own budget and lists the chain as over_budget, as on main: checked)
  assert.deepEqual(php(`${D}b = 'ping ';\n        ${links}${D}b .= ${D}h;\n        return shell_exec("x {${D}b}");`).kinds, ["cmd_injection"]);
  assert.deepEqual(php(`${D}b = 'ping ';\n        ${links}${D}b .= 'x';\n        ${D}z = ${D}h;\n        return shell_exec("x {${D}b}");`).kinds, []);
});

test("XW36B item 1: more than 4000 blanks before the final operand of a chain", () => {
  const gap = "\n" + " ".repeat(4500) + "\n    ";
  assert.deepEqual(js(`function f(req) {\n  a += b +=${gap}req.query.h;\n  ${tpl("b")};\n}`).kinds, ["cmd_injection"]);
  assert.deepEqual(js(`function f(req) {\n  a += b +=${gap}"x";\n  let z = req.query.h;\n  ${tpl("b")};\n}`), QUIET);
  assert.deepEqual(php(`${D}a = ''; ${D}b = 'ping ';\n        ${D}a .= ${D}b .=${gap}${D}h;\n        return shell_exec("x {${D}b}");`), CMD);
  assert.deepEqual(php(`${D}a = ''; ${D}b = 'ping ';\n        ${D}a .= ${D}b .=${gap}'x';\n        ${D}z = ${D}h;\n        return shell_exec("x {${D}b}");`), QUIET);
});

test("XW36B item 1: the shared work budget running out at any point of a chain never leaves its last target silent", () => {
  // a nested flood before the chain spends the compound-write budget (each nested write reads to its own close); some
  // sizes spend it inside the chain's walk. Every size must report the template sink on the last target or list it.
  const chain = Array.from({ length: 2000 }, (_, i) => `a${i} += `).join("");
  const seen = new Set<string>();
  for (let m = 100; m <= 140; m += 1) {
    const flood = "c += f(function () { ".repeat(m) + "1" + " })".repeat(m);
    const r = js(`function f(req) { let c = "";\n  ${flood};\n  ${chain}b += req.query.h;\n  ${tpl("b")};\n}`);
    assert.notDeepEqual(r, QUIET, `m=${m}`);
    seen.add(JSON.stringify(r));
  }
  // both outcomes occur over the range: a plain hit (budget left) and a listing (budget spent)
  assert.ok(seen.size > 1, [...seen].join(" | "));
});

/* ---------------- XW36B (REVIEW-AUTO-XW36 items 2-4): which `}` ends a per-use statement ---------------- */

test("XW36B item 2: a use inside an object literal argument reads to the end of the call (regression vs main)", () => {
  assert.deepEqual(js(shArgs(`fill({ list: args }, req.query.h);`)).kinds, ["cmd_injection"]);
  assert.deepEqual(js(shArgs(`fill([{ list: args }], req.query.h);`)).kinds, ["cmd_injection"]);
  assert.deepEqual(js(shArgs(`fill({ list: args }, "x");`)), QUIET);
  // a closure body is not a control block either: the call it sits in goes on
  assert.deepEqual(js(shArgs(`fill(function () { return args }, req.query.h);`)).kinds, ["cmd_injection"]);
  assert.deepEqual(js(shArgs(`fill(function () { return args }, "x");`)), QUIET);
  // a control block's `}` still ends it: the input read on the next line is not part of the use
  assert.deepEqual(js(shArgs(`if (z) { fill(args) }\n  let y = req.query.h;`)), QUIET);
  // a Go `if` header without parentheses opens a control body: a long body after the use is not a cut (quiet twin)
  const goBody = '\t\tfmt.Println("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")\n'.repeat(110);
  assert.deepEqual(go(`func h(w http.ResponseWriter, r *http.Request) {\n\tcmd := "uptime"\n\tz := r.URL.Query().Get("z")\n\tif cmd != "" {\n${goBody}\t}\n\texec.Command(cmd).Run()\n}`), QUIET);
});

test("XW36B items 3-4: object-literal / match / `->{..}` writes followed by a continued line carrying input", () => {
  // JavaScript: an object literal is not a block: the continued `+` line is part of the write
  assert.deepEqual(js(shArgs(`args[1] = { a: 1 }\n    + req.query.h;`)).kinds, ["cmd_injection"]);
  assert.deepEqual(js(shArgs(`args[1] = { a: 1 }\n    + "x";`)), QUIET);
  // PHP match and a dynamic property `->{..}` (an argv element written from input: a possible finding, never silent)
  const pa = (stmt: string) => php(`${D}args = ['sh', '-c', 'uptime'];\n        ${stmt}\n        return proc_open(${D}args, [], ${D}p);`);
  // baseline: the same write on one line is the same possible finding (proc_open argv precision, not a weaker read)
  assert.deepEqual(pa(`${D}args[2] = 'a' . ${D}h;`).kinds, ["~cmd_injection"]);
  assert.deepEqual(pa(`${D}args[2] = match (${D}k) { 1 => 'a', default => 'b' }\n            . ${D}h;`).kinds, ["~cmd_injection"]);
  assert.deepEqual(pa(`${D}args[2] = match (${D}k) { 1 => 'a', default => 'b' }\n            . 'x';\n        ${D}z = ${D}h;`), QUIET);
  assert.deepEqual(pa(`${D}args[2] = ${D}o->{'p'}\n            . ${D}h;`).kinds, ["~cmd_injection"]);
  assert.deepEqual(pa(`${D}args[2] = ${D}o->{'p'}\n            . 'x';\n        ${D}z = ${D}h;`), QUIET);
});

test("XW36B item 3: an object literal running past the window after a use is cut (listed), a control body is not", () => {
  const big = `  a: "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",\n`.repeat(120);
  assert.deepEqual(js(shArgs(`args[1] = {\n${big}  b: req.query.h };`)), { kinds: [], skipped: "calls_unread" });
  assert.deepEqual(js(shArgs(`args[1] = {\n${big}  b: 1 };`)), { kinds: [], skipped: "calls_unread" });
  // twin: the same literal under the window is read whole
  assert.deepEqual(js(shArgs(`args[1] = {\n  b: 1 };`)), QUIET);
});

test("XW36B items 2-3: a closure body after a use, and a brace that cannot be told, are cut (listed); quiet twins", () => {
  const pa = (stmt: string) => php(`${D}args = ['sh', '-c', 'uptime'];\n        ${stmt}\n        return proc_open(${D}args, [], ${D}p);`);
  // a closure is not a control body: running past the window after the use it is a cut (26eb31d: uncut, quiet)
  const big = `            ${D}n = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';\n`.repeat(90);
  assert.deepEqual(pa(`${D}f = function () use (${D}args) {\n${big}        };`), { kinds: [], skipped: "calls_unread" });
  assert.deepEqual(pa(`${D}f = function () use (${D}args) {\n            ${D}n = 1;\n        };`), QUIET);
  // a method body's `}` (its `{` follows `m()`: not a control head) reads on and lists the route
  assert.deepEqual(js(shArgs("class K { m() { run(args) } }")), { kinds: [], skipped: "calls_unread" });
  assert.deepEqual(js(shArgs("class K { m() { run(z) } }")), QUIET);
});
