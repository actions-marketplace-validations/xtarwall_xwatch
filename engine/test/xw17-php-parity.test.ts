/**
 * XWatch 0.2.8 list items 13-15 (card XW17, 24 Dec 2026):
 * 13. Sibling-path parity (22:56 automatic review on PR #28): one readsRequest() helper (a request read in the masked
 *     text, or a PHP superglobal read inside interpolated text) is used by carries(), the multi-statement SQL walk (its
 *     events and carriesLt), the helper follower's reads() and the path check's direct read; the SQL walk's namesIn
 *     reads `"${h}"` as `$h`.
 * 14. An interpolation that is unsure emits its to-literal-end text once per literal, but later interpolations in the
 *     same literal are still read (a commented interpolation hid a later helper call that reads $_GET).
 * 15. Compound writes (`$c .=`, `c +=`) allow a line break after the operator and read the right-hand side to the end
 *     of the statement (a continued line too); the SQL walk's `.=` / `+=` feed does the same.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { preparePhp } from "../src/mapper/lang/php/source.ts";
import { prepare } from "../src/mapper/source.ts";

const D = "$", BT = "`";
/** a controller with same-file helpers (`extra` adds more); `$h` holds request input unless `seed` is false. */
function run(body: string, seed = true, extra = "") {
  const pre = seed ? `${D}h = ${D}request->query('h');\n        ` : "";
  const src = `<?php\nclass C {\n    private function runPing(${D}host) {\n        return shell_exec('ping -c 1 ' . ${D}host);\n    }\n${extra}\n`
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

/* ---------------- item 13 ---------------- */

test("item 13: the SQL walk reads a superglobal inside the text fed by .= (no other input in the handler)", () => {
  const base = `${D}sql = "SELECT * FROM users WHERE 1=1";\n        `;
  assert.deepEqual(run(`${base}${D}sql .= " AND id = ${D}_GET[id]";\n        return DB::select(${D}sql);`, false).kinds, SQL);
  assert.deepEqual(run(`${base}${D}sql .= " AND id = {${D}_POST['id']}";\n        return DB::select(${D}sql);`, false).kinds, SQL);
  // a fragment fed in a string, then joined to SQL text at the call (carriesLt)
  assert.deepEqual(run(`${D}cond = "";\n        ${D}cond .= "id = ${D}_GET[id]";\n        return DB::select("SELECT * FROM users WHERE " . ${D}cond);`, false).kinds, SQL);
  // quiet twins: a placeholder; a non-request superglobal
  assert.deepEqual(run(`${base}${D}sql .= " AND id = ?";\n        return DB::select(${D}sql, [1]);`, false), QUIET);
  assert.deepEqual(run(`${base}${D}sql .= " AND host = '${D}_SERVER[SERVER_NAME]'";\n        return DB::select(${D}sql);`, false), QUIET);
});

test("item 13: the SQL walk reads ${h} (PHP_BRACE_VAR) as $h when it is fed with .=", () => {
  const base = `${D}sql = "SELECT * FROM users WHERE 1=1";\n        `;
  assert.deepEqual(run(`${base}${D}sql .= " AND id = ${D}{h}";\n        return DB::select(${D}sql);`).kinds, SQL);
  assert.deepEqual(run(`${base}${D}sql .= " AND id = ${D}{h['id']}";\n        return DB::select(${D}sql);`).kinds, SQL);
  // quiet twin: the brace variable holds no input
  assert.deepEqual(run(`${D}z = 'a';\n        ${base}${D}sql .= " AND id = ${D}{z}";\n        return DB::select(${D}sql);`), QUIET);
});

test("item 13: a no-argument helper that reads $_GET inside a string or a backtick command is followed", () => {
  const inStr = `    private function q() {\n        return shell_exec("ping -c 1 ${D}_GET[h]");\n    }\n`;
  const inTick = `    private function q() {\n        return ${BT}ping -c 1 {${D}_GET['h']}${BT};\n    }\n`;
  const quiet = `    private function q() {\n        return shell_exec("ping -c 1 ${D}_SERVER[SERVER_NAME]");\n    }\n`;
  assert.deepEqual(run(`return ${D}this->q();`, false, inStr).kinds, CMD);
  assert.deepEqual(run(`return ${D}this->q();`, false, inTick).kinds, CMD);
  assert.deepEqual(run(`return ${D}this->q();`, false, quiet), QUIET);
});

test("item 13: a superglobal read inside a path string is a direct read (not Possible)", () => {
  assert.deepEqual(run(`return file_get_contents("/srv/files/${D}_GET[f]");`, false).kinds, ["path_traversal"]);
  assert.deepEqual(run(`return file_get_contents("/srv/files/{${D}_GET['f']}");`, false).kinds, ["path_traversal"]);
});

/* ---------------- item 14 ---------------- */

test("item 14: after an unsure (commented) interpolation, a later interpolation in the same literal is still read", () => {
  const reads = `    private function q() {\n        return shell_exec('ping -c 1 ' . ${D}_GET['h']);\n    }\n`;
  const readsStr = `    private function q() {\n        return shell_exec("ping -c 1 ${D}_GET[h]");\n    }\n`;
  const safe = `    private function q() {\n        return shell_exec('uptime');\n    }\n`;
  const body = `return "a {${D}this->runPing(/* c */ 'example.com')} b {${D}this->q()}";`;
  assert.deepEqual(run(body, false, reads).kinds, CMD);
  assert.deepEqual(run(body, false, readsStr).kinds, CMD);
  // a comment holding `}` (the walker closes early) and then the helper call
  assert.deepEqual(run(`return "a {${D}this->runPing(/* } */ 'example.com')} b {${D}this->q()}";`, false, reads).kinds, CMD);
  // XW21 item b SUPERSEDES the quiet twin here: unsure template text that names a same-file helper lists the route
  // (the helper may read the request itself), even with no visible input: listed, never claimed
  // (the commented runPing hole is unsure)
  { const r = run(body, false, safe); assert.deepEqual(r, { kinds: [], skipped: "over_budget" }, JSON.stringify(r)); }
  // quiet twin: no comment, and the later helper reads nothing
  assert.deepEqual(run(`return "a {${D}this->runPing('example.com')} b {${D}this->q()}";`, false, safe), QUIET);
});

test("item 14: an unsure interpolation still lists input written later in the literal (emitted once per literal)", () => {
  const r = run(`return "a {${D}this->runPing(/* c */ 'x')} b {${D}this->runPing(/* d */ 'y')} c ${D}h";`);
  assert.ok(r.kinds.includes("cmd_injection") || !!r.skipped, JSON.stringify(r));
  // many unsure interpolations in one literal stay linear
  // (sized under MAX_HANDLER_BYTES, 256 KB, so the handler is really read)
  const many = `return "` + `{${D}this->runPing(/* c */ 'x')} `.repeat(7_000) + `";`;
  const t0 = performance.now();
  const rm = run(many);
  const ms = performance.now() - t0;
  assert.notEqual(rm.skipped, "too_large");
  assert.ok(ms < 2000, `7k unsure interpolations took ${ms.toFixed(0)} ms (budget 2000 ms)`);
});

/* ---------------- item 15 ---------------- */

test("item 15: a PHP compound write with a line break after the operator, or a continued right-hand side, carries input", () => {
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .=\n            ${D}h;\n        return shell_exec(${D}c);`).kinds, CMD);
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .= '-c 1 ' .\n            ${D}h;\n        return shell_exec(${D}c);`).kinds, CMD);
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .= '-c 1 '\n            . ${D}h;\n        return shell_exec(${D}c);`).kinds, CMD);
  // quiet twins: only literals appended over the line break; the next statement's input does not leak in
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .=\n            'example.com';\n        return shell_exec(${D}c);`), QUIET);
  assert.deepEqual(run(`${D}c = 'ping ';\n        ${D}c .= 'example.com'\n        ;${D}z = ${D}h;\n        return shell_exec(${D}c);`), QUIET);
});

test("item 15: the SQL walk's .= feed allows a line break after the operator", () => {
  const base = `${D}sql = "SELECT * FROM users WHERE 1=1";\n        `;
  assert.deepEqual(run(`${base}${D}sql .=\n            " AND id = " . ${D}h;\n        return DB::select(${D}sql);`).kinds, SQL);
  assert.deepEqual(run(`${base}${D}sql .=\n            " AND id = ?";\n        return DB::select(${D}sql, [${D}h]);`), QUIET);
});

test("item 15: a JavaScript compound write with a line break after += carries input (quiet twin with a literal)", () => {
  const src = (rhs: string) => `function h(req, res) {\n  let c = "ping ";\n  c +=\n    ${rhs};\n  return require("child_process").execSync(c);\n}`;
  assert.ok(js(src("req.query.h")).kinds.includes("cmd_injection"));
  assert.ok(js(src(`"-c 1 " +\n    req.query.h`)).kinds.includes("cmd_injection"));
  assert.deepEqual(js(src(`"example.com"`)).kinds, []);
});

test("item 15: compound-write floods (chained, line breaks, unclosed brackets) stay linear", () => {
  for (const [name, body] of [
    // (each sized under MAX_HANDLER_BYTES, 256 KB, so the handler is really read)
    ["chained .=", `${D}c .= `.repeat(35_000) + `${D}h;`],
    ["line breaks", `${D}c .=\n`.repeat(35_000) + `${D}h;`],
    ["continued", `${D}c .= 'x' .\n`.repeat(15_000) + `${D}h;`],
    ["unclosed", `${D}c .= (`.repeat(30_000) + `${D}h;`],
  ] as const) {
    const t0 = performance.now();
    const r = run(body);
    const ms = performance.now() - t0;
    assert.notEqual(r.skipped, "too_large", name);
    assert.ok(ms < 2000, `${name} took ${ms.toFixed(0)} ms (budget 2000 ms)`);
  }
});

/* ---------------- FIX-LIST-XW17 item 2 (23:09 review): the first line of a compound write is read whole ---------------- */

test("fix 2: a single-line compound write longer than the 4000-char cap still carries input written after the cap", () => {
  const pad = "'" + "a".repeat(5000) + "'";
  assert.deepEqual(js(`function f(req){ let c = 'ping';\n c += ${pad} + req.query.h;\n require('child_process').exec(c); }`).kinds.filter((k) => k.includes("cmd")).length > 0, true);
  assert.deepEqual(run(`${D}c = 'ping';\n        ${D}c .= ${pad} . ${D}h;\n        return shell_exec(${D}c);`).kinds, CMD);
  // quiet twin: no input after the pad
  assert.deepEqual(run(`${D}c = 'ping';\n        ${D}c .= ${pad} . 'x';\n        return shell_exec(${D}c);`), QUIET);
});

test("fix 2b: a compound write nested in a multi-line callback on a compound right-hand side is still recorded", () => {
  const src = `function f(req){ let out = '';\n out += [1].map(function () {\n  let c = 'ping';\n  c += req.query.h;\n  require('child_process').exec(c);\n  return 1;\n }).join('');\n return out; }`;
  assert.equal(js(src).kinds.some((k) => k.includes("cmd")), true);
  // 0.2.9 item 4 (XW36): the bare `exec(c)` above is a hit through the argv `touched` path even when the nested write
  // is not recorded; a template sink is reached only through the recorded write (silent before the resume fix)
  assert.deepEqual(js(src.replace("exec(c)", "exec(`${c}`)")).kinds, ["cmd_injection"]);
});

test("fix 2c: floods of compound writes stay linear (one long line of writes; open brackets on every line)", () => {
  for (const body of [`${D}c = 'a'; ` + `${D}c .= 1; `.repeat(15000), `${D}c = 'a';\n` + `        ${D}c .= (\n`.repeat(8000)]) {
    const t0 = performance.now(), r = run(body);
    const ms = performance.now() - t0;
    assert.notEqual(r.skipped, "too_large");
    assert.ok(ms < 1000, `flood took ${ms.toFixed(0)} ms`);
  }
  const t0 = performance.now(), r = js(`function f(req){ let c = ''; ` + "c += 1; ".repeat(20000) + "}");
  assert.notEqual(r.skipped, "too_large");
  assert.ok(performance.now() - t0 < 1000);
});
