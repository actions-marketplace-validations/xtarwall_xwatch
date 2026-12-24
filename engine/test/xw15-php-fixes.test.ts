/**
 * Fix round on XW14 (FIX-LIST-XW14 items 1-3, 24 Dec 2026) and XWatch 0.2.8 list item 9:
 *  1. `"\{${system($h)}}"`: an escaped `{` before `${` hid the `${` opener (silent miss);
 *  2. an interpolation that does not close within the read window was judged on the truncated slice (input past it was
 *     silent), and the brace walker stopped a quoted string at a line break (a `}` on the next line closed early);
 *  3. a call split by a comment or a line break (`$this->f /* c *\/ ($h)`, `$this->f\n($h)`) failed the CALLISH filter;
 *  9. PHP's backtick operator runs a shell command (like shell_exec): `` `ping {$h}` `` / `` `ping $h` `` with request
 *     input is a cmd_injection hit; one that never closes, with input, is listed.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { preparePhp } from "../src/mapper/lang/php/source.ts";

const D = "$", BT = "`";
/** a controller with a same-file helper; the handler is `show` (its own text only), the file is the whole source. */
function run(ret: string, helper = `return shell_exec('ping -c 1 ' . ${D}host);`) {
  const src = `<?php\nclass C {\n    private function runPing(${D}host) {\n        ${helper}\n    }\n\n`
    + `    public function show(Request ${D}request) {\n        ${D}h = ${D}request->query('h');\n        return ${ret};\n    }\n}\n`;
  const p = preparePhp(src);
  const at = src.indexOf("public function show"), end = src.lastIndexOf("\n}") + 1;
  const r = handlerSinks(p.code.slice(at, end), p.masked.slice(at, end), "php", { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const QUIET = { kinds: [], skipped: undefined };
const listedOrHit = (r: { kinds: string[]; skipped: unknown }) => r.kinds.includes("cmd_injection") || !!r.skipped;

test("XW14 fix 1: an escaped { before ${ does not hide the ${ opener (hit)", () => {
  assert.deepEqual(run(`"\\{${D}{system(${D}h)}}"`).kinds, ["cmd_injection"]);
  assert.deepEqual(run(`"a \\{${D}{system(${D}h)}} b"`).kinds, ["cmd_injection"]);
  // quiet twin: no input
  assert.deepEqual(run(`"\\{${D}{system('uptime')}}"`), QUIET);
});

test("XW14 fix 2: input past the read window of an unclosed interpolation is listed, never silent", () => {
  const r = run(`"out: {${D}this->runPing('${"x".repeat(2100)}' . ${D}h)}"`);
  assert.ok(listedOrHit(r), JSON.stringify(r));
  // quiet twin: no input anywhere in it
  // XW21 item b SUPERSEDES the quiet twin here: unsure template text that names a same-file helper lists the route
  // (the helper may read the request itself), even with no visible input: listed, never claimed
  { const r = run(`"out: {${D}this->runPing('${"x".repeat(2100)}')}"`); assert.deepEqual(r, { kinds: [], skipped: "over_budget" }, JSON.stringify(r)); }
});

test("XW14 fix 2: a multi-line quoted string holding } inside an interpolation does not close it early (hit)", () => {
  assert.deepEqual(run(`"out: {${D}this->runPing('a\n}' . ${D}h)}"`).kinds, ["cmd_injection"]);
  assert.deepEqual(run(`"out: {${D}this->runPing("a\n}" . ${D}h)}"`).kinds, ["cmd_injection"]);
  assert.deepEqual(run(`"out: {${D}this->runPing('a\n}')}"`), QUIET);
});

test("XW14 fix 3: a call split by a comment or a line break inside an interpolation is read or listed", () => {
  const r = run(`"out: {${D}this->runPing /* c */ (${D}h)}"`);
  assert.ok(listedOrHit(r), JSON.stringify(r));
  assert.deepEqual(run(`"out: {${D}this->runPing\n(${D}h)}"`).kinds, ["cmd_injection"]);
  assert.deepEqual(run(`"out: {${D}{system\n(${D}h)}}"`).kinds, ["cmd_injection"]);
  assert.deepEqual(run(`"out: {${D}this->runPing\n('example.com')}"`), QUIET);
});

test("0.2.8 item 9: PHP backtick operator with request input is a cmd_injection hit", () => {
  assert.deepEqual(run(`${BT}ping {${D}h}${BT}`).kinds, ["cmd_injection"]);
  assert.deepEqual(run(`${BT}ping ${D}h${BT}`).kinds, ["cmd_injection"]);
  assert.deepEqual(run(`${BT}ping -c 1\n ${D}h${BT}`).kinds, ["cmd_injection"]);
  assert.deepEqual(run(`${BT}ping ${D}{h}${BT}`).kinds, ["cmd_injection"]);
  // the request read written straight into the command
  assert.deepEqual(run(`${BT}ping {${D}_GET['h']}${BT}`).kinds, ["cmd_injection"]);
  // a helper that runs its parameter through backticks
  assert.deepEqual(run(`${D}this->runPing(${D}h)`, `return ${BT}ping -c 1 ${D}host${BT};`).kinds, ["cmd_injection"]);
});

test("0.2.8 item 9 quiet twins: backticks with no input; input in a single-quoted string", () => {
  assert.deepEqual(run(`${BT}uptime${BT}`), QUIET);
  assert.deepEqual(run(`${BT}ping -c 1 example.com${BT} . ${D}h`), QUIET);
  assert.deepEqual(run(`'ping ${D}h'`), QUIET);
  assert.deepEqual(run(`${D}this->runPing('example.com')`, `return ${BT}ping -c 1 ${D}host${BT};`), QUIET);
});

test("0.2.8 item 9: a backtick literal that never closes, with input, is listed", () => {
  const r = run(`${BT}ping ${D}h`);
  assert.ok(listedOrHit(r), JSON.stringify(r));
});

test("0.2.8 item 9: a request read written only inside the backticks is a hit (no input elsewhere in the handler)", () => {
  const src = "<?php\nclass C {\n    public function show() {\n        return `ping {$_GET['h']}`;\n    }\n}\n";
  const p = preparePhp(src);
  const at = src.indexOf("public function show"), end = src.lastIndexOf("\n}") + 1;
  const r = handlerSinks(p.code.slice(at, end), p.masked.slice(at, end), "php", { code: p.code, masked: p.masked });
  assert.deepEqual(r.hits.map((h) => h.kind), ["cmd_injection"]);
});

test("0.2.8 item 9: backticks are judged like shell_exec (same result for escaped, guarded and plain input)", () => {
  for (const pre of [`${D}v = escapeshellarg(${D}h);`, `${D}v = escapeshellcmd(${D}h);`, `if (!preg_match('/^[a-z.]+${D}/', ${D}h)) { abort(400); } ${D}v = ${D}h;`, `${D}v = 'example.com';`]) {
    const bt = run(`(function() use (${D}h) { ${pre} return ${BT}ping ${D}v${BT}; })()`);
    const se = run(`(function() use (${D}h) { ${pre} return shell_exec("ping ${D}v"); })()`);
    assert.deepEqual(bt, se, pre);
  }
});
