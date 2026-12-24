/**
 * XWatch 0.2.8 list item 1 (24 Dec 2026): a call written inside PHP string interpolation (`"{$this->f($h)}"`,
 * `"${f($h)}"`, `"{${system($h)}}"`, heredoc bodies) was blanked in the masked text and never read: a silent miss. Each
 * interpolation is now read as code with the PHP pack's own lexer, like the other languages' templates. Single-quoted
 * strings and nowdocs do not interpolate (quiet); one that cannot be lined up with input is listed, never silent.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { preparePhp } from "../src/mapper/lang/php/source.ts";

const D = "$";
/** a controller with a same-file helper; the handler is `show` (its own text only), the file is the whole source. */
function run(ret: string) {
  const src = `<?php\nclass C {\n    private function runPing(${D}host) {\n        return shell_exec('ping -c 1 ' . ${D}host);\n    }\n\n`
    + `    public function show(Request ${D}request) {\n        ${D}h = ${D}request->query('h');\n        return ${ret};\n    }\n}\n`;
  const p = preparePhp(src);
  const at = src.indexOf("public function show"), end = src.lastIndexOf("\n}") + 1;
  const r = handlerSinks(p.code.slice(at, end), p.masked.slice(at, end), "php", { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const QUIET = { kinds: [], skipped: undefined };

test("PHP: a same-file helper called inside {$...} interpolation is read (hit)", () => {
  assert.deepEqual(run(`"out: {${D}this->runPing(${D}h)}"`).kinds, ["cmd_injection"]);
  assert.deepEqual(run("`echo {" + D + "this->runPing(" + D + "h)}`").kinds, ["cmd_injection"]);
  // an even run of backslashes is a backslash, then a real interpolation (`"\\{$h}"` prints `\X`)
  assert.deepEqual(run(`"out: \\\\{${D}this->runPing(${D}h)}"`).kinds, ["cmd_injection"]);
  // two interpolations in one literal: the second one is read too
  assert.deepEqual(run(`"a {${D}h} b {${D}this->runPing(${D}h)}"`).kinds, ["cmd_injection"]);
});

test("PHP: a sink called directly inside {${...}} and ${...} interpolation is read (hit)", () => {
  assert.deepEqual(run(`"out: {${D}{system(${D}h)}}"`).kinds, ["cmd_injection"]);
  assert.deepEqual(run(`"out: ${D}{system(${D}h)}"`).kinds, ["cmd_injection"]);
});

test("PHP: a helper called inside a heredoc interpolation is read (hit); a nowdoc stays quiet", () => {
  assert.deepEqual(run(`<<<EOT\nout: {${D}this->runPing(${D}h)}\nEOT`).kinds, ["cmd_injection"]);
  assert.deepEqual(run(`<<<"EOT"\nout: {${D}this->runPing(${D}h)}\nEOT`).kinds, ["cmd_injection"]);
  assert.deepEqual(run(`<<<'EOT'\nout: {${D}this->runPing(${D}h)}\nEOT`), QUIET);
});

test("PHP quiet twins: single quotes, an escaped dollar, no input, a plain variable", () => {
  assert.deepEqual(run(`'out: {${D}this->runPing(${D}h)}'`), QUIET);
  assert.deepEqual(run(`'out: {${D}{system(${D}h)}}'`), QUIET);
  assert.deepEqual(run(`"out: {\\${D}this->runPing(${D}h)}"`), QUIET);
  assert.deepEqual(run(`"out: {${D}this->runPing('example.com')}"`), QUIET);
  assert.deepEqual(run(`"out: {${D}{system('uptime')}}"`), QUIET);
  assert.deepEqual(run(`"out: {${D}h} ${D}{h}"`), QUIET);
});

test("PHP: an interpolation that cannot be lined up, with input, is listed (never silent)", () => {
  // never closes within the read limit
  const r = run(`"out: {${D}this->runPing(${D}h . '${"x".repeat(2100)}')}"`);
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped, JSON.stringify(r));
  // a comment inside the interpolation is blanked by the lexer (text it would hide): not read further, listed
  const r2 = run(`"out: {${D}this->runPing(${D}h /* c */)}"`);
  assert.ok(r2.kinds.includes("cmd_injection") || r2.skipped, JSON.stringify(r2));
  // a `?>` inside a string in the interpolation is string text, never inline HTML: read
  assert.deepEqual(run(`"out: {${D}this->runPing(${D}h . '?>')}"`).kinds, ["cmd_injection"]);
});
