/**
 * CARD XW35C (25 Dec 2026, REVIEW-AUTO-XW35 items 6 + 7). Principle (Rules.md 1): never silent.
 * 6. (MEDIUM, regression vs main) A C# method definition whose name is followed by a long blank run, a comment (masked
 *    to blanks) or a line break before `(` / `<`, or whose `>` is followed by one before `(`, is still indexed, so a
 *    tainted call to it is followed (hit). A definition whose type parameters cannot be lined up is indexed without a
 *    parameter list, so a tainted call to it is listed (over_budget), never silent.
 * 7. (CHECK) C# `$"…{x}"` holes are read by csTemplates: a hole carrying input into a sink is a hit.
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
const SINK = `    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n`;
const COMMENT = `/* ${"a long note about this helper ".repeat(4)}*/`;
const defs: Record<string, string> = {
  Spaced: `    public static string Spaced${" ".repeat(40)}(string host)\n`,
  Commented: `    public static string Commented ${COMMENT} (string host)\n`,
  Broken: `    public static string Broken\n        (string host)\n`,
  SpacedLt: `    public static string SpacedLt${" ".repeat(40)}<T>(T host)\n`,
  GenSpaced: `    public static string GenSpaced<T>${" ".repeat(40)}(T host)\n`,
  GenCommented: `    public static string GenCommented<T> ${COMMENT} (T host)\n`,
  GenBroken: `    public static string GenBroken<T>\n        (T host)\n`,
  BrokenLt: `    public static string BrokenLt\n        <T>\n        (T host)\n`,
};
const svc = `public class Svc\n{\n` + Object.values(defs).map((d) => d + SINK).join("") + `}\n\n`;
const body = (stmts: string, extra = "") =>
  (extra || svc) + `public class C\n{\n    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        ${stmts}\n        return Ok();\n    }\n}\n`;
const MK = '[HttpGet("/x")]';

test("XW35C 6: a definition with a long blank run, a comment or a line break before `(` / `<` / after `>` is followed (hit)", () => {
  for (const name of Object.keys(defs)) {
    const gen = name.startsWith("Gen") || name.endsWith("Lt") ? "<string>" : "";
    assert.deepEqual(run(body(`var s = Svc.${name}${gen}(h);`), MK), { kinds: ["cmd_injection"], skipped: undefined }, name);
    assert.deepEqual(run(body(`var s = ${name}(h);`), MK), { kinds: ["cmd_injection"], skipped: undefined }, `bare ${name}`);
    assert.deepEqual(run(body(`var s = Svc.${name}("8.8.8.8");`), MK), { kinds: [], skipped: undefined }, `twin ${name}`);
  }
});

test("XW35C 6: a definition whose type parameters cannot be lined up is indexed and a tainted call to it is listed", () => {
  const odd = `public class Svc\n{\n    public static string Odd<${"T, ".repeat(80)}U>(string host)\n` + SINK + `}\n\n`;
  const r = run(body(`var s = Svc.Odd(h);`, odd), MK);
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "over_budget" || r.skipped === "calls_unread", JSON.stringify(r));
  // a plain field or local is never indexed as a method (no input reaches anything: quiet)
  assert.deepEqual(run(body(`string host = h;\n        var n = host.Length;`), MK), { kinds: [], skipped: undefined });
});

test("XW35C 6: definition scanning stays linear on long blank runs and many names", () => {
  const floods = [
    body(`var s = 1;`, `public class Svc\n{\n    public static string Spaced${" ".repeat(300000)}(string host)\n` + SINK + `}\n\n`),
    body(`var s = 1;`, `public class Svc\n{\n${"    string A \n".repeat(30000)}}\n\n`),
    body(`var s = 1;`, `public class Svc\n{\n${"    Task<string>\n        \n".repeat(20000)}}\n\n`),
  ];
  for (const f of floods) {
    const t0 = performance.now();
    run(f, MK);
    const ms = performance.now() - t0;
    assert.ok(ms < 3000, `took ${ms} ms`);
  }
});

test("XW35C 7: a C# interpolated hole carrying input into a sink is a hit (read by csTemplates)", () => {
  const plain = `public class Svc\n{\n}\n\n`;
  assert.deepEqual(run(body(`Process.Start("/bin/sh", $"-c \\"ping -c 1 {h}\\"");`, plain), MK).kinds, ["cmd_injection"]);
  assert.deepEqual(run(body(`Process.Start("/bin/sh", $@"-c ""ping -c 1 {h}""");`, plain), MK).kinds, ["cmd_injection"]);
  // a hole holding a call is read as code by csTemplates and followed into the helper (hit); its constant twin is quiet
  assert.deepEqual(run(body(`var s = $"x {Svc.Broken(h)} y";`), MK).kinds, ["cmd_injection"]);
  assert.deepEqual(run(body(`var s = $@"x {Svc.Spaced(h)} y";`), MK).kinds, ["cmd_injection"]);
  assert.deepEqual(run(body(`var s = $"x {Svc.Broken("8.8.8.8")} y";`), MK).kinds, []);
});

test("XW35C 8: an overload whose parameter list cannot be lined up is never filtered out by a readable harmless one (listed, never silent)", () => {
  const two = `public class Svc\n{\n    public static string Run(string host)\n    {\n        return "ok";\n    }\n` +
    `    public static string Run<T, Dictionary<string, int>(T host)\n` + SINK + `}\n\n`;
  const r = run(body(`var x = Svc.Run(h);`, two), MK);
  assert.ok(r.kinds.length > 0 || r.skipped !== undefined, `silent: ${JSON.stringify(r)}`);
  const q = run(body(`var x = Svc.Run("8.8.8.8");`, two), MK);
  assert.deepEqual(q.kinds, []);
});
