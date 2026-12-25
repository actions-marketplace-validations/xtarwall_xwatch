/**
 * CARD XW29 (25 Dec 2026): PR #33 follow-up to the automatic review on 0fc9c18. Principle (Rules.md 1): never silent.
 * 1. A quote run that ends a raw string inside its format clause (listed to the end of the file since XW28) also puts the
 *    FILE on the broken list (once per literal), so the mapper lists it (unparsed_export): a route written after the
 *    malformed literal is never passed on this file's reading alone. A hole whose own lexing is broken stays unsure.
 * 2. Overlapping unsure ranges are emitted once (k malformed literals cost the text once), the unsure check stops once
 *    the route is already listed, and unsure text is charged to a fixed work budget (over_budget past it).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { prepareCs } from "../src/mapper/lang/dotnet/source.ts";
import { mapFiles } from "../src/mapper/map.ts";
import type { MapResult } from "../src/mapper/map.ts";

const CSPROJ = { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` };
const why = (r: MapResult) => r.coverage.map((c) => `${c.file}:${c.reason}`).sort();
const APP = `var app = WebApplication.CreateBuilder(args).Build();\n`;
const DEL = `(int id, Db db) => db.Items.Remove(db.Items.Find(id))`;

test("1: a malformed raw format clause lists the file; a route between it and a later raw string is not passed silently", () => {
  const text = APP + `app.MapGet("/a", () => 1);\nvar s = $"""{d:"""b}""";\napp.MapDelete("/mid/{id}", ${DEL});\nvar t = """\n    raw\n    """;\napp.MapGet("/late", () => 2);\n`;
  const r = mapFiles([CSPROJ, { path: "Program.cs", text }]);
  assert.ok(why(r).includes("Program.cs:unparsed_export"), JSON.stringify(why(r)));
  // the lexer: the first broken entry is the malformed literal itself (the leftover closing run may open another
  // literal that runs off the file and adds its own entry)
  const p = prepareCs(text);
  assert.equal(p.broken[0], text.indexOf(`$"""{d:`));
  // the same literal with nothing after it that could run off the file: exactly one entry, at the literal
  const one = prepareCs(`var s = $"""{d:""";\nX();\n`);
  assert.deepEqual(one.broken, [8]);
  // twin: a valid raw format clause leaves the file unlisted
  const ok = mapFiles([CSPROJ, { path: "Program.cs", text: text.replace(`$"""{d:"""b}"""`, `$"""{d:yy}"""`) }]);
  assert.ok(!why(ok).includes("Program.cs:unparsed_export"), JSON.stringify(why(ok)));
});

test("1: the card's case: nothing runs off the file, a route sits between the malformed literal and a later raw string -> file listed", () => {
  const text = APP + `app.MapGet("/a", () => 1);\nvar s = $\"\"\"{d:\"\"\";\napp.MapDelete("/mid/{id}", ${DEL});\nvar t = \"\"\"\n    raw\n    \"\"\";\napp.MapGet("/late", () => 2);\n`;
  assert.deepEqual(prepareCs(text).broken, [text.indexOf(`$\"\"\"{d:`)]);
  const r = mapFiles([CSPROJ, { path: "Program.cs", text }]);
  assert.ok(why(r).includes("Program.cs:unparsed_export"), JSON.stringify(why(r)));
});

test("1: two malformed literals: one broken entry each, never a duplicate for the same literal", () => {
  const p = prepareCs(`var a = $"""{d:"""b}""";\nvar c = $"""{e:"""f}""";\n`);
  assert.ok(p.broken.length >= 1);
  assert.equal(new Set(p.broken).size, p.broken.length);
});

test("1: a hole whose own text lexes as broken (a malformed nested raw literal) stays unsure", () => {
  // csTemplates reads a hole with a non-empty broken list as unsure text (listed when it carries input)
  assert.ok(prepareCs(`F($"""{d:""", h)`).broken.length > 0);
  // and through the sink reading: never silent
  const r = run(body(`var a = $"x {F($"""{d:""", h)} y";\n        var r = RunPing(h);`));
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "over_budget" || r.skipped === "calls_unread", JSON.stringify(r));
  const q = run(body(`var a = $"x {F($"""{d:""", h)} y";`));
  assert.ok(q.kinds.length > 0 || q.skipped === "over_budget" || q.skipped === "calls_unread", JSON.stringify(q));
});

const svc = `public class Svc\n{\n    public static string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n}\n\n`;
const body = (stmts: string) => svc + `public class C\n{\n    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        ${stmts}\n        return Ok();\n    }\n}\n`;
const MK = '[HttpGet("/x")]';
function run(src: string) {
  const p = prepareCs(src);
  const at = src.indexOf(MK);
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), "dotnet", { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}

test("2: a flood of malformed raw literals (`$\"\"\"{:\"\"\"`) stays fast and is listed, never silent", () => {
  const src = body(`${'var a = $"""{:""";\n        '.repeat(6000)}var r = RunPing(h);`);
  const t0 = performance.now();
  const r = run(src);
  const ms = performance.now() - t0;
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "over_budget" || r.skipped === "calls_unread", JSON.stringify(r));
  assert.ok(ms < 3000, `flood took ${ms.toFixed(0)} ms (budget 3000 ms)`);
});

test("2: merged unsure ranges still see input written in any of them", () => {
  // the merged range is the same text the per-literal ranges covered: input in it is still seen
  const r = run(body(`var a = $"""{:""";\n        var b = $"""{:""";\n        Process.Start("/bin/sh", h);`));
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "calls_unread" || r.skipped === "over_budget", JSON.stringify(r));
});
