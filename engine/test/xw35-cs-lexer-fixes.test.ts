/**
 * CARD XW35 (25 Dec 2026): C# lexer fixes on main (0.2.9 list items 22-24 + 11). Principle (Rules.md 1): never silent.
 * 1. (HIGH, item 23) `@"""…"` / `$@"""…"` are verbatim, never raw: `@` before three or more quotes opens a verbatim
 *    string with one quote, whose `""` escapes find the real end (read as raw, the code after it was swallowed).
 * 2. (MEDIUM, item 22) Many unsure literals on one line (`$"{:"` flood) share one scan to the line's end (linear).
 * 3. (MEDIUM, items 24 + 11) Generic calls after `this.` (white space or line breaks allowed), tuple type arguments, and
 *    a same-file helper name followed by `<` that no pattern lines up is listed when its statement carries input.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { prepareCs } from "../src/mapper/lang/dotnet/source.ts";
import { mapFiles } from "../src/mapper/map.ts";

function run(src: string, marker: string) {
  const p = prepareCs(src);
  const at = src.indexOf(marker);
  assert.ok(at >= 0, "marker missing");
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), "dotnet", { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const svc = `public class Svc\n{\n    public static string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n    public static string Gen<T>(T host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n    public static Task<string> RunAsync<T>(T host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return null;\n    }\n}\n\n`;
const head = (params: string) => svc + `public class C\n{\n    [HttpGet("/x")]\n    public IActionResult Handler(${params})\n    {\n`;
const body = (stmts: string, params = "[FromQuery] string h") => head(params) + `        ${stmts}\n        return Ok();\n    }\n}\n`;
const MK = '[HttpGet("/x")]';
const CMD = (src: string) => assert.deepEqual(run(src, MK), { kinds: ["cmd_injection"], skipped: undefined }, src);
const NONE = (src: string) => assert.deepEqual(run(src, MK), { kinds: [], skipped: undefined }, src);
const LISTED = (src: string) => {
  const r = run(src, MK);
  assert.ok(r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${src}\n${JSON.stringify(r)}`);
};

const CSPROJ = { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` };
const APP = `var app = WebApplication.CreateBuilder(args).Build();\n`;

/* item 23 (HIGH): verbatim, never raw */
test("23: `@\"\"\"\"` is a verbatim string holding one quote; code after it is code", () => {
  const t = 'var a = @""""; Process.Start("/bin/sh", h);';
  const p = prepareCs(t);
  assert.equal(p.literals.length, 2);
  assert.equal(p.literals[0].value, '"');
  assert.equal(p.literals[0].end, t.indexOf("; Process"));
  assert.ok(p.masked.includes('Process.Start("xxxxxxx", h);'), p.masked);
  // `@"""a"`: an escaped quote then `a`
  const q = prepareCs('var b = @"""a"; X(h);');
  assert.equal(q.literals[0].value, '"a');
  assert.ok(q.masked.includes("X(h);"));
  // `@$` order too, and the raw twin (no `@`) is still raw
  assert.equal(prepareCs('var c = @$"""{x}"""; Y();').tpls[0].holes.length, 1);
  assert.equal(prepareCs('var r = """a "" b"""; Z();').literals[0].value, 'a "" b');
});

test("23: a sink between two `@\"\"\"\"` literals is read (hit); a constant twin stays quiet", () => {
  CMD(body(`var a = @"""";\n        Process.Start("/bin/sh", h);\n        var b = @"""";`));
  CMD(body(`var a = @"""a";\n        var r = Svc.RunPing(h);\n        var b = @"""a";`));
  NONE(body(`var a = @"""";\n        Process.Start("/bin/sh", "-c ls");\n        var b = @"""";`));
});

test("23: `$@\"\"\"{RunPing(h)}\"\"\"` reads its hole as code, and a tainted sink after it is a hit", () => {
  CMD(body(`var a = $@"""{Svc.RunPing(h)}""";`));
  CMD(body(`var a = $@"""{d}""";\n        Process.Start("/bin/sh", h);`));
  CMD(body(`var a = @$"""{d}""";\n        Process.Start("/bin/sh", h);\n        var b = @"""";`));
  // one closing quote: verbatim ends there (read as raw, nothing closed it and the sink was swallowed)
  CMD(body(`var a = $@"""{Svc.RunPing(h)}";`));
  CMD(body(`var a = $@"""{d}";\n        Process.Start("/bin/sh", h);\n        var b = "x";`));
  NONE(body(`var a = $@"""{d}";\n        Process.Start("/bin/sh", "-c ls");\n        var b = "x";`));
});

test("23: a route between two `@\"\"\"\"` literals is mapped, not swallowed", () => {
  const text = APP + `var a = @"""";\napp.MapDelete("/mid/{id}", (int id) => Results.Ok(id));\nvar b = @"""";\napp.MapGet("/late", () => 2);\n`;
  const r = mapFiles([CSPROJ, { path: "Program.cs", text }]);
  const paths = r.allRoutes.map((x) => `${x.method} ${x.path}`);
  assert.ok(paths.includes("DELETE /mid/:id"), JSON.stringify(paths));
  assert.ok(paths.includes("GET /late"), JSON.stringify(paths));
});

/* item 22 (MEDIUM): linear on a flood of unsure literals on one line */
test("22: a `$\"{:\"` flood on one line lexes in linear time and stays unsure", () => {
  const time = (k: number) => { const s = 'var a = ' + '$"{:"'.repeat(k) + ' + x;\n'; const t0 = performance.now(); const p = prepareCs(s); return { ms: performance.now() - t0, p }; };
  time(2000); // warm up
  const small = time(20000), big = time(80000);
  assert.ok(big.p.tpls.length >= 80000 && big.p.tpls.every((t) => t.unsure));
  assert.ok(big.ms < 3000, `took ${big.ms} ms`);
  // 4x the input may cost at most ~12x (quadratic would be ~16x and much slower in absolute terms)
  assert.ok(big.ms < Math.max(50, small.ms * 12), `small ${small.ms} ms, big ${big.ms} ms`);
  // the cached line end is right for literals on later lines
  const two = prepareCs('$"{:"x\n$"{:"yy\n');
  assert.equal(two.tpls[0].to, 6);
  assert.equal(two.tpls[1].to, 14);
});

/* items 24 + 11 (MEDIUM): generic calls after `this.`, tuple type arguments, unaligned generic names listed */
test("24: generic and line-broken calls after `this.` are followed (hit); constant twins stay quiet", () => {
  CMD(body(`var s = this.Gen<string>(h);`));
  CMD(body(`var s = this.RunPing\n            (h);`));
  CMD(body(`var s = this . RunPing(h);`));
  CMD(body(`var s = this\n            .Gen<string>(h);`));
  NONE(body(`var s = this.Gen<string>("8.8.8.8");`));
  NONE(body(`var s = this.RunPing\n            ("8.8.8.8");`));
});

test("24: tuple type arguments in a generic call are lined up (hit)", () => {
  CMD(body(`var s = Gen<(string, int)>(h);`));
  CMD(body(`var s = Svc.Gen<(string a, int b)>(h);`));
  CMD(body(`var s = this.Gen<List<(string, int)>>(h);`));
  NONE(body(`var s = Gen<(string, int)>("8.8.8.8");`));
});

test("11: a helper name followed by `<` that cannot be lined up while its statement carries input is listed", () => {
  // a comparison before a generic call: XW35B lines the call up (hit), so it is never silent either way
  CMD(body(`var b = n < Gen<string>(h);`));
  // white space past the pattern's bound before the generic arguments
  LISTED(body(`var s = Gen${" ".repeat(40)}<string>(h);`));
  // generic arguments past the 200-character bound
  LISTED(body(`var s = Gen<${"Dictionary<string, string>, ".repeat(12)}int>(h);`));
  // twins without input stay quiet
  NONE(body(`var b = n < Gen<string>("8.8.8.8");`));
  NONE(body(`var b = n < 3; var c = h.Length;`));
});

test("11: a generic method with a generic return type is indexed and followed (hit)", () => {
  CMD(body(`var s = RunAsync<string>(h);`));
  CMD(body(`var s = RunAsync(h);`));
  CMD(body(`var s = Svc.RunAsync<int>(h);`));
  NONE(body(`var s = RunAsync<string>("8.8.8.8");`));
});

test("11: calls past the patterns' white-space bounds are listed when they carry input, never silent", () => {
  LISTED(body(`var s = Svc${" ".repeat(70)}.RunPing(h);`));
  LISTED(body(`var s = Svc.RunPing${"\n".repeat(20)}(h);`));
  LISTED(body(`var s = this.RunPing${"\n".repeat(20)}(h);`));
  const bare = run(body(`var s = RunPing\n            (h);`), MK);
  assert.ok(bare.kinds.length > 0 || bare.skipped === "over_budget", JSON.stringify(bare));
  NONE(body(`var s = Svc.RunPing${"\n".repeat(20)}("8.8.8.8");`));
  NONE(body(`var s = RunPing\n            ("8.8.8.8");`));
});

test("24: generic-call scanning stays bounded on `this`, white space and `<` floods", () => {
  const floods = [
    body(`var s = ${"this ".repeat(20000)}.Gen<string>(h);`),
    body(`var s = this.${" \n".repeat(40000)}Gen<string>(h);`),
    body(`var s = ${"Gen <".repeat(20000)}(h);`),
    body(`var s = ${"Gen<(string, ".repeat(8000)}(h);`),
  ];
  for (const f of floods) {
    const t0 = performance.now();
    run(f, MK);
    const ms = performance.now() - t0;
    assert.ok(ms < 3000, `took ${ms} ms`);
  }
});

/* CARD XW35B (REVIEW-AUTO-XW35 items 1-5): the generic-argument list is a bounded balanced scan, never a greedy class */
const svc2 = svc.replace(/\n}\n\n$/, "") +
  `    public static List<string>? Find<T>(T host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return null;\n    }\n` +
  `    public static Task<string>[] Many<T>(T host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return null;\n    }\n` +
  `    public static Task<string>\n        OnLine<T>(T host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return null;\n    }\n` +
  `    public static string Wrap(string host) =>\n        RunPing(host);\n    public static string Wrap2(string host) =>\n${" ".repeat(50)}RunPing(host);\n}\n\n`;
const body2 = (stmts: string) => body(stmts).replace(svc, svc2);

test("XW35B 1+2 (HIGH): a generic call's `(` follows its first balanced `>`; later calls are still visited (hit)", () => {
  CMD(body(`var s = Foo(Gen<string>(h), Gen<int>(3));`));
  CMD(body(`var s = Svc.Gen<string>(h).Cast<int>();`));
  CMD(body(`var s = Bar(Svc.Foo<string>(h), Svc.Gen<int>(h));`));
  CMD(body(`var s = Foo(Gen<int>(3), Gen<string>(h));`));
  // a comparison before a generic call no longer hides it: the call is lined up and followed
  CMD(body(`var b = n < Gen<string>(h);`));
  // tuple types still line up
  CMD(body(`var s = Gen<(int, (string, int))>(h);`));
  NONE(body(`var s = Foo(Gen<string>("8.8.8.8"), Gen<int>(3));`));
  NONE(body(`var s = Svc.Gen<string>("8.8.8.8").Cast<int>();`));
  NONE(body(`var s = Bar(Svc.Foo<string>(h), Svc.Gen<int>("8.8.8.8"));`));
});

test("XW35B 3: the fallback statement jumps balanced groups; past its cap the route is listed", () => {
  // white space past the bound: the statement runs past the lambda's `{ ; }` to the top-level `;`
  LISTED(body(`var s = Gen${" ".repeat(40)}<string>(x => { return 1; }, h);`));
  LISTED(body(`var s = Gen${" ".repeat(40)}<string>(new[] { "a" }, h);`));
  NONE(body(`var s = Gen${" ".repeat(40)}<string>(x => { return 1; }, "8.8.8.8");`));
  // a statement longer than the cap is listed (fail closed)
  LISTED(body(`var s = Gen${" ".repeat(40)}<string>${" ".repeat(5000)}(h);`));
});

test("XW35B 4: a method whose return type ends in `?`, `[]` or sits on its own line is indexed (hit)", () => {
  CMD(body2(`var s = Find<string>(h);`));
  CMD(body2(`var s = Svc.Many<int>(h);`));
  CMD(body2(`var s = OnLine(h);`));
  NONE(body2(`var s = Find<string>("8.8.8.8");`));
  NONE(body2(`var s = Svc.Many<int>("8.8.8.8");`));
  NONE(body2(`var s = OnLine("8.8.8.8");`));
  // an expression body on the next line (`=>⏎    RunPing(host);`, deep indent too) is a call, never a second definition
  // of RunPing (which made every tainted RunPing call over_budget with no hit)
  assert.deepEqual(run(body2(`var s = Svc.RunPing(h);`), MK), { kinds: ["cmd_injection"], skipped: undefined });
  assert.deepEqual(run(body2(`var f = (string x) =>\n            RunPing(x);\n        var s = Svc.RunPing(h);`), MK), { kinds: ["cmd_injection"], skipped: undefined });
  NONE(body2(`var s = Svc.RunPing("8.8.8.8");`));
  // `return⏎<deep indent>RunPing(h)` is a call too
  assert.deepEqual(run(body2(`return\n${" ".repeat(50)}Svc.RunPing(h);`), MK).kinds, ["cmd_injection"]);
});

test("XW35B 5: a call after a C# query keyword is followed; a skipped call that is no declaration is listed", () => {
  CMD(body(`var q = from x in xs select Svc.RunPing(h);`));
  CMD(body(`var q = from x in xs select RunPing(h);`));
  CMD(body(`var q = from x in xs where RunPing(h) != "" select x;`));
  CMD(body(`var q = from x in xs orderby RunPing(h) select x;`));
  NONE(body(`var q = from x in xs select RunPing("8.8.8.8");`));
  // `ok? RunPing(h)` reads like a declaration (`int? Name(`) but no body follows: listed, never silent
  const r = run(body(`var s = ok? RunPing(h) : "";`), MK);
  assert.ok(r.kinds.length > 0 || r.skipped === "over_budget", JSON.stringify(r));
  NONE(body(`var s = ok? RunPing("8.8.8.8") : "";`));
  // a real local function declaration is not listed
  NONE(body(`string Local(string x) { return x; }\n        var n = h.Length;`));
});

test("XW35B: balanced generic scanning stays bounded on `<`, `(` and line-break floods", () => {
  const floods = [
    body(`var s = ${"Foo(Gen<".repeat(20000)}(h);`),
    body(`var s = ${"Gen<(".repeat(20000)}h;`),
    body2(`var s = 1;\n${"Task<string>\n".repeat(20000)}`),
    body(`var s = Gen${" ".repeat(40)}<string>(${"(".repeat(20000)}h);`),
  ];
  for (const f of floods) {
    const t0 = performance.now();
    run(f, MK);
    const ms = performance.now() - t0;
    assert.ok(ms < 3000, `took ${ms} ms`);
  }
});
