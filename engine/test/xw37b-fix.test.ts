/**
 * CARD XW37B (25 Dec 2026): PR #39 fix round. REVIEW-AUTO-XW37 items 1-3 and XWATCH-0.2.9-LIST items 30, 31.
 * Principle (Rules.md 1): never silent. Each case failed before (silent) and has a quiet twin.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const HIT = { kinds: ["cmd_injection"], skipped: [] };
const QUIET = { kinds: [], skipped: [] };
const listed = (r: { kinds: string[]; skipped: string[] }) => r.kinds.includes("cmd_injection") || r.skipped.length > 0;

/* ---------------- review item 1: an unresolved base class is inert only when it is known library code ---------------- */
const pkg: F = { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0" } }) };
const jsApp = (head: string, call: string): F => ({
  path: "src/server.ts",
  text: `import express from "express";\nimport { execSync } from "child_process";\n${head}\nconst app = express();\napp.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(${call});\n});\n`,
});
const pinger = (text: string): F => ({ path: "src/pinger.ts", text });
const IMP = `import { Pinger } from "./pinger";`;

test("XW37B-1: JS: a class from another file whose base no link names is listed (it was inert: silent); library bases stay quiet", () => {
  assert.deepEqual(at(mapFiles([pkg, jsApp(IMP, "String(new Pinger(h))"), pinger(`export class Pinger extends Mystery {}\n`)])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([pkg, jsApp(IMP, `String(new Pinger("x"))`), pinger(`export class Pinger extends Mystery {}\n`)])), QUIET);
  for (const lib of [
    `import { EventEmitter } from "events";\nexport class Pinger extends EventEmitter {}\n`,
    `import * as ev from "node:events";\nexport class Pinger extends ev.EventEmitter {}\n`,
    `const { Transform } = require("stream");\nexport class Pinger extends Transform {}\n`,
    `export class Pinger extends Error {}\n`,
    // XW37C (review item 10) SUPERSEDES the bare `extends HttpException {}` (no import) here: nothing shows it is library
    // code, so it is listed now (engine/test/xw37c-fix.test.ts); imported from a library it stays quiet
    `import { HttpException } from "@nestjs/common";\nexport class Pinger extends HttpException {}\n`,
  ]) assert.deepEqual(at(mapFiles([pkg, jsApp(IMP, "String(new Pinger(h))"), pinger(lib)])), QUIET, lib);
});

const comp = (psr4?: Record<string, string>): F => ({ path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, ...(psr4 ? { autoload: { "psr-4": psr4 } } : {}) }) });
const phpRoute = (head: string, call: string): F => ({
  path: "routes/web.php",
  text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${head}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n`,
});

test("XW37B-1: PHP: a base imported from a library namespace is quiet; one in the project's PSR-4 namespace or unknown is listed", () => {
  const head = (base: string, use: string) => `require_once __DIR__ . '/../app/Pinger.php';`;
  const file = (use: string, base: string): F => ({ path: "app/Pinger.php", text: `<?php\n${use}\nclass Pinger extends ${base} {\n}\n` });
  const run = (use: string, base: string, arg = "$h", psr?: Record<string, string>) => at(mapFiles([comp(psr), phpRoute(head(base, use), `(new Pinger(${arg}))->x`), file(use, base)]));
  // library: quiet
  assert.deepEqual(run(`use Illuminate\\Database\\Eloquent\\Model;`, "Model", "$h", { "App\\": "app/" }), QUIET);
  assert.deepEqual(run(`use Illuminate\\Database\\Eloquent\\Model as Eloquent;`, "Eloquent", "$h", { "App\\": "app/" }), QUIET);
  assert.deepEqual(run("", "RuntimeException"), QUIET);
  // project namespace (PSR-4) that cannot be read, or a base named by nothing: listed (it was silent)
  assert.deepEqual(run(`use App\\Support\\Base;`, "Base", "$h", { "App\\": "app/" }).skipped, ["calls_unread"]);
  assert.deepEqual(run("", "Base").skipped, ["calls_unread"]);
  assert.deepEqual(run("", "Base", "'x'"), QUIET);
});

/* ---------------- review item 2: one annotation budget per file; `;` inside `<…>` is listed ---------------- */
test("XW37B-2: a flood of typed arrows shares one per-file budget (linear); a helper past it is listed, never silent", () => {
  const many = Array.from({ length: 10_000 }, (_, i) => `const f${i} = (a: string): Promise<Map<string, Array<number>>> => a as any;`).join("\n");
  const t0 = performance.now();
  const r = at(mapFiles([pkg, jsApp(many + `\nconst runPing = (host: string): Buffer => execSync("ping " + host);`, "runPing(h)")]));
  const ms = performance.now() - t0;
  assert.ok(listed(r), JSON.stringify(r));
  assert.ok(ms < 8000, `took ${ms} ms`);
  // a long annotation past the small per-annotation cap is listed
  const long = `const runPing = (host: string): Promise<${"A | ".repeat(700)}B> => execSync("ping " + host);`;
  assert.ok(listed(at(mapFiles([pkg, jsApp(long, "runPing(h)")]))));
});

test("XW37B-2: a `;` inside an open `<…>` of an annotation lists the helper (it was taken for no function: silent)", () => {
  const def = `const runPing = (host: string): Promise<string;\nexecSync("ping " + host);`;
  assert.ok(listed(at(mapFiles([pkg, jsApp(def, "runPing(h)")]))));
  assert.deepEqual(at(mapFiles([pkg, jsApp(def, `runPing("x")`)])), QUIET);
  // a `;` at the top of a value in brackets is still no function (no listing for a plain value)
  assert.deepEqual(at(mapFiles([pkg, jsApp(`const n = (1 + 2);`, "String(n) + String(h)")])), QUIET);
});

/* ---------------- C# helpers ---------------- */
const csproj: F = { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` };
const RUNPING = `    {\n        Process.Start("/bin/sh", "-c ping " + host);\n        return "";\n    }\n`;
const ctl = (extra: string, call: string, tail = ""): F => ({
  path: "C.cs",
  text: `using System.Diagnostics;\nusing Microsoft.AspNetCore.Mvc;\nnamespace App;\npublic class C : ControllerBase\n{\n${extra}    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        var s = ${call};\n        return Ok();\n    }\n${tail}}\n`,
});
const svc = (head = "public class Svc"): F => ({ path: "Net.cs", text: `using System.Diagnostics;\nnamespace App;\n${head}\n{\n    public string RunPing(string host)\n${RUNPING}}\n` });

/* ---------------- 0.2.9 item 30: a long expression body never drops the routes after it ---------------- */
test("XW37B-30: a route after a 300-line expression-bodied member is found and checked (it was dropped: no route, no coverage)", () => {
  const wrap = (n: number) => `    static string Wrap(string h) => h +\n${"            h +\n".repeat(n)}            h;\n`;
  const tail = `    static string RunPing(string host)\n${RUNPING}`;
  for (const n of [300, 2000]) {
    const r = mapFiles([csproj, ctl(wrap(n), "RunPing(h)", tail)]);
    assert.equal(r.allRoutes.length, 1, `${n} lines`);
    assert.deepEqual(at(r), HIT, `${n} lines`);
    assert.deepEqual(at(mapFiles([csproj, ctl(wrap(n), `RunPing("x")`, tail)])), QUIET, `twin ${n}`);
  }
  // an expression body with no `;` before the class closes: the rest of the class is listed (coverage), never silent
  const r = mapFiles([csproj, ctl(`    static string Wrap(string h) => h +\n            h\n`, "h")]);
  assert.equal(r.allRoutes.length, 0);
  assert.ok(r.coverage.some((c: { reason: string }) => c.reason === "unparsed_export"), JSON.stringify(r.coverage));
});

/* ---------------- 0.2.9 item 31: injected instances, interfaces, partial classes ---------------- */
test("XW37B-31: a call on an injected field / constructor parameter typed by a project class is followed (it was silent)", () => {
  const field = `    private readonly Svc _svc;\n    public C(Svc svc) { _svc = svc; }\n`;
  for (const call of ["_svc.RunPing(h)", "this._svc.RunPing(h)", "_svc?.RunPing(h)"]) {
    assert.deepEqual(at(mapFiles([csproj, ctl(field, call), svc()])), HIT, call);
    assert.deepEqual(at(mapFiles([csproj, ctl(field, call.replace("(h)", `("x")`)), svc()])), QUIET, `twin ${call}`);
  }
  // primary constructor parameter
  const primary: F = { path: "C.cs", text: ctl("", "svc.RunPing(h)").text.replace("public class C :", "public class C(Svc svc) :") };
  assert.deepEqual(at(mapFiles([csproj, primary, svc()])), HIT);
  // a method the type's files do not define: listed (calls_unread), never silent
  assert.deepEqual(at(mapFiles([csproj, ctl(field, "_svc.Missing(h)"), svc()])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([csproj, ctl(field, `_svc.Missing("x")`), svc()])), QUIET);
  // a library-typed field (ILogger) is not a project file: not listed
  assert.deepEqual(at(mapFiles([csproj, ctl(`    private readonly ILogger<C> _log;\n`, "_log.ToString()"), svc()])), QUIET);
});

test("XW37B-31: a field typed by a project interface reaches its implementations (never silent)", () => {
  const iface: F = { path: "ISvc.cs", text: `namespace App;\npublic interface ISvc\n{\n    string RunPing(string host);\n}\n` };
  const field = `    private readonly ISvc _svc;\n    public C(ISvc svc) { _svc = svc; }\n`;
  const r = at(mapFiles([csproj, ctl(field, "_svc.RunPing(h)"), iface, svc("public class Svc : ISvc")]));
  assert.ok(r.kinds.includes("cmd_injection"), JSON.stringify(r));
  assert.deepEqual(at(mapFiles([csproj, ctl(field, `_svc.RunPing("x")`), iface, svc("public class Svc : ISvc")])), QUIET);
});

test("XW37B-31: a partial class split across files: a helper in the other part is followed (it was silent)", () => {
  const a: F = { path: "C.cs", text: ctl("", "RunPing(h)").text.replace("public class C", "public partial class C") };
  const b: F = { path: "C.Helpers.cs", text: `using System.Diagnostics;\nnamespace App;\npublic partial class C\n{\n    static string RunPing(string host)\n${RUNPING}}\n` };
  assert.deepEqual(at(mapFiles([csproj, a, b])), HIT);
  assert.deepEqual(at(mapFiles([csproj, { ...a, text: a.text.replace("RunPing(h)", `RunPing("x")`) }, b])), QUIET);
});

/* ---------------- review item 3: a partial C# type table never hides a project type ---------------- */
test("XW37B-3: past the linker's .cs file cap, a type missing from the table is listed (it was silent); framework types stay quiet", () => {
  const filler = Array.from({ length: 300 }, (_, i): F => ({ path: `A/F${String(i).padStart(3, "0")}.cs`, text: `namespace App;\npublic class F${i} { }\n` }));
  const net: F = { path: "Zz/Net.cs", text: `using System.Diagnostics;\nnamespace App;\npublic static class Net\n{\n    public static string RunPing(string host)\n${RUNPING}}\n` };
  const minimal = (head: string, call: string): F => ({ path: "Program.cs", text: `${head}\nvar builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.MapGet("/x", (string h) => ${call});\napp.Run();\n` });
  const files = (head: string, call: string) => [csproj, ...filler, minimal(head, call), net];
  assert.ok(listed(at(mapFiles(files("using App;", "Net.RunPing(h)")))));
  assert.ok(listed(at(mapFiles(files("using static App.Net;", "RunPing(h)")))));
  assert.deepEqual(at(mapFiles(files("using App;", `Net.RunPing("x")`))), QUIET);
  assert.deepEqual(at(mapFiles(files("using System;", "Console.Out.WriteLine(h)"))), QUIET);
  assert.deepEqual(at(mapFiles(files("using static System.Math;", "Math.Abs(h.Length)"))), QUIET);
});
