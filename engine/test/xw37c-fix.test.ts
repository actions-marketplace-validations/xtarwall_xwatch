/**
 * CARD XW37C (26 Dec 2026): PR #39 final round. REVIEW-AUTO-XW37 items 4-10 and the two silent gaps XW37B left.
 * Principle (Rules.md 1): never silent. Each case failed before (silent or super-linear) and has a quiet twin.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";
import { csHeritages } from "../src/mapper/xfile.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const HIT = { kinds: ["cmd_injection"], skipped: [] };
const QUIET = { kinds: [], skipped: [] };
const listed = (r: { kinds: string[]; skipped: string[] }) => r.kinds.includes("cmd_injection") || r.skipped.length > 0;

/* ---------------- review item 7 (HIGH): the C# heritage reader is linear ---------------- */
test("XW37C-7: the C# heritage scanner reads bases and stays linear on long blank runs (it was a cubic regex)", () => {
  assert.deepEqual(csHeritages("public class Svc : ISvc, IOther\n{ }").map((s) => s.trim()), ["ISvc, IOther"]);
  assert.ok(csHeritages("record R<T>(int x)\n    : Base<T> where T : class;")[0].includes("Base<T>"));
  assert.deepEqual(csHeritages("class A { }"), []);
  const MB = 1024 * 1024;
  const shapes = [
    "class A" + " ".repeat(MB),
    "class A<T>" + " ".repeat(MB),
    "class A(int x)" + " \n\t".repeat(MB / 3),
    "class A :" + " ".repeat(MB),
    ("class A " + " ".repeat(1000)).repeat(1000),
    "class A<" + "x ".repeat(MB / 2),
    ("class A" + "\t".repeat(30) + "(").repeat(MB / 40),
  ];
  for (const s of shapes) {
    const t0 = performance.now();
    csHeritages(s);
    const ms = performance.now() - t0;
    assert.ok(ms < 200, `${JSON.stringify(s.slice(0, 20))}: ${ms} ms`);
  }
});

/* ---------------- C# helpers ---------------- */
const csproj: F = { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` };
const RUNPING = `    {\n        Process.Start("/bin/sh", "-c ping " + host);\n        return "";\n    }\n`;
const ctl = (extra: string, call: string, tail = ""): F => ({
  path: "C.cs",
  text: `using System.Diagnostics;\nusing Microsoft.AspNetCore.Mvc;\nusing Microsoft.Extensions.Logging;\nnamespace App;\npublic class C : ControllerBase\n{\n${extra}    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        var s2 = ${call};\n        return Ok();\n    }\n${tail}}\n`,
});
const svc = (type = "Svc", path = "Net.cs"): F => ({ path, text: `using System.Diagnostics;\nnamespace App;\npublic class ${type}\n{\n    public string RunPing(string host)\n${RUNPING}}\n` });

/* ---------------- review item 4: a project type named like a framework type is followed ---------------- */
test("XW37C-4: a field typed by a project class named like a framework type (Logger, Options) is followed (it was silent)", () => {
  for (const t of ["Logger", "Options"]) {
    const field = `    private readonly ${t} _x;\n    public C(${t} x) { _x = x; }\n`;
    assert.deepEqual(at(mapFiles([csproj, ctl(field, "_x.RunPing(h)"), svc(t, `${t}.cs`)])), HIT, t);
    assert.deepEqual(at(mapFiles([csproj, ctl(field, `_x.RunPing("x")`), svc(t, `${t}.cs`)])), QUIET, `twin ${t}`);
  }
});

/* ---------------- review item 8: a partial type table never hides an injected field's type ---------------- */
test("XW37C-8: past the .cs file cap, an injected field whose type the table missed is listed; framework DI types stay quiet", () => {
  const filler = Array.from({ length: 300 }, (_, i): F => ({ path: `A/F${String(i).padStart(3, "0")}.cs`, text: `namespace App;\npublic class F${i} { }\n` }));
  const field = `    private readonly Svc _svc;\n    public C(Svc svc) { _svc = svc; }\n`;
  const files = (extra: string, call: string) => [csproj, ...filler, ctl(extra, call), svc("Svc", "Zz/Net.cs")];
  assert.ok(listed(at(mapFiles(files(field, "_svc.RunPing(h)")))));
  assert.deepEqual(at(mapFiles(files(field, `_svc.RunPing("x")`))), QUIET);
  assert.deepEqual(at(mapFiles(files(`    private readonly ILogger<C> _log;\n`, `_log.LogInformation(h)`))), QUIET);
  // SUPERSEDED by XW39 (0.2.10 item 2, review XW37 12): with no `using Microsoft.Extensions.Configuration;` (this file has
  // none, nor implicit usings) a partial table cannot tell `IConfiguration` from a project type: listed; with it: quiet
  assert.ok(listed(at(mapFiles(files(`    private readonly IConfiguration _cfg;\n`, `_cfg.GetSection(h)`)))));
  assert.deepEqual(at(mapFiles(files(`    private readonly IConfiguration _cfg;\n`, `_cfg.GetSection(h)`).map((f) => f.path === "C.cs" ? { ...f, text: "using Microsoft.Extensions.Configuration;\n" + f.text } : f))), QUIET);
});

/* ---------------- review item 9: one variable name, several types: the union is followed ---------------- */
test("XW37C-9: a variable name typed differently in two places reaches every project type (it kept the first: silent)", () => {
  const other: F = { path: "Other.cs", text: `namespace App;\npublic class Other\n{\n    public string Name() { return ""; }\n}\n` };
  const extra = `    public void M() { Other s = null; }\n    private readonly Svc s;\n    public C(Svc x) { s = x; }\n`;
  const r = at(mapFiles([csproj, ctl(extra, "s.RunPing(h)"), other, svc()]));
  assert.deepEqual(r, HIT);
  assert.deepEqual(at(mapFiles([csproj, ctl(extra, `s.RunPing("x")`), other, svc()])), QUIET);
  // a framework type beside a project type: the project type's files are read
  const fw = `    public void M() { Logger s = null; }\n    private readonly Svc s;\n`;
  assert.deepEqual(at(mapFiles([csproj, ctl(fw, "s.RunPing(h)"), svc()])), HIT);
});

/* ---------------- XW37B residual: `?.` / `this.` on an injected field ---------------- */
test("XW37C: a method the injected type does not define, called through `?.` or `this.`, is listed (it was silent)", () => {
  const field = `    private readonly Svc _svc;\n    public C(Svc svc) { _svc = svc; }\n`;
  for (const call of ["_svc?.Missing(h)", "this._svc.Missing(h)", "this._svc?.Missing(h)", "_svc.Missing(h)"]) {
    assert.deepEqual(at(mapFiles([csproj, ctl(field, call), svc()])).skipped, ["calls_unread"], call);
    assert.deepEqual(at(mapFiles([csproj, ctl(field, call.replace("(h)", `("x")`)), svc()])), QUIET, `twin ${call}`);
  }
  assert.deepEqual(at(mapFiles([csproj, ctl(field, "this._svc.RunPing(h)"), svc()])), HIT);
});


/* ---------------- review items 6 + 10: built-in classes, not the function list or a name suffix ---------------- */
const pkg: F = { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0", "@nestjs/common": "10.0.0" } }) };
const jsApp = (head: string, call: string, pad = ""): F => ({
  path: "src/server.ts",
  text: `import express from "express";\nimport { execSync } from "child_process";\n${head}\nconst app = express();\napp.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(${call});\n});\n${pad}`,
});
const IMP = `import { Pinger } from "./pinger";`;
const pinger = (text: string): F => ({ path: "src/pinger.ts", text });

test("XW37C-10: JS: an *Error / *Exception base is library code only when built in or imported from a library", () => {
  const run = (src: string, arg = "h") => at(mapFiles([pkg, jsApp(IMP, `String(new Pinger(${arg}))`), pinger(src)]));
  // SUPERSEDES the XW37B expectation `extends HttpException` (no import) = quiet: nothing shows it is library code
  assert.deepEqual(run(`export class Pinger extends HttpException {}\n`).skipped, ["calls_unread"]);
  assert.deepEqual(run(`export class Pinger extends HttpException {}\n`, `"x"`), QUIET);
  assert.deepEqual(run(`export class AppError extends Mystery {}\nexport class Pinger extends AppError {}\n`).skipped, ["calls_unread"]);
  for (const lib of [
    `import { HttpException } from "@nestjs/common";\nexport class Pinger extends HttpException {}\n`,
    `export class Pinger extends TypeError {}\n`,
    `export class Pinger extends Map {}\n`,
  ]) assert.deepEqual(run(lib), QUIET, lib);
});

test("XW37C-10: Python: a base is library code only when a built-in class or a library import (never by its *Error name)", () => {
  const req: F = { path: "requirements.txt", text: "flask\n" };
  const init: F = { path: "app/__init__.py", text: "" };
  const py = (call: string): F => ({ path: "app/views.py", text: `from flask import Flask, request\nfrom .forms import Pinger\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return ${call}\n` });
  const forms = (src: string): F => ({ path: "app/forms.py", text: src });
  const run = (src: string, arg = "h") => at(mapFiles([req, init, py(`str(Pinger(${arg}))`), forms(src)]), "/x");
  for (const b of ["Mystery", "AppError"]) {
    assert.deepEqual(run(`class Pinger(${b}):\n    kind = "p"\n`).skipped, ["calls_unread"], b);
    assert.deepEqual(run(`class Pinger(${b}):\n    kind = "p"\n`, `"x"`), QUIET, `twin ${b}`);
  }
  assert.deepEqual(run(`class Pinger(ValueError):\n    kind = "p"\n`), QUIET);
  assert.deepEqual(run(`from flask.views import MethodView\n\nclass Pinger(MethodView):\n    kind = "p"\n`), QUIET);
});

const comp = (extra: Record<string, unknown> = {}): F => ({ path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, ...extra }) });
const phpRoute = (call: string): F => ({
  path: "routes/web.php",
  text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nrequire_once __DIR__ . '/../app/Pinger.php';\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n`,
});
const phpRun = (head: string, base: string, files: F[] = [comp({ autoload: { "psr-4": { "App\\": "app/" } } })], arg = "$h") =>
  at(mapFiles([...files, phpRoute(`(new Pinger(${arg}))->x`), { path: "app/Pinger.php", text: `<?php\n${head}\nclass Pinger extends ${base} {\n}\n` }]));

test("XW37C-6: PHP: a base named like a built-in FUNCTION is not a built-in class (it was quiet); built-in classes stay quiet", () => {
  assert.deepEqual(phpRun("", "Count").skipped, ["calls_unread"]);
  assert.deepEqual(phpRun("", "Date").skipped, ["calls_unread"]);
  assert.deepEqual(phpRun("", "Count", undefined, "'x'"), QUIET);
  for (const b of ["RuntimeException", "Exception", "ArrayObject", "InvalidArgumentException"]) assert.deepEqual(phpRun("", b), QUIET, b);
  // a project-declared *Exception is project code: listed when it cannot be read (it was quiet by its suffix)
  assert.deepEqual(phpRun("", "AppException").skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use App\\Exceptions\\AppException;`, "AppException").skipped, ["calls_unread"]);
});

test("XW37C-5: PHP: a `use`d base is library code only on positive evidence; project namespaces are project code", () => {
  // known vendor prefix (case-insensitive) and a composer.lock package namespace: quiet
  assert.deepEqual(phpRun(`use Illuminate\\Database\\Eloquent\\Model;`, "Model"), QUIET);
  assert.deepEqual(phpRun(`use illuminate\\database\\eloquent\\Model;`, "Model"), QUIET);
  const lock: F = { path: "composer.lock", text: JSON.stringify({ packages: [{ name: "acme/widgets", autoload: { "psr-4": { "Widgets\\": "src/" } } }] }) };
  assert.deepEqual(phpRun(`use Widgets\\Base;`, "Base", [comp({ autoload: { "psr-4": { "App\\": "app/" } } }), lock]), QUIET);
  // a composer.json require whose vendor names the namespace: quiet
  assert.deepEqual(phpRun(`use Acme\\Widgets\\Base;`, "Base", [comp({ require: { "acme/widgets": "^1.0" }, autoload: { "psr-4": { "App\\": "app/" } } })]), QUIET);
  // no composer.json, an unparsable one, or classmap / psr-0 autoload: an unknown namespace is listed (it was quiet)
  assert.deepEqual(phpRun(`use Acme\\Base;`, "Base", []).skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use Acme\\Base;`, "Base", [{ path: "composer.json", text: "{ nope" }]).skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use Support\\Base;`, "Base", [comp({ autoload: { classmap: ["app/"] } })]).skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use Support\\Base;`, "Base", [comp({ autoload: { "psr-0": { "Support\\": "lib/" } } })]).skipped, ["calls_unread"]);
  // a namespace the project declares itself is project code, even under a required vendor's name
  const own: F = { path: "app/Core/Thing.php", text: `<?php\nnamespace Acme\\Core;\nclass Thing {}\n` };
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [comp({ require: { "acme/widgets": "^1.0" } }), own]).skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use App\\Support\\Base;`, "Base", [comp({ autoload: { "psr-4": { "app\\": "app/" } } })]).skipped, ["calls_unread"]);
});

/* ---------------- XW37B residual: a same-file helper in a source file over 1 MiB ---------------- */
test("XW37C: a same-file helper in a source file over 1 MiB is listed (it was silent: the file is not indexed)", () => {
  const pad = `/* ${"x".repeat(1_200_000)} */\n`;
  const def = `const runPing = (host) => execSync("ping " + host);`;
  assert.ok(listed(at(mapFiles([pkg, jsApp(def, "runPing(h)", pad)]))));
  assert.deepEqual(at(mapFiles([pkg, jsApp(def, `runPing("x")`, pad)])), QUIET);
});
