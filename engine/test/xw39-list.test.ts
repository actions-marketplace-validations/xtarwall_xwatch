/**
 * CARD XW39 (26 Dec 2026): XWATCH-0.2.10-LIST.md items 1, 2, 4, 5, 6, 12, 13 and the rest of 7 (REVIEW-AUTO-XW37 items
 * 11-16, REVIEW-AUTO-XW38 item 1). Principle (Rules.md 1): never silent. Each case failed on main (silent, or a follow
 * dropped) and has a quiet twin.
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
const LISTED = { kinds: [], skipped: ["calls_unread"] };
const listed = (r: { kinds: string[]; skipped: string[] }) => r.kinds.includes("cmd_injection") || r.skipped.length > 0;

/* ---------------- C# helpers ---------------- */
const csproj: F = { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` };
const RUNPING = `    {\n        Process.Start("/bin/sh", "-c ping " + host);\n        return "";\n    }\n`;
const ctl = (usings: string, extra: string, call: string): F => ({
  path: "C.cs",
  text: `using System.Diagnostics;\nusing Microsoft.AspNetCore.Mvc;\n${usings}namespace App;\npublic class C : ControllerBase\n{\n${extra}    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        var s2 = ${call};\n        return Ok();\n    }\n}\n`,
});
const svc = (type = "Svc", path = "A/Net.cs"): F => ({ path, text: `using System.Diagnostics;\nnamespace App;\npublic class ${type}\n{\n    public string RunPing(string host)\n${RUNPING}    public string Run<T>(string host) => RunPing(host);\n}\n` });
/** 300 small .cs files: past MAX_XFILES (256), so the C# type table is partial */
const filler = Array.from({ length: 300 }, (_, i): F => ({ path: `B/F${String(i).padStart(3, "0")}.cs`, text: `namespace App;\npublic class F${i} { }\n` }));

/* ---------------- item 1 (review XW37 11): unresolved receiver: follow the known files AND list ---------------- */
test("XW39-1: a variable typed by a known project type and by a type the partial table missed is followed AND listed", () => {
  // Svc is read (before the cap); Other sits past the cap (unread): `s` may be either
  const other: F = { path: "Zz/Other.cs", text: `namespace App;\npublic class Other\n{\n    public string RunPing(string x) { return ""; }\n}\n` };
  const extra = `    public void M() { Other s = null; }\n    private readonly Svc s;\n`;
  const files = (call: string) => [csproj, svc(), ...filler, ctl("", extra, call), other];
  assert.deepEqual(at(mapFiles(files("s.RunPing(h)"))), { kinds: ["cmd_injection"], skipped: ["calls_unread"] });
  assert.deepEqual(at(mapFiles(files("s.Run<string>(h)"))), { kinds: ["cmd_injection"], skipped: ["calls_unread"] });
  assert.deepEqual(at(mapFiles(files(`s.RunPing("x")`))), QUIET);
  // only the known type: followed, not listed
  const known = `    private readonly Svc _svc;\n    public C(Svc x) { _svc = x; }\n`;
  assert.deepEqual(at(mapFiles([csproj, svc(), ...filler, ctl("", known, "_svc.Run<string>(h)")])), HIT);
  assert.deepEqual(at(mapFiles([csproj, svc(), ...filler, ctl("", known, `_svc.Run<string>("x")`)])), QUIET);
});

/* ---------------- item 2 (review XW37 12): framework type by simple name only with a matching `using` ---------------- */
test("XW39-2: past the .cs cap, a framework-named type with no matching using (or an unread <Type>.cs) is listed", () => {
  const projLogger: F = { path: "Zz/ILogger.cs", text: `namespace App;\npublic interface ILogger\n{\n    string LogInformation(string m);\n}\n` };
  const field = `    private readonly ILogger _log;\n    public C(ILogger log) { _log = log; }\n`;
  // no `using Microsoft.Extensions.Logging;`: ILogger is App.ILogger (unread, past the cap): listed (it was quiet)
  assert.ok(listed(at(mapFiles([csproj, ...filler, ctl("", field, "_log.LogInformation(h)"), projLogger]))));
  assert.deepEqual(at(mapFiles([csproj, ...filler, ctl("", field, `_log.LogInformation("x")`), projLogger])), QUIET);
  // a using with an unread ILogger.cs in the project: still listed
  assert.ok(listed(at(mapFiles([csproj, ...filler, ctl("using Microsoft.Extensions.Logging;\n", field, "_log.LogInformation(h)"), projLogger]))));
  // twins: the matching using and no project file of that name; implicit usings of the Web SDK; a global using
  assert.deepEqual(at(mapFiles([csproj, ...filler, ctl("using Microsoft.Extensions.Logging;\n", field, "_log.LogInformation(h)")])), QUIET);
  const implicit: F = { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>` };
  assert.deepEqual(at(mapFiles([implicit, ...filler, ctl("", field, "_log.LogInformation(h)")])), QUIET);
  const glob: F = { path: "GlobalUsings.cs", text: "global using Microsoft.Extensions.Logging;\n" };
  assert.deepEqual(at(mapFiles([csproj, glob, ...filler, ctl("", field, "_log.LogInformation(h)")])), QUIET);
  // a whole table (no cap): unchanged, a framework type is quiet
  assert.deepEqual(at(mapFiles([csproj, ctl("", field, "_log.LogInformation(h)")])), QUIET);
});

/* ---------------- item 12 (review XW38 1): generic args csAngleEnd cannot line up -> listed, never dropped ---------------- */
test("XW39-12: a qualified C# call on a project receiver whose `<...>` cannot be lined up is listed (it was dropped)", () => {
  const field = `    private readonly Svc _svc;\n    public C(Svc x) { _svc = x; }\n`;
  const long = `Dictionary<string, ${"VeryLongTypeName".repeat(16)}>`;
  for (const g of [`<${long}>`, "<int*>", "<Func<int, int> = null>"]) {
    for (const name of ["Run", "Missing"]) {
      assert.ok(listed(at(mapFiles([csproj, svc(), ctl("", field, `_svc.${name}${g}(h)`)]))), `${name}${g}`);
      assert.deepEqual(at(mapFiles([csproj, svc(), ctl("", field, `_svc.${name}${g}("x")`)])), QUIET, `twin ${name}${g}`);
    }
  }
  // a library receiver with such arguments stays quiet
  assert.deepEqual(at(mapFiles([csproj, svc(), ctl("", field, `Console.Out.Write<int*>(h)`)])), QUIET);
  // a comparison on a project receiver is not a call (no `>` then `(` before the statement ends)
  for (const cmp of ["_svc.Count < h.Length", "_svc.Count < h.Length ? h : \"\"", "_svc.Count<h.Length && h.Length > 2"]) {
    assert.deepEqual(at(mapFiles([csproj, svc(), ctl("", field, cmp)])), QUIET, cmp);
  }
});

/* ---------------- item 13 (XW38 residual): a receiver split over 2+ blank lines before the `.` ---------------- */
test("XW39-13: a receiver split from its `.` by several line breaks is a qualified call (it was silent)", () => {
  const field = `    private readonly Svc _svc;\n    public C(Svc x) { _svc = x; }\n`;
  for (const gap of ["\n\n            ", "\n\n\n\n            ", "\r\n\r\n            ", " /* c */\n\n            "]) {
    assert.deepEqual(at(mapFiles([csproj, svc(), ctl("", field, `_svc${gap}.RunPing(h)`)])), HIT, JSON.stringify(gap));
    assert.deepEqual(at(mapFiles([csproj, svc(), ctl("", field, `_svc${gap}.Missing(h)`)])), LISTED, JSON.stringify(gap));
    assert.deepEqual(at(mapFiles([csproj, svc(), ctl("", field, `_svc${gap}?.Missing(h)`)])), LISTED, JSON.stringify(gap));
    assert.deepEqual(at(mapFiles([csproj, svc(), ctl("", field, `_svc.${gap}Missing(h)`)])), LISTED, JSON.stringify(gap));
    assert.deepEqual(at(mapFiles([csproj, svc(), ctl("", field, `_svc${gap}.Missing("x")`)])), QUIET, JSON.stringify(gap));
  }
});

test("XW39-13: long blank runs between many receivers and dots stay linear", { timeout: 30_000 }, () => {
  const field = `    private readonly Svc _svc;\n    public C(Svc x) { _svc = x; }\n`;
  const t0 = Date.now();
  mapFiles([csproj, svc(), ctl("", field, ("_svc" + "\n ".repeat(2_000)).repeat(60) + "x")]);
  mapFiles([csproj, svc(), ctl("", field, ("this" + " \n".repeat(2_000) + ". ").repeat(60) + "x")]);
  assert.ok(Date.now() - t0 < 10_000, `took ${Date.now() - t0} ms`);
});

/* ---------------- PHP helpers ---------------- */
const comp = (extra: Record<string, unknown> = {}): F => ({ path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, ...extra }) });
const PSR4 = { autoload: { "psr-4": { "App\\": "app/" } } };
const phpRoute = (call: string): F => ({
  path: "routes/web.php",
  text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nrequire_once __DIR__ . '/../app/Pinger.php';\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n`,
});
const phpRun = (head: string, base: string, files: F[] = [comp(PSR4)], arg = "$h") =>
  at(mapFiles([...files, phpRoute(`(new Pinger(${arg}))->x`), { path: "app/Pinger.php", text: `<?php\n${head}\nclass Pinger extends ${base} {\n}\n` }]));
const phpFiller = Array.from({ length: 300 }, (_, i): F => ({ path: `lib/F${String(i).padStart(3, "0")}.php`, text: `<?php\nnamespace Lib;\nfunction f${i}() { return 1; }\n` }));

/* ---------------- item 4 (review XW37 14): PHP namespace evidence ---------------- */
test("XW39-4: the package-name half of a composer require is no vendor evidence (it was quiet)", () => {
  // acme/widgets says nothing about a `Widgets\` namespace
  const c = comp({ require: { "acme/widgets": "^1.0" }, ...PSR4 });
  assert.deepEqual(phpRun(`use Widgets\\Base;`, "Base", [c]).skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use Widgets\\Base;`, "Base", [c], "'x'"), QUIET);
  // the vendor half still is (XW37C-5), and so is a composer.lock prefix
  assert.deepEqual(phpRun(`use Acme\\Widgets\\Base;`, "Base", [c]), QUIET);
  const lock: F = { path: "composer.lock", text: JSON.stringify({ packages: [{ name: "acme/widgets", autoload: { "psr-4": { "Widgets\\": "src/" } } }] }) };
  assert.deepEqual(phpRun(`use Widgets\\Base;`, "Base", [c, lock]), QUIET);
});

test("XW39-4: while the PHP namespace scan is partial, only exact composer.lock prefixes are library evidence", () => {
  // the project declares `Acme\Core` in a file past the .php cap (unread); a required vendor `acme` must not make it a library
  const own: F = { path: "zz/Core/Thing.php", text: `<?php\nnamespace Acme\\Core;\nclass Thing {}\n` };
  const c = comp({ require: { "acme/widgets": "^1.0" }, ...PSR4 });
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c, ...phpFiller, own]).skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use Illuminate\\Database\\Eloquent\\Model;`, "Model", [c, ...phpFiller, own]).skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c, ...phpFiller, own], "'x'"), QUIET);
  // twin: a composer.lock package prefix is exact evidence, partial or not
  const lock: F = { path: "composer.lock", text: JSON.stringify({ packages: [{ name: "laravel/framework", autoload: { "psr-4": { "Illuminate\\": "src/Illuminate/" } } }] }) };
  assert.deepEqual(phpRun(`use Illuminate\\Database\\Eloquent\\Model;`, "Model", [c, lock, ...phpFiller, own]), QUIET);
});

/* ---------------- item 5 (review XW37 15): libBase and PHP `use` / namespaces ---------------- */
test("XW39-5: PHP: a base `use`d from a project namespace or named in a namespaced file is not a built-in class", () => {
  // `use App\Support\Exception;` names a project class that happens to be called Exception (it was quiet)
  assert.deepEqual(phpRun(`use App\\Support\\Exception;`, "Exception").skipped, ["calls_unread"]);
  // in `namespace App;`, `Exception` is App\Exception (it was quiet)
  assert.deepEqual(phpRun(`namespace App;`, "Exception").skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`namespace App;`, "RuntimeException").skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`namespace App;`, "Exception", undefined, "'x'"), QUIET);
  // twins: the global class by `\Name` or `use Name;`, and a file with no namespace
  assert.deepEqual(phpRun(`namespace App;`, "\\Exception"), QUIET);
  assert.deepEqual(phpRun(`namespace App;\nuse Exception;`, "Exception"), QUIET);
  assert.deepEqual(phpRun(`namespace App;\nuse RuntimeException as Base;`, "Base"), QUIET);
  assert.deepEqual(phpRun("", "Exception"), QUIET);
  assert.deepEqual(phpRun("", "\\RuntimeException"), QUIET);
  // `\Name` that is not a built-in class: listed
  assert.deepEqual(phpRun(`namespace App;`, "\\Mystery").skipped, ["calls_unread"]);
});

/* ---------------- item 6 (review XW37 16): Python library imports need stdlib or a declared requirement ---------------- */
test("XW39-6: Python: a base from an undeclared, non-stdlib module is listed; stdlib and declared requirements stay quiet", () => {
  const init: F = { path: "app/__init__.py", text: "" };
  const py = (head: string, call: string): F => ({ path: "app/views.py", text: `from flask import Flask, request\n${head}\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return ${call}\n` });
  const forms = (src: string): F => ({ path: "app/forms.py", text: `from .base import *\n${src}` });
  const run = (req: F[], src: string, arg = "h") => at(mapFiles([...req, init, py("from .forms import Pinger", `str(Pinger(${arg}))`), forms(src), { path: "app/base.py", text: "X = 1\n" }]));
  const r = (t: string): F[] => [{ path: "requirements.txt", text: t }];
  // undeclared third-party: listed (it was quiet)
  assert.deepEqual(run(r("flask\n"), `from mystery.views import Base\n\nclass Pinger(Base):\n    kind = "p"\n`).skipped, ["calls_unread"]);
  assert.deepEqual(run(r("flask\n"), `from mystery.views import Base\n\nclass Pinger(Base):\n    kind = "p"\n`, `"x"`), QUIET);
  // declared (requirements.txt, pyproject, setup.cfg), and the standard library: quiet
  assert.deepEqual(run(r("flask==3.0\nMystery.Lib>=3.14 ; python_version > '3'\n"), `from mystery_lib.views import Base\n\nclass Pinger(Base):\n    kind = "p"\n`), QUIET);
  assert.deepEqual(run(r("flask\nPyYAML\n"), `from yaml import YAMLObject\n\nclass Pinger(YAMLObject):\n    kind = "p"\n`), QUIET);
  assert.deepEqual(run([{ path: "pyproject.toml", text: `[project]\nname = "x"\ndependencies = [\n  "flask>=3",\n  "Mystery-Lib[extra]~=1.0",\n]\n` }], `from mystery_lib.views import Base\n\nclass Pinger(Base):\n    kind = "p"\n`), QUIET);
  assert.deepEqual(run([{ path: "pyproject.toml", text: `[tool.poetry.dependencies]\npython = "^3.11"\nmystery = "^1.0"\n` }], `from mystery.views import Base\n\nclass Pinger(Base):\n    kind = "p"\n`), QUIET);
  assert.deepEqual(run([{ path: "setup.cfg", text: `[options]\ninstall_requires =\n    flask\n    mystery>=1\n` }], `from mystery.views import Base\n\nclass Pinger(Base):\n    kind = "p"\n`), QUIET);
  assert.deepEqual(run(r("flask\n"), `from collections import OrderedDict\n\nclass Pinger(OrderedDict):\n    kind = "p"\n`), QUIET);
});

test("XW39-6: Python: `from X import f` where X's first segment is a project name but no file is found is unresolved (it was silent)", () => {
  const req: F = { path: "requirements.txt", text: "flask\n" };
  const helpers: F = { path: "lib/helpers.py", text: `import subprocess\n\ndef run_ping(h):\n    subprocess.run("ping " + h, shell=True)\n` };
  const py = (call: string): F => ({ path: "app/views.py", text: `from flask import Flask, request\nfrom helpers import run_ping\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return ${call}\n` });
  assert.deepEqual(at(mapFiles([req, py("run_ping(h)"), helpers])), LISTED);
  assert.deepEqual(at(mapFiles([req, py(`run_ping("x")`), helpers])), QUIET);
});

/* ---------------- item 7 (rest): a handler in a file over 1 MiB ---------------- */
test("XW39-7: over 1 MiB: a built-in call (String(h), str(h)) lists nothing; a helper call is still listed", () => {
  const pkg: F = { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0" } }) };
  const pad = `/* ${"x".repeat(1_200_000)} */\n`;
  const js = (call: string): F => ({ path: "src/server.js", text: `import express from "express";\nconst runPing = (host) => host;\nconst app = express();\napp.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(${call});\n});\n${pad}` });
  for (const b of ["String(h)", "encodeURIComponent(h)", "parseInt(h)", "JSON.stringify(h)"]) assert.deepEqual(at(mapFiles([pkg, js(b)])), QUIET, b);
  assert.ok(listed(at(mapFiles([pkg, js("runPing(h)")]))));
  const req: F = { path: "requirements.txt", text: "flask\n" };
  const ppad = `# ${"x".repeat(1_200_000)}\n`;
  const py = (call: string): F => ({ path: "app.py", text: `from flask import Flask, request\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return ${call}\n${ppad}` });
  assert.deepEqual(at(mapFiles([req, py("str(h)")])), QUIET);
  assert.deepEqual(at(mapFiles([req, py("len(h)")])), QUIET);
  assert.ok(listed(at(mapFiles([req, py("run_ping(h)")]))));
});

test("XW39-7: over 1 MiB: a Ruby call without brackets that carries input is listed (it was silent)", () => {
  const gem: F = { path: "Gemfile", text: 'gem "sinatra"\n' };
  const pad = `# ${"x".repeat(1_200_000)}\n`;
  const rb = (body: string): F => ({ path: "app.rb", text: `require "sinatra"\n\nget "/x" do\n  ${body}\nend\n${pad}` });
  assert.ok(listed(at(mapFiles([gem, rb("run_ping params[:h]")]))));
  assert.ok(listed(at(mapFiles([gem, rb("x = run_ping params[:h]")]))));
  assert.deepEqual(at(mapFiles([gem, rb(`run_ping "8.8.8.8"`)])), QUIET);
  assert.deepEqual(at(mapFiles([gem, rb("puts params[:h]")])), QUIET);
});
