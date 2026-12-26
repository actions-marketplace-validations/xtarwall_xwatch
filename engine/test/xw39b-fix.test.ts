/**
 * CARD XW39B (26 Dec 2026): REVIEW-AUTO-XW39.md items 1-10 (the automatic reviews of XW39's own pushes) plus the XW39
 * leftover (a Python project-name check only when the project file defines the imported name). Principle (Rules.md 1):
 * never silent. Each case failed on 276a102 (silent, or too slow) and has a quiet twin.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";
import type { SkippedFile } from "../src/mapper/files.ts";
import { MAX_XWORK, pyManifestSpecs } from "../src/mapper/xfile.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const QUIET = { kinds: [], skipped: [] };
const LISTED = { kinds: [], skipped: ["calls_unread"] };
const listed = (r: { kinds: string[]; skipped: string[] }) => r.kinds.includes("cmd_injection") || r.skipped.length > 0;
const skip = (...paths: string[]): SkippedFile[] => paths.map((path) => ({ path, reason: "file_too_large" }));

/* ---------------- Python helpers (as XW39-6) ---------------- */
const init: F = { path: "app/__init__.py", text: "" };
const pyView = (head: string, call: string): F => ({ path: "app/views.py", text: `from flask import Flask, request\n${head}\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return ${call}\n` });
const forms = (src: string): F => ({ path: "app/forms.py", text: `from .base import *\n${src}` });
const pyRun = (req: F[], src: string, arg = "h", extra: F[] = []) => at(mapFiles([...req, init, pyView("from .forms import Pinger", `str(Pinger(${arg}))`), forms(src), { path: "app/base.py", text: "X = 1\n" }, ...extra]));
const reqs = (t: string): F[] => [{ path: "requirements.txt", text: t }];
const cls = (imp: string, base: string) => `${imp}\n\nclass Pinger(${base}):\n    kind = "p"\n`;

/* ---------------- item 7 (HIGH-ish): manifest regexes are linear ---------------- */
test("XW39B-7: adversarial 1 MB pyproject / Pipfile / setup.py / setup.cfg manifests are read in linear time", { timeout: 60_000 }, () => {
  const MB = 1_000_000;
  const fill = (unit: string) => unit.repeat(Math.ceil(MB / unit.length)).slice(0, MB);
  const src = cls("from mystery.views import Base", "Base");
  const cases: [string, string][] = [
    ["pyproject.toml", fill("dependencies = [\n")],
    ["pyproject.toml", fill("\n")],
    ["pyproject.toml", fill(" \n")],
    ["pyproject.toml", fill("[")],
    ["pyproject.toml", "[project.optional-dependencies]\n" + fill("a = [\n")],
    ["pyproject.toml", "[dependency-groups]\n" + fill("x.requires=[ ")],
    ["pyproject.toml", fill("dependencies = [\"" + "a".repeat(40) + "\n")],
    ["Pipfile", fill("[[packages\n")],
    ["setup.py", fill("requires = [")],
    ["setup.py", fill("install_requires={'a\n")],
    ["setup.cfg", "[options]\ninstall_requires =\n" + fill(" \t")],
    ["setup.cfg", fill("[options.extras_require]\n[")],
  ];
  pyRun(reqs("flask\n"), src); // warm-up (module compilation is not the scanner's time)
  for (const [path, text] of cases) {
    // the manifest scanner alone (the linker's whole read of this manifest)
    let t0 = performance.now();
    pyManifestSpecs(path, text, () => {});
    const scan = performance.now() - t0;
    assert.ok(scan < 200, `scanner ${path} ${JSON.stringify(text.slice(0, 24))}: ${scan.toFixed(0)} ms`);
    t0 = performance.now();
    const r = pyRun([{ path, text }], src);
    const ms = performance.now() - t0;
    // end to end too, except setup.py: it is also Python SOURCE, lexed and searched for routes by the Python pack (a 1 MB
    // .py file's own cost, profiled 26 Dec: preparePy alone ~30 ms of ~58 ms locally, ~4x on a CI runner), not the
    // manifest read this test is about
    if (path !== "setup.py") assert.ok(ms < 200, `${path} ${JSON.stringify(text.slice(0, 24))}: ${ms.toFixed(0)} ms`);
    // mystery is not declared by any of them: the base is listed
    assert.deepEqual(r.skipped, ["calls_unread"], `${path} ${JSON.stringify(text.slice(0, 24))}`);
  }
  // setup.py end to end: linear, checked by doubling (26 Dec, local best of 3: 23 / 44 / 89 ms at 0.5 / 1 / 2 MB) and
  // independent of the runner's speed: 2 MB within 3x of 1 MB
  const best = (text: string) => { let b = Infinity; for (let k = 0; k < 3; k++) { const t0 = performance.now(); pyRun([{ path: "setup.py", text }], src); b = Math.min(b, performance.now() - t0); } return b; };
  for (const unit of ["requires = [", "install_requires={'a\n"]) {
    const one = best(unit.repeat(Math.ceil(MB / unit.length)).slice(0, MB)), two = best(unit.repeat(Math.ceil((2 * MB) / unit.length)).slice(0, 2 * MB));
    assert.ok(two / one < 3, `setup.py ${JSON.stringify(unit)}: ${one.toFixed(0)} ms at 1 MB, ${two.toFixed(0)} ms at 2 MB`);
  }
});

test("XW39B-7: the hand scanner still reads PEP 621 / Poetry / PDM / Pipfile / setup.py arrays and tables", () => {
  const src = cls("from mystery.views import Base", "Base");
  const ok = (path: string, text: string) => assert.deepEqual(pyRun([{ path, text }], src), QUIET, `${path}: ${text}`);
  ok("pyproject.toml", `[project]\nname = "x"\ndependencies = [\n  "flask>=3",  # web\n  'mystery[extra]~=1.0',\n]\n`);
  ok("pyproject.toml", `[project]\ndependencies = ["flask", "mystery"]\n`);
  ok("pyproject.toml", `[project.optional-dependencies]\ndev = [\n  "pytest",\n  "mystery",\n]\n`);
  ok("pyproject.toml", `[dependency-groups]\ntest = ["mystery>=1"]\n`);
  ok("pyproject.toml", `[tool.poetry.group.dev.dependencies]\nmystery = { version = "^1" }\n`);
  ok("pyproject.toml", `[tool.pdm.dev-dependencies]\nlint = ["mystery"]\n`);
  ok("Pipfile", `[packages]\nflask = "*"\nmystery = "*"\n`);
  ok("setup.py", `from setuptools import setup\nsetup(name="x", install_requires=["flask", "mystery>=1"])\n`);
  ok("setup.py", `setup(extras_require={"dev": ["mystery"]})\n`);
  // twin: a name only in a comment or in another key is not declared
  assert.deepEqual(pyRun([{ path: "pyproject.toml", text: `[project]\n# dependencies = ["mystery"]\nkeywords = ["mystery"]\ndependencies = ["flask"]\n` }], src).skipped, ["calls_unread"]);
});

test("XW39B-7: manifest text is charged to the work budget; past it, a requirement is undeclared (listed)", () => {
  // requirements text past the linker's whole work budget before the file that declares mystery: never read, so mystery
  // is undeclared (listed: calls_unread, or over_budget once the budget is gone)
  const n = Math.ceil(MAX_XWORK / 1_000_000) + 2;
  const big = Array.from({ length: n }, (_, i): F => ({ path: `requirements/r${String(i).padStart(2, "0")}.txt`, text: "# pad\n".repeat(170_000) }));
  const src = cls("from mystery.views import Base", "Base");
  assert.ok(listed(pyRun([...big, { path: "requirements/zz.txt", text: "mystery\n" }], src)));
  assert.deepEqual(pyRun([{ path: "requirements/zz.txt", text: "mystery\n" }], src), QUIET);
});

/* ---------------- item 4: `from x import *` with an unresolved project module ---------------- */
test("XW39B-4: `from helpers import *` (a project name, no file found) makes an unknown name unresolved (it was silent)", () => {
  const req: F = { path: "requirements.txt", text: "flask\n" };
  const helpers: F = { path: "lib/helpers.py", text: `import subprocess\n\ndef run_ping(h):\n    subprocess.run("ping " + h, shell=True)\n` };
  const py = (call: string): F => ({ path: "app/views.py", text: `from flask import Flask, request\nfrom helpers import *\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return ${call}\n` });
  assert.deepEqual(at(mapFiles([req, py("run_ping(h)"), helpers])), LISTED);
  assert.deepEqual(at(mapFiles([req, py(`run_ping("x")`), helpers])), QUIET);
  assert.deepEqual(at(mapFiles([req, py("len(h)"), helpers])), QUIET);
});

/* ---------------- item 6: names from unknown Python imports are never built-in classes ---------------- */
test("XW39B-6: a base named like a built-in class but imported from an unknown module is listed (it was quiet)", () => {
  assert.deepEqual(pyRun(reqs("flask\n"), cls("from mystery.views import Exception", "Exception")).skipped, ["calls_unread"]);
  assert.deepEqual(pyRun(reqs("flask\n"), cls("from mystery.views import Thing as dict", "dict")).skipped, ["calls_unread"]);
  assert.deepEqual(pyRun(reqs("flask\n"), cls("from mystery.views import Exception", "Exception"), `"x"`), QUIET);
  // twins: the real built-in, and a declared library
  assert.deepEqual(pyRun(reqs("flask\n"), cls("", "Exception")), QUIET);
  assert.deepEqual(pyRun(reqs("flask\nmystery\n"), cls("from mystery.views import Exception", "Exception")), QUIET);
});

/* ---------------- leftover: project-name check only when the project file defines the name ---------------- */
test("XW39B-leftover: a stdlib / declared module sharing a project file's name is library unless that file defines the name", () => {
  const own = (src: string): F => ({ path: "utils/logging.py", text: src });
  // utils/logging.py exists but does not define Handler: logging.Handler is the standard library (it was listed)
  assert.deepEqual(pyRun(reqs("flask\n"), cls("from logging import Handler", "Handler"), "h", [own("def setup():\n    pass\n")]), QUIET);
  // it defines Handler: either may be meant: listed
  assert.deepEqual(pyRun(reqs("flask\n"), cls("from logging import Handler", "Handler"), "h", [own("class Handler:\n    pass\n")]).skipped, ["calls_unread"]);
  assert.deepEqual(pyRun(reqs("flask\n"), cls("from logging import Handler", "Handler"), `"x"`, [own("class Handler:\n    pass\n")]), QUIET);
  // a module that is neither stdlib nor declared but names a project file stays unresolved, defined there or not (XW39-6)
  const helpers: F = { path: "lib/helpers.py", text: "def other():\n    pass\n" };
  assert.deepEqual(pyRun(reqs("flask\n"), cls("from helpers import Base", "Base"), "h", [helpers]).skipped, ["calls_unread"]);
});

/* ---------------- item 1: the blind (> 1 MiB) branch skips only an exact list, and only when not redefined ---------------- */
test("XW39B-1: over 1 MiB: a helper named like a built-in, or a built-in outside the exact list, is listed", () => {
  const pkg: F = { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0" } }) };
  const pad = `/* ${"x".repeat(1_200_000)} */\n`;
  const js = (head: string, call: string): F => ({ path: "src/server.js", text: `import express from "express";\n${head}\nconst app = express();\napp.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(${call});\n});\n${pad}` });
  // a same-file helper shadowing a built-in (it was quiet)
  assert.ok(listed(at(mapFiles([pkg, js("function parseInt(h) { return h; }", "parseInt(h)")]))));
  assert.ok(listed(at(mapFiles([pkg, js("const String = (h) => h;", "String(h)")]))));
  // a runtime global that is not in the side-effect-free list (it was quiet)
  assert.ok(listed(at(mapFiles([pkg, js("", "setTimeout(h)")]))));
  // twins: the exact list, not redefined
  assert.deepEqual(at(mapFiles([pkg, js("", "String(h)")])), QUIET);
  assert.deepEqual(at(mapFiles([pkg, js("", "parseInt(h)")])), QUIET);
  const req: F = { path: "requirements.txt", text: "flask\n" };
  const ppad = `# ${"x".repeat(1_200_000)}\n`;
  const py = (head: string, call: string): F => ({ path: "app.py", text: `from flask import Flask, request\n${head}\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return ${call}\n${ppad}` });
  assert.ok(listed(at(mapFiles([req, py("def str(h):\n    return h\n", "str(h)")]))));
  assert.ok(listed(at(mapFiles([req, py("from helpers import len", "len(h)")]))));
  assert.ok(listed(at(mapFiles([req, py("", "getattr(h, \"x\")")]))));
  // output functions (Python print, Ruby puts: XW39-7) write to stdout only: on the list, like str / len
  assert.deepEqual(at(mapFiles([req, py("", "print(h)")])), QUIET);
  assert.deepEqual(at(mapFiles([req, py("", "str(h)")])), QUIET);
  assert.deepEqual(at(mapFiles([req, py("", "len(h)")])), QUIET);
});

/* ---------------- PHP helpers (as XW39-4/5) ---------------- */
const comp = (extra: Record<string, unknown> = {}): F => ({ path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, ...extra }) });
const PSR4 = { autoload: { "psr-4": { "App\\": "app/" } } };
const phpRoute = (call: string): F => ({
  path: "routes/web.php",
  text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nrequire_once __DIR__ . '/../app/Pinger.php';\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n`,
});
const phpRun = (head: string, base: string, files: F[] = [comp(PSR4)], arg = "$h", skipped: SkippedFile[] = [], truncated = false) =>
  at(mapFiles([...files, phpRoute(`(new Pinger(${arg}))->x`), { path: "app/Pinger.php", text: `<?php\n${head}\nclass Pinger extends ${base} {\n}\n` }], skipped, truncated));
const phpFiller = Array.from({ length: 300 }, (_, i): F => ({ path: `lib/F${String(i).padStart(3, "0")}.php`, text: `<?php\nnamespace Lib;\nfunction f${i}() { return 1; }\n` }));

/* ---------------- item 2: skipped paths and a truncated listing make the tables partial ---------------- */
test("XW39B-2: a skipped .php file (or a truncated listing) makes the PHP namespace scan partial", () => {
  const c = comp({ require: { "acme/widgets": "^1.0" }, ...PSR4 });
  // zz/Core/Thing.php (namespace Acme\Core) was skipped by the reader: vendor `acme` is no evidence any more
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c], "$h", skip("zz/Core/Thing.php")).skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c], "$h", [], true).skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c], "'x'", skip("zz/Core/Thing.php")), QUIET);
  // twins: nothing skipped (the vendor heuristic stands); a skipped non-PHP file changes nothing
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c]), QUIET);
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c], "$h", skip("assets/big.js")), QUIET);
});

/* ---------------- item 3: composer.lock prefix while partial; path packages ---------------- */
test("XW39B-3: while partial, a composer.lock prefix does not cover a class a project file may hold; path packages are no evidence", () => {
  const c = comp(PSR4);
  const lock = (dist?: Record<string, string>): F => ({ path: "composer.lock", text: JSON.stringify({ packages: [{ name: "acme/core", ...(dist ? { dist } : {}), autoload: { "psr-4": { "Acme\\Core\\": "src/" } } }] }) });
  const ownBase: F = { path: "zz/Core/Base.php", text: `<?php\nnamespace Acme\\Core;\nclass Base {}\n` };
  // partial (past the .php cap) and a project file ending in Base.php: may be the project's class: listed (it was quiet)
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c, lock(), ...phpFiller, ownBase]).skipped, ["calls_unread"]);
  // the same file skipped by the reader
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c, lock()], "$h", skip("zz/Core/Base.php")).skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c, lock(), ...phpFiller, ownBase], "'x'"), QUIET);
  // twins: partial with no such project path; a vendor/ path does not count
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c, lock(), ...phpFiller]), QUIET);
  // a project file named after the class whose namespace WAS read (a Laravel app's own Controller.php) does not count
  const illum: F = { path: "composer.lock", text: JSON.stringify({ packages: [{ name: "laravel/framework", autoload: { "psr-4": { "Illuminate\\": "src/Illuminate/" } } }] }) };
  const appCtl: F = { path: "app/Http/Controllers/Controller.php", text: `<?php\nnamespace App\\Http\\Controllers;\nabstract class Controller {}\n` };
  assert.deepEqual(phpRun(`use Illuminate\\Routing\\Controller;`, "Controller", [c, illum, appCtl, ...phpFiller]), QUIET);
  // a path package (in-repo code): its autoload prefix is no library evidence, partial or not (it was quiet)
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c, lock({ type: "path", url: "./packages/core" })]).skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c, lock({ type: "zip", url: "https://x/y.zip" })]), QUIET);
});

/* ---------------- item 5: PHP `use` clauses parsed in full ---------------- */
test("XW39B-5: PHP `use` with commas, aliases and brace groups is parsed; an unparsable use makes unqualified bases not library", () => {
  // `use A, B;` (it was ignored: `Exception` was then a built-in class)
  assert.deepEqual(phpRun(`use App\\Other, App\\Support\\Exception;`, "Exception").skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use App\\Other, App\\Support\\Thing as Exception;`, "Exception").skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use App\\{Other, Support\\Exception};`, "Exception").skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use App\\{Other, Support\\Thing as Exception,};`, "Exception").skipped, ["calls_unread"]);
  // consecutive `use` lines: the second was never read (the first match took the `;` the second needed)
  assert.deepEqual(phpRun(`use App\\Other;\nuse App\\Support\\Exception;`, "Exception").skipped, ["calls_unread"]);
  // unparsable: an unqualified base is not taken for a built-in
  assert.deepEqual(phpRun(`use App\\Support\\{Thing as};`, "Exception").skipped, ["calls_unread"]);
  assert.deepEqual(phpRun(`use App\\Support\\Exception;`, "Exception", undefined, "'x'"), QUIET);
  // twins: the global class through a comma list / group, a library through a group, `use function` binds no class
  assert.deepEqual(phpRun(`use App\\Other, Exception;`, "Exception"), QUIET);
  assert.deepEqual(phpRun(`use Illuminate\\Database\\{Eloquent\\Model, Query\\Builder};`, "Model"), QUIET);
  assert.deepEqual(phpRun(`use function App\\Support\\Exception;`, "Exception"), QUIET);
  // only statement-level imports: a trait `use` in a class body (lists, conflict blocks, odd clauses) and a closure's
  // `use ($x)` are not imports and never make the file's imports "unparsable"
  const pinger = (text: string, arg = "$h") => at(mapFiles([comp(PSR4), phpRoute(`(new Pinger(${arg}))->x`), { path: "app/Pinger.php", text }]));
  assert.deepEqual(pinger(`<?php\nclass Pinger extends Exception {\n    use HasFactory, Notifiable;\n    use A, B { A::x insteadof B; }\n    use Weird\\{Thing as};\n    public function f($x) { return function () use ($x) { return $x; }; }\n}\n`), QUIET);
  // a braced global `namespace { }` block: its `use` is an import (depth 1 inside the namespace brace)
  assert.deepEqual(pinger(`<?php\nnamespace {\nuse App\\Support\\Exception;\nclass Pinger extends Exception {\n}\n}\n`).skipped, ["calls_unread"]);
  assert.deepEqual(pinger(`<?php\nnamespace {\nuse Exception;\nclass Pinger extends Exception {\n}\n}\n`), QUIET);
});

test("XW39B-5: PHP `use` reading stays linear on a file of `use{}` with no `;`", { timeout: 60_000 }, () => {
  const route = phpRoute("(new Pinger($h))->x");
  const big: F = { ...route, text: route.text + "\nuse{}".repeat(90_000) };
  at(mapFiles([comp(PSR4), phpRoute("1"), { path: "app/Pinger.php", text: "<?php\nclass Pinger {}\n" }])); // warm-up
  const t0 = performance.now();
  at(mapFiles([comp(PSR4), big, { path: "app/Pinger.php", text: "<?php\nclass Pinger extends Exception {\n}\n" }]));
  const ms = performance.now() - t0;
  assert.ok(ms < 200, `took ${ms.toFixed(0)} ms`);
});

/* ---------------- C# helpers (as XW39-1/2) ---------------- */
const csproj: F = { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` };
const ctl = (usings: string, extra: string, call: string, path = "C.cs", base = " : ControllerBase"): F => ({
  path,
  text: `using System.Diagnostics;\nusing Microsoft.AspNetCore.Mvc;\n${usings}namespace App;\n[ApiController]\npublic class C${base}\n{\n${extra}    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        var s2 = ${call};\n        return Ok();\n    }\n}\n`,
});
const filler = (dir = "B") => Array.from({ length: 300 }, (_, i): F => ({ path: `${dir}/F${String(i).padStart(3, "0")}.cs`, text: `namespace App;\npublic class F${i} { }\n` }));
const field = `    private readonly ILogger _log;\n    public C(ILogger log) { _log = log; }\n`;

test("XW39B-2: a skipped .cs file (or a truncated listing) makes the C# type table partial", () => {
  // no using for ILogger, its file skipped by the reader: App.ILogger may be meant (it was quiet: the table was whole)
  assert.ok(listed(at(mapFiles([csproj, ctl("", field, "_log.LogInformation(h)")], skip("Zz/Other.cs")))));
  assert.ok(listed(at(mapFiles([csproj, ctl("", field, "_log.LogInformation(h)")], [], true))));
  assert.ok(listed(at(mapFiles([csproj, ctl("using Microsoft.Extensions.Logging;\n", field, "_log.LogInformation(h)")], skip("Zz/ILogger.cs")))));
  assert.deepEqual(at(mapFiles([csproj, ctl("", field, `_log.LogInformation("x")`)], skip("Zz/Other.cs"))), QUIET);
  // a matching using as the second of two consecutive lines is read
  assert.deepEqual(at(mapFiles([csproj, ctl("using System.Text;\nusing Microsoft.Extensions.Logging;\n", field, "_log.LogInformation(h)")], skip("Zz/Other.cs"))), QUIET);
  // twins: whole table; the matching using and the skipped file not named ILogger.cs
  assert.deepEqual(at(mapFiles([csproj, ctl("", field, "_log.LogInformation(h)")])), QUIET);
  assert.deepEqual(at(mapFiles([csproj, ctl("using Microsoft.Extensions.Logging;\n", field, "_log.LogInformation(h)")], skip("Zz/Other.cs"))), QUIET);
});

/* ---------------- item 9: CS_MEMBERS only with controller evidence ---------------- */
test("XW39B-9: past the cap, `Request.X(h)` counts as the controller's member only in a ControllerBase subclass", () => {
  const projReq: F = { path: "Zz/Http.cs", text: `using System.Diagnostics;\nnamespace App;\npublic static class Request\n{\n    public static string Send(string host)\n    {\n        Process.Start("/bin/sh", "-c ping " + host);\n        return "";\n    }\n}\n` };
  // the route is mapped without a ControllerBase base ([ApiController]): the case below tests the member rule
  assert.deepEqual(at(mapFiles([csproj, ctl("", "", `Process.Start(h)`, "C.cs", "")])).kinds, ["cmd_injection"]);
  // no ControllerBase: Request is App.Request (unread): listed (it was quiet)
  assert.ok(listed(at(mapFiles([csproj, ...filler(), ctl("", "", "Request.Send(h)", "C.cs", ""), projReq]))));
  assert.deepEqual(at(mapFiles([csproj, ...filler(), ctl("", "", `Request.Send("x")`, "C.cs", ""), projReq])), QUIET);
  // twin (it needs both usings of ctl() read: consecutive `using` lines were read every other one): in a ControllerBase subclass with the Mvc using, `Request` is the inherited property
  assert.deepEqual(at(mapFiles([csproj, ...filler(), ctl("", "", "Request.Send(h)"), projReq])), QUIET);
});

/* ---------------- item 10: usings from the nearest ancestor project only ---------------- */
test("XW39B-10: implicit / csproj / global usings come from the nearest ancestor .csproj only; comments masked; ambiguous -> unresolved", () => {
  const webImplicit = (path: string): F => ({ path, text: `<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>` });
  const plain = (path: string): F => ({ path, text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` });
  const c = (usings = "") => ctl(usings, field, "_log.LogInformation(h)", "Api/C.cs");
  // another project's ImplicitUsings (it was quiet)
  assert.ok(listed(at(mapFiles([webImplicit("Lib/Lib.csproj"), plain("Api/Api.csproj"), ...filler("Api/B"), c()]))));
  // another project's <Using Include> (it was quiet)
  assert.ok(listed(at(mapFiles([{ path: "Lib/Lib.csproj", text: `<Project><ItemGroup><Using Include="Microsoft.Extensions.Logging" /></ItemGroup></Project>` }, plain("Api/Api.csproj"), ...filler("Api/B"), c()]))));
  // another project's `global using` (it was quiet)
  assert.ok(listed(at(mapFiles([plain("Lib/Lib.csproj"), { path: "Lib/GlobalUsings.cs", text: "global using Microsoft.Extensions.Logging;\n" }, plain("Api/Api.csproj"), ...filler("Api/B"), c()]))));
  // a commented-out ImplicitUsings / global using (it was quiet)
  assert.ok(listed(at(mapFiles([{ path: "Api/Api.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"><!-- <ImplicitUsings>enable</ImplicitUsings> --></Project>` }, ...filler("Api/B"), c()]))));
  assert.ok(listed(at(mapFiles([plain("Api/Api.csproj"), { path: "Api/GlobalUsings.cs", text: "/* ; global using Microsoft.Extensions.Logging; */\n" }, ...filler("Api/B"), c()]))));
  // two projects in one folder: ambiguous (it was quiet)
  assert.ok(listed(at(mapFiles([webImplicit("Api/Api.csproj"), plain("Api/Api.Other.csproj"), ...filler("Api/B"), c()]))));
  assert.deepEqual(at(mapFiles([webImplicit("Lib/Lib.csproj"), plain("Api/Api.csproj"), ...filler("Api/B"), ctl("", field, `_log.LogInformation("x")`, "Api/C.cs")])), QUIET);
  // twins: the file's own project (ImplicitUsings, <Using>, a global using in that project, Directory.Build.props above it)
  assert.deepEqual(at(mapFiles([plain("Lib/Lib.csproj"), webImplicit("Api/Api.csproj"), ...filler("Api/B"), c()])), QUIET);
  assert.deepEqual(at(mapFiles([{ path: "Api/Api.csproj", text: `<Project><ItemGroup><Using Include="Microsoft.Extensions.Logging" /></ItemGroup></Project>` }, ...filler("Api/B"), c()])), QUIET);
  assert.deepEqual(at(mapFiles([plain("Api/Api.csproj"), { path: "Api/GlobalUsings.cs", text: "global using Microsoft.Extensions.Logging;\n" }, ...filler("Api/B"), c()])), QUIET);
  assert.deepEqual(at(mapFiles([{ path: "Directory.Build.props", text: `<Project><PropertyGroup><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>` }, plain("Api/Api.csproj"), ...filler("Api/B"), c()])), QUIET);
});

/* ---------------- item 8: the partial-table checks stay linear ---------------- */
test("XW39B-8: many framework-typed names in a file past the cap stay fast (memoised check, one Set)", { timeout: 60_000 }, () => {
  const many = Array.from({ length: 3000 }, (_, i) => `    private readonly ILogger _l${i};\n    public void M${i}() { Console.WriteLine(""); Path.Combine("a"); }\n`).join("");
  const files = Array.from({ length: 3000 }, (_, i): F => ({ path: `D${i}/X${i}.cs`, text: `namespace App;\npublic class X${i} { }\n` }));
  const t0 = performance.now();
  at(mapFiles([csproj, ...files, ctl("using Microsoft.Extensions.Logging;\n", many, `_l1.LogInformation("x")`)]));
  const ms = performance.now() - t0;
  assert.ok(ms < 5_000, `took ${ms.toFixed(0)} ms`);
});
