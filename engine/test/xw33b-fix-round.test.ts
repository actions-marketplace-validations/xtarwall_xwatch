/**
 * CARD XW33B (25 Dec 2026): the fix round on PR #35 (REVIEW-AUTO-XW33.md items 1-7) and the JS bound-function index.
 * Each item: a case that was silent or wrong before the fix, and its quiet twin (a literal argument, a library or
 * built-in call). Rules.md rule 1: unsure is listed, never silent; library / built-in calls are not listed.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { mapFiles, mapRepo, type MapResult } from "../src/mapper/map.ts";
import { jsImports, stripJsonc } from "../src/mapper/xfile.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const HIT = { kinds: ["cmd_injection"], skipped: [] };
const QUIET = { kinds: [], skipped: [] };

const pkg: F = { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0", lodash: "4.17.21" } }) };
const js = (head: string, call: string, path = "src/server.ts"): F => ({
  path,
  text: `import express from "express";\n${head}\nconst app = express();\napp.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(${call});\n});\n`,
});
const jsHelper = (path: string, name = "runPing"): F => ({
  path, text: `import { execSync } from "child_process";\nexport function ${name}(host) {\n  return execSync("ping -c 1 " + host);\n}\n`,
});

/* ------------------------------------------------------------------ item 1: tsconfig / jsconfig in production ------------------------------------------------------------------ */
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-xw33b-")));
after(() => rmSync(tmp, { recursive: true, force: true }));
function repo(name: string, files: F[]): string {
  const dir = join(tmp, name);
  for (const f of files) { mkdirSync(join(dir, dirname(f.path)), { recursive: true }); writeFileSync(join(dir, f.path), f.text); }
  const g = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", dir, ...a], { encoding: "utf8" });
  g("init", "-q", "-b", "main"); g("add", "-A", "-f"); g("commit", "-qm", "fixture");
  return dir;
}
// JSONC with a `/*` inside a string key, a block comment, a line comment and trailing commas; `paths` in the base it extends
const tsBase: F = { path: "tsconfig.base.json", text: `{\n  "compilerOptions": {\n    "baseUrl": ".",\n    "paths": { "@/*": ["./src/*"], } /* app aliases */,\n  },\n}\n` };
const tsMain: F = { path: "tsconfig.json", text: `// the app\n{\n  "extends": "./tsconfig.base.json",\n  "compilerOptions": { "strict": true, "outDir": "https://example.invalid/not-a-comment" },\n}\n` };
test("item 1: a tsconfig `paths` alias (JSONC, extends) is followed through the real repo scan (mapRepo)", async () => {
  const dir = repo("ts-alias", [pkg, tsBase, tsMain, js(`import { runPing } from "@/lib/net";`, "runPing(h)"), jsHelper("src/lib/net.ts")]);
  assert.deepEqual(at(await mapRepo(dir)), HIT);
});
test("item 1: the same scan with a literal argument stays quiet", async () => {
  const dir = repo("ts-alias-quiet", [pkg, tsBase, tsMain, js(`import { runPing } from "@/lib/net";`, `runPing("localhost")`), jsHelper("src/lib/net.ts")]);
  assert.deepEqual(at(await mapRepo(dir)), QUIET);
});
test("item 1: JSONC is stripped string-aware", () => {
  assert.deepEqual(JSON.parse(stripJsonc(tsBase.text)), { compilerOptions: { baseUrl: ".", paths: { "@/*": ["./src/*"] } } });
  assert.deepEqual(JSON.parse(stripJsonc(`{"a": "x // y", "b": "/* z */", "c": [1, 2,],}`)), { a: "x // y", b: "/* z */", c: [1, 2] });
});
test("item 1: a config that cannot be read lists a non-dependency specifier; a dependency or built-in stays a library", () => {
  const broken: F[] = [
    { path: "tsconfig.json", text: `{ "extends": "@tsconfig/node20/tsconfig.json", "compilerOptions": { "baseUrl": "." } }` },
    { path: "tsconfig.json", text: `{ "compilerOptions": { "paths": { "@/*": ["./src/*"] } ` }, // unparsable
  ];
  for (const cfg of broken) {
    assert.deepEqual(at(mapFiles([pkg, cfg, js(`import { runPing } from "netkit/ping";`, "runPing(h)")])).skipped, ["calls_unread"], cfg.text);
    assert.deepEqual(at(mapFiles([pkg, cfg, js(`import { escape } from "lodash";\nimport { basename } from "node:path";`, "escape(basename(h))")])), QUIET, cfg.text);
  }
  // a config that reads fine: a non-dependency specifier that no alias names is a library (unchanged)
  assert.deepEqual(at(mapFiles([pkg, tsBase, tsMain, js(`import { runPing } from "netkit/ping";`, "runPing(h)")])), QUIET);
});

/* ------------------------------------------------------------------ item 2: wildcards that cannot be read; wildcards of wildcards ------------------------------------------------------------------ */
const req: F = { path: "requirements.txt", text: "flask\n" };
const init: F = { path: "app/__init__.py", text: "" };
const py = (head: string, call: string, path = "app/views.py"): F => ({
  path, text: `from flask import Flask, request\n${head}\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return ${call}\n`,
});
const pyHelper = (path: string, name = "run_ping"): F => ({
  path, text: `import subprocess\n\ndef ${name}(host):\n    return subprocess.check_output("ping -c 1 " + host, shell=True)\n`,
});
test("item 2: a wildcard import of a missing project module lists a call it may define; built-ins stay quiet", () => {
  assert.deepEqual(at(mapFiles([req, init, py("from .gone import *", "run_ping(h)")])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([req, init, py("from .gone import *", "str(len(h))")])), QUIET);
  assert.deepEqual(at(mapFiles([req, init, py("from .gone import *", `run_ping("localhost")`)])), QUIET);
});
test("item 2: a wildcard of a wildcard is followed", () => {
  const mid: F = { path: "app/mid.py", text: "from .net import *\n" };
  assert.deepEqual(at(mapFiles([req, init, py("from .mid import *", "run_ping(h)"), mid, pyHelper("app/net.py")])), HIT);
  assert.deepEqual(at(mapFiles([req, init, py("from .mid import *", `run_ping("x")`), mid, pyHelper("app/net.py")])), QUIET);
  // a barrel of barrels in JS
  const files = [pkg, js(`import { runPing } from "./lib";`, "runPing(h)"), { path: "src/lib/index.ts", text: `export * from "./inner";\n` }, { path: "src/lib/inner/index.ts", text: `export * from "../net";\n` }, jsHelper("src/lib/net.ts")];
  assert.deepEqual(at(mapFiles(files)), HIT);
});
test("item 2: a required PHP file that is missing lists a call it may define; built-ins and the Composer autoloader do not", () => {
  const slim: F = { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" } }) };
  const php = (head: string, call: string): F => ({
    path: "routes/web.php",
    text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${head}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n`,
  });
  assert.deepEqual(at(mapFiles([slim, php("require_once __DIR__ . '/../app/lib/gone.php';", "run_ping($h)")])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([slim, php("require_once __DIR__ . '/../app/lib/gone.php';", "trim(htmlspecialchars($h))")])), QUIET);
  assert.deepEqual(at(mapFiles([slim, php("require __DIR__ . '/../vendor/autoload.php';", "run_ping($h)")])), QUIET);
});

/* ------------------------------------------------------------------ item 3: Python `import a.b` dotted calls ------------------------------------------------------------------ */
test("item 3: `import app.net` then `app.net.run_ping(h)` is followed; a literal stays quiet", () => {
  assert.deepEqual(at(mapFiles([req, init, py("import app.net", "app.net.run_ping(h)"), pyHelper("app/net.py")])), HIT);
  assert.deepEqual(at(mapFiles([req, init, py("import app.net", `app.net.run_ping("x")`), pyHelper("app/net.py")])), QUIET);
  assert.deepEqual(at(mapFiles([req, init, py("import app.net", "app.net.other(h)"), pyHelper("app/net.py")])).skipped, ["calls_unread"]);
  // a library dotted import is unchanged
  assert.deepEqual(at(mapFiles([req, init, py("import os.path", "os.path.basename(h)")])), QUIET);
});
test("item 3: a method on a default-imported project object that the reader cannot see is listed", () => {
  const obj: F = { path: "src/repo.ts", text: "export default {\n  findById(id) { return id; },\n};\n" };
  assert.deepEqual(at(mapFiles([pkg, js(`import repo from "./repo";`, "repo.findById(h)"), obj])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([pkg, js(`import repo from "./repo";`, `repo.findById("1")`), obj])), QUIET);
});

/* ------------------------------------------------------------------ item 4: Go dot imports and package clauses ------------------------------------------------------------------ */
const goMod: F = { path: "go.mod", text: "module example.com/shop\n\ngo 1.22\n" };
const goMain = (imp: string, call: string): F => ({
  path: "main.go",
  text: `package main\n\nimport (\n\t"net/http"\n${imp}\n)\n\nfunc main() {\n\thttp.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {\n\t\th := r.URL.Query().Get("h")\n\t\tw.Write(${call})\n\t})\n}\n`,
});
const goHelper = (path: string, pkgName: string, name: string): F => ({
  path, text: `package ${pkgName}\n\nimport "os/exec"\n\nfunc ${name}(host string) []byte {\n\tout, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()\n\treturn out\n}\n`,
});
test("item 4: a Go dot import puts the package's functions in scope", () => {
  assert.deepEqual(at(mapFiles([goMod, goMain(`\t. "example.com/shop/internal/net"`, "RunPing(h)"), goHelper("internal/net/ping.go", "net", "RunPing")])).kinds, ["cmd_injection"]);
  assert.deepEqual(at(mapFiles([goMod, goMain(`\t. "example.com/shop/internal/net"`, `RunPing("x")`), goHelper("internal/net/ping.go", "net", "RunPing")])), QUIET);
  assert.deepEqual(at(mapFiles([goMod, goMain(`\t. "example.com/shop/internal/gone"`, "RunPing(h)")])).skipped, ["calls_unread"]);
});
test("item 4: an unaliased Go import is named by the target's package clause", () => {
  assert.deepEqual(at(mapFiles([goMod, goMain(`\t"example.com/shop/internal/go-netx"`, "netx.RunPing(h)"), goHelper("internal/go-netx/ping.go", "netx", "RunPing")])).kinds, ["cmd_injection"]);
  assert.deepEqual(at(mapFiles([goMod, goMain(`\t"example.com/shop/pkg/v2"`, "pkg.RunPing(h)"), goHelper("pkg/v2/ping.go", "pkg", "RunPing")])).kinds, ["cmd_injection"]);
  assert.deepEqual(at(mapFiles([goMod, goMain(`\t"example.com/shop/internal/go-netx"`, `netx.RunPing("x")`), goHelper("internal/go-netx/ping.go", "netx", "RunPing")])), QUIET);
});

/* ------------------------------------------------------------------ item 5: the import reader is linear ------------------------------------------------------------------ */
test("item 5: an import followed by 100 KB of blanks (many times) reads in linear time", { timeout: 30_000 }, () => {
  const blanks = " ".repeat(100_000);
  const evil = ("import" + blanks + "a" + blanks + "\n").repeat(20) + "import {" + " a,".repeat(30_000) + "\n";
  const t0 = Date.now();
  jsImports(evil, evil);
  // the same shape inside a helper file the scan reads (under the per-file size cap)
  const one = "import" + blanks + "a" + blanks + "\n";
  const r = mapFiles([pkg, js(`import { runPing } from "./lib/net";`, "runPing(h)"), { path: "src/lib/net.ts", text: one + jsHelper("x").text.replace("export function x", "export function runPing") }]);
  assert.ok(Date.now() - t0 < 3_000, `took ${Date.now() - t0} ms`);
  assert.deepEqual(at(r), HIT);
  assert.deepEqual(jsImports(`import a, { b as c } from "./x";\nimport type { T } from "./t";\nimport * as ns from './y'`, "x".repeat(200)).map((m) => m.spec), ["./x", "./y"]);
});

/* ------------------------------------------------------------------ item 6: Ruby bare calls across files ------------------------------------------------------------------ */
const gem: F = { path: "Gemfile", text: "source 'https://rubygems.org'\ngem 'sinatra'\n" };
const rb = (call: string, req = "lib/net"): F => ({ path: "app.rb", text: `require 'sinatra'\nrequire_relative '${req}'\n\nget "/x" do\n  h = params[:h]\n  ${call}\nend\n` });
const rbHelper: F = { path: "lib/net.rb", text: "def run_ping(host)\n  `ping -c 1 #{host}`\nend\n" };
test("item 6: a Ruby call without brackets to a require_relative method is followed", () => {
  assert.deepEqual(at(mapFiles([gem, rb("run_ping h"), rbHelper])).kinds, ["cmd_injection"]);
  assert.deepEqual(at(mapFiles([gem, rb("x = run_ping h"), rbHelper])).kinds, ["cmd_injection"]);
  assert.deepEqual(at(mapFiles([gem, rb(`run_ping "localhost"`), rbHelper])), QUIET);
});
test("item 6: a bare call into a missing require_relative file is listed; an ambiguous argument is listed", () => {
  assert.deepEqual(at(mapFiles([gem, rb("run_ping h", "lib/gone")])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([gem, rb("puts h", "lib/gone")])), QUIET);
  assert.deepEqual(at(mapFiles([gem, rb("run_ping -h"), rbHelper])).skipped, ["over_budget"]);
  assert.deepEqual(at(mapFiles([gem, rb("run_ping -h", "lib/gone")])).skipped, ["calls_unread"]);
});

/* ------------------------------------------------------------------ item 7: types beside values; classes whose constructor makes calls ------------------------------------------------------------------ */
test("item 7: a type of the same name does not hide a value binding", () => {
  const f: F = { path: "src/lib/net.ts", text: `export type runPing = (h: string) => Buffer;\nexport const runPing = makeRunner("ping");\n` };
  assert.deepEqual(at(mapFiles([pkg, js(`import { runPing } from "./lib/net";`, "runPing(h)"), f])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([pkg, js(`import { runPing } from "./lib/net";`, `runPing("x")`), f])), QUIET);
});
test("item 7: a class whose constructor makes calls is followed; one that only stores values stays inert", () => {
  const pinger: F = { path: "src/pinger.ts", text: `import { execSync } from "child_process";\nexport class Pinger {\n  out: Buffer;\n  constructor(host: string) {\n    this.out = execSync("ping -c 1 " + host);\n  }\n}\n` };
  assert.deepEqual(at(mapFiles([pkg, js(`import { Pinger } from "./pinger";`, "String(new Pinger(h).out)"), pinger])), HIT);
  assert.deepEqual(at(mapFiles([pkg, js(`import { Pinger } from "./pinger";`, `String(new Pinger("x").out)`), pinger])), QUIET);
  const form: F = { path: "app/forms.py", text: "import subprocess\n\nclass PingForm:\n    def __init__(self, data):\n        self.out = subprocess.check_output(\"ping \" + data, shell=True)\n" };
  assert.deepEqual(at(mapFiles([req, init, py("from .forms import PingForm", "str(PingForm(h).out)"), form])), HIT);
  const plain: F = { path: "app/forms.py", text: "class PingForm:\n    def __init__(self, data):\n        self.data = data\n" };
  assert.deepEqual(at(mapFiles([req, init, py("from .forms import PingForm", "str(PingForm(h))"), plain])), QUIET);
});

/* ------------------------------------------------------------------ JS bound functions (arrow / function expressions) ------------------------------------------------------------------ */
test("js: arrow and function-expression helpers are followed in the same file and across files", () => {
  const arrowFile: F = { path: "src/lib/net.ts", text: `import { execSync } from "child_process";\nexport const runPing = (host: string) => execSync("ping -c 1 " + host);\n` };
  const blockFile: F = { path: "src/lib/net.ts", text: `import { execSync } from "child_process";\nexport const runPing = async (host) => {\n  return execSync("ping -c 1 " + host);\n};\n` };
  const cjs: F = { path: "src/lib/net.js", text: `const { execSync } = require("child_process");\nconst runPing = function (host) {\n  return execSync("ping -c 1 " + host);\n};\nmodule.exports = { runPing };\n` };
  for (const f of [arrowFile, blockFile]) {
    assert.deepEqual(at(mapFiles([pkg, js(`import { runPing } from "./lib/net";`, "runPing(h)"), f])), HIT, f.text);
    assert.deepEqual(at(mapFiles([pkg, js(`import { runPing } from "./lib/net";`, `runPing("x")`), f])), QUIET, f.text);
  }
  assert.deepEqual(at(mapFiles([pkg, js(`const { runPing } = require("./lib/net");`, "runPing(h)", "src/server.js"), cjs])), HIT);
  // same file
  const same = js(`import { execSync } from "child_process";\nconst runPing = (host) => execSync("ping -c 1 " + host);`, "runPing(h)");
  assert.deepEqual(at(mapFiles([pkg, same])), HIT);
  assert.deepEqual(at(mapFiles([pkg, js(`import { execSync } from "child_process";\nconst runPing = (host) => execSync("ping -c 1 " + host);`, `runPing("x")`)])), QUIET);
  // a parenthesised value is not a function
  assert.deepEqual(at(mapFiles([pkg, js(`const size = (1 + 2);`, "String(size)")])), QUIET);
});
