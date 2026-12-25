/**
 * CARD XW33 (25 Dec 2026): request input followed into a helper defined in ANOTHER file of the same project. Per
 * language: the sink in the other file is found; a literal argument stays quiet; a project import that cannot be read
 * is listed (calls_unread); an import cycle ends; a chain past MAX_XFILE_DEPTH file hops is listed (over_budget); a
 * library import is unchanged. Rules.md rule 1: never silent.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";
import { MAX_XFILES } from "../src/mapper/xfile.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});

/* ------------------------------------------------------------------ JavaScript / TypeScript ------------------------------------------------------------------ */
const pkg: F = { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0" } }) };
const js = (head: string, call: string): F => ({
  path: "src/server.js",
  text: `import express from "express";\n${head}\nconst app = express();\napp.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(${call});\n});\n`,
});
const jsHelper = (path: string, name = "runPing", extra = ""): F => ({
  path, text: `import { execSync } from "child_process";\n${extra}export function ${name}(host) {\n  return execSync("ping -c 1 " + host);\n}\n`,
});

test("js: a named import's helper in another file reaches a shell", () => {
  assert.deepEqual(at(mapFiles([pkg, js(`import { runPing } from "./lib/net";`, "runPing(h)"), jsHelper("src/lib/net.js")])), { kinds: ["cmd_injection"], skipped: [] });
});
test("js: the same call with a literal argument stays quiet", () => {
  assert.deepEqual(at(mapFiles([pkg, js(`import { runPing } from "./lib/net";`, `runPing("localhost")`), jsHelper("src/lib/net.js")])), { kinds: [], skipped: [] });
});
test("js: alias, namespace, default, require, a .js specifier for a .ts file, a barrel and a tsconfig path", () => {
  const cases: [string, string, F[]][] = [
    [`import { runPing as rp } from "./lib/net";`, "rp(h)", [jsHelper("src/lib/net.js")]],
    [`import * as net from "./lib/net";`, "net.runPing(h)", [jsHelper("src/lib/net.js")]],
    [`const net = require("./lib/net");`, "net.runPing(h)", [jsHelper("src/lib/net.js")]],
    [`const { runPing } = require("./lib/net");`, "runPing(h)", [jsHelper("src/lib/net.js")]],
    [`import ping from "./lib/net";`, "ping(h)", [{ path: "src/lib/net.js", text: `import { execSync } from "child_process";\nexport default function runPing(host) {\n  return execSync("ping -c 1 " + host);\n}\n` }]],
    [`import { runPing } from "./lib/net.js";`, "runPing(h)", [jsHelper("src/lib/net.ts")]],
    [`import { runPing } from "./lib";`, "runPing(h)", [{ path: "src/lib/index.ts", text: `export { runPing } from "./net";\n` }, jsHelper("src/lib/net.ts")]],
    [`import { runPing } from "./lib";`, "runPing(h)", [{ path: "src/lib/index.ts", text: `export * from "./other";\nexport * from "./net";\n` }, { path: "src/lib/other.ts", text: "export function other(a) { return a; }\n" }, jsHelper("src/lib/net.ts")]],
    [`import { runPing } from "@/lib/net";`, "runPing(h)", [{ path: "tsconfig.json", text: `{\n  // comment\n  "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["./src/*"], } }\n}\n` }, jsHelper("src/lib/net.ts")]],
  ];
  for (const [head, call, more] of cases) assert.deepEqual(at(mapFiles([pkg, js(head, call), ...more])), { kinds: ["cmd_injection"], skipped: [] }, head);
});
test("js: a project import that cannot be read is listed, never silent", () => {
  // the file is missing; the name is not a function the reader can line up (a value); an alias with no config
  const cases: [string, F[]][] = [
    [`import { runPing } from "./lib/missing";`, []],
    // (an arrow export is read since XW33B: a value the reader cannot line up stays listed)
    [`import { runPing } from "./lib/net";`, [{ path: "src/lib/net.js", text: `export const runPing = makeRunner("ping");\n` }]],
    [`import { runPing } from "@/lib/net";`, []],
  ];
  for (const [head, more] of cases) assert.deepEqual(at(mapFiles([pkg, js(head, "runPing(h)"), ...more])).skipped, ["calls_unread"], head);
  // ...but only when the call carries input
  assert.deepEqual(at(mapFiles([pkg, js(`import { runPing } from "./lib/missing";`, `runPing("x")`)])).skipped, []);
});
test("js: a library import is unchanged (not followed, not listed)", () => {
  assert.deepEqual(at(mapFiles([pkg, js(`import { escape } from "lodash";\nimport path from "node:path";`, "escape(path.basename(h))")])), { kinds: [], skipped: [] });
});
test("js: an import cycle between helper files ends and still finds the sink", () => {
  const a: F = { path: "src/a.js", text: `import { b } from "./b";\nimport { execSync } from "child_process";\nexport function a(x, n) { if (n) return b(x); return execSync("ls " + x); }\n` };
  const b: F = { path: "src/b.js", text: `import { a } from "./a";\nexport function b(x) { return a(x, 0); }\n` };
  // handler -> b -> a (two hops: the sink is found); a -> b again would be a third hop: listed, never looped
  assert.deepEqual(at(mapFiles([pkg, js(`import { b } from "./b";`, "b(h)"), a, b])), { kinds: ["cmd_injection"], skipped: ["over_budget"] });
});
test("js: a chain past two file hops is listed (over_budget); two hops are followed", () => {
  const c2: F = { path: "src/c.js", text: `import { d } from "./d";\nexport function c(x) { return d(x); }\n` };
  const d: F = jsHelper("src/d.js", "d");
  const b2: F = { path: "src/b.js", text: `import { c } from "./c";\nexport function b(x) { return c(x); }\n` };
  assert.deepEqual(at(mapFiles([pkg, js(`import { c } from "./c";`, "c(h)"), c2, d])), { kinds: ["cmd_injection"], skipped: [] });
  assert.deepEqual(at(mapFiles([pkg, js(`import { b } from "./b";`, "b(h)"), b2, c2, d])), { kinds: [], skipped: ["over_budget"] });
});
test("js: past the scan's cross-file budget the call is listed (over_budget)", () => {
  const many: F[] = [];
  let head = "", call = "";
  for (let i = 0; i <= MAX_XFILES; i++) { many.push({ path: `src/m${i}.js`, text: `export function f${i}(x) { return x; }\n` }); head += `import { f${i} } from "./m${i}";\n`; call += `f${i}(h) + `; }
  const r = mapFiles([pkg, js(head, call + "1"), ...many]);
  assert.deepEqual(at(r).skipped, ["over_budget"]);
});

/* ------------------------------------------------------------------ Python ------------------------------------------------------------------ */
const req: F = { path: "requirements.txt", text: "flask\n" };
const py = (head: string, call: string, path = "app/views.py"): F => ({
  path, text: `from flask import Flask, request\n${head}\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return ${call}\n`,
});
const pyHelper = (path: string, name = "run_ping", extra = ""): F => ({
  path, text: `import subprocess\n${extra}\ndef ${name}(host):\n    return subprocess.check_output("ping -c 1 " + host, shell=True)\n`,
});
const init: F = { path: "app/__init__.py", text: "" };

test("python: relative, parent-relative, package-absolute, submodule and aliased imports reach a shell", () => {
  const cases: [string, string, F[]][] = [
    ["from .net import run_ping", "run_ping(h)", [pyHelper("app/net.py")]],
    ["from .net import (\n    other,\n    run_ping as rp,\n)", "rp(h)", [pyHelper("app/net.py", "run_ping", "def other(a):\n    return a\n")]],
    ["from ..lib.net import run_ping", "run_ping(h)", [pyHelper("app/lib/net.py")]],
    ["from app.net import run_ping", "run_ping(h)", [pyHelper("app/net.py")]],
    ["from . import net", "net.run_ping(h)", [pyHelper("app/net.py")]],
    ["import app.net as net", "net.run_ping(h)", [pyHelper("app/net.py")]],
    ["from .net import *", "run_ping(h)", [pyHelper("app/net.py")]],
  ];
  for (const [head, call, more] of cases) {
    const files = head.startsWith("from ..") ? [req, py(head, call, "app/web/views.py"), init, { path: "app/web/__init__.py", text: "" }, ...more] : [req, py(head, call), init, ...more];
    assert.deepEqual(at(mapFiles(files)), { kinds: ["cmd_injection"], skipped: [] }, head);
  }
});
test("python: a literal argument stays quiet", () => {
  assert.deepEqual(at(mapFiles([req, py("from .net import run_ping", `run_ping("localhost")`), init, pyHelper("app/net.py")])), { kinds: [], skipped: [] });
});
test("python: a project import that cannot be read is listed; a library import is unchanged", () => {
  assert.deepEqual(at(mapFiles([req, py("from .missing import run_ping", "run_ping(h)"), init])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([req, py("from .net import run_ping", "run_ping(h)"), init, { path: "app/net.py", text: "run_ping = lambda host: host\n" }])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([req, py("from app.nothere import run_ping", "run_ping(h)"), init])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([req, py("from markupsafe import escape\nimport shlex", "escape(shlex.quote(h))"), init])), { kinds: [], skipped: [] });
});
test("python: an import cycle ends; a chain past two file hops is listed", () => {
  const a: F = { path: "app/a.py", text: "import subprocess\nfrom .b import b\n\ndef a(x, n):\n    if n:\n        return b(x)\n    return subprocess.check_output(\"ls \" + x, shell=True)\n" };
  const b: F = { path: "app/b.py", text: "from .a import a\n\ndef b(x):\n    return a(x, 0)\n" };
  assert.deepEqual(at(mapFiles([req, py("from .b import b", "b(h)"), init, a, b])), { kinds: ["cmd_injection"], skipped: ["over_budget"] });
  const c: F = { path: "app/c.py", text: "from .d import d\n\ndef c(x):\n    return d(x)\n" };
  const b2: F = { path: "app/b.py", text: "from .c import c\n\ndef b(x):\n    return c(x)\n" };
  assert.deepEqual(at(mapFiles([req, py("from .b import b", "b(h)"), init, b2, c, pyHelper("app/d.py", "d")])), { kinds: [], skipped: ["over_budget"] });
});

/* ------------------------------------------------------------------ Go, PHP, Ruby ------------------------------------------------------------------ */
const goMod: F = { path: "go.mod", text: "module example.com/shop\n\ngo 1.22\n" };
const goMain = (imp: string, call: string): F => ({
  path: "main.go",
  text: `package main\n\nimport (\n\t"net/http"\n${imp}\n)\n\nfunc main() {\n\thttp.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {\n\t\th := r.URL.Query().Get("h")\n\t\tw.Write(${call})\n\t})\n}\n`,
});
const goHelper = (path: string, pkgName: string, name: string): F => ({
  path, text: `package ${pkgName}\n\nimport "os/exec"\n\nfunc ${name}(host string) []byte {\n\tout, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()\n\treturn out\n}\n`,
});
test("go: a helper in another file of the same package, and in a package of the same module", () => {
  assert.deepEqual(at(mapFiles([goMod, goMain("", "runPing(h)"), goHelper("ping.go", "main", "runPing")])).kinds, ["cmd_injection"]);
  assert.deepEqual(at(mapFiles([goMod, goMain(`\t"example.com/shop/internal/net"`, "net.RunPing(h)"), goHelper("internal/net/ping.go", "net", "RunPing")])).kinds, ["cmd_injection"]);
  assert.deepEqual(at(mapFiles([goMod, goMain("", `runPing("localhost")`), goHelper("ping.go", "main", "runPing")])), { kinds: [], skipped: [] });
  assert.deepEqual(at(mapFiles([goMod, goMain(`\t"example.com/shop/internal/gone"`, "gone.RunPing(h)")])).skipped, ["calls_unread"]);
});

const php = (head: string, call: string): F => ({
  path: "routes/web.php",
  text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${head}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n`,
});
const phpHelper: F = { path: "app/lib/net.php", text: "<?php\nfunction run_ping($host) {\n    return shell_exec('ping -c 1 ' . $host);\n}\n" };
const slim: F = { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" } }) };
test("php: a function from a required file", () => {
  const r = mapFiles([slim, php("require_once __DIR__ . '/../app/lib/net.php';", "run_ping($h)"), phpHelper]);
  assert.deepEqual(at(r).kinds, ["cmd_injection"], JSON.stringify(r.localSkipped));
  assert.deepEqual(at(mapFiles([slim, php("require_once __DIR__ . '/../app/lib/net.php';", "run_ping('localhost')"), phpHelper])), { kinds: [], skipped: [] });
});

const gem: F = { path: "Gemfile", text: "source 'https://rubygems.org'\ngem 'sinatra'\n" };
const rb = (call: string): F => ({ path: "app.rb", text: `require 'sinatra'\nrequire_relative 'lib/net'\n\nget "/x" do\n  h = params[:h]\n  ${call}\nend\n` });
const rbHelper: F = { path: "lib/net.rb", text: "def run_ping(host)\n  `ping -c 1 #{host}`\nend\n" };
test("ruby: a method from a require_relative file", () => {
  assert.deepEqual(at(mapFiles([gem, rb("run_ping(h)"), rbHelper])).kinds, ["cmd_injection"]);
  assert.deepEqual(at(mapFiles([gem, rb(`run_ping("localhost")`), rbHelper])), { kinds: [], skipped: [] });
});

test("a class from another file is treated as a type, as in the same file (not followed, not listed)", () => {
  assert.deepEqual(at(mapFiles([req, py("from .forms import PingForm", "str(PingForm(h))"), init, { path: "app/forms.py", text: "class PingForm:\n    def __init__(self, data):\n        self.data = data\n" }])), { kinds: [], skipped: [] });
  assert.deepEqual(at(mapFiles([pkg, js(`import { User } from "./models/user";`, "String(new User(h))"), { path: "src/models/user.js", text: "export class User {\n  constructor(name) { this.name = name; }\n}\n" }])), { kinds: [], skipped: [] });
});

test("a method on an imported project object or class: followed when defined there, else listed", () => {
  const repo: F = { path: "app/repo.py", text: "import subprocess\n\nclass UserRepo:\n    @classmethod\n    def ping(cls, host):\n        return subprocess.check_output(\"ping \" + host, shell=True)\n" };
  assert.deepEqual(at(mapFiles([req, py("from .repo import UserRepo", "UserRepo.ping(h)"), init, repo])), { kinds: ["cmd_injection"], skipped: [] });
  const lit: F = { path: "src/repo.js", text: "export const userRepo = {\n  findById(id) { return db.query(\"SELECT * FROM u WHERE id = \" + id); },\n};\n" };
  assert.deepEqual(at(mapFiles([pkg, js(`import { userRepo } from "./repo";`, "userRepo.findById(h)"), lit])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([pkg, js(`import { userRepo } from "./repo";`, `userRepo.findById("1")`), lit])), { kinds: [], skipped: [] });
});

test("many calls into a large imported file stay fast (each import resolved once)", { timeout: 30_000 }, () => {
  const big: F = { path: "src/models/user.js", text: "export default class User {}\n" + "// x\nconst pad = 1;\n".repeat(20_000) };
  const t0 = Date.now();
  const r = mapFiles([pkg, js(`import User from "./models/user";`, "[" + "String(new User(h)), ".repeat(5_000) + "1]"), big]);
  assert.ok(Date.now() - t0 < 10_000, `took ${Date.now() - t0} ms`);
  assert.deepEqual(at(r).skipped, []);
});
