/**
 * CARD XW33C (25 Dec 2026): the last fix round on PR #35 (automatic review on the XW33B push).
 * Each item: a case that was slow, silent or wrong before the fix, and its quiet twin. Rules.md rule 1: unsure is
 * listed, never silent; library / built-in calls are not listed.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";
import { makeLinker, isBuiltin, declaredNames } from "../src/mapper/xfile.ts";
import type { HelperFile } from "../src/mapper/sinks.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const HIT = { kinds: ["cmd_injection"], skipped: [] };
const QUIET = { kinds: [], skipped: [] };
const pkg: F = { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0" } }) };
const js = (head: string, call: string, path = "src/server.ts", tail = ""): F => ({
  path,
  text: `import express from "express";\n${head}\nconst app = express();\napp.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(${call});\n});\n${tail}`,
});

/* ------------------------------------------------------------------ item 1: no ambiguous blank runs in the JS definition patterns ------------------------------------------------------------------ */
test("item 1: `function` / `= function` followed by long blank runs indexes in linear time", { timeout: 60_000 }, () => {
  const blanks = " ".repeat(60_000);
  const tail = `function${blanks};\nconst a = function${blanks};\nexports.b = async function${blanks};\n`;
  const t0 = Date.now();
  const r = mapFiles([pkg, js(`import { execSync } from "child_process";\nfunction runPing(host) { return execSync("ping " + host); }`, "runPing(h)", "src/server.ts", tail)]);
  assert.ok(Date.now() - t0 < 3_000, `took ${Date.now() - t0} ms`);
  assert.deepEqual(at(r), HIT);
});
test("item 1: generator helpers are still indexed (`function* f`, `function *f`, `= function* (`)", () => {
  for (const def of ["function* runPing(host) {", "function *runPing(host) {", "const runPing = function* (host) {", "const runPing = function *named(host) {"]) {
    const f = js(`import { execSync } from "child_process";\n${def}\n  yield execSync("ping " + host);\n}`, "String(Array.from(runPing(h)))");
    assert.deepEqual(at(mapFiles([pkg, f])), HIT, def);
    assert.deepEqual(at(mapFiles([pkg, js(`import { execSync } from "child_process";\n${def}\n  yield execSync("ping " + host);\n}`, `String(Array.from(runPing("x")))`)])), QUIET, def);
  }
});

/* ------------------------------------------------------------------ item 2: classes with no constructor of their own; the body brace ------------------------------------------------------------------ */
test("item 2: a JS class with no constructor that extends another follows the base, or is listed", () => {
  const same: F = { path: "src/pinger.ts", text: `import { execSync } from "child_process";\nclass Base {\n  out: Buffer;\n  constructor(host: string) {\n    this.out = execSync("ping -c 1 " + host);\n  }\n}\nexport class Pinger extends Base {}\n` };
  assert.deepEqual(at(mapFiles([pkg, js(`import { Pinger } from "./pinger";`, "String(new Pinger(h).out)"), same])), HIT);
  assert.deepEqual(at(mapFiles([pkg, js(`import { Pinger } from "./pinger";`, `String(new Pinger("x").out)`), same])), QUIET);
  const far: F = { path: "src/pinger.ts", text: `import { Base } from "./base";\nexport class Pinger extends Base {\n  kind = "ping";\n}\n` };
  assert.deepEqual(at(mapFiles([pkg, js(`import { Pinger } from "./pinger";`, "String(new Pinger(h))"), far])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([pkg, js(`import { Pinger } from "./pinger";`, `String(new Pinger("x"))`), far])), QUIET);
  // quiet twins: `implements` only, and a plain class with no constructor, stay inert
  const impl: F = { path: "src/pinger.ts", text: `import type { Thing } from "./thing";\nexport class Pinger implements Thing {\n  kind = "ping";\n}\n` };
  assert.deepEqual(at(mapFiles([pkg, js(`import { Pinger } from "./pinger";`, "String(new Pinger(h))"), impl])), QUIET);
});
test("item 2: the class body brace is found after generics and heritage", () => {
  const box: F = { path: "src/box.ts", text: `import { execSync } from "child_process";\nexport class Box<T extends { id: string }> {\n  out: Buffer;\n  constructor(v: T) {\n    this.out = execSync("ping " + v);\n  }\n}\n` };
  assert.deepEqual(at(mapFiles([pkg, js(`import { Box } from "./box";`, "String(new Box(h).out)"), box])), HIT);
  assert.deepEqual(at(mapFiles([pkg, js(`import { Box } from "./box";`, `String(new Box("x").out)`), box])), QUIET);
  const plain: F = { path: "src/box.ts", text: `export class Box<T extends { id: string }, U = () => void> implements Holder<{ v: T }> {\n  constructor(public v: T) {}\n}\n` };
  assert.deepEqual(at(mapFiles([pkg, js(`import { Box } from "./box";`, "String(new Box(h).v)"), plain])), QUIET);
});
const req: F = { path: "requirements.txt", text: "flask\n" };
const init: F = { path: "app/__init__.py", text: "" };
const py = (head: string, call: string): F => ({
  path: "app/views.py", text: `from flask import Flask, request\n${head}\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return ${call}\n`,
});
test("item 2: a Python class with no __init__ and a base other than object follows the base, or is listed", () => {
  const same: F = { path: "app/forms.py", text: "import subprocess\n\nclass Base:\n    def __init__(self, data):\n        self.out = subprocess.check_output(\"ping \" + data, shell=True)\n\nclass PingForm(Base):\n    kind = \"ping\"\n" };
  assert.deepEqual(at(mapFiles([req, init, py("from .forms import PingForm", "str(PingForm(h).out)"), same])), HIT);
  assert.deepEqual(at(mapFiles([req, init, py("from .forms import PingForm", `str(PingForm("x").out)`), same])), QUIET);
  const far: F = { path: "app/forms.py", text: "from .base import BaseForm\n\nclass PingForm(BaseForm):\n    kind = \"ping\"\n" };
  assert.deepEqual(at(mapFiles([req, init, py("from .forms import PingForm", "str(PingForm(h))"), far])).skipped, ["calls_unread"]);
  for (const head of ["class PingForm:", "class PingForm():", "class PingForm(object):"]) {
    const f: F = { path: "app/forms.py", text: `${head}\n    kind = "ping"\n` };
    assert.deepEqual(at(mapFiles([req, init, py("from .forms import PingForm", "str(PingForm(h))"), f])), QUIET, head);
  }
});

/* ------------------------------------------------------------------ item 3: arrow expression bodies read past long blank runs, linearly ------------------------------------------------------------------ */
test("item 3: an arrow expression body continues past a blank run longer than 200 characters", () => {
  const pad = " ".repeat(300);
  for (const body of [`"x" +${pad}\n  execSync("ping " + host)`, `String(host)\n${pad}.concat(String(execSync("ping " + host)))`]) {
    const f: F = { path: "src/lib/net.ts", text: `import { execSync } from "child_process";\nexport const runPing = (host) => ${body};\n` };
    assert.deepEqual(at(mapFiles([pkg, js(`import { runPing } from "./lib/net";`, "runPing(h)"), f])), HIT, body);
    assert.deepEqual(at(mapFiles([pkg, js(`import { runPing } from "./lib/net";`, `runPing("x")`), f])), QUIET, body);
  }
});
test("item 3: an arrow body followed by many blank lines reads in linear time", { timeout: 60_000 }, () => {
  const f: F = { path: "src/lib/net.ts", text: `import { execSync } from "child_process";\nexport const runPing = (host) => "x" +\n${" \n".repeat(150_000)}execSync("ping " + host);\n` };
  const t0 = Date.now();
  const r = mapFiles([pkg, js(`import { runPing } from "./lib/net";`, "runPing(h)"), f]);
  assert.ok(Date.now() - t0 < 3_000, `took ${Date.now() - t0} ms`);
  assert.equal(at(r).kinds.length + at(r).skipped.length > 0, true); // followed or listed, never silent
});

/* ------------------------------------------------------------------ item 4: one declared-name set per file; lookups charged to a budget ------------------------------------------------------------------ */
test("item 4: the per-file declared-name set matches the per-name check it replaces", () => {
  const text = "class A {}\ninterface B {}\ntype C = 1;\nconst D = 1, e = 2;\nlet F$ = 3;\nvar g = 4;\ndef h(x):\nexports.I = 1;\nJ = 2\nK == 3\nobj.const L = 1\nstruct M {}\ndef save!(x)\n";
  const old = (name: string) => new RegExp(`(?:^|[^\\w$.])(?:class|interface|type|struct|const|let|var|def)[ \\t]+${name.replace(/\$/g, "\\$")}(?![\\w$])|(?:^|[^\\w$.])exports\\.${name.replace(/\$/g, "\\$")}[ \\t]*=|^${name.replace(/\$/g, "\\$")}[ \\t]*=(?!=)`, "m").test(text);
  const set = declaredNames(text);
  for (const n of ["A", "B", "C", "D", "e", "F$", "g", "h", "I", "J", "K", "L", "M", "save", "save!", "x", "obj", "Z"]) assert.equal(set.has(n), old(n), n);
});
test("item 4: name lookups across a package are charged to the scan's work budget: over_budget once spent", () => {
  const paths = new Set(["pkg/main.go", ...Array.from({ length: 40 }, (_, i) => `pkg/f${i}.go`)]);
  const text = (p: string) => (p === "pkg/main.go" ? "package pkg\n" : `package pkg\n\nfunc Helper${p.slice(5, -3)}(x string) string { return x }\n`);
  const files = new Map<string, HelperFile>();
  const prep = (p: string) => { let f = files.get(p); if (!f) { const t = text(p); files.set(p, (f = { code: t, masked: t })); } return f; };
  const linker = makeLinker(paths, (p) => (paths.has(p) ? text(p) : undefined), prep, 5_000);
  const main = prep("pkg/main.go");
  linker.attach(main, "pkg/main.go", "go");
  const seen: string[] = [];
  for (let i = 0; i < 200; i++) { const r = main.link!(`Missing${i}`); seen.push(typeof r === "string" ? r : r === undefined ? "none" : "found"); }
  assert.ok(seen.includes("over_budget"), "the budget is never spent");
  assert.equal(seen[0], "none");
  // an unbudgeted linker of the same package still finds a helper
  const big = makeLinker(paths, (p) => (paths.has(p) ? text(p) : undefined), prep);
  const m2: HelperFile = { code: "package pkg\n", masked: "package pkg\n" };
  big.attach(m2, "pkg/main.go", "go");
  assert.ok(Array.isArray(m2.link!("Helper7")));
});

/* ------------------------------------------------------------------ item 5: exact PHP built-in names ------------------------------------------------------------------ */
test("item 5: PHP built-ins are exact names (plus PHP-owned extension prefixes), never open prefixes", () => {
  for (const n of ["strlen", "STRLEN", "htmlspecialchars", "array_map", "file_get_contents", "is_numeric", "getenv", "mb_strtolower", "preg_match", "curl_init", "isset", "echo", "require_once"]) assert.equal(isBuiltin("php", n), true, n);
  for (const n of ["get_user", "set_value", "is_admin", "string_clean", "array_pluck", "file_store", "html_clean", "run_ping"]) assert.equal(isBuiltin("php", n), false, n);
  const slim: F = { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" } }) };
  const php = (call: string): F => ({
    path: "routes/web.php",
    text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nrequire_once __DIR__ . '/../app/lib/gone.php';\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n`,
  });
  assert.deepEqual(at(mapFiles([slim, php("get_user($h)")])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([slim, php("strlen(htmlspecialchars(array_map('trim', [$h])[0]))")])), QUIET);
});
