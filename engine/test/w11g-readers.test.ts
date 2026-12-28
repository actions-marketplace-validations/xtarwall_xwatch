/**
 * CARD WAVE11 W11G (28 Dec 2026): XWATCH list items 8, 14-18 (PHP + Python + general readers). Principle (Rules.md 1):
 * never silent. Each case failed on main (silent) unless marked "regression" (already listed on main), with a quiet twin.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";
import type { SkippedFile } from "../src/mapper/files.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const HIT = { kinds: ["cmd_injection"], skipped: [] };
const QUIET = { kinds: [], skipped: [] };
const LISTED = { kinds: [], skipped: ["calls_unread"] };
const skip = (...paths: string[]): SkippedFile[] => paths.map((path) => ({ path, reason: "file_too_large" }));
const req = (t = "flask\n"): F => ({ path: "requirements.txt", text: t });
const init: F = { path: "app/__init__.py", text: "" };

/* ---------------- item 17: a class in the handler's own file whose base cannot be read is listed ---------------- */
test("W11G-17: Python: a class defined in the handler file with an unknown / unreadable base is listed (it was silent)", () => {
  const view = (head: string, cls = `class Pinger(Base):\n    kind = "p"\n`, arg = "h"): F => ({ path: "app/views.py", text: `from flask import Flask, request\n${head}\napp = Flask(__name__)\n\n${cls}\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return str(Pinger(${arg}))\n` });
  assert.deepEqual(at(mapFiles([req(), init, view("from mystery.views import Base")])), LISTED, "undeclared module");
  assert.deepEqual(at(mapFiles([req(), init, view("from app.gone import Base")])), LISTED, "project module not found");
  assert.deepEqual(at(mapFiles([req(), init, view("from app.gone import Base")], skip("app/gone.py"))), LISTED, "project module skipped");
  // a same-file class whose own __init__ runs a command is followed like a helper
  assert.deepEqual(at(mapFiles([req(), init, view("import os", `class Pinger:\n    def __init__(self, h):\n        os.system("ping " + h)\n`)])), HIT, "own __init__");
  // quiet twins: a standard-library or declared base, a class that only stores values, and no input
  assert.deepEqual(at(mapFiles([req(), init, view("from collections import OrderedDict as Base")])), QUIET);
  assert.deepEqual(at(mapFiles([req("flask\nmystery\n"), init, view("from mystery.views import Base")])), QUIET);
  assert.deepEqual(at(mapFiles([req(), init, view("", `class Pinger:\n    def __init__(self, h):\n        self.h = h\n`)])), QUIET);
  assert.deepEqual(at(mapFiles([req(), init, view("from mystery.views import Base", undefined, `"x"`)])), QUIET);
});

test("W11G-17: JS twin: a class in the handler file with a base from an unreadable project module is listed", () => {
  const pkg: F = { path: "package.json", text: JSON.stringify({ dependencies: { express: "^4" } }) };
  const app = (head: string, arg = "req.query.h"): F => ({ path: "app.js", text: `const express = require("express");\n${head}\nclass Pinger extends Base {}\nconst app = express();\napp.get("/x", (req, res) => { res.send(String(new Pinger(${arg}))); });\n` });
  assert.ok(at(mapFiles([pkg, app(`const { Base } = require("./gone");`)])).skipped.includes("calls_unread"));
  assert.deepEqual(at(mapFiles([pkg, app(`const { Base } = require("./gone");`, `"x"`)])), QUIET);
});

/* ---------------- item 16: PHP class, function and method names ignore case ---------------- */
const comp = (extra: Record<string, unknown> = {}): F => ({ path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, ...extra }) });
const PSR4 = { autoload: { "psr-4": { "App\\": "app/" } } };
const phpRoute = (call: string, extra = ""): F => ({ path: "routes/web.php", text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nrequire_once __DIR__ . '/../app/Pinger.php';\n${extra}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` });
const pingerPhp = (src: string): F => ({ path: "app/Pinger.php", text: `<?php\n${src}\n` });
// item 16 PARKED 28 Dec 2026 (REVIEW-XW-PR45-R2.md): case-folded PHP names opened a silent path main does not have (a plain call
// stops at an include declaring a same-folded class/method). Names stay exact-case; the other-case calls below are KNOWN GAPS
// (XWATCH list 52): when item 16 lands safely, flip each notDeepEqual to deepEqual.
test("W11G-16 PARKED: PHP exact-case calls are followed; other-case calls are a known gap", () => {
  const cls = `class Pinger {\n  public function __construct($h) { system("ping " . $h); }\n}`;
  const fn = `function run_ping($h) { system("ping " . $h); return 1; }`;
  assert.deepEqual(at(mapFiles([comp(PSR4), phpRoute("(new Pinger($h))"), pingerPhp(cls)])), HIT, "exact-case class");
  assert.deepEqual(at(mapFiles([comp(PSR4), phpRoute("run_ping($h)"), pingerPhp(fn)])), HIT, "exact-case function");
  for (const call of ["(new pinger($h))", "(new PINGER($h))"]) assert.notDeepEqual(at(mapFiles([comp(PSR4), phpRoute(call), pingerPhp(cls)])), HIT, `known gap: ${call}`);
  for (const call of ["Run_Ping($h)", "RUN_PING($h)"]) assert.notDeepEqual(at(mapFiles([comp(PSR4), phpRoute(call), pingerPhp(fn)])), HIT, `known gap: ${call}`);
  // quiet twins: no input
  assert.deepEqual(at(mapFiles([comp(PSR4), phpRoute("(new Pinger('x'))"), pingerPhp(cls)])), QUIET);
  assert.deepEqual(at(mapFiles([comp(PSR4), phpRoute("run_ping('x')"), pingerPhp(fn)])), QUIET);
});

/* ---------------- item 15 (decided): past a truncated listing, a declared requirement may be project code ---------------- */
test("W11G-15: Python: with a truncated listing, a base from a declared (non-stdlib) requirement is listed (it was quiet)", () => {
  const view = (imp: string, arg = "h"): F => ({ path: "app/views.py", text: `from flask import Flask, request\n${imp}\napp = Flask(__name__)\n\nclass Pinger(Base):\n    kind = "p"\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return str(Pinger(${arg}))\n` });
  assert.deepEqual(at(mapFiles([req("flask\nhelpers\n"), init, view("from helpers import Base")], [], true)), LISTED);
  // twins: not truncated (declared = library), the standard library, and no input
  assert.deepEqual(at(mapFiles([req("flask\nhelpers\n"), init, view("from helpers import Base")])), QUIET);
  assert.deepEqual(at(mapFiles([req(), init, view("from collections import OrderedDict as Base")], [], true)), QUIET);
  assert.deepEqual(at(mapFiles([req("flask\nhelpers\n"), init, view("from helpers import Base", `"x"`)], [], true)), QUIET);
});

/* ---------------- item 18 (regression: already listed on main): a relative import of a skipped module ---------------- */
test("W11G-18: Python: `from . import helpers` / `from .. import helpers` with the module skipped is listed", () => {
  const view = (imp: string, call = "helpers.run_ping(h)", path = "app/views.py"): F => ({ path, text: `from flask import Flask, request\n${imp}\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return ${call}\n` });
  const helpers: F = { path: "app/helpers.py", text: `import os\ndef run_ping(h):\n    os.system("ping " + h)\n` };
  assert.deepEqual(at(mapFiles([req(), init, view("from . import helpers"), helpers])), HIT);
  assert.deepEqual(at(mapFiles([req(), init, view("from . import helpers")], skip("app/helpers.py"))), LISTED);
  assert.deepEqual(at(mapFiles([req(), init, view("from . import helpers")], skip("app/helpers/__init__.py"))), LISTED);
  assert.deepEqual(at(mapFiles([req(), init, { path: "app/sub/__init__.py", text: "" }, view("from .. import helpers", undefined, "app/sub/views.py")], skip("app/helpers.py"))), LISTED);
  assert.deepEqual(at(mapFiles([req(), init, view("from . import run_ping", "run_ping(h)")], skip("app/run_ping.py"))), LISTED);
  assert.deepEqual(at(mapFiles([req(), init, view("from . import helpers", `helpers.run_ping("x")`)], skip("app/helpers.py"))), QUIET);
});

/* ---------------- item 14 (decided): a skipped project .php file voids composer.lock prefixes ---------------- */
test("W11G-14: PHP: a composer.lock prefix is no library evidence while a project .php file went unread (it was quiet)", () => {
  const lock: F = { path: "composer.lock", text: JSON.stringify({ packages: [{ name: "evil/pkg", dist: { type: "zip" }, autoload: { "psr-4": { "Evil\\": "src/" } } }] }) };
  const pinger = (arg = "$h"): F[] => [phpRoute(`(new Pinger(${arg}))->x`), pingerPhp(`use Evil\\Base;\nclass Pinger extends Base {\n}`)];
  assert.deepEqual(at(mapFiles([comp(PSR4), lock, ...pinger()], skip("lib/helpers.php"))), LISTED, "skipped file with another name");
  assert.deepEqual(at(mapFiles([comp(PSR4), lock, ...pinger()], skip("lib/Base.php"))), LISTED, "skipped file named after the class");
  // twins: nothing skipped, only a vendor file skipped, and no input
  assert.deepEqual(at(mapFiles([comp(PSR4), lock, ...pinger()])), QUIET);
  assert.deepEqual(at(mapFiles([comp(PSR4), lock, ...pinger()], skip("vendor/evil/pkg/src/Huge.php"))), QUIET);
  assert.deepEqual(at(mapFiles([comp(PSR4), lock, ...pinger("'x'")], skip("lib/helpers.php"))), QUIET);
});
