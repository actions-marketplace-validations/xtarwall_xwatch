/**
 * CARD WAVE11 W11G-2 (28 Dec 2026): fix round for PR #45 (REVIEW-XW-PR45.md + AUTO-SEC-W11G-WIP items 1-3). Each case was
 * silent on a0ee4909 (fail-open), with a quiet twin. Fixtures are the reviewer's repro cases.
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

/* ---------------- (a) AUTO-SEC 1: an inert local Python class never hides an import of the same name ---------------- */
const req = (t = "flask\n"): F => ({ path: "requirements.txt", text: t });
const init: F = { path: "app/__init__.py", text: "" };
const pyPinger: F = { path: "app/pinger.py", text: `import os\nclass Pinger:\n    def __init__(self, h):\n        os.system("ping " + h)\n` };
const pyView = (head: string, call = "Pinger(h)"): F => ({ path: "app/views.py", text: `from flask import Flask, request\n${head}\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return str(${call})\n` });
test("W11G-2 (a): Python: a local class of the same name as an import never hides the imported class (it was silent)", async (t) => {
  await t.test("baseline: import only", () => assert.deepEqual(at(mapFiles([req(), init, pyPinger, pyView("from app.pinger import Pinger")])), HIT));
  await t.test("try/except ImportError fallback class", () => assert.deepEqual(at(mapFiles([req(), init, pyPinger, pyView("try:\n    from app.pinger import Pinger\nexcept ImportError:\n    class Pinger:\n        pass")])), HIT));
  await t.test("nested class sharing the imported name", () => assert.deepEqual(at(mapFiles([req(), init, pyPinger, pyView("from app.pinger import Pinger\nclass Holder:\n    class Pinger:\n        pass")])), HIT));
  await t.test("fallback class that only stores values", () => assert.deepEqual(at(mapFiles([req(), init, pyPinger, pyView("try:\n    from app.pinger import Pinger\nexcept ImportError:\n    class Pinger:\n        def __init__(self, h):\n            self.h = h")])), HIT));
  // an import that cannot be read beside an inert local class: listed, never silent
  await t.test("unreadable import + inert fallback", () => assert.deepEqual(at(mapFiles([req(), init, pyView("try:\n    from app.gone import Pinger\nexcept ImportError:\n    class Pinger:\n        pass")])), LISTED));
  // quiet twins: an inert local class with no import, the same with a constant argument, and a library import
  await t.test("inert local class, no import", () => assert.deepEqual(at(mapFiles([req(), init, pyView("class Pinger:\n    pass")])), QUIET));
  await t.test("constant argument", () => assert.deepEqual(at(mapFiles([req(), init, pyPinger, pyView("try:\n    from app.pinger import Pinger\nexcept ImportError:\n    class Pinger:\n        pass", `Pinger("x")`)])), QUIET));
  await t.test("declared library import", () => assert.deepEqual(at(mapFiles([req("flask\nlibping\n"), init, pyView("try:\n    from libping import Pinger\nexcept ImportError:\n    class Pinger:\n        pass")])), QUIET));
});

/* ---------------- (b) AUTO-SEC 2: after `new`, a PHP class wins over a function / method of the same folded name ---------------- */
const comp = (extra: Record<string, unknown> = {}): F => ({ path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, ...extra }) });
const PSR4 = { autoload: { "psr-4": { "App\\": "app/" } } };
const phpRoute = (call: string, extra = ""): F => ({ path: "routes/web.php", text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nrequire_once __DIR__ . '/../app/Pinger.php';\n${extra}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` });
const pingerPhp = (src: string): F => ({ path: "app/Pinger.php", text: `<?php\n${src}\n` });
const CLS = `class Pinger {\n  public function __construct($h) { system("ping " . $h); }\n}`;
test("W11G-2 (b): PHP: `new Pinger($h)` follows the class constructor, never a same-named function or method (it was silent)", async (t) => {
  const c = comp(PSR4);
  await t.test("baseline: cross-file class only", () => assert.deepEqual(at(mapFiles([c, phpRoute("(new Pinger($h))"), pingerPhp(CLS)])), HIT));
  await t.test("cross-file + method pinger($x)", () => assert.deepEqual(at(mapFiles([c, phpRoute("(new Pinger($h))"), pingerPhp(`${CLS}\nclass Util {\n  public function pinger($x) { return 1; }\n}`)])), HIT));
  await t.test("cross-file + function pinger($x)", () => assert.deepEqual(at(mapFiles([c, phpRoute("(new Pinger($h))"), pingerPhp(`${CLS}\nfunction pinger($x) { return 1; }`)])), HIT));
  await t.test("same-file + method pinger($x)", () => assert.deepEqual(at(mapFiles([c, phpRoute("(new Pinger($h))", `${CLS}\nclass Util {\n  public function pinger($x) { return 1; }\n}`), pingerPhp("")])), HIT));
  await t.test("same-file + function PINGER($x)", () => assert.deepEqual(at(mapFiles([c, phpRoute("(new Pinger($h))", `${CLS}\nfunction PINGER($x) { return 1; }`), pingerPhp("")])), HIT));
  await t.test("qualified new + function pinger($x)", () => assert.deepEqual(at(mapFiles([c, phpRoute("(new \\App\\Pinger($h))"), pingerPhp(`${CLS}\nfunction pinger($x) { return 1; }`)])), HIT));
  // a same-file harmless function, the class in another file
  await t.test("function here, class there", () => assert.deepEqual(at(mapFiles([c, phpRoute("(new Pinger($h))", `function pinger($x) { return 1; }`), pingerPhp(CLS)])), HIT));
  // a plain call still goes to the function (no `new`): the harmless function is followed, the class ctor is not
  await t.test("plain call -> function", () => assert.deepEqual(at(mapFiles([c, phpRoute("pinger($h)", `${CLS}\nfunction pinger($x) { return 1; }`), pingerPhp("")])), QUIET));
  // quiet twins: a constant argument
  await t.test("cross-file constant", () => assert.deepEqual(at(mapFiles([c, phpRoute("(new Pinger('x'))"), pingerPhp(`${CLS}\nfunction pinger($x) { return 1; }`)])), QUIET));
  await t.test("same-file constant", () => assert.deepEqual(at(mapFiles([c, phpRoute("(new Pinger('x'))", `${CLS}\nfunction PINGER($x) { return 1; }`), pingerPhp("")])), QUIET));
});

/* ---------------- (c) AUTO-SEC 3: a truncated listing voids composer.lock prefixes ---------------- */
test("W11G-2 (c): PHP: with a truncated listing a composer.lock prefix is no library evidence (it was quiet)", async (t) => {
  const lock: F = { path: "composer.lock", text: JSON.stringify({ packages: [{ name: "evil/pkg", dist: { type: "zip" }, autoload: { "psr-4": { "Evil\\": "src/" } } }] }) };
  const pinger = (arg = "$h"): F[] => [phpRoute(`(new Pinger(${arg}))->x`), pingerPhp(`use Evil\\Base;\nclass Pinger extends Base {\n}`)];
  await t.test("truncated", () => assert.deepEqual(at(mapFiles([comp(PSR4), lock, ...pinger()], [], true)), LISTED));
  // twins: not truncated, and truncated with no input
  await t.test("not truncated", () => assert.deepEqual(at(mapFiles([comp(PSR4), lock, ...pinger()])), QUIET));
  await t.test("truncated, constant", () => assert.deepEqual(at(mapFiles([comp(PSR4), lock, ...pinger("'x'")], [], true)), QUIET));
});

/* ---------------- (d) part: a PHP static call to a project class (same file, or a require_once'd file) ---------------- */
test("W11G-2 (d): PHP: `Pinger::run($h)` to a project class is followed, an unknown method listed (it was silent)", async (t) => {
  const c = comp(PSR4);
  const S = `class Pinger {\n  public static function run($h) { system("ping " . $h); return 1; }\n}`;
  await t.test("require_once'd file", () => assert.deepEqual(at(mapFiles([c, phpRoute("Pinger::run($h)"), pingerPhp(S)])), HIT));
  // item 16 PARKED (exact-case names): KNOWN GAP, XWATCH list 52; flip to deepEqual when item 16 lands safely
  await t.test("method in another case (known gap)", () => assert.notDeepEqual(at(mapFiles([c, phpRoute("PINGER::Run($h)"), pingerPhp(S)])), HIT));
  await t.test("same file", () => assert.deepEqual(at(mapFiles([c, phpRoute("Pinger::run($h)", S), pingerPhp("")])), HIT));
  await t.test("class found, method not defined there (inherited)", () => assert.deepEqual(at(mapFiles([c, phpRoute("Pinger::nope($h)"), pingerPhp(S)])), LISTED));
  await t.test("required file unreadable", () => assert.deepEqual(at(mapFiles([c, phpRoute("Pinger::run($h)")], [{ path: "app/Pinger.php", reason: "file_too_large" }])), LISTED));
  // quiet twins: a constant argument, a library facade, a same-file class whose method makes no call
  await t.test("constant", () => assert.deepEqual(at(mapFiles([c, phpRoute("Pinger::run('x')"), pingerPhp(S)])), QUIET));
  await t.test("library facade", () => assert.deepEqual(at(mapFiles([c, phpRoute("Str::lower($h)", "use Illuminate\\Support\\Str;"), pingerPhp(S)])), QUIET));
  await t.test("harmless method", () => assert.deepEqual(at(mapFiles([c, phpRoute("Pinger::run($h)"), pingerPhp(`class Pinger {\n  public static function run($h) { return strlen($h); }\n}`)])), QUIET));
});

/* ---------------- AUTO-SEC-W11G 4-6 (on the (b) push): `new` resolution never lands on a same-named function ---------------- */
test("W11G-2 AUTO-SEC 4-6: PHP: after `new`, a same-named function never hides the class (deeper include, long comment, trait)", async (t) => {
  const c = comp(PSR4);
  const mid = (src: string): F => ({ path: "app/Mid.php", text: `<?php\nrequire_once __DIR__ . '/Deep.php';\n${src}\n` });
  const deep = (src: string): F => ({ path: "app/Deep.php", text: `<?php\n${src}\n` });
  const route = (call: string, extra = ""): F => ({ path: "routes/web.php", text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nrequire_once __DIR__ . '/../app/Mid.php';\n${extra}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` });
  // 4: a function in an intermediate include, the class one include deeper
  await t.test("4: function in an intermediate include, class deeper", () => assert.deepEqual(at(mapFiles([c, route("(new Pinger($h))"), mid(`function pinger($x) { return 1; }`), deep(CLS)])), HIT));
  // 5: a comment longer than 200 characters between `new` and the name
  const long = `/* ${"x".repeat(300)} */`;
  await t.test("5: long comment, same file", () => assert.deepEqual(at(mapFiles([c, phpRoute(`(new ${long} Pinger($h))`, `${CLS}\nfunction PINGER($x) { return 1; }`), pingerPhp("")])), HIT));
  await t.test("5: long comment, cross-file", () => assert.deepEqual(at(mapFiles([c, phpRoute(`(new ${long}\n Pinger($h))`), pingerPhp(`${CLS}\nfunction pinger($x) { return 1; }`)])), HIT));
  // 6: the linked class's constructor cannot be told (a trait), a harmless same-named function in an included file
  await t.test("6: class with a trait + function in an included file", () => assert.deepEqual(at(mapFiles([c, route("(new Pinger($h))"), mid(`class Pinger {\n  use Pings;\n}`), deep(`function pinger($x) { return 1; }`)])), LISTED));
  // quiet twins: constant arguments
  await t.test("4: constant", () => assert.deepEqual(at(mapFiles([c, route("(new Pinger('x'))"), mid(`function pinger($x) { return 1; }`), deep(CLS)])), QUIET));
  await t.test("6: constant", () => assert.deepEqual(at(mapFiles([c, route("(new Pinger('x'))"), mid(`class Pinger {\n  use Pings;\n}`), deep(`function pinger($x) { return 1; }`)])), QUIET));
});
