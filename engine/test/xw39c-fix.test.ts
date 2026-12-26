/**
 * CARD XW39C (26 Dec 2026): the one fix round for the independent review of PR #42 (REVIEW-XW-PR42.md): H1 linear
 * comment strip in Python manifests, H2 an unparsable PHP `use` makes every non-fully-qualified base non-library, M1 PHP
 * keywords case-insensitive, M2 skipped .py files make the Python table partial, M3 composer.lock charged and indexed,
 * LOW definedNames sees loop / parameter bindings. Principle (Rules.md 1): never silent. Each case has a quiet twin.
 * Timing tests check linear doubling ratios (min of 3 runs) plus an absolute cap; never loosened.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";
import type { SkippedFile } from "../src/mapper/files.ts";
import { pyManifestSpecs } from "../src/mapper/xfile.ts";
import { readPyManifests } from "../src/mapper/lang/python/manifest.ts";
import { definedNames } from "../src/mapper/builtins.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const QUIET = { kinds: [], skipped: [] };
const listed = (r: { kinds: string[]; skipped: string[] }) => r.kinds.includes("cmd_injection") || r.skipped.length > 0;
const skip = (...paths: string[]): SkippedFile[] => paths.map((path) => ({ path, reason: "file_too_large" }));
const minMs = (f: () => void, runs = 3) => { let best = Infinity; for (let i = 0; i < runs; i++) { const t0 = performance.now(); f(); best = Math.min(best, performance.now() - t0); } return best; };

/* ---------------- H1: requirements.txt / setup.cfg comment strip is linear ---------------- */
const KIB512 = 512 * 1024;
const hostile = (n: number, end: string) => " #".repeat(Math.ceil(n / 2)).slice(0, n - end.length) + end;
const cfgHostile = (n: number, end: string) => "[options]\ninstall_requires =\n  a" + "#".repeat(n) + end + "\n";

test("XW39C-H1: 512 KiB requirements.txt / setup.cfg lines of `#` runs ending in \\r / U+2028 are read in linear time", { timeout: 60_000 }, () => {
  for (const end of ["\rx", " x", " x"]) {
    const req = hostile(KIB512, end), cfg = cfgHostile(KIB512, end);
    const a = minMs(() => pyManifestSpecs("requirements.txt", req, () => {}));
    assert.ok(a < 200, `requirements.txt ${JSON.stringify(end)}: ${a.toFixed(0)} ms`);
    const b = minMs(() => pyManifestSpecs("setup.cfg", cfg, () => {}));
    assert.ok(b < 200, `setup.cfg ${JSON.stringify(end)}: ${b.toFixed(0)} ms`);
    // the summary reader (lang/python/manifest.ts) had the same shape (`\s+#.*$`)
    const c = minMs(() => readPyManifests([{ path: "requirements.txt", text: req }]));
    assert.ok(c < 200, `readPyManifests requirements.txt ${JSON.stringify(end)}: ${c.toFixed(0)} ms`);
    const d = minMs(() => readPyManifests([{ path: "requirements.txt", text: " ".repeat(KIB512) + end }]));
    assert.ok(d < 200, `readPyManifests blank run ${JSON.stringify(end)}: ${d.toFixed(0)} ms`);
    // doubling: 4 MiB within 3x of 2 MiB (a quadratic strip is x4)
    const t2 = minMs(() => pyManifestSpecs("requirements.txt", hostile(2 * 1024 * 1024, end), () => {}));
    const t4 = minMs(() => pyManifestSpecs("requirements.txt", hostile(4 * 1024 * 1024, end), () => {}));
    assert.ok(t4 < 3 * Math.max(t2, 5), `requirements.txt doubling ${JSON.stringify(end)}: ${t2.toFixed(1)} -> ${t4.toFixed(1)} ms`);
  }
});

test("XW39C-H1: comments are still cut (pip: `#` at the start or after white space; setup.cfg: any `#`) and \\r ends a line", () => {
  const got = (kind: string, t: string) => { const out: string[] = []; pyManifestSpecs(kind, t, (s) => out.push(s.trim())); return out.filter(Boolean); };
  assert.deepEqual(got("requirements.txt", "flask # web\r\nrequests\rboto3\n# all comment\n  #x\npkg @ https://h/p.zip#egg=pkg\n-r other.txt\n"), ["flask", "requests", "boto3", "pkg @ https://h/p.zip#egg=pkg"]);
  assert.deepEqual(got("setup.cfg", "[options]\r\ninstall_requires =\r\n  flask#x\r\n  requests # y\r\n[x]\r\n"), ["flask", "requests"]);
  assert.deepEqual([...readPyManifests([{ path: "requirements.txt", text: "stripe # pay\ropenai\r\n#x\n" }])].sort(), ["openai", "stripe"]);
});

/* ---------------- PHP helpers (as XW39B) ---------------- */
const comp = (extra: Record<string, unknown> = {}): F => ({ path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, ...extra }) });
const PSR4 = { autoload: { "psr-4": { "App\\": "app/" } } };
const phpRoute = (call: string): F => ({
  path: "routes/web.php",
  text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nrequire_once __DIR__ . '/../app/Pinger.php';\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n`,
});
const pinger = (head: string, cls: string): F => ({ path: "app/Pinger.php", text: `<?php\n${head}\n${cls}\n` });
const phpFile = (head: string, cls: string, files: F[] = [comp(PSR4)], skipped: SkippedFile[] = []) => at(mapFiles([...files, phpRoute(`(new Pinger($h))->x`), pinger(head, cls)], skipped));
const phpRun = (head: string, base: string, files: F[] = [comp(PSR4)], skipped: SkippedFile[] = []) => phpFile(head, `class Pinger extends ${base} {\n}`, files, skipped);

/* ---------------- H2: an unparsable `use` makes every non-fully-qualified base non-library ---------------- */
test("XW39C-H2: an unparsable use (or one past the old 4000-character cap) never lets a qualified base pass as a library", () => {
  // nested braces: invalid as a group, so the alias table is unknown; `Illuminate` may be any alias
  assert.ok(listed(phpRun(`use App\\{A, {B}}, Helpers as Illuminate;`, "Illuminate\\Routing\\Controller")), "nested-brace use + qualified base");
  assert.ok(listed(phpRun(`use App\\{A, {B}};`, "Illuminate\\Routing\\Controller")), "nested-brace use + qualified base (no alias seen)");
  // reviewer probe: a valid group of 500 items (8.4k chars) aliasing Illuminate: now parsed, and the alias is the project's
  const pad = Array.from({ length: 500 }, (_, i) => `Helpers\\Item${i}`).join(", ");
  assert.ok(listed(phpRun(`use App\\{${pad}, Helpers as Illuminate};`, "Illuminate\\Routing\\Controller")), "over-cap group alias");
  assert.ok(listed(phpRun(`use App\\{${pad}, Helpers as Exception};`, "Exception")), "over-cap group alias, unqualified");
  // quiet twins: a fully qualified base is the global name whatever the aliases; no alias at all
  assert.deepEqual(phpRun(`use App\\{A, {B}};`, "\\Illuminate\\Routing\\Controller"), QUIET);
  assert.deepEqual(phpRun(`use App\\{${pad}};`, "Illuminate\\Routing\\Controller"), QUIET);
});

/* ---------------- M1: PHP keywords are case-insensitive ---------------- */
test("XW39C-M1: USE / Use / AS / NAMESPACE are keywords (PHP keywords ignore case)", () => {
  for (const kw of ["use", "USE", "Use"]) {
    assert.ok(listed(phpRun(`${kw} App\\Evil as Exception;`, "Exception")), `${kw} alias Exception`);
    assert.ok(listed(phpRun(`${kw} App\\Evil AS Exception;`, "Exception")), `${kw} AS alias Exception`);
    assert.ok(listed(phpRun(`${kw} App\\Helpers as Illuminate;`, "Illuminate\\Routing\\Controller")), `${kw} alias Illuminate + qualified`);
  }
  for (const kw of ["namespace", "NAMESPACE", "Namespace"]) {
    assert.ok(listed(phpRun(`${kw} App;`, "Exception")), `${kw} App + Exception`);
    // a braced namespace: the use inside it is read (nsBrace)
    assert.ok(listed(phpFile(`${kw} App {\nUSE App\\Evil as Exception;`, `class Pinger extends Exception {\n}\n}`)), `${kw} App { USE ... }`);
    // a project file declaring a vendor-looking namespace is project code
    const evil: F = { path: "app/Evil/Base.php", text: `<?php\n${kw} Illuminate\\Evil;\nclass Base {\n    public function __construct($h) { system("ping " . $h); }\n}\n` };
    assert.ok(listed(phpRun(`use Illuminate\\Evil\\Base;`, "Base", [comp(PSR4), evil])), `project ${kw} Illuminate\\Evil`);
  }
  // quiet twins: no namespace, no alias: the built-in Exception; a real Laravel base
  assert.deepEqual(phpRun(``, "Exception"), QUIET);
  assert.deepEqual(phpRun(`USE Illuminate\\Routing\\Controller;`, "Controller"), QUIET);
});

test("XW39C-M1: EXTENDS / CLASS / FUNCTION / a trait USE / __CONSTRUCT are read whatever their case", () => {
  const sys = `public FUNCTION __construct($h) { system("ping " . $h); }`;
  // the class's own constructor, upper-case keyword or name: followed (cmd_injection), as the lower-case twin
  assert.deepEqual(phpFile(``, `class Pinger {\n    public function __construct($h) { system("ping " . $h); }\n}`).kinds, ["cmd_injection"]);
  assert.deepEqual(phpFile(``, `class Pinger {\n    ${sys}\n}`).kinds, ["cmd_injection"]);
  assert.deepEqual(phpFile(``, `class Pinger {\n    public function __CONSTRUCT($h) { system("ping " . $h); }\n}`).kinds, ["cmd_injection"]);
  // a base that cannot be read, upper-case EXTENDS: listed like `extends`
  assert.ok(listed(phpFile(`namespace App;`, `class Pinger extends Gone {\n}`)), "extends Gone");
  assert.ok(listed(phpFile(`namespace App;`, `class Pinger EXTENDS Gone {\n}`)), "EXTENDS Gone");
  assert.ok(listed(phpFile(`namespace App;`, `CLASS Pinger EXTENDS Gone {\n}`)), "CLASS ... EXTENDS Gone");
  // a trait may bring a constructor: listed, whatever the case
  assert.ok(listed(phpFile(`namespace App;`, `class Pinger {\n    use Helper;\n}`)), "use Helper (trait)");
  assert.ok(listed(phpFile(`namespace App;`, `class Pinger {\n    USE Helper;\n}`)), "USE Helper (trait)");
  // quiet twin: no constructor, no base, no trait
  assert.deepEqual(phpFile(`namespace App;`, `CLASS Pinger {\n    public $k = 1;\n}`), QUIET);
});

/* ---------------- M2: a skipped .py file makes the Python table partial ---------------- */
test("XW39C-M2: a declared requirement named like a skipped project module is unresolved (listed), not library", () => {
  const view: F = { path: "app/views.py", text: `from flask import Flask, request\nfrom app.forms import Pinger\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return str(Pinger(h))\n` };
  const forms = (imp: string): F => ({ path: "app/forms.py", text: `${imp}\n\nclass Pinger(Base):\n    kind = "p"\n` });
  const helpers: F = { path: "helpers.py", text: `import os\nclass Base:\n    def __init__(self, h):\n        os.system("ping " + h)\n` };
  const req = (t: string): F => ({ path: "requirements.txt", text: t });
  const init: F = { path: "app/__init__.py", text: "" };
  assert.deepEqual(at(mapFiles([req("flask\nhelpers\n"), init, view, forms("from helpers import Base"), helpers])).kinds, ["cmd_injection"]);
  assert.ok(listed(at(mapFiles([req("flask\nhelpers\n"), init, view, forms("from helpers import Base")], skip("helpers.py")))), "skipped helpers.py, declared");
  assert.ok(listed(at(mapFiles([req("flask\nhelpers\n"), init, view, forms("from helpers.core import Base")], skip("helpers/core.py")))), "skipped helpers/core.py, declared");
  assert.ok(listed(at(mapFiles([req("flask\n"), init, view, forms("from helpers import Base")], skip("helpers.py")))), "skipped helpers.py, undeclared");
  // quiet twins: a declared library with no project file of that name (skipped files elsewhere)
  assert.deepEqual(at(mapFiles([req("flask\n"), init, view, forms("from flask.views import MethodView as Base")], skip("helpers.py"))), QUIET);
  assert.deepEqual(at(mapFiles([req("flask\nwidgets\n"), init, view, forms("from widgets import Base")], skip("helpers.py"))), QUIET);
});

/* ---------------- M3: composer.lock charged and indexed (no keys x use-items) ---------------- */
test("XW39C-M3: a forged composer.lock / composer.json with many prefixes and a file of many `use` lines is linear", { timeout: 60_000 }, () => {
  const run = (keys: number, uses: number, where: "lock" | "json" | "deep") => {
    const psr: Record<string, string> = {};
    for (let i = 0; i < keys; i++) psr[where === "deep" ? `V\\X${i}\\` : `V${i}\\`] = "src/";
    const forged: F = where === "json"
      ? { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, autoload: { "psr-4": { "App\\": "app/", ...psr } } }) }
      : { path: "composer.lock", text: JSON.stringify({ packages: [{ name: "v/x", autoload: { "psr-4": psr } }] }) };
    const head = Array.from({ length: uses }, (_, i) => `use Zz${i}\\K;\nuse V\\Y${i}\\K;`).join("\n");
    const files = where === "json" ? [forged] : [comp(PSR4), forged];
    return () => phpRun(head, "Exception", files);
  };
  run(1000, 100, "lock")(); // warm-up
  for (const where of ["lock", "json", "deep"] as const) {
    const a = minMs(run(25_000, 1_000, where)), b = minMs(run(50_000, 2_000, where));
    assert.ok(b < 3 * Math.max(a, 5), `${where}: keys x uses doubled together: ${a.toFixed(0)} -> ${b.toFixed(0)} ms (bilinear is x4)`);
  }
});

test("XW39C-M3: lock evidence still works (a locked vendor base is quiet; a project prefix wins over a lock prefix)", () => {
  const lock = (psr: Record<string, string>): F => ({ path: "composer.lock", text: JSON.stringify({ packages: [{ name: "acme/core", autoload: { "psr-4": psr } }] }) });
  const c = comp({ require: { "acme/core": "^1.0" }, ...PSR4 });
  assert.deepEqual(phpRun(`use Acme\\Core\\Base;`, "Base", [c, lock({ "Acme\\Core\\": "src/" })]), QUIET);
  assert.deepEqual(phpRun(`use Acme\\Core\\Sub\\Base;`, "Base", [c, lock({ "Acme\\Core\\": "src/" })]), QUIET);
  assert.ok(listed(phpRun(`use App\\Core\\Base;`, "Base", [c, lock({ "App\\Core\\": "src/" })])), "project App\\ beats a lock App\\Core\\");
  assert.ok(listed(phpRun(`use Acme\\Other\\Base;`, "Base", [comp({ require: { "zed/x": "^1.0" }, ...PSR4 }), lock({ "Acme\\Core\\": "src/" })])), "outside the lock prefix, no vendor");
});

/* ---------------- LOW: definedNames sees loop targets and parameters ---------------- */
test("XW39C-LOW: definedNames counts `for <names> in` targets and def / function parameters; linear", () => {
  const d = definedNames("for str in (os.system,):\n    pass\nfor (a, int) in x: pass\ndef f(len, *repr, **print): pass\n[abs for abs in y]\n");
  for (const n of ["str", "a", "int", "len", "repr", "print", "abs"]) assert.ok(d.has(n), n);
  const t = minMs(() => definedNames("for ".repeat(250_000)));
  assert.ok(t < 200, `for x 250k: ${t.toFixed(0)} ms`);
  const t2 = minMs(() => definedNames("def f(" + "a,".repeat(500_000)));
  assert.ok(t2 < 400, `def params 1 MB: ${t2.toFixed(0)} ms`);
});

/* ---------------- late auto-review items 16-17 (dispatcher round) ---------------- */
test("XW39C-17: a plain `import helpers` of a skipped project module is unresolved (listed)", () => {
  const view = (body: string): F => ({ path: "app.py", text: `from flask import Flask, request\n${body}\napp = Flask(__name__)\n\n@app.get("/x")\ndef x():\n    h = request.args.get("h")\n    return helpers.run_ping(h)\n` });
  const helpers: F = { path: "helpers.py", text: `import os\ndef run_ping(h):\n    os.system("ping " + h)\n` };
  const req: F = { path: "requirements.txt", text: "flask\n" };
  assert.deepEqual(at(mapFiles([req, view("import helpers"), helpers])).kinds, ["cmd_injection"]);
  assert.ok(listed(at(mapFiles([req, view("import helpers")], skip("helpers.py")))), "skipped helpers.py: listed");
  assert.ok(listed(at(mapFiles([{ path: "requirements.txt", text: "flask\nhelpers\n" }, view("import helpers")], skip("helpers.py")))), "skipped + declared: listed");
});

test("XW39C-16: a PHP group `use` with a long prefix and many items stays linear (expansion is bounded)", { timeout: 60_000 }, () => {
  const php = (n: number) => {
    const pre = "A\\".repeat(Math.floor(n / 4)) + "B";
    const items = Array.from({ length: Math.floor(n / 4) }, (_, i) => `C${i}`).join(",");
    return [{ path: "composer.json", text: '{"autoload":{"psr-4":{"App\\\\":"src/"}}}' },
      { path: "src/X.php", text: `<?php\nnamespace App;\nuse ${pre}\\{${items}};\nclass X extends Controller { public function x() { system($_GET["h"]); } }\n` }];
  };
  const t1 = minMs(() => mapFiles(php(64_000))), t2 = minMs(() => mapFiles(php(128_000)));
  assert.ok(t2 < 2000, `128k: ${t2.toFixed(0)} ms`);
  assert.ok(t2 < 3 * Math.max(t1, 20), `doubling: ${t1.toFixed(0)} -> ${t2.toFixed(0)} ms`);
});
