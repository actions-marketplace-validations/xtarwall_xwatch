/**
 * CARD WAVE12 W12C (28 Dec 2026): XWATCH-0.2.10-LIST items 54, 55, 52, 51 (PHP reader). Principle (Rules.md 1): never
 * silent, and never quieter than origin/main: every case below is HIT or LISTED on the head, and a zero-argument helper
 * that reads $_GET itself (followed on main through a require) stays HIT.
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

const PSR4 = { "psr-4": { "App\\": "app/" } };
const comp = (autoload: unknown = PSR4): F => ({ path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, autoload }) });
const route = (uses: string, call: string, ns = ""): F => ({ path: "routes/web.php", text: `<?php\n${ns}use Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${uses}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` });
const php = (path: string, ns: string, body: string): F => ({ path, text: `<?php\n${ns ? `namespace ${ns};\n` : ""}${body}\n` });
const BAD = `class Pinger {\n  public function __construct($h) { system("ping " . $h); }\n  public static function run($h) { system("ping " . $h); }\n}`;
const SAFE = `class Pinger {\n  public function __construct($h) { $this->h = strlen($h); }\n  public static function run($h) { return strlen($h); }\n}`;
/** G / GF: zero-argument helpers that read the request themselves */
const G = `class Pinger {\n  public static function run() { system("ping " . $_GET['h']); }\n  public static function go() { return 1; }\n  public function __construct() { system("ping " . $_GET['h']); }\n}`;
const G_SAFE = `class Pinger {\n  public static function run() { return strlen($_GET['h']); }\n  public static function go() { return 1; }\n  public function __construct() { $this->h = strlen($_GET['h']); }\n}`;

/* ---------------- item 54: an XLink result carries the targets it follows AND an unresolved marker ---------------- */
test("W12C-54: a require'd file declaring the short name in another namespace is followed, and the unplaceable FQCN is listed (was quiet)", async (t) => {
  // `use App\Pinger;` with no app/Pinger.php: the autoload map cannot place App\Pinger; lib/Pinger.php declares Other\Pinger
  const fx = (body: string, call = "(new Pinger($h))", ns = "Other") => [comp(), route("use App\\Pinger;\nrequire_once __DIR__ . '/../lib/Pinger.php';", call), php("lib/Pinger.php", ns, body)];
  await t.test("SAFE Other\\Pinger: listed (main: quiet)", () => assert.deepEqual(at(mapFiles(fx(SAFE))), LISTED));
  await t.test("static SAFE Other\\Pinger::run($h): listed (main: quiet)", () => assert.deepEqual(at(mapFiles(fx(SAFE, "Pinger::run($h)"))), LISTED));
  await t.test("BAD Other\\Pinger: followed and listed", () => assert.deepEqual(at(mapFiles(fx(BAD))), { kinds: ["cmd_injection"], skipped: ["calls_unread"] }));
  await t.test("zero-arg G in Other: still followed (as on main)", () => assert.deepEqual(at(mapFiles(fx(G, "Pinger::run()"))), HIT));
  // exact FQCN match in the required file clears the candidate (AUTO-SEC 11): nothing extra
  await t.test("SAFE App\\Pinger required: quiet (as on main)", () => assert.deepEqual(at(mapFiles(fx(SAFE, "(new Pinger($h))", "App"))), QUIET));
  await t.test("quiet twin: constant argument", () => assert.deepEqual(at(mapFiles(fx(SAFE, "(new Pinger('x'))"))), QUIET));
});
test("W12C-54: a required file that holds the name is followed even when another required file cannot be read", async (t) => {
  const fx = (call: string, body = G) => [route("require_once __DIR__ . '/../lib/gone.php';\nrequire_once __DIR__ . '/../lib/Pinger.php';", call), php("lib/Pinger.php", "", body)];
  const gone = [{ path: "lib/gone.php", reason: "file_too_large" as const }];
  await t.test("zero-arg G: followed (as on main)", () => assert.deepEqual(at(mapFiles(fx("Pinger::run()"), gone)), HIT));
  await t.test("SAFE with input: listed (main: quiet, the unreadable include was dropped)", () => assert.deepEqual(at(mapFiles(fx("Pinger::run($h)", SAFE), gone)), LISTED));
  await t.test("BAD with input: followed and listed", () => assert.deepEqual(at(mapFiles(fx("Pinger::run($h)", BAD), gone)), { kinds: ["cmd_injection"], skipped: ["calls_unread"] }));
  await t.test("quiet twin: G_SAFE", () => assert.deepEqual(at(mapFiles(fx("Pinger::run()", G_SAFE), gone)), QUIET));
});

/* ---------------- item 51: keywords in any case (already on main: kept as a guard), vendor folder anchored ---------------- */
test("W12C-51: PHP CLASS / FUNCTION / EXTENDS in any case are read (already true on origin/main: guard)", async (t) => {
  const r = (call: string, src: string, extra = ""): F[] => [comp(), { path: "routes/web.php", text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nrequire_once __DIR__ . '/../app/Pinger.php';\n${extra}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` }, php("app/Pinger.php", "", src)];
  await t.test("CLASS + PUBLIC FUNCTION __construct", () => assert.deepEqual(at(mapFiles(r("(new Pinger($h))", `CLASS Pinger {\n  PUBLIC FUNCTION __construct($h) { system("ping " . $h); }\n}`))), HIT));
  await t.test("FUNCTION in a required file", () => assert.deepEqual(at(mapFiles(r("run_ping($h)", `FUNCTION run_ping($h) { system("ping " . $h); }`))), HIT));
  await t.test("Public Static Function", () => assert.deepEqual(at(mapFiles(r("Pinger::run($h)", `Class Pinger {\n  Public Static Function run($h) { system("ping " . $h); }\n}`))), HIT));
  await t.test("EXTENDS a base whose constructor runs a command", () => assert.deepEqual(at(mapFiles(r("(new Pinger($h))", `class Base { function __construct($h) { system("ping " . $h); } }\nclass Pinger EXTENDS Base {\n}`))), HIT));
  await t.test("quiet twin", () => assert.deepEqual(at(mapFiles(r("(new Pinger('x'))", `CLASS Pinger {\n  PUBLIC FUNCTION __construct($h) { system("ping " . $h); }\n}`))), QUIET));
});
test("W12C-51: a skipped project folder named vendor (app/vendor/) is project code, not Composer's vendor (was quiet)", async (t) => {
  const lock: F = { path: "composer.lock", text: JSON.stringify({ packages: [{ name: "evil/pkg", dist: { type: "zip" }, autoload: { "psr-4": { "Evil\\": "src/" } } }] }) };
  const fx = (arg = "$h"): F[] => [comp(), lock, route("require_once __DIR__ . '/../app/Pinger.php';", `(new Pinger(${arg}))->x`), php("app/Pinger.php", "", `use Evil\\Base;\nclass Pinger extends Base {\n}`)];
  const sk = (p: string) => [{ path: p, reason: "file_too_large" as const }];
  await t.test("app/vendor/helpers.php skipped: listed (main: quiet)", () => assert.deepEqual(at(mapFiles(fx(), sk("app/vendor/helpers.php"))), LISTED));
  await t.test("packages/a/vendor/x.php under a package composer.json: still vendor (quiet)", () => assert.deepEqual(at(mapFiles([...fx(), { path: "packages/a/composer.json", text: JSON.stringify({ require: { "acme/x": "^1" } }) }], sk("packages/a/vendor/x.php"))), QUIET));
  await t.test("root vendor/acme/x.php skipped: still vendor (quiet, as on main)", () => assert.deepEqual(at(mapFiles(fx(), sk("vendor/acme/x.php"))), QUIET));
  await t.test("quiet twin: constant", () => assert.deepEqual(at(mapFiles(fx("'x'"), sk("app/vendor/helpers.php"))), QUIET));
});

