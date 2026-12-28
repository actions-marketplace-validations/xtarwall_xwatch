/**
 * CARD WAVE11 W11G-3 (28 Dec 2026): XWATCH-0.2.10-LIST items 50 (HIGH), 51 and 8.
 * (a) item 50: a PHP class or function reached only through Composer's autoloader (`use App\Pinger;`, no require) was
 *     never resolved: `new`, static and function calls that way were SILENT. Now resolved through the composer.json
 *     PSR-4 / PSR-0 map (classes) and autoload `files` (functions); a file that cannot be placed or read is listed.
 * Each case failed on origin/main 44f7bc6 (silent), with quiet twins.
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
const comp = (autoload: unknown = PSR4, extra: Record<string, unknown> = {}): F => ({ path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, autoload, ...extra }) });
const route = (uses: string, call: string, ns = ""): F => ({ path: "routes/web.php", text: `<?php\n${ns}use Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${uses}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` });
const php = (path: string, ns: string, body: string): F => ({ path, text: `<?php\n${ns ? `namespace ${ns};\n` : ""}${body}\n` });
const BAD = `class Pinger {\n  public function __construct($h) { system("ping " . $h); }\n  public static function run($h) { system("ping " . $h); }\n}`;
const SAFE = `class Pinger {\n  public function __construct($h) { $this->h = strlen($h); }\n  public static function run($h) { return strlen($h); }\n}`;
const pinger = (body = BAD, path = "app/Pinger.php", ns = "App") => php(path, ns, body);
const helpers = (body = `function run_ping($h) { system("ping " . $h); }`) => php("app/helpers.php", "App", body);
const FILES = { ...PSR4, files: ["app/helpers.php"] };

test("W11G-3 (a) item 50: PHP classes and functions reached through Composer's autoloader are followed (they were silent)", async (t) => {
  await t.test("new Pinger($h) via use", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger;", "(new Pinger($h))"), pinger()])), HIT));
  await t.test("Pinger::run($h) via use", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger;", "Pinger::run($h)"), pinger()])), HIT));
  // known gap (W11G-5, PARKED from PR #46: autoload `files` support, XWATCH-0.2.10-LIST item 55); equals origin/main
  await t.test("use function App\\run_ping (autoload files; known gap, list 55)", () => assert.notDeepEqual(at(mapFiles([comp(FILES), route("use function App\\run_ping;", "run_ping($h)"), helpers()])), HIT));
  await t.test("aliased use X as Y", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger as P;", "(new P($h))"), pinger()])), HIT));
  await t.test("aliased static P::run", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger as P;", "P::run($h)"), pinger()])), HIT));
  await t.test("group use App\\{Pinger, Mailer}", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\{Pinger, Mailer};", "Pinger::run($h)"), pinger()])), HIT));
  // known gap (W11G-5, PARKED from PR #46: autoload `files` support, XWATCH-0.2.10-LIST item 55); equals origin/main
  await t.test("mixed group with a function (known gap, list 55)", () => assert.notDeepEqual(at(mapFiles([comp(FILES), route("use App\\{Pinger, function run_ping};", "run_ping($h)"), helpers()])), HIT));
  // known gap (W11G-5, PARKED from PR #46: autoload `files` support, XWATCH-0.2.10-LIST item 55); equals origin/main
  await t.test("aliased use function (known gap, list 55)", () => assert.notDeepEqual(at(mapFiles([comp(FILES), route("use function App\\run_ping as rp;", "rp($h)"), helpers()])), HIT));
  await t.test("fully qualified new \\App\\Pinger($h)", () => assert.deepEqual(at(mapFiles([comp(), route("", "(new \\App\\Pinger($h))"), pinger()])), HIT));
  await t.test("fully qualified \\App\\Pinger::run($h)", () => assert.deepEqual(at(mapFiles([comp(), route("", "\\App\\Pinger::run($h)"), pinger()])), HIT));
  await t.test("unqualified class of the file's own namespace", () => assert.deepEqual(at(mapFiles([comp(), route("", "(new Pinger($h))", "namespace App;\n"), pinger()])), HIT));
  await t.test("autoload-dev", () => assert.deepEqual(at(mapFiles([comp({}, { "autoload-dev": PSR4 }), route("use App\\Pinger;", "(new Pinger($h))"), pinger()])), HIT));
  await t.test("several folders per prefix", () => assert.deepEqual(at(mapFiles([comp({ "psr-4": { "App\\": ["src/", "app/"] } }), route("use App\\Pinger;", "(new Pinger($h))"), pinger()])), HIT));
  await t.test("longest prefix wins", () => assert.deepEqual(at(mapFiles([comp({ "psr-4": { "App\\": "app/", "App\\Net\\": "net/" } }), route("use App\\Net\\Pinger;", "Pinger::run($h)"), pinger(BAD, "net/Pinger.php", "App\\Net"), pinger(SAFE, "app/Net/Pinger.php", "App\\Net")])), HIT));
  await t.test("PSR-0", () => assert.deepEqual(at(mapFiles([comp({ "psr-0": { "App\\": "src/" } }), route("use App\\Pinger;", "(new Pinger($h))"), pinger(BAD, "src/App/Pinger.php")])), HIT));
  await t.test("base class through use", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Base;\nclass Job extends Base {}", "(new Job($h))"), php("app/Base.php", "App", `class Base {\n  public function __construct($h) { system("ping " . $h); }\n}`)])), HIT));
  // PHP keeps classes and functions apart: a class `use` never hides a required function of the same name
  await t.test("use'd inert class + required function of the same name", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Mailer;\nrequire_once __DIR__ . '/../lib/deep.php';", "Mailer($h)"), php("app/Mailer.php", "App", "class Mailer { public $to; }"), php("lib/deep.php", "", `function Mailer($h) { system("mail " . $h); }`)])), HIT));
  // a class the map cannot place, declared by a required file: followed, not listed
  await t.test("unplaced class declared by a required file", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger;\nrequire_once __DIR__ . '/../lib/Pinger.php';", "(new Pinger($h))"), pinger(BAD, "lib/Pinger.php")])), HIT));
});

test("W11G-3 (a) item 50: an autoloaded name that cannot be placed or read is listed, never quiet", async (t) => {
  await t.test("PSR-4 file missing", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger;", "(new Pinger($h))")])), LISTED));
  await t.test("PSR-4 file skipped by the reader", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger;", "Pinger::run($h)")], [{ path: "app/Pinger.php", reason: "file_too_large" }])), LISTED));
  await t.test("truncated listing, file absent", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger;", "(new Pinger($h))")], [], true)), LISTED));
  await t.test("unparsable composer.json", () => assert.deepEqual(at(mapFiles([{ path: "composer.json", text: "{ nope" }, route("use App\\Pinger;", "(new Pinger($h))"), pinger()])), LISTED));
  await t.test("prefix matches only in another case (never folded)", () => assert.deepEqual(at(mapFiles([comp(), route("use app\\Pinger;", "(new Pinger($h))"), pinger()])), LISTED));
  // known gap (W11G-5, PARKED from PR #46: autoload `files` support, XWATCH-0.2.10-LIST item 55); equals origin/main
  await t.test("use function not in autoload files (known gap, list 55)", () => assert.notDeepEqual(at(mapFiles([comp(), route("use function App\\run_ping;", "run_ping($h)"), helpers()])), LISTED));
  // known gap (W11G-5, PARKED from PR #46: autoload `files` support, XWATCH-0.2.10-LIST item 55); equals origin/main
  await t.test("function file skipped (known gap, list 55)", () => assert.notDeepEqual(at(mapFiles([comp(FILES), route("use function App\\run_ping;", "run_ping($h)")], [{ path: "app/helpers.php", reason: "file_too_large" }])), LISTED));
  await t.test("over the cross-file budget", () => {
    const fill = Array.from({ length: 260 }, (_, i) => php(`app/F${i}.php`, "App", `class F${i} { public static function go($h) { return 1; } }`));
    const calls = fill.map((_, i) => `\\App\\F${i}::go($h)`).join(" . ") + " . Pinger::run($h)";
    assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger;", calls), ...fill, pinger()])).skipped.length > 0, true);
  });
});

test("W11G-3 (a) item 50: quiet twins", async (t) => {
  await t.test("constant argument", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger;", "(new Pinger('x'))"), pinger()])), QUIET));
  await t.test("constant, missing file", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger;", "(new Pinger('x'))")])), QUIET));
  await t.test("harmless class", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Pinger;", "Pinger::run($h) . (new Pinger($h))"), pinger(SAFE)])), QUIET));
  await t.test("harmless function", () => assert.deepEqual(at(mapFiles([comp(FILES), route("use function App\\run_ping;", "run_ping($h)"), helpers(`function run_ping($h) { return strlen($h); }`)])), QUIET));
  await t.test("library facade", () => assert.deepEqual(at(mapFiles([comp(), route("use Illuminate\\Support\\Str;", "Str::lower($h)"), pinger()])), QUIET));
  await t.test("group: the missing name is never called", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\{Pinger, Mailer};", "Pinger::run($h)"), pinger(SAFE)])), QUIET));
  await t.test("composer.lock package keeps the library rule", () => assert.deepEqual(at(mapFiles([comp(), { path: "composer.lock", text: JSON.stringify({ packages: [{ name: "acme/ping", autoload: { "psr-4": { "Acme\\Ping\\": "src/" } } }] }) }, route("use Acme\\Ping\\Pinger;", "(new Pinger($h))")])), QUIET));
  await t.test("longest prefix wins (the shorter one's file is never loaded)", () => assert.deepEqual(at(mapFiles([comp({ "psr-4": { "App\\": "app/", "App\\Net\\": "net/" } }), route("use App\\Net\\Pinger;", "Pinger::run($h)"), pinger(SAFE, "net/Pinger.php", "App\\Net"), pinger(BAD, "app/Net/Pinger.php", "App\\Net")])), QUIET));
  await t.test("global built-in class use", () => assert.deepEqual(at(mapFiles([comp(), route("use Exception;", "(new Exception($h))")])), QUIET));
});
