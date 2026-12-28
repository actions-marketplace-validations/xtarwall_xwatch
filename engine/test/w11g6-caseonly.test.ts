/**
 * CARD WAVE11 W11G-6 (28 Dec 2026): last fix for XWatch PR #46 (VERIFY-XW-PR46-R3). A `use` (class or function) whose local
 * name matches the call only in another case returned "unresolved" BEFORE the require'd / included pool was searched, so an
 * exact-case zero-arg helper that reads $_GET itself went QUIET where origin/main follows it through the require (HIT).
 * The pool is now searched first; only when it has no hit is the case-only name listed. Names stay exact-case (item 52).
 * Each fixture must match origin/main (HIT), with quiet twins (a SAFE helper).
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
/** G / GF: zero-argument helpers that read the request themselves */
const G = `class Pinger {\n  public static function run() { system("ping " . $_GET['h']); }\n  public static function go() { return 1; }\n  public function __construct() { system("ping " . $_GET['h']); }\n}`;
const G_SAFE = `class Pinger {\n  public static function run() { return strlen($_GET['h']); }\n  public static function go() { return 1; }\n  public function __construct() { $this->h = strlen($_GET['h']); }\n}`;
const GF = `function run_ping() { system("ping " . $_GET['h']); }`;
const GF_SAFE = `function run_ping() { return strlen($_GET['h']); }`;
const FB = `function run_ping($h) { system("ping " . $h); }`;
const REQ = "require_once __DIR__ . '/../lib/Pinger.php';";
const RQH = "require_once __DIR__ . '/../lib/h.php';";

const cls: [string, string, string, string][] = [
  // [id, use line, call, require'd file namespace]
  ["X2: use App\\pinger; exact Pinger::run() + REQ global", "use App\\pinger;", "Pinger::run(A)", ""],
  ["X2b: use App\\pinger; exact Pinger::run() + REQ ns App", "use App\\pinger;", "Pinger::run(A)", "App"],
  ["X2c: use App\\pinger; exact new Pinger() + REQ global", "use App\\pinger;", "(new Pinger(A))", ""],
  ["X2d: use Other\\Thing as pinger; exact Pinger::run() + REQ global", "use Other\\Thing as pinger;", "Pinger::run(A)", ""],
];
const fns: [string, string][] = [
  ["X9: use function App\\Run_ping; exact run_ping() + RQH App", "App"],
  ["X9b: use function App\\Run_ping; exact run_ping() + RQH global", ""],
];

test("W11G-6: a case-only `use` never silences an exact-case call a require'd file answers (origin/main HIT)", async (t) => {
  for (const [id, use, call, ns] of cls) {
    const mk = (body: string, a: string) => [comp(), route(`${use}\n${REQ}`, call.replace("A", a)), php("lib/Pinger.php", ns, body)];
    await t.test(`${id} [0-arg]`, () => assert.deepEqual(at(mapFiles(mk(G, ""))), HIT));
    await t.test(`${id} [$h]`, () => assert.deepEqual(at(mapFiles(mk(BAD, "$h"))), HIT));
    await t.test(`${id} quiet twin: SAFE helper`, () => assert.deepEqual(at(mapFiles(mk(G_SAFE, ""))), QUIET));
  }
  for (const [id, ns] of fns) {
    const mk = (body: string, a: string) => [comp(), route(`use function App\\Run_ping;\n${RQH}`, `run_ping(${a})`), php("lib/h.php", ns, body)];
    await t.test(`${id} [0-arg]`, () => assert.deepEqual(at(mapFiles(mk(GF, ""))), HIT));
    await t.test(`${id} [$h]`, () => assert.deepEqual(at(mapFiles(mk(FB, "$h"))), HIT));
    await t.test(`${id} quiet twin: SAFE helper`, () => assert.deepEqual(at(mapFiles(mk(GF_SAFE, ""))), QUIET));
  }
  // the pool has no hit: the case-only name is still listed when the call carries input (AUTO-SEC 8 kept)
  await t.test("no pool hit: use App\\pinger; Pinger::run($h), no require → listed", () =>
    assert.deepEqual(at(mapFiles([comp(), route("use App\\pinger;", "Pinger::run($h)")])), LISTED));
  await t.test("no pool hit: use function App\\Run_ping; run_ping($h), no require → listed", () =>
    assert.deepEqual(at(mapFiles([comp(), route("use function App\\Run_ping;", "run_ping($h)")])), LISTED));
});
