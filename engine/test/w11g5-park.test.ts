/**
 * CARD WAVE11 W11G-5 (28 Dec 2026): PARK decision on XWatch PR #46 (REVIEW-XW-PR46-R2). Composer autoload `files` support
 * and the two phpCaseOnly markers on qualified names are parked (XWATCH-0.2.10-LIST item 55). The reviewer's fixtures are
 * zero-argument helpers that read $_GET themselves in a require'd file: origin/main follows them through the require and
 * reports; on ebd19b5 they went QUIET. Each must now match origin/main (HIT), with quiet twins (a SAFE helper).
 * `use App\Pinger;` PSR-4, monorepo and qualified-call resolution stay (w11g3-*.test.ts).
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
const GF = `function run_ping() { system("ping " . $_GET['h']); }`;
const GF_SAFE = `function run_ping() { return strlen($_GET['h']); }`;
const REQ = "require_once __DIR__ . '/../lib/Pinger.php';";
const RQH = "require_once __DIR__ . '/../lib/h.php';";
const many = (k: number) => "function unused_q() {\n" + Array.from({ length: k }, (_, i) => `  \\Q${i}\\Pinger::go();`).join("\n") + "\n}\n";
const BIG = [{ path: "app/big.php", reason: "file_too_large" as const }];

test("W11G-5 PARK: zero-arg helpers in a require'd file are followed as on origin/main (were QUIET on ebd19b5)", async (t) => {
  // R1: psrBroken composer map + `use function` + a require'd function
  const r1 = (fn: string) => [comp({ "psr-4": { "App\\": 5 } }), route(`use function App\\run_ping;\n${RQH}`, "run_ping()"), php("lib/h.php", "App", fn)];
  await t.test("R1: psrBroken + use function + require'd run_ping()", () => assert.deepEqual(at(mapFiles(r1(GF))), HIT));
  await t.test("R1 quiet twin: SAFE helper", () => assert.deepEqual(at(mapFiles(r1(GF_SAFE))), QUIET));
  // R1b: a valid composer.json the reader skipped
  const r1b = (fn: string) => [comp(), route(`use function App\\run_ping;\n${RQH}`, "run_ping()"), php("lib/h.php", "App", fn)];
  await t.test("R1b: composer.json skipped + use function + require'd run_ping()", () => assert.deepEqual(at(mapFiles(r1b(GF), [{ path: "composer.json", reason: "file_too_large" }])), HIT));
  await t.test("R1b quiet twin: SAFE helper", () => assert.deepEqual(at(mapFiles(r1b(GF_SAFE), [{ path: "composer.json", reason: "file_too_large" }])), QUIET));
  // R2: a case-only qualified head elsewhere in the file (net\Pinger with `use App\Net;`) never silences exact Pinger::run()
  const r2 = (cls: string) => [comp(), route(`use App\\Net;\n${REQ}`, "Pinger::run() . net\\Pinger::go()"), php("lib/Pinger.php", "", cls)];
  await t.test("R2: case-only qualified head + require'd global Pinger::run()", () => assert.deepEqual(at(mapFiles(r2(G))), HIT));
  await t.test("R2 quiet twin: SAFE helper", () => assert.deepEqual(at(mapFiles(r2(G_SAFE))), QUIET));
  // R4: 65 distinct qualified names of one short name (past PHP_BIND_CAP, dead code) never silence the require'd class
  const r4 = (cls: string, call = "Pinger::run()") => [comp(), { path: "routes/web.php", text: route(REQ, call).text + many(65) }, php("lib/Pinger.php", "", cls)];
  await t.test("R4: 65 qualified Pinger names + require'd global Pinger::run()", () => assert.deepEqual(at(mapFiles(r4(G))), HIT));
  await t.test("R4 quiet twin: SAFE helper", () => assert.deepEqual(at(mapFiles(r4(G_SAFE))), QUIET));
  // W12C (list 55): past the bind cap the name is marked again, but its own reading is kept: followed AND listed
  await t.test("R4b: the $h version is followed (and listed: bind-cap marker, W12C)", () => assert.deepEqual(at(mapFiles(r4(BAD, "Pinger::run($h)"))), { kinds: ["cmd_injection"], skipped: ["calls_unread"] }));
  // R6-R6d: one skipped autoload `files` entry never silences a require'd class or function
  const files = { ...PSR4, files: ["app/big.php"] };
  const r6 = (cls: string) => [comp(files), route(`use App\\Pinger;\n${REQ}`, "Pinger::run()"), php("lib/Pinger.php", "App", cls)];
  await t.test("R6: skipped files entry + use App\\Pinger + require'd Pinger::run()", () => assert.deepEqual(at(mapFiles(r6(G), BIG)), HIT));
  await t.test("R6 quiet twin: SAFE helper", () => assert.deepEqual(at(mapFiles(r6(G_SAFE), BIG)), QUIET));
  const r6b = (cls: string) => [comp(files), route(REQ, "(new Pinger())", "namespace App;\n"), php("lib/Pinger.php", "App", cls)];
  await t.test("R6b: skipped files entry + own namespace new Pinger() (no use)", () => assert.deepEqual(at(mapFiles(r6b(G), BIG)), HIT));
  await t.test("R6b quiet twin: SAFE helper", () => assert.deepEqual(at(mapFiles(r6b(G_SAFE), BIG)), QUIET));
  const r6c = (fn: string) => [comp(files), route(`use function App\\run_ping;\n${RQH}`, "run_ping()"), php("lib/h.php", "App", fn)];
  await t.test("R6c: skipped files entry + use function + require'd run_ping()", () => assert.deepEqual(at(mapFiles(r6c(GF), BIG)), HIT));
  await t.test("R6c quiet twin: SAFE helper", () => assert.deepEqual(at(mapFiles(r6c(GF_SAFE), BIG)), QUIET));
  const r6d = (cls: string) => [comp(files), route(REQ, "\\App\\Pinger::run()"), php("lib/Pinger.php", "App", cls)];
  await t.test("R6d: skipped files entry + global file \\App\\Pinger::run()", () => assert.deepEqual(at(mapFiles(r6d(G), BIG)), HIT));
  await t.test("R6d quiet twin: SAFE helper", () => assert.deepEqual(at(mapFiles(r6d(G_SAFE), BIG)), QUIET));
});

test("W11G-5 PARK: what the park gives back (known gaps, equal to origin/main; XWATCH-0.2.10-LIST item 55)", async (t) => {
  // S8b: a qualified name whose head matches a `use` only in another case was listed on ebd19b5; parked, it is unbound
  // (quiet, as on origin/main; its case question is item 52's area)
  await t.test("S8b: net\\Pinger::run($h) with use App\\Net; (list 55, W12C)", () => assert.deepEqual(at(mapFiles([comp(), route("use App\\Net;", "net\\Pinger::run($h)"), php("app/Net/Pinger.php", "App\\Net", BAD)])), LISTED));
  // N16: an autoload `files` entry declaring the dangerous class (PSR file harmless) was followed on ebd19b5
  await t.test("N16: autoload files declares the dangerous class (list 55, W12C)", () => assert.deepEqual(at(mapFiles([comp({ ...PSR4, files: ["lib/f.php"] }), route("use App\\Pinger;", "(new Pinger($h))"), php("app/Pinger.php", "App", SAFE), php("lib/f.php", "App", BAD)])), HIT));
});
