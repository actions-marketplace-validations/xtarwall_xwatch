/**
 * CARD WAVE11 W11G-3 (28 Dec 2026), second round: XWATCH-0.2.10-LIST items 51 and 8, and the automatic security review of
 * the item-50 push (AUTO-SEC-W11G-WIP items 7-10). Each case failed before its fix (silent or over budget), with quiet
 * twins. Names stay exact-case everywhere (list item 52 / item 16 stay parked).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";
import { makeLinker } from "../src/mapper/xfile.ts";
import type { HelperFile } from "../src/mapper/sinks.ts";
import { preparePhp } from "../src/mapper/lang/php/source.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const HIT = { kinds: ["cmd_injection"], skipped: [] };
const QUIET = { kinds: [], skipped: [] };
const LISTED = { kinds: [], skipped: ["calls_unread"] };

const PSR4 = { "psr-4": { "App\\": "app/" } };
const comp = (autoload: unknown = PSR4, path = "composer.json"): F => ({ path, text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, autoload }) });
const route = (uses: string, call: string, ns = "", path = "routes/web.php"): F => ({ path, text: `<?php\n${ns}use Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${uses}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` });
const php = (path: string, ns: string, body: string): F => ({ path, text: `<?php\n${ns ? `namespace ${ns};\n` : ""}${body}\n` });
const BAD = `class Pinger {\n  public function __construct($h) { system("ping " . $h); }\n  public static function run($h) { system("ping " . $h); }\n}`;
const SAFE = `class Pinger {\n  public function __construct($h) { $this->h = strlen($h); }\n  public static function run($h) { return strlen($h); }\n}`;
const pinger = (body = BAD, path = "app/Pinger.php", ns = "App") => php(path, ns, body);

/* ---------------------------------------------------------------- item 51: PHP keywords in the route mapper ignore case */
const ctl = (kw: (s: string) => string, sink: string): F => ({ path: "app/Http/Controllers/PingController.php", text: `<?php\n${kw("namespace")} App\\Http\\Controllers;\n${kw("use")} Illuminate\\Http\\Request;\n${kw("class")} PingController ${kw("extends")} Controller {\n  public ${kw("function")} show(Request $request) {\n    $h = $request->query('h');\n    ${sink}\n    return 1;\n  }\n}\n` });
const ctlRoute: F = { path: "routes/web.php", text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse App\\Http\\Controllers\\PingController;\nRoute::get('/x', [PingController::class, 'show']);\n` };
test("W11G-3 (b) item 51: a controller written with upper-case keywords is read like the lower-case one (it was silent)", async (t) => {
  const up = (s: string) => s.toUpperCase(), mixed = (s: string) => s[0].toUpperCase() + s.slice(1);
  for (const [n, kw] of [["UPPER", up], ["Mixed", mixed]] as const) {
    await t.test(`${n}: sink`, () => assert.deepEqual(at(mapFiles([comp(), ctlRoute, ctl(kw, `system("ping " . $h);`)])), HIT));
    await t.test(`${n}: quiet twin`, () => assert.deepEqual(at(mapFiles([comp(), ctlRoute, ctl(kw, `$n = strlen($h);`)])), QUIET));
  }
  await t.test("lower-case baseline", () => assert.deepEqual(at(mapFiles([comp(), ctlRoute, ctl((s) => s, `system("ping " . $h);`)])), HIT));
});

/* ---------------------------------------------------------------- AUTO-SEC 7 (HIGH): monorepo PSR-4 maps are not pooled */
const ROOT: F = { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" } }) };
const mono = (a: string, b: string, routeIn: "a" | "b", order: "ab" | "ba"): F[] => {
  const pa = [comp(PSR4, "packages/a/composer.json"), pinger(a, "packages/a/app/Pinger.php")];
  const pb = [comp(PSR4, "packages/b/composer.json"), pinger(b, "packages/b/app/Pinger.php")];
  return [ROOT, ...(order === "ab" ? [...pa, ...pb] : [...pb, ...pa]), route("use App\\Pinger;", "(new Pinger($h))", "", `packages/${routeIn}/routes/web.php`)];
};
test("W11G-3 AUTO-SEC 7: two composer.json files mapping the same prefix: the caller's own package is never hidden by another's", async (t) => {
  await t.test("route in b, a listed first (a SAFE, b BAD)", () => assert.deepEqual(at(mapFiles(mono(SAFE, BAD, "b", "ab"))), HIT));
  await t.test("route in a, b listed first (a BAD, b SAFE)", () => assert.deepEqual(at(mapFiles(mono(BAD, SAFE, "a", "ba"))), HIT));
  await t.test("quiet twin: both SAFE", () => assert.deepEqual(at(mapFiles(mono(SAFE, SAFE, "b", "ab"))), QUIET));
  await t.test("quiet twin: constant argument", () => {
    const fs = mono(SAFE, BAD, "b", "ab");
    fs[fs.length - 1] = route("use App\\Pinger;", "(new Pinger('x'))", "", "packages/b/routes/web.php");
    assert.deepEqual(at(mapFiles(fs)), QUIET);
  });
});

/* ---------------------------------------------------------------- broken entries and truncated listings never let a later candidate win quietly */
const NET = { "psr-4": { "App\\": "app/", "App\\Net\\": "net/" } };
test("W11G-3 AUTO-SEC 9/10: an unreadable PSR entry or a truncated listing never lets a shorter prefix's file answer quietly", async (t) => {
  await t.test("broken longer prefix (a number), shorter prefix's SAFE file", () => assert.deepEqual(at(mapFiles([comp({ "psr-4": { "App\\Net\\": 5, "App\\": "app/" } }), route("use App\\Net\\Pinger;", "Pinger::run($h)"), pinger(SAFE, "app/Net/Pinger.php", "App\\Net")])), LISTED));
  await t.test("truncated: the longer prefix's file is absent, the shorter's SAFE file present", () => assert.deepEqual(at(mapFiles([comp(NET), route("use App\\Net\\Pinger;", "Pinger::run($h)"), pinger(SAFE, "app/Net/Pinger.php", "App\\Net")], [], true)), LISTED));
  await t.test("quiet twin: not truncated (Composer loads the shorter prefix's file)", () => assert.deepEqual(at(mapFiles([comp(NET), route("use App\\Net\\Pinger;", "Pinger::run($h)"), pinger(SAFE, "app/Net/Pinger.php", "App\\Net")])), QUIET));
  await t.test("truncated but the first candidate is present: followed", () => assert.deepEqual(at(mapFiles([comp(NET), route("use App\\Net\\Pinger;", "Pinger::run($h)"), pinger(BAD, "net/Pinger.php", "App\\Net")], [], true)), HIT));
});

/* ---------------------------------------------------------------- AUTO-SEC 9: the same-namespace fallback never goes quiet */
const own = (call = "(new Pinger($h))", extra = "") => route(extra, call, "namespace App;\n");
test("W11G-3 AUTO-SEC 9: an unqualified class of the file's namespace that cannot be placed is listed, never quiet", async (t) => {
  await t.test("unparsable composer.json", () => assert.deepEqual(at(mapFiles([{ path: "composer.json", text: "{ nope" }, own(), pinger()])), LISTED));
  await t.test("truncated listing, file absent", () => assert.deepEqual(at(mapFiles([comp(), own()], [], true)), LISTED));
  await t.test("classmap present, class not under a PSR folder", () => assert.deepEqual(at(mapFiles([comp({ ...PSR4, classmap: ["lib/"] }), own(), pinger(BAD, "lib/Pinger.php")])), LISTED));
  const two = (call: string): F => ({ path: "routes/web.php", text: `<?php\nnamespace Lib;\nclass Unused {}\nnamespace App;\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` });
  await t.test("a second namespace in the file", () => assert.deepEqual(at(mapFiles([comp(), two("(new Pinger($h))"), pinger(SAFE)])), LISTED));
  await t.test("quiet twin: a second namespace, constant argument", () => assert.deepEqual(at(mapFiles([comp(), two("(new Pinger('x'))"), pinger(SAFE)])), QUIET));
  await t.test("quiet twin: constant argument, unparsable composer.json", () => assert.deepEqual(at(mapFiles([{ path: "composer.json", text: "{ nope" }, own("(new Pinger('x'))"), pinger()])), QUIET));
  await t.test("quiet twin: map intact, SAFE file found", () => assert.deepEqual(at(mapFiles([comp(), own(), pinger(SAFE)])), QUIET));
  await t.test("followed: map intact, BAD file found", () => assert.deepEqual(at(mapFiles([comp(), own(), pinger()])), HIT));
});

test("W11G-3 AUTO-SEC 9: in a file of two namespaces, the first namespace's class never answers for the second's call", async (t) => {
  const two = (call: string): F => ({ path: "routes/web.php", text: `<?php\nnamespace Lib;\nclass Unused {}\nnamespace App;\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` });
  const fs = (call: string) => [comp({ "psr-4": { "App\\": "app/", "Lib\\": "lib/" } }), two(call), pinger(SAFE, "lib/Pinger.php", "Lib"), pinger(BAD)];
  await t.test("Lib\\Pinger SAFE, App\\Pinger BAD: listed", () => assert.deepEqual(at(mapFiles(fs("(new Pinger($h))"))), LISTED));
  await t.test("quiet twin: constant argument", () => assert.deepEqual(at(mapFiles(fs("(new Pinger('x'))"))), QUIET));
});
test("W11G-3: a class declared by an autoload `files` entry is followed", async (t) => {
  const fs = (body: string) => [comp({ ...PSR4, files: ["lib/boot.php"] }), own(), php("lib/boot.php", "App", body)];
  // W12C (list 55): autoload `files` support is back (was a known gap, PARKED from PR #46)
  await t.test("BAD class in autoload files (list 55, W12C)", () => assert.deepEqual(at(mapFiles(fs(BAD))), HIT));
  await t.test("quiet twin: SAFE class in autoload files", () => assert.deepEqual(at(mapFiles(fs(SAFE))), QUIET));
});

/* ---------------------------------------------------------------- AUTO-SEC 8: exact case on both sides (no folding) */
test("W11G-3 AUTO-SEC 8: a class name that matches a `use` only in another case is listed, never answered quietly by the own-namespace file", async (t) => {
  const files = (call: string) => [comp({ "psr-4": { "App\\": "app/", "Lib\\": "lib/" } }), own(call, "use Lib\\PINGER;"), pinger(SAFE), php("lib/PINGER.php", "Lib", BAD.replace("class Pinger", "class PINGER"))];
  await t.test("use Lib\\PINGER; new Pinger($h)", () => assert.deepEqual(at(mapFiles(files("(new Pinger($h))"))), LISTED));
  // W13A-F4: a case-only call is always listed, a constant argument too (was the quiet twin)
  await t.test("case-only, constant argument: listed (W13A-F4)", () => assert.deepEqual(at(mapFiles(files("(new Pinger('x'))"))), LISTED));
  await t.test("exact case: use Lib\\PINGER; new PINGER($h) is followed", () => assert.deepEqual(at(mapFiles(files("(new PINGER($h))"))), HIT));
});

/* ---------------------------------------------------------------- linker-level: budget (AUTO-SEC 9 over_budget, AUTO-SEC 10, item 8) */
const linkerOf = (fs: F[], budget: number) => {
  const byPath = new Map(fs.map((f) => [f.path, f.text]));
  const cache = new Map<string, HelperFile>();
  const prep = (p: string): HelperFile | undefined => { const t = byPath.get(p); if (t === undefined) return undefined; let f = cache.get(p); if (!f) { const s = preparePhp(t); cache.set(p, (f = { code: s.code, masked: s.masked })); } return f; };
  const linker = makeLinker(new Set(byPath.keys()), (p) => byPath.get(p), prep, budget);
  return { linker, prep };
};
const kindOf = (r: unknown) => (typeof r === "string" ? r : r === undefined ? "none" : r === null ? "null" : "found");
test("W11G-3 AUTO-SEC 10: PSR lookups are charged to the work budget (over_budget once spent)", () => {
  const dirs = Array.from({ length: 30 }, (_, i) => `d${i}/`);
  const fs = [comp({ "psr-4": { "App\\": dirs } }), php("routes/web.php", "App", "")];
  const { linker, prep } = linkerOf(fs, fs[0].text.length + 3_000);
  const main = prep("routes/web.php")!;
  linker.attach(main, "routes/web.php", "php");
  const seen: string[] = [];
  for (let i = 0; i < 200; i++) seen.push(kindOf(main.link!(`Missing${i}`, undefined, "class")));
  assert.ok(seen.includes("over_budget"), `the budget is never spent: ${[...new Set(seen)].join(",")}`);
  // an unbudgeted linker still places a class
  const big = linkerOf([comp({ "psr-4": { "App\\": dirs } }), php("routes/web.php", "App", ""), pinger(BAD, "d7/Pinger.php")], 1e9);
  const m2 = big.prep("routes/web.php")!;
  big.linker.attach(m2, "routes/web.php", "php");
  assert.equal(kindOf(m2.link!("Pinger", undefined, "class")), "found");
});
test("W11G-3 AUTO-SEC 9: past the work budget, an own-namespace class is over_budget, never unread-quiet", () => {
  const fs = [comp(), php("routes/web.php", "App", "")];
  const { linker, prep } = linkerOf(fs, fs[0].text.length - 1);
  const main = prep("routes/web.php")!;
  linker.attach(main, "routes/web.php", "php");
  assert.equal(kindOf(main.link!("Pinger", undefined, "class")), "over_budget");
});
test("W11G-3 (c) item 8: the PHP namespace scan has its own counters: it no longer spends the linker's work budget", () => {
  const fill = Array.from({ length: 60 }, (_, i) => php(`src/F${i}.php`, `Other\\N${i}`, `class F${i} { public $pad = '${"x".repeat(400)}'; }`));
  const fs = [comp(), php("routes/web.php", "", "use App\\Pinger;\nuse App\\Gone;"), pinger(), ...fill];
  const { linker, prep } = linkerOf(fs, fs[0].text.length + 2_000 + BAD.length * 2);
  const main = prep("routes/web.php")!;
  linker.attach(main, "routes/web.php", "php");
  assert.equal(kindOf(main.link!("Pinger", undefined, "class")), "found");
  // twin: a class the map cannot place is still listed (unresolved), never quiet
  assert.equal(kindOf(main.link!("Gone", undefined, "class")), "unresolved");
});
