/**
 * CARD WAVE11 W11G-4 (28 Dec 2026): fix round for XWatch PR #46 (REVIEW-XW-PR46.md F1-F5, AUTO-SEC-W11G 11-15). Each case
 * uses the reviewer's fixture, failed (silent) on a9326e9 and passes now, with quiet twins. Names stay exact-case (list
 * item 52 / item 16 stay parked).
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
const comp = (autoload: unknown = PSR4, path = "composer.json"): F => ({ path, text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, autoload }) });
const route = (uses: string, call: string, ns = "", path = "routes/web.php"): F => ({ path, text: `<?php\n${ns}use Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${uses}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` });
const php = (path: string, ns: string, body: string): F => ({ path, text: `<?php\n${ns ? `namespace ${ns};\n` : ""}${body}\n` });
const BAD = `class Pinger {\n  public function __construct($h) { system("ping " . $h); }\n  public static function run($h) { system("ping " . $h); }\n}`;
const SAFE = `class Pinger {\n  public function __construct($h) { $this->h = strlen($h); }\n  public static function run($h) { return strlen($h); }\n}`;
const pinger = (body = BAD, path = "app/Pinger.php", ns = "App") => php(path, ns, body);
const REQ = "require_once __DIR__ . '/../lib/Pinger.php';";
const REQH = "require_once __DIR__ . '/../lib/h.php';";
const FN_BAD = `function run($h) { system("ping " . $h); }`;
const FN_SAFE = `function run($h) { return strlen($h); }`;

/* ---------------------------------------------------------------- F1 (+ F5): a PSR / `files` hit never hides a require'd file */
test("W11G-4 F1: a class the PSR map places is followed together with a require'd file's class of that name (was silent)", async (t) => {
  const n1 = (psr: string, lib: string, call = "(new Pinger($h))") => [comp(), route(`use App\\Pinger;\n${REQ}`, call), pinger(psr), pinger(lib, "lib/Pinger.php", "App")];
  const n1b = (psr: string, lib: string, call = "(new Pinger($h))") => [comp(), route(REQ, call, "namespace App;\n"), pinger(psr), pinger(lib, "lib/Pinger.php", "App")];
  await t.test("N1: use App\\Pinger; PSR SAFE, require'd BAD", () => assert.deepEqual(at(mapFiles(n1(SAFE, BAD))), HIT));
  await t.test("N1 quiet twin: both SAFE", () => assert.deepEqual(at(mapFiles(n1(SAFE, SAFE))), QUIET));
  await t.test("N1 quiet twin: constant argument", () => assert.deepEqual(at(mapFiles(n1(SAFE, BAD, "(new Pinger('x'))"))), QUIET));
  await t.test("N1b: own namespace, PSR SAFE, require'd BAD", () => assert.deepEqual(at(mapFiles(n1b(SAFE, BAD))), HIT));
  await t.test("N1b quiet twin: both SAFE", () => assert.deepEqual(at(mapFiles(n1b(SAFE, SAFE))), QUIET));
});
test("W11G-4 F5: a function the autoload `files` entry defines is followed together with a require'd file's function (was silent)", async (t) => {
  const n6b = (files: string, lib: string) => [comp({ ...PSR4, files: ["app/h.php"] }), route(`use function App\\run;\n${REQH}`, "run($h)"), php("app/h.php", "App", files), php("lib/h.php", "App", lib)];
  await t.test("N6b: files SAFE, require'd BAD", () => assert.deepEqual(at(mapFiles(n6b(FN_SAFE, FN_BAD))), HIT));
  await t.test("N6b quiet twin: both SAFE", () => assert.deepEqual(at(mapFiles(n6b(FN_SAFE, FN_SAFE))), QUIET));
});

/* ---------------------------------------------------------------- F2 + F3: qualified targets are added, never in place of the normal lookup */
test("W11G-4 F2: a qualified name of the same short name never replaces the unqualified call's own resolution (was silent)", async (t) => {
  const n18 = (o: string, lib: string) => [comp({ "psr-4": { "Other\\": "o/" } }), route(REQ, "\\Other\\Pinger::run($h) . (new Pinger($h))"), pinger(o, "o/Pinger.php", "Other"), pinger(lib, "lib/Pinger.php", "")];
  await t.test("N18: \\Other\\Pinger SAFE, require'd global Pinger BAD", () => assert.deepEqual(at(mapFiles(n18(SAFE, BAD))), HIT));
  await t.test("N18 quiet twin: both SAFE", () => assert.deepEqual(at(mapFiles(n18(SAFE, SAFE))), QUIET));
  const n7 = (files: string, lib: string) => [comp({ ...PSR4, files: ["app/h.php"] }), route(REQH, "\\App\\run($h) . run($h)"), php("app/h.php", "App", files), php("lib/h.php", "", lib)];
  await t.test("N7: \\App\\run harmless in files, require'd global run BAD", () => assert.deepEqual(at(mapFiles(n7(FN_SAFE, FN_BAD))), HIT));
  const n7c = (lib: string) => [comp(), route(REQH, "\\App\\run('x') . run('x')"), php("lib/h.php", "", lib)];
  await t.test("N7b: \\App\\run unplaceable, require'd global run reads $_GET (constant arguments): followed", () => assert.deepEqual(at(mapFiles(n7c(`function run($x) { system("ping " . $_GET['h']); }`))), HIT));
  await t.test("N7b quiet twin: require'd run harmless", () => assert.deepEqual(at(mapFiles(n7c(`function run($x) { return strlen($_GET['h']); }`))), QUIET));
  await t.test("N7 quiet twin: both harmless", () => assert.deepEqual(at(mapFiles(n7(FN_SAFE, FN_SAFE))), QUIET));
});
test("W11G-4 F3: in a namespaced file the own-namespace class is always tried next to a qualified one (was silent)", async (t) => {
  const n19 = (sub: string, own: string) => [comp(), route("", "Sub\\Pinger::run($h) . (new Pinger($h))", "namespace App;\n"), pinger(sub, "app/Sub/Pinger.php", "App\\Sub"), pinger(own)];
  await t.test("N19: Sub\\Pinger SAFE, own-namespace App\\Pinger BAD", () => assert.deepEqual(at(mapFiles(n19(SAFE, BAD))), HIT));
  await t.test("N19 quiet twin: both SAFE", () => assert.deepEqual(at(mapFiles(n19(SAFE, SAFE))), QUIET));
  const nsF2 = (o: string, own: string) => [comp({ "psr-4": { "App\\": "app/", "Other\\": "o/" } }), route("", "\\Other\\Pinger::run($h) . (new Pinger($h))", "namespace App;\n"), pinger(o, "o/Pinger.php", "Other"), pinger(own)];
  await t.test("namespaced: \\Other\\Pinger SAFE, own-namespace App\\Pinger BAD", () => assert.deepEqual(at(mapFiles(nsF2(SAFE, BAD))), HIT));
  await t.test("namespaced quiet twin: both SAFE", () => assert.deepEqual(at(mapFiles(nsF2(SAFE, SAFE))), QUIET));
});

/* ---------------------------------------------------------------- AUTO-SEC 11 (HIGH): an autoload `files` entry counts only with an exact FQCN match */
test("W11G-4 AUTO-SEC 11: a `files` entry declaring the short name in another namespace never clears an unplaceable class (was silent)", async (t) => {
  const fs = (files: string, ns: string, call = "(new Pinger($h))") => [comp({ ...PSR4, files: ["lib/f.php"] }), route("use App\\Pinger;", call), pinger(files, "lib/f.php", ns)];
  await t.test("harmless Other\\Pinger in files, App\\Pinger nowhere: listed", () => assert.deepEqual(at(mapFiles(fs(SAFE, "Other"))), LISTED));
  await t.test("quiet twin: constant argument", () => assert.deepEqual(at(mapFiles(fs(SAFE, "Other", "(new Pinger('x'))"))), QUIET));
  // known gap (W11G-5, PARKED from PR #46: autoload `files` support, XWATCH-0.2.10-LIST item 55); equals origin/main (listed, not quiet)
  await t.test("FQCN match: SAFE App\\Pinger in files (known gap, list 55)", () => assert.notDeepEqual(at(mapFiles(fs(SAFE, "App"))), QUIET));
  // known gap (W11G-5, PARKED from PR #46: autoload `files` support, XWATCH-0.2.10-LIST item 55); equals origin/main (listed, not quiet)
  await t.test("FQCN match: BAD App\\Pinger in files (known gap, list 55)", () => assert.notDeepEqual(at(mapFiles(fs(BAD, "App"))), HIT));
  // known gap (W11G-5, PARKED from PR #46: autoload `files` support, XWATCH-0.2.10-LIST item 55); equals origin/main
  await t.test("harmless Other\\run in files, App\\run nowhere (known gap, list 55)", () => assert.notDeepEqual(at(mapFiles([comp({ ...PSR4, files: ["lib/f.php"] }), route("use function App\\run;", "run($h)"), php("lib/f.php", "Other", FN_SAFE)])), LISTED));
  await t.test("FQCN match: SAFE App\\run in files", () => assert.deepEqual(at(mapFiles([comp({ ...PSR4, files: ["lib/f.php"] }), route("use function App\\run;", "run($h)"), php("lib/f.php", "App", FN_SAFE)])), QUIET));
});

/* ---------------------------------------------------------------- AUTO-SEC 12-15: a file of several namespaces (a global block too) is listed */
const sect = (head: string, tail: string, call: string): F => ({ path: "routes/web.php", text: `<?php\n${head}\n${tail}\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` });
test("W11G-4 AUTO-SEC 12-15: classes called in a file of several namespace sections are listed, never answered by one section (was silent)", async (t) => {
  const AB = { "psr-4": { "App\\": "app/", "B\\": "b/" } };
  await t.test("12: `use` in section A applied to section B", () => assert.deepEqual(at(mapFiles([comp(AB), sect("namespace A;\nuse App\\Pinger;", "namespace B;", "(new Pinger($h))"), pinger(SAFE), pinger(BAD, "b/Pinger.php", "B")])), LISTED));
  await t.test("12 quiet twin: constant argument", () => assert.deepEqual(at(mapFiles([comp(AB), sect("namespace A;\nuse App\\Pinger;", "namespace B;", "(new Pinger('x'))"), pinger(SAFE), pinger(BAD, "b/Pinger.php", "B")])), QUIET));
  await t.test("13: `namespace App { }` then a global `namespace { }` block", () => assert.deepEqual(at(mapFiles([comp(), { path: "routes/web.php", text: `<?php\nnamespace App { class Unused {} }\nnamespace {\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return (new Pinger($h));\n});\n}\n` }, pinger(SAFE)])), LISTED));
  await t.test("13 quiet twin: constant argument", () => assert.deepEqual(at(mapFiles([comp(), { path: "routes/web.php", text: `<?php\nnamespace App { class Unused {} }\nnamespace {\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return (new Pinger('x'));\n});\n}\n` }, pinger(SAFE)])), QUIET));
  await t.test("14: a qualified name through one section's `use` in another section", () => assert.deepEqual(at(mapFiles([comp(AB), sect("namespace A;\nuse App\\Net;", "namespace B;", "Net\\Pinger::run($h)"), pinger(SAFE, "app/Net/Pinger.php", "App\\Net"), pinger(BAD, "b/Net/Pinger.php", "B\\Net")])), LISTED));
  await t.test("14 quiet twin: constant argument", () => assert.deepEqual(at(mapFiles([comp(AB), sect("namespace A;\nuse App\\Net;", "namespace B;", "Net\\Pinger::run('x')"), pinger(SAFE, "app/Net/Pinger.php", "App\\Net"), pinger(BAD, "b/Net/Pinger.php", "B\\Net")])), QUIET));
  const fn14 = (call: string) => [comp({ ...PSR4, files: ["app/h.php"] }), sect("namespace A;\nuse App\\Net;", "namespace B;", call), php("app/h.php", "App\\Net", `function run_ping($h) { return strlen($h); }`)];
  await t.test("14 (function): `Net\\run_ping($h)` through another section's `use`", () => assert.deepEqual(at(mapFiles(fn14("Net\\run_ping($h)"))), LISTED));
  await t.test("14 (function) quiet twin: constant argument", () => assert.deepEqual(at(mapFiles(fn14("Net\\run_ping('x')"))), QUIET));
  await t.test("single namespace baseline: use'd SAFE class stays quiet", () => assert.deepEqual(at(mapFiles([comp(AB), sect("namespace B;", "use App\\Pinger;", "(new Pinger($h))"), pinger(SAFE), pinger(BAD, "b/Pinger.php", "B")])), QUIET));
});

/* ---------------------------------------------------------------- AUTO-SEC 17-18 (on the W11G-4 pushes) */
test("W11G-4 AUTO-SEC 17: in a file of several namespaces a require'd class is still followed (constant arguments; was silent, main HIT)", async (t) => {
  const GLOBAL_BAD = `class Pinger {\n  public function __construct($x) { system("ping " . $_GET['h']); }\n}`;
  const GLOBAL_SAFE = `class Pinger {\n  public function __construct($x) { $this->h = strlen($_GET['h']); }\n}`;
  const fs = (lib: string) => [comp(), sect("namespace A;\nclass Unused {}", `namespace B;\n${REQ}`, "(new Pinger('x'))"), pinger(lib, "lib/Pinger.php", "")];
  await t.test("require'd Pinger reads $_GET", () => assert.deepEqual(at(mapFiles(fs(GLOBAL_BAD))), HIT));
  await t.test("quiet twin: require'd Pinger harmless", () => assert.deepEqual(at(mapFiles(fs(GLOBAL_SAFE))), QUIET));
});
test("W11G-4 AUTO-SEC 18: past the work budget a case-mismatched `use` is over_budget or listed, never unbound", async () => {
  const { makeLinker } = await import("../src/mapper/xfile.ts");
  const { preparePhp } = await import("../src/mapper/lang/php/source.ts");
  const fs = [comp(), php("routes/web.php", "", "use App\\Pinger;")];
  const byPath = new Map(fs.map((f) => [f.path, f.text]));
  const cache = new Map<string, { code: string; masked: string }>();
  const prep = (p: string) => { const tx = byPath.get(p); if (tx === undefined) return undefined; let f = cache.get(p); if (!f) { const s = preparePhp(tx); cache.set(p, (f = { code: s.code, masked: s.masked })); } return f; };
  const linker = makeLinker(new Set(byPath.keys()), (p) => byPath.get(p), prep, fs[0].text.length - 1);
  const main = prep("routes/web.php")!;
  linker.attach(main as never, "routes/web.php", "php");
  const r = (main as { link?: (n: string, ns?: string, k?: "class") => unknown }).link!("pinger", undefined, "class");
  assert.ok(r === "over_budget" || r === "unresolved", `got ${String(r)}`);
});
