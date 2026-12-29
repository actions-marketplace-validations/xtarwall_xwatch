/**
 * W13A-F (REVIEW-XW-PR51): the fix round for the case-only PHP names of PR #51. Each block failed on f0a3221.
 * A3 (HIGH): the case-only pool walk spent the shared work budget, so a later exact zero-argument helper went quiet
 * where main reports. A2 / A5 / A4 (MEDIUM): case variants by kind, in the same file, in a method name, and with a
 * constant argument when the found declaration reads the request itself, are listed (never quiet).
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
const comp: F = { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, autoload: { "psr-4": { "App\\": "app/" } } }) };
const route = (pre: string, call: string, body = ""): F => ({ path: "routes/web.php", text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${pre}\nRoute::get('/x', function (Request $request) {\n    $h = $request->input('h');\n    return ${call};\n});\n${body}\n` });
const php = (path: string, ns: string, body: string): F => ({ path, text: `<?php\n${ns ? `namespace ${ns};\n` : ""}${body}\n` });
const RQH = "require_once __DIR__ . '/../lib/h.php';";

/** the review's A3 repro: `n` required files of `size` bytes, then a zero-argument helper that reads $_GET itself */
export const bigPool = (n: number, size: number): F[] => {
  const out: F[] = [comp];
  for (let i = 0; i < n; i++) out.push({ path: `lib/big${i}.php`, text: `<?php\nfunction big_${i}() { return 1; }\n` + `$v${i} = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';\n`.repeat(Math.ceil(size / 80)) });
  out.push(php("lib/h.php", "", "function run_ping() { system('ping ' . $_GET['h']); }"));
  const reqs = Array.from({ length: n }, (_, i) => `require_once __DIR__ . '/../lib/big${i}.php';`).join("\n");
  out.push({ path: "routes/web.php", text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\n${reqs}\n${RQH}\nRoute::get('/x', function () {\n    \\Foo\\Bar::x(); Carbon::now(); new DateTime();\n    return run_ping();\n});\n` });
  return out;
};

test("W13A-F A3 (HIGH): ~12 MB of required PHP no longer starves a later exact zero-arg helper (main HIT, f0a3221 QUIET)", () => {
  assert.deepEqual(at(mapFiles(bigPool(20, 600_000))), HIT);
});

const G = `class Pinger {\n  public static function run() { system("ping " . $_GET['h']); }\n  public function __construct() { system("ping " . $_GET['h']); }\n}`;
const FG = (n: string) => `function ${n}() { system("ping " . $_GET['h']); }`;
const FA = (n: string) => `function ${n}($a) { system("ping " . $_GET['h']); }`;
const FB = (n: string) => `function ${n}($h) { system("ping " . $h); }`;
const GA = `class Pinger {\n  public function __construct($a) { system("ping " . $_GET['h']); }\n}`;
const REQ2 = "require_once __DIR__ . '/../lib/a.php';\nrequire_once __DIR__ . '/../lib/Pinger.php';";

test("W13A-F A2: `new pinger()` next to a required `function pinger` and a required `class Pinger` is listed (was quiet)", () => {
  assert.deepEqual(at(mapFiles([comp, route(REQ2, "(new pinger())"), php("lib/a.php", "", "function pinger() { return 1; }"), php("lib/Pinger.php", "", G)])), LISTED);
  // both declarations in one file
  assert.deepEqual(at(mapFiles([comp, route(RQH, "(new pinger())"), php("lib/h.php", "", `function pinger() { return 1; }\n${G}`)])), LISTED);
  // the exact twin is still followed
  assert.deepEqual(at(mapFiles([comp, route(REQ2, "(new Pinger())"), php("lib/a.php", "", "function pinger() { return 1; }"), php("lib/Pinger.php", "", G)])), HIT);
});

test("W13A-F A5: same-file and method-name case variants are listed (were quiet); exact twins still followed", () => {
  // same-file class, other case
  assert.deepEqual(at(mapFiles([comp, route("", "PINGER::run()", G)])), LISTED);
  assert.deepEqual(at(mapFiles([comp, route("", "Pinger::run()", G)])), HIT);
  // method name in another case, same file and across files
  assert.deepEqual(at(mapFiles([comp, route("", "Pinger::RUN()", G)])), LISTED);
  assert.deepEqual(at(mapFiles([comp, route("require_once __DIR__ . '/../lib/Pinger.php';", "Pinger::RUN()"), php("lib/Pinger.php", "", G)])), LISTED);
  // same-file function, other case
  assert.deepEqual(at(mapFiles([comp, route("", "RUN_PING()", FG("run_ping"))])), LISTED);
  assert.deepEqual(at(mapFiles([comp, route("", "run_ping()", FG("run_ping"))])), HIT);
});

test("W13A-F A4 / W13A-F4: a case-only call with a constant argument is always listed (the W11G-3 twin too)", () => {
  assert.deepEqual(at(mapFiles([comp, route(RQH, "RUN_PING('x')"), php("lib/h.php", "", FA("run_ping"))])), LISTED);
  assert.deepEqual(at(mapFiles([comp, route("use App\\Pinger;", "(new pinger('x'))"), php("app/Pinger.php", "App", GA)])), LISTED);
  // W13A-F4: the W11G-3 twin (a helper that only uses its argument) is listed too: no proof keeps a case-only call quiet
  assert.deepEqual(at(mapFiles([comp, route(RQH, "RUN_PING('x')"), php("lib/h.php", "", FB("run_ping"))])), LISTED);
  assert.deepEqual(at(mapFiles([comp, route(RQH, "run_ping('x')"), php("lib/h.php", "", FA("run_ping"))])), HIT);
});

test("W13A-F A1 (LOW): a case variant of a trait, an enum or a `class\\nName` declaration is listed too (was quiet)", () => {
  const REQ = "require_once __DIR__ . '/../lib/Pinger.php';";
  assert.deepEqual(at(mapFiles([comp, route(REQ, "(new pinger())"), php("lib/Pinger.php", "", G.replace("class Pinger", "class\nPinger"))])), LISTED);
  assert.deepEqual(at(mapFiles([comp, route(REQ, "PINGER::run()"), php("lib/Pinger.php", "", G.replace("class Pinger", "trait Pinger"))])), LISTED);
  assert.deepEqual(at(mapFiles([comp, route(REQ, "PINGER::run()"), php("lib/Pinger.php", "", G.replace("class Pinger", "enum Pinger"))])), LISTED);
});
