/**
 * W13A-F4: the quiet exception is gone (every case-only call is listed); the A12 / A14 listings below still hold.
 * W13A-F3 (AUTO-SEC-W13A A12-A14): the PHP case-only exception is strict. A case-only call stays quiet only when the walk
 * saw the whole required / included pool (A12), and the file that declares the variant is fully read, reads no request
 * and reaches no other project code (A14). Each "listed" assertion below failed (was quiet) on 15b5e74.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const QUIET = { kinds: [], skipped: [] };
const LISTED = { kinds: [], skipped: ["calls_unread"] };
const comp: F = { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, autoload: { "psr-4": { "App\\": "app/" } } }) };
const route = (pre: string, call: string): F => ({ path: "routes/web.php", text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${pre}\nRoute::get('/x', function (Request $request) {\n    $h = $request->input('h');\n    return ${call};\n});\n` });
const php = (path: string, body: string): F => ({ path, text: `<?php\n${body}\n` });
const RQH = "require_once __DIR__ . '/../lib/h.php';";
const map = (files: F[], skipped?: { path: string; reason: string }[]) => at(skipped ? mapFiles(files, skipped as never) : mapFiles(files));

const SKIP = [{ path: "lib/big.php", reason: "file_too_large" }];
for (const call of ["RUN_PING()", "RUN_PING('x')"]) {
  test(`W13A-F3 A12: ${call} with a required file that is skipped (too large), direct or nested, is listed`, () => {
    assert.deepEqual(map([comp, route("require_once __DIR__ . '/../lib/big.php';", call)], SKIP), LISTED);
    assert.deepEqual(map([comp, route(RQH, call), php("lib/h.php", "require_once __DIR__ . '/big.php';\nfunction helper() { return 1; }")], SKIP), LISTED);
  });
  test(`W13A-F3 A12: ${call} with a required file that does not exist, direct or nested, is listed`, () => {
    assert.deepEqual(map([comp, route("require_once __DIR__ . '/../lib/missing.php';", call)]), LISTED);
    assert.deepEqual(map([comp, route(RQH, call), php("lib/h.php", "require_once __DIR__ . '/missing.php';\nfunction helper() { return 1; }")]), LISTED);
  });
}

test("W13A-F3 A12: a required file over 1 MiB (not fully read) cannot prove a zero-arg RUN_PING() harmless: listed", () => {
  const big = php("lib/big.php", "function z() { return 1; }\n" + `$v = '${"a".repeat(73)}';\n`.repeat(15000));
  assert.deepEqual(map([comp, route(RQH, "RUN_PING()"), php("lib/h.php", "require_once __DIR__ . '/big.php';\nfunction helper() { return 1; }"), big]), LISTED);
});

test("W13A-F3 A12: a complete pool with no variant anywhere is unchanged (exact twin followed, built-in quiet)", () => {
  assert.deepEqual(map([comp, route(RQH, "STRLEN('a')"), php("lib/h.php", "function helper() { return 1; }")]), QUIET);
  assert.deepEqual(map([comp, route(RQH, "run_ping('x')"), php("lib/h.php", "function run_ping($h) { return strlen($h); }")]), QUIET);
});

const R2 = php("lib/r.php", `function helper2($a) { system("ping " . $_GET['h']); }`);
test("W13A-F3 A14: a constant-arg case variant whose file reads no request but calls a project function that reads $_GET is listed", () => {
  // through its own require
  assert.deepEqual(map([comp, route(RQH, "RUN_PING('x')"), php("lib/h.php", "require_once __DIR__ . '/r.php';\nfunction run_ping($a) { return helper2($a); }"), R2]), LISTED);
  // through a function the route's other require declares (h.php has no require of its own)
  assert.deepEqual(map([comp, route(`${RQH}\nrequire_once __DIR__ . '/../lib/r.php';`, "RUN_PING('x')"), php("lib/h.php", "function run_ping($a) { return helper2($a); }"), R2]), LISTED);
});

test("W13A-F3 A14: a variant file that reaches other project code (method, new, base class, trait, dynamic call, callback) is listed", () => {
  const v = (body: string, call = "RUN_PING('x')", pre = RQH) => map([comp, route(pre, call), php("lib/h.php", body), R2]);
  assert.deepEqual(v("function run_ping($a) { return \\App\\Q::go($a); }"), LISTED);
  assert.deepEqual(v("function run_ping($a) { return (new Q())->go($a); }"), LISTED);
  assert.deepEqual(v("function run_ping($a) { return $a->go(); }"), LISTED);
  assert.deepEqual(v("function run_ping($a) { $f = 'helper2'; return $f($a); }"), LISTED);
  assert.deepEqual(v("function run_ping($a) { return call_user_func('helper2', $a); }"), LISTED);
  assert.deepEqual(v("function run_ping($a) { return array_map('helper2', [$a]); }"), LISTED);
  const REQ = "require_once __DIR__ . '/../lib/h.php';";
  assert.deepEqual(v("class Pinger extends Base {\n  public function __construct($h) { $this->h = strlen($h); }\n}", "(new pinger('x'))", REQ), LISTED);
  assert.deepEqual(v("class Pinger {\n  use Pings;\n  public function __construct($h) { $this->h = strlen($h); }\n}", "(new pinger('x'))", REQ), LISTED);
});

test("W13A-F4: the former quiet twins are listed (built-ins only, same-file helpers and methods, library base class): no case-only call is proved safe", () => {
  const v = (body: string, call = "RUN_PING('x')") => map([comp, route(RQH, call), php("lib/h.php", body)]);
  assert.deepEqual(v(`function run_ping($h) { system("ping " . $h); }`), LISTED);
  assert.deepEqual(v("function run_ping($a) { return inner($a); }\nfunction inner($a) { return strlen(trim($a)); }"), LISTED);
  assert.deepEqual(v("class Pinger {\n  public function __construct($h) { $this->h = $this->norm($h); }\n  private function norm($h) { return strtolower($h); }\n}", "(new pinger('x'))"), LISTED);
  assert.deepEqual(v("class Pinger extends \\Exception {\n  public function __construct($h) { parent::__construct(strlen($h)); }\n}", "(new pinger('x'))"), LISTED);
});

test("W13A-F3 A14: a method the file declares, called on another receiver (variable class, property chain, global), is listed", () => {
  const v = (body: string) => map([comp, route(RQH, "RUN_PING('x')"), php("lib/h.php", body), R2]);
  const GO = "\nfunction go($a) { return strlen($a); }\nfunction run($a) { return strlen($a); }";
  assert.deepEqual(v("function run_ping($a) { $c = 'Evil'; return $c::run($a); }" + GO), LISTED);
  assert.deepEqual(v("class P {\n  public function __construct($a) { $this->dep->go($a); }\n  public function go($a) { return 1; }\n}\nfunction run_ping($a) { return 1; }"), LISTED);
  assert.deepEqual(v("function run_ping($a) { global $app; return $app->go($a); }" + GO), LISTED);
  assert.deepEqual(v("function run_ping($a) { return $GLOBALS['x']->go($a); }" + GO), LISTED);
});

test("W13A-F3 A14: the strict check stays linear on a large declaring file (no hang)", () => {
  const mapTs = fileURLToPath(new URL("../src/mapper/map.ts", import.meta.url));
  const child = `
    const { mapFiles } = await import(${JSON.stringify(mapTs)});
    const comp = { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" } }) };
    const rt = { path: "routes/web.php", text: "<?php\\nuse Illuminate\\\\Support\\\\Facades\\\\Route;\\nrequire_once __DIR__ . '/../lib/h.php';\\nRoute::get('/x', function () {\\n    return RUN_PING('x');\\n});\\n" };
    const fill = [" '" + "a".repeat(900000) + "';", " " + "b".repeat(900000) + ";", " " + "extends ".repeat(110000), " function" + " ".repeat(900000), " use" + " ".repeat(900000), " ->" + " ".repeat(900000) + "x", " x" + " ".repeat(900000) + "->y("];
    const out = fill.map((f) => { const h = { path: "lib/h.php", text: "<?php\\nfunction run_ping($a) { return strlen($a); }\\n$v =" + f + "\\n" }; const r = mapFiles([comp, rt, h]); return r.localChecks.length + ":" + r.localSkipped.length; });
    console.log(JSON.stringify(out));
  `;
  const t0 = Date.now();
  const p = spawnSync(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", child], { encoding: "utf8", timeout: 20_000 });
  assert.equal(p.signal, null, `the scan did not finish in 20 s (${Date.now() - t0} ms): a hang`);
  assert.equal(p.status, 0, p.stderr);
});
