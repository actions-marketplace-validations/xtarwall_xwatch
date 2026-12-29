/**
 * W13A-F2 (AUTO-SEC-W13A A6-A10, VERIFY-XW-PR51): the case-only PHP walk of PR #51 must never go quiet where it cannot
 * prove the code is safe, and must never hang. Each block failed (or hung) on 2a7d7be.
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
const route = (pre: string, call: string, ns = ""): F => ({ path: "routes/web.php", text: `<?php\n${ns}use Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${pre}\nRoute::get('/x', function (Request $request) {\n    $h = $request->input('h');\n    return ${call};\n});\n` });
const php = (path: string, ns: string, body: string): F => ({ path, text: `<?php\n${ns ? `namespace ${ns};\n` : ""}${body}\n` });
const RQH = "require_once __DIR__ . '/../lib/h.php';";
const FG = (n: string) => `function ${n}() { system("ping " . $_GET['h']); }`;
const FA = (n: string) => `function ${n}($a) { system("ping " . $_GET['h']); }`;
const GA = `class Pinger {\n  public function __construct($a) { system("ping " . $_GET['h']); }\n}`;

test("W13A-F2 A6: a project function with a PHP-owned prefix (mb_run_ping) called in another case is listed (was quiet)", () => {
  assert.deepEqual(at(mapFiles([comp, route(RQH, "MB_RUN_PING()"), php("lib/h.php", "", FG("mb_run_ping"))])), LISTED);
});

test("W13A-F2 A6: in a namespaced file an exact built-in name may be the namespace's own function: STRLEN() next to App\\strlen is listed", () => {
  assert.deepEqual(at(mapFiles([comp, route(RQH, "STRLEN()", "namespace App;\n"), php("lib/h.php", "App", FG("strlen"))])), LISTED);
  // the false-positive bar: a global file's exact built-in stays quiet (PHP cannot redeclare it there)
  assert.deepEqual(at(mapFiles([comp, route(RQH, "STRLEN('a')"), php("lib/h.php", "", "function helper() { return 1; }")])), QUIET);
});

/** a require chain of `depth` files, the last one declaring `body` */
const chain = (depth: number, call: string, body: string): F[] => {
  const out: F[] = [comp, route("require_once __DIR__ . '/../lib/c0.php';", call)];
  for (let i = 0; i < depth; i++) out.push(php(`lib/c${i}.php`, "", `require_once __DIR__ . '/c${i + 1}.php';\nfunction c${i}() { return 1; }`));
  out.push(php(`lib/c${depth}.php`, "", body));
  return out;
};

test("W13A-F2 A7: a case variant past the walk's depth cap is listed, not quiet (fail closed, even for a zero-arg call)", () => {
  assert.deepEqual(at(mapFiles(chain(9, "RUN_PING()", FG("run_ping")))), LISTED);
  // inside the cap the variant is found as before
  assert.deepEqual(at(mapFiles(chain(3, "RUN_PING()", FG("run_ping")))), LISTED);
});

test("W13A-F2 A8: a constant-argument case-only call with no declaration on record (use function binding) is listed", () => {
  assert.deepEqual(at(mapFiles([comp, route(`use function App\\run_ping;\n${RQH}`, "RUN_PING('x')"), php("lib/h.php", "App", FA("run_ping"))])), LISTED);
});

test("W13A-F2 A10: `use App\\Pinger;` + `new pinger('x')` whose class file cannot be read is listed", () => {
  const files = [comp, route("use App\\Pinger;", "(new pinger('x'))"), php("lib/other.php", "", "function z() { return 1; }")];
  assert.deepEqual(at(mapFiles(files, [{ path: "app/Pinger.php", reason: "file_too_large" }] as never)), LISTED);
  // readable and reading the request: listed (W13A-F A4, unchanged)
  assert.deepEqual(at(mapFiles([comp, route("use App\\Pinger;", "(new pinger('x'))"), php("app/Pinger.php", "App", GA)])), LISTED);
});

test("W13A-F2 A9: 4 handlers x 40,000 constant-argument case-only calls against a large non-reading variant file finish (no hang)", () => {
  const map = fileURLToPath(new URL("../src/mapper/map.ts", import.meta.url));
  const child = `
    const { mapFiles } = await import(${JSON.stringify(map)});
    const comp = { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" } }) };
    const h = { path: "lib/h.php", text: "<?php\\nfunction rp($h) { return strlen($h); }\\n" + "$v = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';\\n".repeat(12500) };
    const calls = "RP(1);".repeat(40000);
    const rt = (n) => "Route::get('/" + n + "', function () {\\n" + calls + "    return 1;\\n});\\n";
    const rs = ["web", "api"].map((n) => ({ path: "routes/" + n + ".php", text: "<?php\\nuse Illuminate\\\\Support\\\\Facades\\\\Route;\\nrequire_once __DIR__ . '/../lib/h.php';\\n" + rt("x1") + rt("x2") }));
    const res = mapFiles([comp, h, ...rs]);
    const k = res.localChecks.length, s = res.localSkipped.map((x) => x.path + ":" + x.reason);
    console.log(JSON.stringify({ k, s }));
  `;
  const t0 = Date.now();
  const p = spawnSync(process.execPath, ["--experimental-strip-types", "--input-type=module", "-e", child], { encoding: "utf8", timeout: 20_000 });
  assert.equal(p.signal, null, `the scan did not finish in 20 s (${Date.now() - t0} ms): a hang`);
  assert.equal(p.status, 0, p.stderr);
  // W13A-F4: every case-only call is listed (no proof read of the file at all); the scan stays fast
  const o = JSON.parse(p.stdout.trim().split("\n").pop()!);
  assert.equal(o.k, 0);
  assert.ok(o.s.length > 0 && o.s.every((x: string) => x.endsWith(":calls_unread")), JSON.stringify(o.s));
});
