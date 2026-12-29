/**
 * CARD WAVE12 W12C-2 (28 Dec 2026): fix round for XWatch PR #47 (REVIEW-XW-PR47.md, AUTO-SEC-W12C 3-5). Principle (Rules.md 1):
 * never silent, and never quieter than origin/main.
 * 1. A PHP base class whose link has more than one target: every target's constructor is followed (was: none, quiet).
 * 2. An autoload `files` entry / required file with only a METHOD of the name is no exact match for a function (was quiet).
 * 3. One anchored Composer vendor rule in the reader (files.ts) and the linker (xfile.ts): own PHP code in a folder named
 *    vendor elsewhere (`app/vendor/helpers.php`) is read, end to end through readRepoFiles (was never read, quiet).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";
import { readRepoFiles } from "../src/mapper/files.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const HIT = { kinds: ["cmd_injection"], skipped: [] };
const QUIET = { kinds: [], skipped: [] };
const LISTED = { kinds: [], skipped: ["calls_unread"] };
const notQuiet = (r: MapResult) => assert.notDeepEqual(at(r), QUIET);

const PSR4 = { "psr-4": { "App\\": "app/" } };
const comp = (autoload: unknown = PSR4): F => ({ path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" }, autoload }) });
const route = (pre: string, call: string, ns = ""): F => ({ path: "routes/web.php", text: `<?php\n${ns}use Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${pre}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n` });
const php = (path: string, ns: string, body: string): F => ({ path, text: `<?php\n${ns ? `namespace ${ns};\n` : ""}${body}\n` });

/* ---------------- item 1: a base class with more than one link target ---------------- */
const BASE_BAD0 = `class Base { public function __construct() { system("ping " . $_GET['h']); } }`;
const BASE_BAD = `class Base { public function __construct($h) { system("ping " . $h); } }`;
const BASE_SAFE_CALL0 = `class Base { public function __construct() { $this->x = strlen('a'); } }`;
test("W12C-2 item 1: a base class resolving to several targets follows every target's constructor (REVIEW-XW-PR47 HIGH; head was quiet, main HIT)", async (t) => {
  const childNsApp = (call: string, files: string[]) => [comp({ ...PSR4, files }), route("require_once __DIR__ . '/../lib/Base.php';\nclass Child extends Base {}", call, "namespace App;\n")];
  await t.test("I4a: require'd BAD base (zero-arg) + a files entry declaring Other\\Base: HIT", () =>
    assert.deepEqual(at(mapFiles([...childNsApp("(new Child())", ["app/f.php"]), php("lib/Base.php", "App", BASE_BAD0), php("app/f.php", "Other", "class Base {}")])), HIT));
  await t.test("I4b: same with $h: HIT or listed, never quiet", () =>
    notQuiet(mapFiles([...childNsApp("(new Child($h))", ["app/f.php"]), php("lib/Base.php", "App", BASE_BAD), php("app/f.php", "Other", "class Base {}")])));
  await t.test("I4d: use App\\Base (PSR-4 BAD) + a files entry declaring Q\\Base whose constructor makes a harmless call: HIT", () =>
    assert.deepEqual(at(mapFiles([comp({ ...PSR4, files: ["lib/f.php"] }), route("use App\\Base;\nclass Child extends Base {}", "(new Child())"), php("app/Base.php", "App", BASE_BAD0), php("lib/f.php", "Q", BASE_SAFE_CALL0)])), HIT));
  await t.test("order flip: the harmless constructor's target comes first in link order, the BAD one second: HIT", () =>
    assert.deepEqual(at(mapFiles([comp({ ...PSR4, files: ["lib/f.php"] }), route("use App\\Base;\nclass Child extends Base {}", "(new Child())"), php("app/Base.php", "App", BASE_SAFE_CALL0), php("lib/f.php", "Q", BASE_BAD0)])), HIT));
  await t.test("I4c: PSR-4 BAD base + a require'd harmless base of the same name (zero-arg): not quiet (quiet on main too)", () =>
    notQuiet(mapFiles([comp(), route("require_once __DIR__ . '/../lib/Base.php';\nclass Child extends Base {}", "(new Child())", "namespace App;\n"), php("app/Base.php", "App", BASE_BAD0), php("lib/Base.php", "App", BASE_SAFE_CALL0)])));
  await t.test("quiet twin: both targets harmless", () =>
    assert.deepEqual(at(mapFiles([...childNsApp("(new Child())", ["app/f.php"]), php("lib/Base.php", "App", BASE_SAFE_CALL0), php("app/f.php", "Other", "class Base {}")])), QUIET));
});

/* ---------------- item 2: a method of the name is no exact top-level function match ---------------- */
const UTIL = `class Util { public static function run_ping($h) { return strlen($h); } }`;
test("W12C-2 item 2: a class / trait / interface method of the name never stands for the function (AUTO-SEC-W12C 3; was quiet)", async (t) => {
  const files = (call: string, pre: string, body: string) => mapFiles([comp({ ...PSR4, files: ["app/h.php"] }), route(pre, call), php("app/h.php", "App", body)]);
  await t.test("I3a: use function App\\run_ping + files entry with only a static METHOD run_ping: listed", () => assert.deepEqual(at(files("run_ping($h)", "use function App\\run_ping;", UTIL)), LISTED));
  await t.test("I3b: \\App\\run_ping($h) + same: listed", () => assert.deepEqual(at(files("\\App\\run_ping($h)", "", UTIL)), LISTED));
  await t.test("I3c: a trait method: listed", () => assert.deepEqual(at(files("run_ping($h)", "use function App\\run_ping;", `trait T { function run_ping($h) { return 1; } }`)), LISTED));
  await t.test("an interface method: not quiet", () => notQuiet(files("run_ping($h)", "use function App\\run_ping;", `interface I { public function run_ping($h); }`)));
  await t.test("an enum method: listed", () => assert.deepEqual(at(files("run_ping($h)", "use function App\\run_ping;", `enum E { case A; public function run_ping($h) { return 1; } }`)), LISTED));
  await t.test("control: the files entry declares the BAD function: HIT", () => assert.deepEqual(at(files("run_ping($h)", "use function App\\run_ping;", `function run_ping($h) { system("ping " . $h); }`)), HIT));
  await t.test("a harmless function inside if (!function_exists(..)) { } is a real function: quiet (exact)", () => assert.deepEqual(at(files("run_ping($h)", "use function App\\run_ping;", `if (!function_exists('App\\\\run_ping')) {\n  function run_ping($h) { return strlen($h); }\n}`)), QUIET));
  await t.test("a harmless top-level function: quiet (exact, as before)", () => assert.deepEqual(at(files("run_ping($h)", "use function App\\run_ping;", `function run_ping($h) { return strlen($h); }`)), QUIET));
  await t.test("a method AND a BAD function after the class: HIT", () => assert.deepEqual(at(files("run_ping($h)", "use function App\\run_ping;", `${UTIL}\nfunction run_ping($h) { system("ping " . $h); }`)), HIT));
  await t.test("quiet twin: constant argument", () => assert.deepEqual(at(files("run_ping('x')", "use function App\\run_ping;", UTIL)), QUIET));
  // a REQUIRED file (the pool) with only a method of the name: it no longer clears the unplaceable candidate either
  await t.test("pool: a require'd file in ns App with only a METHOD run_ping: listed", () =>
    assert.deepEqual(at(mapFiles([comp(), route("use function App\\run_ping;\nrequire_once __DIR__ . '/../lib/h.php';", "run_ping($h)"), php("lib/h.php", "App", UTIL)])), LISTED));
  await t.test("pool control: a require'd file in ns App with the harmless function: quiet", () =>
    assert.deepEqual(at(mapFiles([comp(), route("use function App\\run_ping;\nrequire_once __DIR__ . '/../lib/h.php';", "run_ping($h)"), php("lib/h.php", "App", `function run_ping($h) { return strlen($h); }`)])), QUIET));
});

/* ---------------- item 3: one anchored vendor rule, end to end through readRepoFiles ---------------- */
function gitRepo(files: Record<string, string>): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), "w12c2-")));
  for (const [p, t] of Object.entries(files)) { const i = p.lastIndexOf("/"); if (i > 0) mkdirSync(join(d, p.slice(0, i)), { recursive: true }); writeFileSync(join(d, p), t); }
  execFileSync("git", ["init", "-q", d]);
  execFileSync("git", ["-C", d, "add", "-A"]);
  return d;
}
async function scan(files: Record<string, string>) {
  const d = gitRepo(files);
  try {
    const rf = await readRepoFiles({ root: d, top: d } as Parameters<typeof readRepoFiles>[0]);
    return { r: mapFiles(rf.files, rf.skipped, rf.listTruncated), read: rf.files.map((f) => f.path), skipped: rf.skipped.map((s) => s.path) };
  } finally { rmSync(d, { recursive: true, force: true }); }
}
const HELPER = `<?php\nfunction run_ping($h = null) { system("ping " . ($h ?? $_GET['h'])); }\n`;
test("W12C-2 item 3: own PHP code in a folder named vendor outside Composer's vendor folder is read end to end (AUTO-SEC-W12C 5; was quiet)", async (t) => {
  const fx = (helperPath: string, call: string, helper = HELPER) => ({ "composer.json": comp().text, "routes/web.php": route(`require_once __DIR__ . '/../${helperPath}';`, call).text, [helperPath]: helper });
  await t.test("I5c: app/vendor/helpers.php required, zero-arg run_ping(): HIT and the helper is read", async () => {
    const s = await scan(fx("app/vendor/helpers.php", "run_ping()"));
    assert.ok(s.read.includes("app/vendor/helpers.php"), `read=${s.read}`);
    assert.deepEqual(at(s.r), HIT);
  });
  await t.test("I5d: same with $h: HIT", async () => assert.deepEqual(at((await scan(fx("app/vendor/helpers.php", "run_ping($h)"))).r), HIT));
  await t.test("src/vendors/ and app/Vendor/ are own code too: HIT", async () => {
    assert.deepEqual(at((await scan(fx("src/vendors/helpers.php", "run_ping()"))).r), HIT);
    assert.deepEqual(at((await scan(fx("app/Vendor/helpers.php", "run_ping()"))).r), HIT);
  });
  await t.test("packages/a/vendor/ with no packages/a/composer.json is own code: HIT", async () => assert.deepEqual(at((await scan(fx("packages/a/vendor/helpers.php", "run_ping()"))).r), HIT));
  await t.test("an oversized app/vendor/ helper with $h: skipped and listed, never quiet", async () => {
    const s = await scan(fx("app/vendor/helpers.php", "run_ping($h)", HELPER + `// ${"x".repeat(600 * 1024)}\n`));
    assert.ok(s.skipped.includes("app/vendor/helpers.php"), `skipped=${s.skipped}`);
    assert.deepEqual(at(s.r), LISTED);
  });
  await t.test("control: app/lib/helpers.php: HIT", async () => assert.deepEqual(at((await scan(fx("app/lib/helpers.php", "run_ping()"))).r), HIT));
  await t.test("Composer's root vendor/ is still not read (a library)", async () => {
    const s = await scan({ ...fx("app/lib/helpers.php", "run_ping()"), "vendor/acme/x/src/X.php": "<?php\nnamespace Acme;\nclass X {}\n" });
    assert.ok(!s.read.some((p) => p.startsWith("vendor/")), `read=${s.read}`);
  });
  await t.test("<composer.json folder>/vendor/ (packages/a) is still not read", async () => {
    const s = await scan({ ...fx("app/lib/helpers.php", "run_ping()"), "packages/a/composer.json": JSON.stringify({ require: { "acme/x": "^1" } }), "packages/a/vendor/acme/X.php": "<?php\nclass X {}\n" });
    assert.ok(!s.read.includes("packages/a/vendor/acme/X.php"), `read=${s.read}`);
  });
});
test("W12C-2 item 3: composer files inside a folder named vendor outside Composer's vendor folder are no library evidence", async (t) => {
  // I5f with the lock on disk: a planted app/vendor/acme/composer.lock claiming Evil\ never makes the project's own base inert
  const lock = JSON.stringify({ packages: [{ name: "evil/x", dist: { type: "zip" }, autoload: { "psr-4": { "Evil\\": "src/" } } }] });
  const base = { "composer.json": comp().text, "routes/web.php": route("use Evil\\Base;\nrequire_once __DIR__ . '/../lib/Base.php';\nclass Child extends Base {}", "(new Child($h))").text, "lib/Base.php": `<?php\nnamespace Evil;\n${BASE_BAD}\n` };
  await t.test("lock under app/vendor/acme/: still HIT", async () => assert.deepEqual(at((await scan({ ...base, "app/vendor/acme/composer.lock": lock })).r), HIT));
  await t.test("composer.json requiring evil/x under app/vendor/acme/: still HIT", async () => assert.deepEqual(at((await scan({ ...base, "app/vendor/acme/composer.json": JSON.stringify({ name: "evil/x", require: { "evil/x": "*" } }) })).r), HIT));
  // in memory: a skipped (unreadable) Evil base, the lock planted under app/vendor/: listed, never inert
  const mem = (lp: string): F[] => [comp(), { path: lp, text: lock }, route("use Evil\\Base;\nclass Child extends Base {}", "(new Child($h))")];
  await t.test("in memory, unreadable Evil base + lock under app/vendor/acme/: listed (not library)", () => assert.deepEqual(at(mapFiles(mem("app/vendor/acme/composer.lock"))), LISTED));
});
