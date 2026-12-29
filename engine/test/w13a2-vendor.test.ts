/**
 * W13A-2 (XWATCH list 57, REVIEW-XW-PR47 LOWs): a stray app/composer.json (no packages) made app/vendor/ Composer's vendor
 * folder again (own PHP there never read: quiet); PHP in a non-Composer folder named vendor counted against the project's
 * 4,000-file PHP cap. Now: only a composer.json that declares packages adds `<folder>/vendor/`, and such PHP has its own cap.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";
import { readRepoFiles, planReads } from "../src/mapper/files.ts";
import { composerVendorRoots, declaresPackages } from "../src/mapper/vendor.ts";

const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => c.kind).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const HIT = { kinds: ["cmd_injection"], skipped: [] };
const comp = JSON.stringify({ require: { "laravel/framework": "^11.0" }, autoload: { "psr-4": { "App\\": "app/" } } });
const route = (pre: string, call: string) => `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${pre}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n`;
const HELPER = `<?php\nfunction run_ping($h = null) { system("ping " . ($h ?? $_GET['h'])); }\n`;
async function scan(files: Record<string, string>) {
  const d = realpathSync(mkdtempSync(join(tmpdir(), "w13a2-")));
  try {
    for (const [p, t] of Object.entries(files)) { const i = p.lastIndexOf("/"); if (i > 0) mkdirSync(join(d, p.slice(0, i)), { recursive: true }); writeFileSync(join(d, p), t); }
    execFileSync("git", ["init", "-q", d]);
    execFileSync("git", ["-C", d, "add", "-A"]);
    const rf = await readRepoFiles({ root: d, top: d } as Parameters<typeof readRepoFiles>[0]);
    return { r: mapFiles(rf.files, rf.skipped, rf.listTruncated), read: rf.files.map((f) => f.path) };
  } finally { rmSync(d, { recursive: true, force: true }); }
}
const fx = (appComposer: string, call: string) => ({ "composer.json": comp, "app/composer.json": appComposer, "routes/web.php": route("require_once __DIR__ . '/../app/vendor/helpers.php';", call), "app/vendor/helpers.php": HELPER });

test("W13A-2 list 57: a stray app/composer.json (no packages) no longer makes app/vendor/ Composer's: the helper is read (was quiet)", async () => {
  for (const stray of ['{"name":"acme/app"}', '{"require":{}}', "not json"]) {
    for (const call of ["run_ping()", "run_ping($h)"]) {
      const s = await scan(fx(stray, call));
      assert.ok(s.read.includes("app/vendor/helpers.php"), `${stray} ${call}: read=${s.read}`);
      assert.deepEqual(at(s.r), HIT, `${stray} ${call}`);
    }
  }
});
test("W13A-2 list 57: an app/composer.json that declares packages still makes app/vendor/ Composer's (not read)", async () => {
  const s = await scan(fx('{"require":{"acme/ping":"^1"}}', "run_ping()"));
  assert.ok(!s.read.includes("app/vendor/helpers.php"));
  assert.equal(composerVendorRoots(["composer.json", "app/composer.json"], () => '{"require-dev":{"x/y":"1"}}').includes("app/vendor/"), true);
  assert.equal(composerVendorRoots(["composer.json", "app/composer.json"], () => undefined).includes("app/vendor/"), false);
  assert.equal(declaresPackages('{"require":{"php":">=8"}}'), true);
});
test("W13A-2 list 57: non-Composer vendor PHP is read under its own cap: the project's own PHP is never pushed past MAX_PHP_FILES_READ", () => {
  const own = Array.from({ length: 9 }, (_, i) => `app/Own${String(i).padStart(2, "0")}.php`);
  const ven = Array.from({ length: 10 }, (_, i) => `app/aa-vendor/vendor/V${String(i).padStart(2, "0")}.php`);
  const plan = planReads(["composer.json", ...ven, ...own], 4000, 4000, 4000, 4000, 10, 4000, 4000, 4000, 3);
  for (const p of own) assert.ok(plan.read.includes(p), p);
  assert.equal(plan.read.filter((p) => p.includes("/vendor/")).length, 3);
  assert.equal(plan.capped.length, 7);
});
