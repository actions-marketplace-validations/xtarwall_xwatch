/**
 * The PHP language pack (engine/src/mapper/lang/php): Laravel, Symfony and plain-PHP fixture apps
 * (engine/test/fixtures/php/<name>/) are copied into a temp git repo and mapped through the real confinement path.
 *
 *   • golden: summary, handle map and coverage match <name>.golden.json (UPDATE_GOLDEN=1 rewrites them);
 *   • every route accounted for: each line marked `@route` is a summarised route or a not-understood entry;
 *   • planted weak spots carry the facts the brain's rules fire on, and their safe twins the facts that keep them quiet;
 *   • the summary still validates under schema v1 (framework "unknown"), and only coded values leave;
 *   • the lexer: comments, strings, heredocs and inline HTML never drive discovery; `#[` attributes do; hostile input
 *     (PHP and YAML) stays fast;
 *   • vendor/, storage/, bootstrap/cache/, compiled templates, migrations and tests are never read.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { mapRepo, mapFiles } from "../src/mapper/map.ts";
import { toRawAppFacts, createAppMapper } from "../src/mapper/adapter.ts";
import { planReads } from "../src/mapper/files.ts";
import { preparePhp } from "../src/mapper/lang/php/source.ts";
import { PHP_DEP_TAGS } from "../src/mapper/lang/php/manifest.ts";
import { readEntries, readAccessControl } from "../src/mapper/lang/php/yaml.ts";
import { COVERAGE_REASONS } from "../src/mapper/types.ts";
import { AUTH_KINDS, AUTH_PROVIDERS, DATA_STORES, DEPLOY_HINTS, DEPS, FRAMEWORKS, HANDLE_RE, METHODS, SEGMENT_TAGS, TOUCHES, TRI } from "../src/mapper/summary-v1.ts";
import { DEPS as WIRE_DEPS } from "../src/brain/schema-v1.ts";
import { buildSummary } from "../src/brain/payload.ts";
import { validateSummary, SCHEMA_VERSION } from "../src/brain/schema-v1.ts";
import { assertSummaryBody } from "../src/store/context-port.ts";
import type { MapResult } from "../src/mapper/map.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "fixtures", "php");
const NAMES = ["laravel", "symfony", "plain"];
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-mapper-php-")));
after(() => rmSync(tmp, { recursive: true, force: true }));

function g(cwd: string, ...args: string[]) {
  return execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", cwd, ...args], { encoding: "utf8" });
}
function repoFrom(name: string, fixture: string | null, write?: (dir: string) => void): string {
  const dir = join(tmp, name);
  if (fixture) cpSync(join(FIX, fixture), dir, { recursive: true });
  else mkdirSync(dir, { recursive: true });
  write?.(dir);
  g(dir, "init", "-q", "-b", "main");
  g(dir, "add", "-A", "-f");
  g(dir, "commit", "-qm", "fixture");
  return dir;
}
function walk(base: string, d = base, out: string[] = []): string[] {
  for (const n of readdirSync(d)) { const p = join(d, n); if (statSync(p).isDirectory()) walk(base, p, out); else out.push(relative(base, p)); }
  return out;
}
const local = (r: MapResult) => ({ summary: r.summary, handles: Object.fromEntries(r.handles), coverage: r.coverage });

function assertCodedOnly(x: unknown, where = "summary"): void {
  const ok = new Set<string>([...FRAMEWORKS, ...AUTH_KINDS, ...AUTH_PROVIDERS, ...DATA_STORES, ...DEPLOY_HINTS, ...METHODS,
    ...TOUCHES, ...TRI, ...DEPS, "param", ...SEGMENT_TAGS.map((t) => `lit:${t}`)]);
  const keys = new Set(["app", "routes", "deps", "framework", "frameworkMajor", "auth", "authProvider", "dataStore", "deployHint",
    "h", "method", "shape", "guard", "ownerCheck", "touches", "validatesInput", "rateLimited", "idempotency", "clientOnlyCheck"]);
  const visit = (v: unknown, path: string) => {
    if (typeof v === "string") { assert.ok(ok.has(v) || HANDLE_RE.test(v), `${path}: "${v}" is not a coded value`); return; }
    if (typeof v === "number") { assert.ok(Number.isInteger(v) && v >= 0 && v <= 99, `${path}: number out of range`); return; }
    if (Array.isArray(v)) { v.forEach((e, i) => visit(e, `${path}[${i}]`)); return; }
    assert.ok(v && typeof v === "object", `${path}: unexpected ${typeof v}`);
    for (const [k, e] of Object.entries(v as object)) { assert.ok(keys.has(k), `${path}: key "${k}" is not in the schema`); visit(e, `${path}.${k}`); }
  };
  visit(x, where);
}

const CODED = JSON.stringify([...FRAMEWORKS, ...AUTH_KINDS, ...AUTH_PROVIDERS, ...DATA_STORES, ...DEPLOY_HINTS, ...TOUCHES, ...DEPS, ...SEGMENT_TAGS, "webhooks"]);
const mapped = new Map<string, MapResult>();
async function mapFixture(name: string): Promise<MapResult> {
  let r = mapped.get(name);
  if (!r) { r = await mapRepo(repoFrom(`php-${name}`, name)); mapped.set(name, r); }
  return r;
}
function factsOf(r: MapResult, method: string, path: string) {
  for (const [h, t] of r.handles) if (t.method === method && t.path === path) return r.summary.routes.find((x) => x.h === h)!;
  assert.fail(`route ${method} ${path} not mapped; have: ${[...r.handles.values()].map((t) => `${t.method} ${t.path}`).join(", ")}`);
}

for (const name of NAMES) {
  test(`php mapper golden: ${name}`, async () => {
    const r = await mapFixture(name);
    const goldenPath = join(FIX, `${name}.golden.json`);
    const got = JSON.parse(JSON.stringify(local(r)));
    if (process.env.UPDATE_GOLDEN === "1") writeFileSync(goldenPath, JSON.stringify(got, null, 2) + "\n");
    assert.deepEqual(got, JSON.parse(readFileSync(goldenPath, "utf8")));
    assertCodedOnly(r.summary);
    assert.equal(r.summary.app.framework, "unknown", "schema v1 has no PHP framework names");
  });

  test(`php mapper: every route accounted for (${name})`, async () => {
    const r = await mapFixture(name);
    const marked = new Set<string>();
    for (const f of walk(join(FIX, name))) {
      readFileSync(join(FIX, name, f), "utf8").split("\n").forEach((l, i) => { if (/@route\b/.test(l)) marked.add(`${f}:${i + 1}`); });
    }
    const seen = new Set<string>([...r.handles.values()].map((h) => `${h.file}:${h.line}`));
    for (const c of r.coverage) seen.add(`${c.file}:${c.line}`);
    assert.deepEqual([...seen].sort(), [...marked].sort());
    assert.equal(r.stats.summarised + r.stats.notUnderstood, r.stats.candidates);
    for (const c of r.coverage) assert.ok((COVERAGE_REASONS as readonly string[]).includes(c.reason));
  });

  test(`php mapper → L1 payload builder: schema v1 accepts it, coded values only (${name})`, async () => {
    const m = createAppMapper();
    const raw = await m.map(repoFrom(`php-l1-${name}`, name));
    const built = buildSummary(raw, { repoTag: "a".repeat(32) });
    const parsed = JSON.parse(built.body);
    validateSummary(parsed);
    assert.equal(parsed.v, SCHEMA_VERSION);
    assert.equal(parsed.app.framework, "unknown");
    assert.equal(built.summary.routes.length, m.last!.summary.routes.length);
    for (const t of built.handles.values()) {
      assert.ok(!built.body.includes(t.file), `file ${t.file} leaked`);
      for (const seg of t.path.split("/").filter((s) => s.length > 3 && !CODED.includes(s))) assert.ok(!built.body.includes(seg), `path segment ${seg} leaked`);
    }
    assert.ok(!/function |namespace |\.php\b|\$request|Route::|Controller/.test(built.body));
  });
}

/* The facts each planted weak spot and its safe twin carry (the brain's rules fire on these facts). */
const EXPECT: [string, string, string, Record<string, unknown>][] = [
  // Laravel
  ["laravel", "GET", "/", { guard: "none", touches: [] }],
  ["laravel", "GET", "/orders/:order", { guard: "session", ownerCheck: "no" }],
  ["laravel", "GET", "/orders/:order/receipt", { guard: "session", ownerCheck: "unknown" }],
  ["laravel", "POST", "/orders/:order/refund", { guard: "session", ownerCheck: "no", touches: ["money"], idempotency: "no" }],
  ["laravel", "POST", "/orders/:order/cancel", { guard: "session", ownerCheck: "yes", touches: ["money"], idempotency: "yes" }],
  ["laravel", "PATCH", "/profile", { guard: "session", validatesInput: "yes" }],
  ["laravel", "DELETE", "/admin/users/:id", { guard: "none", ownerCheck: "no", touches: ["personal_data", "admin"] }],
  ["laravel", "DELETE", "/admin/sessions/:id", { guard: "admin" }],
  ["laravel", "POST", "/api/assist", { guard: "none", touches: ["ai_call"], validatesInput: "no", rateLimited: "unknown" }],
  ["laravel", "POST", "/api/assist/member", { guard: "session", touches: ["ai_call"], validatesInput: "yes", rateLimited: "yes" }],
  ["laravel", "POST", "/api/billing/charge", { guard: "none", touches: ["money"], validatesInput: "no", idempotency: "no" }],
  ["laravel", "POST", "/api/billing/topup", { guard: "session", touches: ["money"], validatesInput: "yes", idempotency: "yes" }],
  ["laravel", "GET", "/api/invoices", { guard: "session", ownerCheck: "yes" }],
  ["laravel", "GET", "/api/invoices/:invoice", { guard: "session", ownerCheck: "no" }],
  ["laravel", "PUT", "/api/invoices/:invoice", { guard: "session", ownerCheck: "unknown", validatesInput: "yes" }],
  ["laravel", "PATCH", "/api/invoices/:invoice", { guard: "session", ownerCheck: "unknown" }],
  ["laravel", "DELETE", "/api/invoices/:invoice", { guard: "session", ownerCheck: "yes" }],
  ["laravel", "POST", "/webhooks/stripe", { guard: "signature", idempotency: "yes" }],
  ["laravel", "POST", "/webhooks/stripe-unsigned", { guard: "none", idempotency: "no" }],
  ["laravel", "POST", "/login", { touches: ["personal_data", "credentials"] }],
  // Symfony
  ["symfony", "GET", "/account/orders/:id", { guard: "session", ownerCheck: "no" }],
  ["symfony", "GET", "/account/orders/:id/mine", { guard: "session", ownerCheck: "yes" }],
  ["symfony", "POST", "/account/profile", { guard: "session", validatesInput: "yes" }],
  ["symfony", "DELETE", "/admin/users/:id", { guard: "admin" }],
  ["symfony", "POST", "/api/assist", { guard: "none", touches: ["ai_call"], rateLimited: "no", validatesInput: "no" }],
  ["symfony", "POST", "/api/assist/member", { guard: "session", touches: ["ai_call"] }],
  ["symfony", "POST", "/api/checkout", { guard: "none", touches: ["money"], idempotency: "no" }],
  ["symfony", "POST", "/api/webhooks/stripe", { guard: "signature", idempotency: "yes" }],
  ["symfony", "POST", "/login", { touches: ["personal_data", "credentials"], rateLimited: "no" }],
  ["symfony", "GET", "/health", { guard: "none", touches: [] }],
];
test("php mapper: planted weak spots and safe twins carry the right facts", async () => {
  for (const [name, method, path, want] of EXPECT) {
    const f = factsOf(await mapFixture(name), method, path) as unknown as Record<string, unknown>;
    for (const [k, v] of Object.entries(want)) assert.deepEqual(f[k], v, `${name} ${method} ${path}: ${k}`);
  }
  // money on the unsigned webhook (it moves money without a signature)
  assert.ok((factsOf(await mapFixture("laravel"), "POST", "/webhooks/stripe-unsigned").touches as string[]).includes("money"));
});

test("php mapper: coverage says why", async () => {
  const why = (r: MapResult) => r.coverage.map((c) => `${c.file}:${c.reason}${c.method ? ":" + c.method : ""}`).sort();
  assert.deepEqual(why(await mapFixture("laravel")), [
    "routes/api.php:dynamic_path:GET",
    "routes/reports.php:mount_unresolved:GET",
    "routes/web.php:no_handler:DELETE",
    "routes/web.php:unsupported_method:HEAD",
  ]);
  assert.deepEqual(why(await mapFixture("symfony")), [
    "config/routes.yaml:any_method",
    "config/routes.yaml:unsupported_method:HEAD",
    "src/Controller/ApiController.php:any_method",
    "src/Controller/HealthController.php:unparsed_export",
  ]);
  assert.deepEqual(why(await mapFixture("plain")), ["api/user.php:unparsed_export", "index.php:unparsed_export"]);
});

test("php mapper: dependency tags only (never package names or versions); app facts from manifests", async () => {
  const la = await mapFixture("laravel");
  assert.deepEqual(la.summary.deps, ["stripe", "openai"]);
  assert.deepEqual(la.summary.app, { framework: "unknown", frameworkMajor: 0, auth: "session", authProvider: "custom", dataStore: "postgres", deployHint: "unknown" });
  const built = buildSummary(toRawAppFacts(la), { repoTag: "c".repeat(32) });
  assert.ok(!/laravel|sanctum|stripe-php|openai-php|\^11/.test(built.body));
  const sy = await mapFixture("symfony");
  assert.deepEqual(sy.summary.deps, ["stripe", "anthropic"]);
  const known = new Set<string>([...WIRE_DEPS, ...DEPS]);
  for (const [pkg, tag] of Object.entries(PHP_DEP_TAGS)) assert.ok(known.has(tag), `${pkg} -> ${tag} is in no DEPS list`);
});

test("php mapper canary: planted secrets, names, comments and identifiers never reach the summary or the payload", async () => {
  const planted = ["sk-" + "live" + "Zq7xP2mN8vB4cL1kJ9hG6fD3", "AKIA" + "QZ7X2M8V4B6N1K9J", "acme-corp-internal", "zebracanary", "wombat-canary",
    "quokkaCanaryHandler", "CANARY_COMMENT_ZQX", "globex-billing-team", "HEREDOC_CANARY_77"];
  const dir = repoFrom("php-canary", null, (d) => {
    writeFileSync(join(d, "composer.json"), JSON.stringify({ require: { "laravel/framework": "^11.0", "acme-corp-internal/billing": "1.0.0", "stripe/stripe-php": "*" } }));
    mkdirSync(join(d, "routes"));
    writeFileSync(join(d, "routes", "web.php"), [
      `<?php`,
      `// CANARY_COMMENT_ZQX ${planted[0]}`,
      `use Illuminate\\Support\\Facades\\Route;`,
      `$key = "${planted[1]}";`,
      `$doc = <<<EOT`,
      `HEREDOC_CANARY_77 ${planted[0]}`,
      `EOT;`,
      `Route::post('/acme-corp-internal/zebracanary/{id}', function quokkaCanaryHandler($id) { return ['k' => '${planted[7]}']; });`,
      `Route::get('/acme-corp/wombat-canary', fn () => '${planted[0]}');`,
      ``,
    ].join("\n"));
  });
  const r = await mapRepo(dir);
  assert.equal(r.summary.routes.length, 2);
  const json = JSON.stringify(r.summary);
  for (const p of planted) assert.ok(!json.includes(p), `planted "${p}" leaked into the summary`);
  assertCodedOnly(r.summary);
  for (const route of r.summary.routes) assertSummaryBody(JSON.stringify(route));
  const built = buildSummary(toRawAppFacts(r), { repoTag: "b".repeat(32) });
  for (const p of planted) assert.ok(!built.body.includes(p), `planted "${p}" leaked into the payload body`);
  assert.ok([...r.handles.values()].some((h) => h.path.includes("wombat-canary")), "the local handle map still knows the route");
});

test("php mapper: vendor, storage, caches, compiled templates, migrations and tests are never read", async () => {
  const route = (p: string) => `<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::post('${p}', fn () => 'x');\n`;
  const dir = repoFrom("php-deny", null, (d) => {
    writeFileSync(join(d, "composer.json"), JSON.stringify({ require: { "laravel/framework": "^11.0" } }));
    mkdirSync(join(d, "routes"));
    writeFileSync(join(d, "routes", "web.php"), route("/real"));
    // W12C-2 (AUTO-SEC-W12C 5): Composer's vendor folder is anchored (root vendor/ and <composer.json folder>/vendor/):
    // backend/vendor/ is Composer's because backend/composer.json exists (a folder named vendor elsewhere is own code)
    mkdirSync(join(d, "backend"));
    writeFileSync(join(d, "backend", "composer.json"), JSON.stringify({ require: { "acme/x": "^1" } })); // W13A-2: a composer.json that declares packages
    for (const p of ["vendor/laravel/framework/routes/web.php", "backend/vendor/x/routes/web.php", "storage/framework/views/abc.php", "bootstrap/cache/routes-v7.php",
      "resources/views/home.blade.php", "database/migrations/2024_01_01_000000_create.php", "tests/Feature/RouteTest.php", "app/Http/RoutesTest.php"]) {
      mkdirSync(join(d, dirname(p)), { recursive: true });
      writeFileSync(join(d, p), route("/never"));
    }
  });
  const r = await mapRepo(dir);
  assert.deepEqual([...r.handles.values()].map((h) => `${h.method} ${h.path} ${h.file}`), ["POST /real routes/web.php"]);
  // app/Http/RoutesTest.php is app code, not a test suite (L4): read, and its route nobody loads is listed
  assert.deepEqual(r.coverage.map((c) => `${c.file}:${c.reason}`), ["app/Http/RoutesTest.php:mount_unresolved"]);
});

test("php lexer: comments, strings, heredocs and inline HTML are blanked; #[ attributes are kept", () => {
  const s = preparePhp(`<h1>Route::get('/html')</h1>\n<?php\n# Route::get('/hash')\n#[Route('/attr')]\n$x = <<<'EOT'\n  Route::get('/nowdoc')\n  EOT;\n$y = "a {$b} c"; /* Route::get('/block') */ ?>\n<p>?></p>`);
  assert.ok(!/Route::get/.test(s.masked), "comments, heredoc and HTML never reach the masked text");
  assert.ok(/#\[Route\(/.test(s.masked), "PHP 8 attributes are code");
  assert.ok(s.literals.some((l) => l.value === "  Route::get('/nowdoc')" && !l.hasExpr));
  assert.ok(s.literals.some((l) => l.hasExpr), "an interpolating string is never a plain path");
  assert.equal(s.code.split("\n").length, 9);
  assert.equal(s.code.length, s.masked.length);
});

test("php mapper: hostile input stays fast (PHP and YAML)", { timeout: 30_000 }, () => {
  const big = 200_000;
  const t0 = Date.now();
  for (const text of ["<?php " + "Route::get(".repeat(big / 11), "<?php $a = <<<EOT\n" + "x".repeat(big), "<?php /*" + " ".repeat(big), "<?php " + "#[".repeat(big / 2),
    "<?php " + "'".repeat(big), "<?php " + "class A { function f(".repeat(big / 22), "<?php " + "\\".repeat(big)]) preparePhp(text);
  const ws = "a" + " \t".repeat(900) + "b";
  readEntries((ws + "\n").repeat(5000));
  readEntries("x:" + " ".repeat(big) + "y\n");
  readAccessControl("access_control:\n" + ("  - { path: ^/" + " ".repeat(1500) + "x, roles: R }\n").repeat(3000));
  mapFiles([
    { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11", "symfony/framework-bundle": "^7" } }) },
    { path: "routes/web.php", text: "<?php " + "Route::middleware('auth')->get('/x', [A::class, 'b'])".repeat(2000) },
    { path: "src/C.php", text: "<?php class C { " + "#[Route('/x', methods: ['GET'])] public function f() {} ".repeat(2000) + "}" },
    { path: "config/routes.yaml", text: ("r:\n    path: /" + " ".repeat(1900) + "x\n").repeat(500) },
  ]);
  assert.ok(Date.now() - t0 < 20_000, `took ${Date.now() - t0} ms`);
});

test("php files have their own read cap; JS / TS files are never pushed out", () => {
  const js = Array.from({ length: 5 }, (_, i) => `web/src/f${i}.ts`);
  const php = Array.from({ length: 5 }, (_, i) => `app/m${i}.php`);
  const plan = planReads(["package.json", "composer.json", ...php, ...js], 4, 3, 3, 3, 3);
  assert.deepEqual(plan.read.filter((p) => !p.endsWith(".php") && p !== "composer.json"), ["package.json", "web/src/f0.ts", "web/src/f1.ts", "web/src/f2.ts"]);
  assert.deepEqual(plan.read.filter((p) => p.endsWith(".php") || p === "composer.json"), ["composer.json", "app/m0.php", "app/m1.php"]);
});

test("mixed repo: a JS app next to a Laravel backend keeps its own facts; each route is found once", () => {
  const js = [
    { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0" } }) },
    { path: "server.js", text: `import express from "express";\nconst app = express();\napp.get("/x", (req, res) => res.send("ok"));\n` },
  ];
  const alone = mapFiles(js);
  const mixed = mapFiles([...js,
    { path: "api/composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11", "laravel/sanctum": "^4" } }) },
    { path: "api/routes/web.php", text: "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/php', fn () => 'ok'); // throttle RateLimiter\n" },
  ]);
  assert.deepEqual(mixed.summary.app, alone.summary.app);
  const { h: _h, ...jsFacts } = mixed.summary.routes.find((r) => mixed.handles.get(r.h)!.file === "server.js")!;
  const { h: _h2, ...aloneFacts } = alone.summary.routes[0];
  assert.deepEqual(jsFacts, aloneFacts);
  assert.deepEqual([...mixed.handles.values()].map((h) => `${h.method} ${h.path}`).sort(), ["GET /php", "GET /x"]);
});
