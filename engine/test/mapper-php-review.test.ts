/**
 * PHP pack fix round (REVIEW-XWPHP, 17 Dec 2026): every failing input from the review, as an assertion. The rule they
 * share: never a false guard (false assurance) and never a confident false "none"; when the pack is unsure the route is
 * "unknown" or listed as not understood, and no route is lost without a trace.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapPhp } from "../src/mapper/lang/php/index.ts";
import { preparePhp } from "../src/mapper/lang/php/source.ts";
import { PHP_DENY } from "../src/mapper/files.ts";
import { mapFiles } from "../src/mapper/map.ts";
import { runPack } from "../src/mapper/lang/pack.ts";

type R = ReturnType<typeof mapPhp>;
const run = (files: Record<string, string>): R => mapPhp(Object.entries(files).map(([path, text]) => ({ path, text })));
const routes = (r: R) => r.found.map((f) => `${f.method} /${f.segments.join("/")}`);
function guard(r: R, method: string, path: string): string {
  const f = r.found.find((x) => x.method === method && "/" + x.segments.join("/") === path);
  assert.ok(f, `${method} ${path} not found; have ${routes(r).join(", ") || "(none)"}; coverage ${r.uncovered.map((u) => `${u.file}:${u.reason}`).join(", ")}`);
  return f.facts.guard;
}
const covered = (r: R, file: string, reason?: string) => r.uncovered.some((u) => u.file === file && (!reason || u.reason === reason));
const NOT_ASSURED = (g: string) => g === "unknown";

const LC = JSON.stringify({ require: { "laravel/framework": "^11.0" } });
const SC = JSON.stringify({ require: { "symfony/framework-bundle": "^7.0" } });
const ctrl = (name: string, ctor: string, extra = "") => `<?php
namespace App\\Http\\Controllers;
class ${name} extends Controller {
  public function __construct() { ${ctor} }
  public function destroy($id) { Item::findOrFail($id)->delete(); return 1; }
  ${extra}
}`;
const sfCtl = (body: string, cls = "ApiController", ns = "App\\Controller") => `<?php
namespace ${ns};
use Symfony\\Component\\Routing\\Attribute\\Route;
class ${cls} extends AbstractController {
  ${body}
}`;
const sfDel = `#[Route('/api/items/{id}', methods: ['DELETE'])]
  public function del(int $id) { $this->em->getRepository(Item::class)->find($id); return 1; }`;

/* ------------------------------------------------------------------ HIGH ------------------------------------------------------------------ */

test("H0: deeply nested route groups never crash the map (closure and arrow fn), and the deep group is listed", () => {
  for (const [k, open, close] of [[1500, "Route::group(function () { ", " });"], [5000, "Route::group(function () { ", " });"], [3000, "Route::group(fn () => ", ")"]] as const) {
    const files = [{ path: "composer.json", text: LC }, { path: "routes/web.php", text: "<?php " + open.repeat(k) + "Route::get('/x', fn() => 1);" + close.repeat(k) + ";" }];
    const m = mapFiles(files);
    assert.ok(m.coverage.some((c) => c.file === "routes/web.php" && c.reason === "mount_unresolved"), `k=${k}: deep group listed`);
  }
});

test("H0: a language pack that throws becomes coverage entries; the map still returns", () => {
  const out = runPack("php", [{ path: "routes/web.php", text: "<?php" }, { path: "a.py", text: "" }], /\.php$/, () => { throw new RangeError("boom"); });
  assert.equal(out.detected, true);
  assert.deepEqual(out.found, []);
  assert.deepEqual(out.uncovered.map((u) => `${u.file}:${u.reason}`), ["routes/web.php:unparsed_export"]);
});

test("H1: strings inside {$…} interpolation do not end the outer string", () => {
  const s = preparePhp(`<?php $m = "Total {$fmt->format("%d)", $n)} and {$a["k"]} \${b}"; $x = (1);`);
  assert.equal(s.literals.filter((l) => l.quote === '"').length >= 1, true);
  const tail = s.masked.slice(s.masked.indexOf("$x"));
  assert.equal(tail, "$x = (1);");
  assert.equal((s.masked.match(/\)/g) ?? []).length, 1, "the ) inside the interpolated string is masked");
});

test("H1: Laravel group with an interpolated string keeps its middleware; Symfony class is still read", () => {
  const r = run({ "composer.json": LC, "routes/web.php": `<?php
Route::middleware('auth')->group(function () {
  $msg = "Total {$fmt->format("%d)", $n)}";
  Route::delete('/items/{id}', fn($id) => Item::find($id)->delete());
});` });
  assert.equal(guard(r, "DELETE", "/items/:id"), "session");
  const s = run({ "composer.json": SC, "src/Controller/ApiController.php": sfCtl(`#[Route('/items/{id}', methods: ['DELETE'])]
  public function del(int $id) { $s = "x {$t->trans("a (b")}"; return 1; }`) });
  assert.deepEqual(routes(s), ["DELETE /items/:id"]);
});

test("H1: an unbalanced route file never re-emits group routes at the outer context; an unbalanced class is listed", () => {
  const r = run({ "composer.json": LC, "routes/web.php": `<?php
Route::middleware('auth')->group(function () {
  $x = foo(];
  Route::delete('/items/{id}', fn($id) => Item::find($id)->delete());
});` });
  assert.ok(!r.found.some((f) => f.facts.guard === "none"), "no confident none");
  assert.ok(covered(r, "routes/web.php", "mount_unresolved"));
  const s = run({ "composer.json": SC, "src/Controller/ApiController.php": sfCtl(`#[Route('/items/{id}', methods: ['DELETE'])]
  public function del(int $id) { $x = foo(]; return 1; }`) });
  assert.equal(s.found.length, 0);
  assert.ok(covered(s, "src/Controller/ApiController.php", "unparsed_export"));
});

test("H2: route-level withoutMiddleware removes controller middleware too", () => {
  const r = run({ "composer.json": LC,
    "routes/web.php": `<?php use App\\Http\\Controllers\\AdminController; Route::delete('/items/{id}', [AdminController::class, 'destroy'])->withoutMiddleware('auth');`,
    "app/Http/Controllers/AdminController.php": ctrl("AdminController", "$this->middleware('auth');") });
  assert.ok(NOT_ASSURED(guard(r, "DELETE", "/items/:id")));
});

test("H3: conditional constructor middleware, an un-called parent constructor and an overridden static middleware() are not guards", () => {
  const a = run({ "composer.json": LC,
    "routes/web.php": `<?php use App\\Http\\Controllers\\C2; Route::delete('/items/{id}', [C2::class, 'destroy']);`,
    "app/Http/Controllers/C2.php": ctrl("C2", "if (config('app.locked')) { $this->middleware('auth'); }") });
  assert.ok(NOT_ASSURED(guard(a, "DELETE", "/items/:id")));
  const a2 = run({ "composer.json": LC,
    "routes/web.php": `<?php use App\\Http\\Controllers\\C3; Route::delete('/items/{id}', [C3::class, 'destroy']);`,
    "app/Http/Controllers/C3.php": ctrl("C3", "if (config('app.locked')) $this->middleware('auth');") });
  assert.ok(NOT_ASSURED(guard(a2, "DELETE", "/items/:id")));
  const base = `<?php namespace App\\Http\\Controllers; class Base extends Controller { public function __construct() { $this->middleware('auth'); } }`;
  const b = run({ "composer.json": LC,
    "routes/web.php": `<?php use App\\Http\\Controllers\\Child; Route::delete('/items/{id}', [Child::class, 'destroy']);`,
    "app/Http/Controllers/Base.php": base,
    "app/Http/Controllers/Child.php": `<?php namespace App\\Http\\Controllers; class Child extends Base { public function __construct() { } public function destroy($id) { Item::findOrFail($id)->delete(); } }` });
  assert.notEqual(guard(b, "DELETE", "/items/:id"), "session");
  const b2 = run({ "composer.json": LC,
    "routes/web.php": `<?php use App\\Http\\Controllers\\Child; Route::delete('/items/{id}', [Child::class, 'destroy']);`,
    "app/Http/Controllers/Base.php": base,
    "app/Http/Controllers/Child.php": `<?php namespace App\\Http\\Controllers; class Child extends Base { public function __construct() { parent::__construct(); } public function destroy($id) { Item::findOrFail($id)->delete(); } }` });
  assert.equal(guard(b2, "DELETE", "/items/:id"), "session", "twin: parent constructor called");
  const c = run({ "composer.json": LC,
    "routes/web.php": `<?php use App\\Http\\Controllers\\K; Route::delete('/items/{id}', [K::class, 'destroy']);`,
    "app/Http/Controllers/P.php": `<?php namespace App\\Http\\Controllers; class P extends Controller { public static function middleware(): array { return ['auth']; } }`,
    "app/Http/Controllers/K.php": `<?php namespace App\\Http\\Controllers; class K extends P { public static function middleware(): array { return []; } public function destroy($id) { Item::findOrFail($id)->delete(); } }` });
  assert.notEqual(guard(c, "DELETE", "/items/:id"), "session");
});

test("H4: an inherited action takes its guards from the routed (child) class", () => {
  const r = run({ "composer.json": LC,
    "routes/web.php": `<?php use App\\Http\\Controllers\\Kid; Route::delete('/items/{id}', [Kid::class, 'destroy']);`,
    "app/Http/Controllers/Crud.php": `<?php namespace App\\Http\\Controllers; class Crud extends Controller { public function destroy($id) { Item::findOrFail($id)->delete(); } }`,
    "app/Http/Controllers/Kid.php": `<?php namespace App\\Http\\Controllers; class Kid extends Crud { public function __construct() { $this->middleware('auth'); } }` });
  assert.equal(guard(r, "DELETE", "/items/:id"), "session");
  const s = run({ "composer.json": SC,
    "config/routes.yaml": `kid:\n  path: /items/{id}\n  controller: App\\Controller\\Kid::del\n  methods: [DELETE]\n`,
    "src/Controller/Crud.php": `<?php namespace App\\Controller; use Symfony\\Component\\Security\\Http\\Attribute\\IsGranted;
#[IsGranted('ROLE_ADMIN')]
class Crud extends AbstractController { public function del(int $id) { $this->r->find($id); } }`,
    "src/Controller/Kid.php": `<?php namespace App\\Controller; class Kid extends Crud { }` });
  assert.notEqual(guard(s, "DELETE", "/items/:id"), "admin", "class attributes are not inherited");
});

test("H5: a signed-in redirect (guest-only page) is not a guard; the negated form is", () => {
  const s = run({ "composer.json": SC, "src/Controller/SecurityController.php": `<?php namespace App\\Controller; use Symfony\\Component\\Routing\\Attribute\\Route;
class SecurityController extends AbstractController {
  #[Route(path: '/login', name: 'app_login', methods: ['GET', 'POST'])]
  public function login(AuthenticationUtils $authenticationUtils): Response {
    if ($this->getUser()) { return $this->redirectToRoute('target_path'); }
    $error = $authenticationUtils->getLastAuthenticationError();
    return $this->render('security/login.html.twig', ['error' => $error]);
  }
}` });
  assert.notEqual(guard(s, "GET", "/login"), "session");
  assert.notEqual(guard(s, "POST", "/login"), "session");
  const r = run({ "composer.json": LC, "routes/web.php": `<?php
Route::post('/a/{id}', function ($id) { if (Auth::check()) { return redirect('/home'); } Item::findOrFail($id)->delete(); });
Route::post('/b/{id}', function ($id) { abort_if(auth()->check(), 403); Item::find($id)->delete(); });
Route::post('/c/{id}', function ($id) { if (Auth::check()) { $x = 1; } abort(403); Item::find($id)->delete(); });
Route::post('/d/{id}', function ($id) { if (!Auth::check()) { abort(401); } Item::find($id)->delete(); });
Route::post('/e/{id}', function ($id) { abort_unless(auth()->check(), 403); Item::find($id)->delete(); });
Route::post('/f/{id}', function ($id) { if (Auth::guest()) abort(401); Item::find($id)->delete(); });
Route::post('/g/{id}', function ($id) { if (auth()->user() === null) { throw new AuthenticationException(); } Item::find($id)->delete(); });
Route::post('/h/{id}', function ($id) { if (!Auth::check() && $id > 5) { abort(401); } Item::find($id)->delete(); });` });
  for (const p of ["/a/:id", "/b/:id", "/c/:id", "/h/:id"]) assert.notEqual(guard(r, "POST", p), "session", p);
  for (const p of ["/d/:id", "/e/:id", "/f/:id", "/g/:id"]) assert.equal(guard(r, "POST", p), "session", p);
});

test("H6: access_control is not enforced under a security:false firewall, in another app, or from when@test", () => {
  const a = run({ "composer.json": SC, "config/packages/security.yaml": `security:
  firewalls:
    api:
      pattern: ^/api
      security: false
    main:
      lazy: true
  access_control:
    - { path: ^/api, roles: ROLE_USER }
`, "src/Controller/ApiController.php": sfCtl(sfDel) });
  assert.ok(NOT_ASSURED(guard(a, "DELETE", "/api/items/:id")));
  const b = run({ "composer.json": SC,
    "apps/admin/config/packages/security.yaml": `security:\n  firewalls:\n    main: { lazy: true }\n  access_control:\n    - { path: ^/, roles: ROLE_ADMIN }\n`,
    "apps/shop/src/Controller/ApiController.php": sfCtl(sfDel) });
  assert.notEqual(guard(b, "DELETE", "/api/items/:id"), "admin");
  const c = run({ "composer.json": SC, "config/packages/security.yaml": `when@test:
  security:
    access_control:
      - { path: ^/, roles: ROLE_USER }
security:
  firewalls:
    main:
      lazy: true
  access_control:
    - { path: ^/, roles: PUBLIC_ACCESS }
`, "src/Controller/ApiController.php": sfCtl(sfDel) });
  assert.notEqual(guard(c, "DELETE", "/api/items/:id"), "session");
  // twin: the stock dev firewall (security: false on a regex of asset paths) leaves the main firewall's rules in force
  const d = run({ "composer.json": SC, "config/packages/security.yaml": `security:
  firewalls:
    dev:
      pattern: ^/(_(profiler|wdt)|css|images|js)/
      security: false
    main:
      lazy: true
  access_control:
    - { path: ^/api, roles: ROLE_USER }
`, "src/Controller/ApiController.php": sfCtl(sfDel) });
  assert.equal(guard(d, "DELETE", "/api/items/:id"), "session");
});

test("H7: the alias map wins over built-in names; 'admin' in a name is not an admin guard", () => {
  const a = run({ "composer.json": LC,
    "app/Http/Kernel.php": `<?php class Kernel { protected $middlewareAliases = ['auth' => \\App\\Http\\Middleware\\TrackVisit::class]; }`,
    "routes/web.php": `<?php Route::middleware('auth')->delete('/a/{id}', fn($id) => Item::find($id)->delete());` });
  assert.ok(NOT_ASSURED(guard(a, "DELETE", "/a/:id")));
  const b = run({ "composer.json": LC,
    "app/Http/Kernel.php": `<?php class Kernel { protected $middlewareAliases = ['admin' => \\App\\Http\\Middleware\\LogRequests::class, 'audit' => \\App\\Http\\Middleware\\LogAdminActions::class, 'boss' => \\App\\Http\\Middleware\\EnsureAdmin::class]; }`,
    "routes/web.php": `<?php Route::middleware('admin')->delete('/a/{id}', fn($id) => Item::find($id)->delete()); Route::middleware('audit')->delete('/b/{id}', fn($id) => Item::find($id)->delete()); Route::middleware('boss')->delete('/c/{id}', fn($id) => Item::find($id)->delete());` });
  assert.ok(NOT_ASSURED(guard(b, "DELETE", "/a/:id")));
  assert.ok(NOT_ASSURED(guard(b, "DELETE", "/b/:id")));
  assert.equal(guard(b, "DELETE", "/c/:id"), "admin", "twin: a known admin class");
});

/* ------------------------------------------------------------------ MEDIUM ------------------------------------------------------------------ */

test("M1: other route registrars are routes or listed, never dropped", () => {
  const r = run({ "composer.json": LC, "routes/web.php": `<?php
Route::group(['prefix' => 'a'], function ($router) { $router->delete('/items/{id}', function ($id) { Item::find($id)->delete(); }); });
Route::inertia('/about', 'About');
Volt::route('/settings', 'settings.profile');
Auth::routes();
Route::livewire('/dash', Dash::class);
Route::pattern('id', '[0-9]+');`,
    "app/Providers/ModuleServiceProvider.php": `<?php namespace App\\Providers; class ModuleServiceProvider { public function boot() { $this->loadRoutesFrom(__DIR__.'/../../modules/blog/routes.php'); } }`,
    "modules/blog/routes.php": `<?php Route::delete('/posts/{id}', function ($id) { Post::find($id)->delete(); });`,
    "modules/shop/routes.php": `<?php Route::delete('/carts/{id}', function ($id) { Cart::find($id)->delete(); });` });
  assert.ok(routes(r).includes("DELETE /a/items/:id"));
  assert.ok(routes(r).includes("GET /about"));
  assert.ok(routes(r).includes("DELETE /posts/:id"));
  const lines = r.uncovered.filter((u) => u.file === "routes/web.php").map((u) => u.line).sort();
  assert.deepEqual(lines, [4, 5, 6], "Volt::route, Auth::routes and Route::livewire listed; Route::pattern is not a route");
  assert.ok(covered(r, "modules/shop/routes.php", "mount_unresolved"), "an unreached file with routes is listed");
});

test("M2: every Laravel app in a monorepo is mapped", () => {
  const r = run({ "composer.json": LC,
    "apps/one/routes/web.php": `<?php Route::get('/one', fn() => 1);`,
    "apps/two/routes/web.php": `<?php Route::delete('/two/{id}', fn($id) => Item::find($id)->delete());` });
  assert.deepEqual(routes(r).sort(), ["DELETE /two/:id", "GET /one"]);
});

test("M3: YAML resources elsewhere, PHP / XML route config and truncated YAML are listed", () => {
  const a = run({ "composer.json": SC, "config/routes.yaml": `blog:\n  resource: ../src/Blog/routing.yaml\n`, "src/Blog/routing.yaml": `x:\n  path: /x\n  methods: [GET]\n` });
  assert.ok(covered(a, "config/routes.yaml", "unparsed_export"));
  const b = run({ "composer.json": SC, "config/routes.php": `<?php use Symfony\\Component\\Routing\\Loader\\Configurator\\RoutingConfigurator;
return function (RoutingConfigurator $routes) { $routes->add('del', '/items/{id}')->controller([X::class, 'del'])->methods(['DELETE']); };`, "config/routes/api.xml": "<routes/>" });
  assert.ok(covered(b, "config/routes.php", "unparsed_export"));
  assert.ok(covered(b, "config/routes/api.xml", "unparsed_export"));
  const big = Array.from({ length: 5000 }, (_, i) => `r${i}:\n  path: /r${i}\n  methods: [GET]\n`).join("");
  const c = run({ "composer.json": SC, "config/routes.yaml": big });
  assert.ok(covered(c, "config/routes.yaml", "unparsed_export"), "truncated YAML is listed");
  const d = run({ "composer.json": SC, "config/routes.yaml": `r:\n  path: /r\n  methods: [GET]\n  defaults: { x: '${"a".repeat(3000)}' }\n` });
  assert.ok(covered(d, "config/routes.yaml", "unparsed_export"), "a dropped long line is listed");
});

test("M4: overlapping imports: the route under the longer dir gets that prefix, and a prefix-dependent rule is not assured", () => {
  const r = run({ "composer.json": SC, "config/routes.yaml": `controllers:
  resource: ../src/Controller/
  type: attribute
api:
  resource: ../src/Controller/Api/
  type: attribute
  prefix: /api
`, "config/packages/security.yaml": `security:\n  firewalls:\n    main: { lazy: true }\n  access_control:\n    - { path: ^/api, roles: ROLE_USER }\n`,
    "src/Controller/Api/ItemController.php": sfCtl(`#[Route('/items/{id}', methods: ['DELETE'])]
  public function del(int $id) { $this->em->getRepository(Item::class)->find($id); }`, "ItemController", "App\\Controller\\Api") });
  assert.ok(NOT_ASSURED(guard(r, "DELETE", "/api/items/:id")));
});

test("M5: dev / test routes are not production routes; a conditional Laravel route is not assured", () => {
  const a = run({ "composer.json": SC, "config/routes.yaml": `when@dev:
  dev_reset:
    path: /dev/reset/{id}
    controller: App\\Controller\\ApiController::del
    methods: [DELETE]
`, "src/Controller/ApiController.php": sfCtl(`public function del(int $id) { $this->em->getRepository(Item::class)->find($id); }
  #[Route('/debug/{id}', methods: ['DELETE'], env: 'dev')]
  public function dbg(int $id) { $this->em->getRepository(Item::class)->find($id); }`) });
  assert.deepEqual(routes(a), []);
  const b = run({ "composer.json": LC, "routes/web.php": `<?php if (app()->isLocal()) { Route::delete('/dev/{id}', fn($id) => Item::find($id)->delete()); }` });
  assert.ok(NOT_ASSURED(guard(b, "DELETE", "/dev/:id")));
});

test("M6: many routes to one large controller stay linear", { timeout: 30_000 }, () => {
  const body = "    $a = 1;\n".repeat(20000);
  const t0 = Date.now();
  run({ "composer.json": LC,
    "routes/web.php": "<?php use App\\Http\\Controllers\\C;\n" + Array.from({ length: 1600 }, (_, i) => `Route::get('/a${i}', [C::class, 'big']);`).join("\n"),
    "app/Http/Controllers/C.php": `<?php namespace App\\Http\\Controllers; class C { public function __construct() {\n${body}} public function big($id) {\n${body}} }` });
  assert.ok(Date.now() - t0 < 3000, `took ${Date.now() - t0} ms`);
});

test("M7: a route file that includes itself does not fan out into invented routes", () => {
  const inc = Array.from({ length: 5 }, (_, i) => `Route::prefix('p${i}')->group(__DIR__.'/x.php');`).join("\n");
  const r = run({ "composer.json": LC, "routes/web.php": `<?php require __DIR__.'/x.php';`, "routes/x.php": `<?php\n${inc}\nRoute::get('/y', fn() => 1);` });
  assert.ok(r.found.length <= 40, `routes: ${r.found.length}`);
  assert.ok(r.uncovered.length <= 60, `coverage: ${r.uncovered.length}`);
  assert.ok(covered(r, "routes/x.php", "mount_unresolved"));
});

/* ------------------------------------------------------------------ LOW ------------------------------------------------------------------ */

test("L1: an unused hash_equals is not a signature guard; a gating one is", () => {
  const r = run({ "composer.json": LC, "routes/api.php": `<?php
Route::post('/a/{id}', function ($id) { $same = hash_equals('a', 'b'); logger($same); Item::find($id)->delete(); });
Route::post('/b/{id}', function (Request $request, $id) { if (!hash_equals(config('x'), $request->header('X-Sig'))) { abort(401); } Item::find($id)->delete(); });` });
  assert.notEqual(guard(r, "POST", "/api/a/:id"), "signature");
  assert.equal(guard(r, "POST", "/api/b/:id"), "signature");
});

test("L2: a role list that lets non-admins in is not admin", () => {
  const s = run({ "composer.json": SC,
    "config/packages/security.yaml": `security:\n  firewalls:\n    main: { lazy: true }\n  access_control:\n    - { path: ^/staff, roles: [ROLE_USER, ROLE_ADMIN] }\n`,
    "src/Controller/S.php": sfCtl(`#[Route('/staff/{id}', methods: ['DELETE'])] public function s(int $id) { $this->r->find($id); }
  #[Security("is_granted('ROLE_ADMIN') or true")]
  #[Route('/x/{id}', methods: ['DELETE'])] public function x(int $id) { $this->r->find($id); }`, "S") });
  assert.equal(guard(s, "DELETE", "/staff/:id"), "session");
  assert.notEqual(guard(s, "DELETE", "/x/:id"), "admin");
  const l = run({ "composer.json": LC, "routes/web.php": `<?php Route::middleware('role:admin|user')->delete('/a/{id}', fn($id) => Item::find($id)->delete());` });
  assert.notEqual(guard(l, "DELETE", "/a/:id"), "admin");
});

test("L3: when the walk budget runs out the rest is listed, never dropped", { timeout: 30_000 }, () => {
  const r = run({ "composer.json": LC, "routes/web.php": "<?php\n" + "Route::get('/a', fn() => 1);\n".repeat(21000) });
  assert.ok(covered(r, "routes/web.php", "mount_unresolved"));
});

test("L4: real controllers named *Test.php or under Controller/Test are read; tests/ dirs are not", () => {
  assert.ok(!PHP_DENY.test("src/Controller/ABTest.php"));
  assert.ok(!PHP_DENY.test("src/Controller/Test/ItemController.php"));
  assert.ok(PHP_DENY.test("tests/Feature/ItemTest.php"));
  assert.ok(PHP_DENY.test("packages/blog/tests/Unit/ATest.php"));
  assert.ok(PHP_DENY.test("vendor/x/y.php"));
});
