/**
 * The Ruby language pack (engine/src/mapper/lang/ruby): a Rails and a Sinatra fixture app
 * (engine/test/fixtures/ruby/<name>/) are copied into a temp git repo and mapped through the real confinement path.
 *
 *   • golden: summary, handle map and coverage match <name>.golden.json (UPDATE_GOLDEN=1 rewrites them);
 *   • every route accounted for: each line marked `# @route` is a summarised route or a not-understood entry;
 *   • planted weak spots carry the facts the brain's rules fire on, and their safe twins carry the facts that keep them
 *     quiet (checked on the facts, which are public; the rules themselves live in the brain);
 *   • the callback chain: skip / only / except / if / unless, concerns, unresolved parents never give a false "none"
 *     or a false guard;
 *   • the summary still validates under schema v1 (framework "unknown"), and only coded values leave;
 *   • the lexer: comments, =begin blocks, heredocs, %-literals, regexes and interpolation never drive discovery;
 *     hostile input stays fast; route expansion is capped while it is generated;
 *   • vendor/, tmp/, log/, spec/, test/ and migrations are never read; a stray Gemfile is not an app.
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
import { prepareRb } from "../src/mapper/lang/ruby/source.ts";
import { RB_DEP_TAGS } from "../src/mapper/lang/ruby/manifest.ts";
import { sinatraMatch } from "../src/mapper/lang/ruby/index.ts";
import { COVERAGE_REASONS } from "../src/mapper/types.ts";
import { AUTH_KINDS, AUTH_PROVIDERS, DATA_STORES, DEPLOY_HINTS, DEPS, FRAMEWORKS, HANDLE_RE, LIMITS, METHODS, SEGMENT_TAGS, TOUCHES, TRI } from "../src/mapper/summary-v1.ts";
import { DEPS as WIRE_DEPS } from "../src/brain/schema-v1.ts";
import { buildSummary } from "../src/brain/payload.ts";
import { validateSummary, SCHEMA_VERSION } from "../src/brain/schema-v1.ts";
import { assertSummaryBody } from "../src/store/context-port.ts";
import type { MapResult } from "../src/mapper/map.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "fixtures", "ruby");
const NAMES = ["rails", "sinatra"];
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-mapper-rb-")));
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
  if (!r) { r = await mapRepo(repoFrom(`rb-${name}`, name)); mapped.set(name, r); }
  return r;
}
function factsOf(r: MapResult, method: string, path: string) {
  for (const [h, t] of r.handles) if (t.method === method && t.path === path) return r.summary.routes.find((x) => x.h === h)!;
  assert.fail(`route ${method} ${path} not mapped; have: ${[...r.handles.values()].map((t) => `${t.method} ${t.path}`).join(", ")}`);
}

for (const name of NAMES) {
  test(`ruby mapper golden: ${name}`, async () => {
    const r = await mapFixture(name);
    const goldenPath = join(FIX, `${name}.golden.json`);
    const got = JSON.parse(JSON.stringify(local(r)));
    if (process.env.UPDATE_GOLDEN === "1") writeFileSync(goldenPath, JSON.stringify(got, null, 2) + "\n");
    assert.deepEqual(got, JSON.parse(readFileSync(goldenPath, "utf8")));
    assertCodedOnly(r.summary);
    assert.equal(r.summary.app.framework, "unknown", "schema v1 has no Ruby framework names");
  });

  test(`ruby mapper: every route accounted for (${name})`, async () => {
    const r = await mapFixture(name);
    const marked = new Set<string>();
    for (const f of walk(join(FIX, name))) {
      readFileSync(join(FIX, name, f), "utf8").split("\n").forEach((l, i) => { if (/#\s*@route\b/.test(l)) marked.add(`${f}:${i + 1}`); });
    }
    const seen = new Set<string>([...r.handles.values()].map((h) => `${h.file}:${h.line}`));
    for (const c of r.coverage) seen.add(`${c.file}:${c.line}`);
    assert.deepEqual([...seen].sort(), [...marked].sort());
    assert.equal(r.stats.summarised + r.stats.notUnderstood, r.stats.candidates);
    for (const c of r.coverage) assert.ok((COVERAGE_REASONS as readonly string[]).includes(c.reason));
  });

  test(`ruby mapper → L1 payload builder: schema v1 accepts it, coded values only (${name})`, async () => {
    const m = createAppMapper();
    const raw = await m.map(repoFrom(`rb-l1-${name}`, name));
    const built = buildSummary(raw, { repoTag: "a".repeat(32) });
    const parsed = JSON.parse(built.body);
    validateSummary(parsed);
    assert.equal(parsed.v, SCHEMA_VERSION);
    assert.equal(parsed.app.framework, "unknown");
    assert.equal(built.summary.routes.length, m.last!.summary.routes.length);
    assert.equal(built.notAssessed.length, 0);
    for (const t of built.handles.values()) {
      assert.ok(!built.body.includes(t.file), `file ${t.file} leaked`);
      for (const seg of t.path.split("/").filter((s) => s.length > 3 && !CODED.includes(s))) assert.ok(!built.body.includes(seg), `path segment ${seg} leaked`);
    }
    assert.ok(!/def |class |module |\.rb\b|before_action|Controller|params\[/.test(built.body));
  });
}

/* The facts each planted weak spot and its safe twin carry (the brain's rules fire on these facts). */
const EXPECT: [string, string, string, Record<string, unknown>][] = [
  // Rails: callback chain, concerns, route blocks
  ["rails", "POST", "/api/billing/charge", { guard: "none", touches: ["money"], validatesInput: "no", idempotency: "no" }],
  ["rails", "POST", "/api/billing/topup", { guard: "session", touches: ["money"], validatesInput: "yes", idempotency: "yes" }],
  ["rails", "POST", "/webhooks/stripe-unsigned", { guard: "none", touches: ["money", "webhook"], idempotency: "no" }],
  ["rails", "POST", "/webhooks/stripe", { guard: "signature", idempotency: "yes" }],
  ["rails", "GET", "/api/customers/:id", { guard: "session", ownerCheck: "no", touches: ["personal_data"] }],
  ["rails", "GET", "/api/customers/:id/profile", { guard: "session", ownerCheck: "yes" }],
  ["rails", "POST", "/api/assist", { guard: "session", touches: ["ai_call"], rateLimited: "no", validatesInput: "no" }],
  ["rails", "POST", "/api/assist/limited", { guard: "session", touches: ["ai_call"], rateLimited: "yes", validatesInput: "yes" }],
  ["rails", "POST", "/auth/login", { guard: "unknown", touches: ["personal_data", "credentials"], rateLimited: "no" }],
  ["rails", "DELETE", "/admin/users/:id", { guard: "session" }],
  ["rails", "DELETE", "/admin/sessions/:sid", { guard: "admin" }],
  ["rails", "GET", "/admin/stats", { guard: "admin" }],
  ["rails", "GET", "/api/orders/:id", { guard: "session", ownerCheck: "yes" }],
  ["rails", "POST", "/api/orders/:id/refund", { guard: "session", ownerCheck: "no", touches: ["money"], idempotency: "no" }],
  ["rails", "POST", "/api/orders/:id/cancel", { guard: "session", ownerCheck: "yes", touches: ["money"], idempotency: "yes" }],
  ["rails", "GET", "/api/invoices", { guard: "session", ownerCheck: "yes" }],
  ["rails", "POST", "/api/exports", { guard: "api_key", validatesInput: "yes" }],
  ["rails", "GET", "/dashboard", { guard: "session" }],
  ["rails", "GET", "/health", { guard: "none", touches: [] }],
  ["rails", "GET", "/", { guard: "none", touches: [] }],
  // Sinatra: helpers, path-scoped before filters, namespaces
  ["sinatra", "GET", "/", { guard: "none", touches: [] }],
  ["sinatra", "POST", "/api/ask", { guard: "none", touches: ["ai_call"], validatesInput: "no", rateLimited: "no" }],
  ["sinatra", "POST", "/api/ask-member", { guard: "session", touches: ["ai_call"] }],
  ["sinatra", "GET", "/api/profiles/:pid", { guard: "none", ownerCheck: "no", touches: ["personal_data"] }],
  ["sinatra", "POST", "/api/orders/:id/refund", { guard: "session", ownerCheck: "no", touches: ["money"], idempotency: "no" }],
  ["sinatra", "POST", "/api/orders/:id/cancel", { guard: "session", ownerCheck: "yes", touches: ["money"], idempotency: "yes" }],
  ["sinatra", "DELETE", "/admin/users/:uid", { guard: "admin" }],
];
test("ruby mapper: planted weak spots and safe twins carry the right facts", async () => {
  for (const [name, method, path, want] of EXPECT) {
    const f = factsOf(await mapFixture(name), method, path) as unknown as Record<string, unknown>;
    for (const [k, v] of Object.entries(want)) assert.deepEqual(f[k], v, `${name} ${method} ${path}: ${k}`);
  }
});

test("ruby mapper: coverage says why (Devise, HEAD, via: :all, mount, interpolated path, route loop, regex route)", async () => {
  const why = (r: MapResult) => r.coverage.map((c) => `${c.file.split("/").pop()}:${c.line}:${c.reason}${c.method ? ":" + c.method : ""}`).sort();
  assert.deepEqual(why(await mapFixture("rails")), ["routes.rb:2:framework_owned", "routes.rb:41:any_method", "routes.rb:42:mount_unresolved",
    "routes.rb:43:dynamic_path:GET", "routes.rb:45:dynamic_path:GET", "routes.rb:9:unsupported_method:HEAD"]);
  assert.deepEqual(why(await mapFixture("sinatra")), ["app.rb:71:dynamic_path:GET", "app.rb:75:unsupported_method:HEAD"]);
});

test("ruby mapper: dependency tags only (never gem names or versions); DEPENDENCIES, not the transitive specs", async () => {
  const rails = await mapFixture("rails");
  assert.deepEqual(rails.summary.deps, ["stripe", "openai", "pg"], "anthropic is only a transitive spec: never a tag");
  assert.deepEqual(rails.summary.app, { framework: "unknown", frameworkMajor: 0, auth: "session", authProvider: "custom", dataStore: "postgres", deployHint: "unknown" });
  const sin = await mapFixture("sinatra");
  assert.deepEqual(sin.summary.deps, ["stripe", "anthropic", "pg"]);
  for (const r of [rails, sin]) {
    const built = buildSummary(toRawAppFacts(r), { repoTag: "c".repeat(32) });
    assert.ok(!built.summary.deps.includes("pg" as never), "pg is a local-only tag");
    assert.ok(!/ruby-openai|devise|pundit|sinatra|sequel|acme-internal|8\.0\.1|13\.2\.0/.test(built.body));
  }
});

test("ruby mapper: every dependency tag is a wire or local DEPS member", () => {
  const known = new Set<string>([...WIRE_DEPS, ...DEPS]);
  for (const [gem, t] of Object.entries(RB_DEP_TAGS)) assert.ok(known.has(t), `${gem} -> ${t} is in no DEPS list`);
});

test("ruby mapper canary: planted secrets, names, comments and identifiers never reach the summary or the payload", async () => {
  const planted = [
    "sk-" + "live" + "Zq7xP2mN8vB4cL1kJ9hG6fD3",
    "AKIA" + "QZ7X2M8V4B6N1K9J",
    "acme-corp-internal", "zebracanary", "wombat-canary", "quokka_canary_handler", "CANARY_COMMENT_ZQX", "globex-billing-team",
  ];
  const dir = repoFrom("rb-canary", null, (d) => {
    writeFileSync(join(d, "Gemfile"), `gem "sinatra"\ngem "acme-corp-internal"\n`);
    writeFileSync(join(d, "app.rb"), [
      `require "sinatra"`,
      `# CANARY_COMMENT_ZQX ${planted[0]}`,
      `KEY = "${planted[1]}"`,
      `=begin`,
      `globex-billing-team`,
      `=end`,
      `def quokka_canary_handler = "globex-billing-team"`,
      `post "/acme-corp-internal/zebracanary/:id" do`,
      `  KEY + <<~T`,
      `    globex-billing-team`,
      `  T`,
      `end`,
      `get "/acme-corp/wombat-canary" do`,
      `  "${planted[0]}"`,
      `end`,
      ``,
    ].join("\n"));
  });
  const r = await mapRepo(dir);
  assert.equal(r.summary.routes.length, 2);
  const json = JSON.stringify(r.summary);
  for (const p of planted) assert.ok(!json.includes(p), `planted "${p}" leaked into the summary`);
  assertCodedOnly(r.summary);
  assertSummaryBody(JSON.stringify(r.summary.app));
  for (const route of r.summary.routes) assertSummaryBody(JSON.stringify(route));
  const built = buildSummary(toRawAppFacts(r), { repoTag: "b".repeat(32) });
  for (const p of planted) assert.ok(!built.body.includes(p), `planted "${p}" leaked into the payload body`);
  assert.ok([...r.handles.values()].some((h) => h.path.includes("wombat-canary")), "the local handle map still knows the route");
});

test("ruby mapper: vendor/, tmp/, log/, spec/, test/, *_spec.rb and migrations are never read", async () => {
  const app = (p: string) => `require "sinatra"\npost "${p}" do\n  "x"\nend\n`;
  const dir = repoFrom("rb-deny", null, (d) => {
    writeFileSync(join(d, "Gemfile"), `gem "sinatra"\n`);
    writeFileSync(join(d, "app.rb"), app("/real"));
    for (const p of ["vendor/bundle/ruby/3.3.0/gems/x/app.rb", "web/tmp/cache/app.rb", "log/app.rb", "spec/app.rb", "web/test/app.rb",
      "lib/app_spec.rb", "lib/app_test.rb", "db/migrate/001_app.rb"]) {
      mkdirSync(join(d, dirname(p)), { recursive: true });
      writeFileSync(join(d, p), app("/never"));
    }
  });
  const r = await mapRepo(dir);
  assert.deepEqual([...r.handles.values()].map((h) => `${h.method} ${h.path} ${h.file}`), ["POST /real app.rb"]);
  assert.equal(r.coverage.length, 0);
});

/* ---------------- the callback chain: never a false "none", never a false guard ---------------- */

const gemfile = { path: "Gemfile", text: `gem "rails"\n` };
function rails(routes: string, files: Record<string, string>): MapResult {
  return mapFiles([gemfile, { path: "config/routes.rb", text: `Rails.application.routes.draw do\n${routes}\nend\n` },
    ...Object.entries(files).map(([path, text]) => ({ path, text }))]);
}
const ctl = (name: string, body: string, sup = "ApplicationController") => `class ${name} < ${sup}\n${body}\n  def a\n    render json: {}\n  end\n  def b\n    render json: {}\n  end\nend\n`;
const appCtl = (body: string) => `class ApplicationController < ActionController::Base\n${body}\nend\n`;
const guards = (r: MapResult) => ["/a", "/b"].map((p) => factsOf(r, "GET", p).guard);
const R2 = `get "a", to: "x#a"\n  get "b", to: "x#b"`;

test("rails chain: only / except read exactly; skip lifts; re-declaration replaces; parent skip carries down", () => {
  const base = { "app/controllers/application_controller.rb": appCtl(`  before_action :authenticate_user!`) };
  assert.deepEqual(guards(rails(R2, { ...base, "app/controllers/x_controller.rb": ctl("XController", "") })), ["session", "session"]);
  assert.deepEqual(guards(rails(R2, { ...base, "app/controllers/x_controller.rb": ctl("XController", "  skip_before_action :authenticate_user!, only: %i[a]") })), ["none", "session"]);
  assert.deepEqual(guards(rails(R2, { ...base, "app/controllers/x_controller.rb": ctl("XController", "  skip_before_action :authenticate_user!, except: [:a]") })), ["session", "none"]);
  assert.deepEqual(guards(rails(R2, { ...base, "app/controllers/x_controller.rb": ctl("XController", "  before_action :authenticate_user!, only: :b") })), ["none", "session"]);
  // a skip in an intermediate parent carries down to its children
  assert.deepEqual(guards(rails(R2, { ...base, "app/controllers/open_controller.rb": `class OpenController < ApplicationController\n  skip_before_action :authenticate_user!\nend\n`,
    "app/controllers/x_controller.rb": ctl("XController", "", "OpenController") })), ["none", "none"]);
  // CSRF is not sign-in: skipping verify_authenticity_token lifts nothing and adds nothing
  assert.deepEqual(guards(rails(R2, { ...base, "app/controllers/x_controller.rb": ctl("XController", "  skip_before_action :verify_authenticity_token") })), ["session", "session"]);
});

test("rails chain: anything not read exactly blocks a 'none' and gives no guard", () => {
  const open = { "app/controllers/application_controller.rb": appCtl("") };
  // non-literal only:, an if: condition, a conditional skip
  assert.deepEqual(guards(rails(R2, { ...open, "app/controllers/x_controller.rb": ctl("XController", "  before_action :authenticate_user!, only: ACTIONS") })), ["unknown", "unknown"]);
  assert.deepEqual(guards(rails(R2, { ...open, "app/controllers/x_controller.rb": ctl("XController", "  before_action :authenticate_user!, if: :api?") })), ["unknown", "unknown"]);
  assert.deepEqual(guards(rails(R2, { "app/controllers/application_controller.rb": appCtl("  before_action :authenticate_user!"),
    "app/controllers/x_controller.rb": ctl("XController", "  skip_before_action :authenticate_user!, if: -> { request.format.json? }") })), ["unknown", "unknown"]);
  // unless: :devise_controller? is the standard ApplicationController line: it counts
  assert.deepEqual(guards(rails(R2, { "app/controllers/application_controller.rb": appCtl("  before_action :authenticate_user!, unless: :devise_controller?"),
    "app/controllers/x_controller.rb": ctl("XController", "") })), ["session", "session"]);
  // a parent or concern not in the repo, a filter method not in the repo
  assert.deepEqual(guards(rails(R2, { "app/controllers/x_controller.rb": ctl("XController", "", "Engine::BaseController") })), ["unknown", "unknown"]);
  assert.deepEqual(guards(rails(R2, { ...open, "app/controllers/x_controller.rb": ctl("XController", "  include TokenAuthenticatable") })), ["unknown", "unknown"]);
  assert.deepEqual(guards(rails(R2, { ...open, "app/controllers/x_controller.rb": ctl("XController", "  before_action :load_tenant") })), ["unknown", "unknown"]);
  // a constraints lambda in routes may guard
  const r = rails(`constraints(->(req) { req.session[:uid] }) do\n  ${R2}\nend`, { ...open, "app/controllers/x_controller.rb": ctl("XController", "") });
  assert.deepEqual(guards(r), ["unknown", "unknown"]);
  // `user.authenticate(password)` (has_secure_password) is a login, not a guard
  const login = rails(`post "login", to: "s#create"`, { ...open, "app/controllers/s_controller.rb": `class SController < ApplicationController\n  def create\n    u = User.find_by(email: params[:email])\n    u&.authenticate(params[:password])\n  end\nend\n` });
  assert.equal(factsOf(login, "POST", "/login").guard, "unknown");
  // a controller or action that is not in the repo
  assert.equal(factsOf(rails(`get "c", to: "nope#c"`, open), "GET", "/c").guard, "unknown");
  assert.equal(factsOf(rails(`get "c", to: "x#c"`, { ...open, "app/controllers/x_controller.rb": ctl("XController", "") }), "GET", "/c").guard, "unknown");
});

test("rails routes: resources × only/except × nesting × shallow × namespaces; resource (singular); api_only", () => {
  const files = { "app/controllers/application_controller.rb": appCtl("") };
  const r = rails(`namespace :v1, path: "api" do\n  resources :posts, except: [:destroy] do\n    resources :comments, shallow: true, only: %i[index show]\n    collection { }\n  end\n  resource :profile, only: [:show, :update]\nend`, files);
  const got = [...r.handles.values()].map((h) => `${h.method} ${h.path}`).sort();
  assert.deepEqual(got, ["GET /api/posts", "GET /api/posts/:id", "GET /api/posts/:id/edit", "GET /api/posts/:post_id/comments", "GET /api/posts/new",
    "GET /api/profile", "GET /api/comments/:id", "PATCH /api/posts/:id", "PATCH /api/profile", "POST /api/posts", "PUT /api/posts/:id", "PUT /api/profile"].sort());
  const api = mapFiles([gemfile, { path: "config/application.rb", text: "module A\n  class Application < Rails::Application\n    config.api_only = true\n  end\nend\n" },
    { path: "config/routes.rb", text: "Rails.application.routes.draw do\n  resources :posts\nend\n" }]);
  assert.deepEqual([...api.handles.values()].map((h) => `${h.method} ${h.path}`).sort(), ["DELETE /posts/:id", "GET /posts", "GET /posts/:id", "PATCH /posts/:id", "POST /posts", "PUT /posts/:id"]);
});

test("rails routes: expansion is capped while it is generated; the rest is listed, never dropped", { timeout: 30_000 }, () => {
  const lines = Array.from({ length: 400 }, (_, i) => `  resources :r${i}`).join("\n");
  const r = mapFiles([gemfile, { path: "config/routes.rb", text: `Rails.application.routes.draw do\n${lines}\nend\n` }]);
  assert.equal(r.summary.routes.length, LIMITS.maxRoutes);
  assert.ok(r.coverage.some((c) => c.reason === "mount_unresolved"), "routes past the generation cap are listed");
  assert.ok(r.coverage.some((c) => c.reason === "over_route_cap"));
  assert.equal(r.stats.summarised + r.stats.notUnderstood, r.stats.candidates);
});

test("sinatra: path-scoped before filters apply only where they match; a partial match is unknown", () => {
  assert.equal(sinatraMatch(["admin", "*"], ["admin", "users", ":id"]), "full");
  assert.equal(sinatraMatch(["admin", "*"], ["admin"]), "none");
  assert.equal(sinatraMatch(["admin", "*"], ["api", "x"]), "none");
  assert.equal(sinatraMatch(["orgs", ":id"], ["orgs", ":oid"]), "full");
  assert.equal(sinatraMatch(["orgs", "acme"], ["orgs", ":oid"]), "partial");
  assert.equal(sinatraMatch(["*.json"], ["x.json"]), "partial");
  const app = (filter: string) => mapFiles([{ path: "Gemfile", text: `gem "sinatra"\n` }, { path: "app.rb", text:
    `require "sinatra"\nhelpers do\n  def admin!\n    halt 403 unless current_user&.admin?\n  end\nend\n${filter}\nget "/admin/x" do\n  "x"\nend\nget "/api/x" do\n  "x"\nend\n` }]);
  let r = app(`before "/admin/*" do\n  admin!\nend`);
  assert.equal(factsOf(r, "GET", "/admin/x").guard, "admin");
  assert.equal(factsOf(r, "GET", "/api/x").guard, "none");
  r = app(`before %r{/(admin|ops)/.*} do\n  admin!\nend`);
  assert.equal(factsOf(r, "GET", "/admin/x").guard, "unknown");
  assert.equal(factsOf(r, "GET", "/api/x").guard, "unknown");
  r = app(`use Rack::Auth::Basic, "x" do |u, p|\n  u == "a"\nend`);
  assert.equal(factsOf(r, "GET", "/api/x").guard, "session");
});

/* ---------------- lexer ---------------- */

test("ruby lexer: heredocs, %-literals, interpolation, regex vs division, ?a, =begin, __END__", () => {
  const s = prepareRb([
    `a = f(<<~A, <<-'B', "x")`,
    `  get "/one"`,
    `A`,
    `  get "/two" #{x}`,
    `  B`,
    `q = %q{a{b}c} + %w[d e] + %i(f g) + %Q|h#{ "}" }i|`,
    `r = x / 2 + y / 3; z = /get "\\/never"/i; c = ?"; d = ?#`,
    `get "/three" # get "/never"`,
    ` =begin`,
    `=begin`,
    `get "/never-begin"`,
    `=end`,
    `__END__`,
    `get "/never-data"`,
  ].join("\n"));
  assert.equal(s.masked.length, s.code.length);
  assert.equal(s.code.split("\n").length, 14);
  const gets = [...s.masked.matchAll(/\bget\b/g)].length;
  assert.equal(gets, 1, "only the real `get` on line 8 survives masking");
  assert.ok(/get "x+"/.test(s.masked.split("\n")[7]));
  const vals = s.literals.map((l) => `${l.kind}:${l.value}`);
  assert.ok(vals.includes("str:a{b}c"), vals.join(" | "));
  assert.ok(vals.includes("words:d e") && vals.includes("symbols:f g"));
  assert.ok(s.literals.find((l) => l.kind === "heredoc" && l.value.includes("/one")), "the first heredoc body is read");
  assert.ok(s.literals.find((l) => l.kind === "heredoc" && l.value.includes("/two") && !l.hasExpr), "a quoted heredoc does not interpolate");
  assert.ok(s.literals.find((l) => l.kind === "str" && l.value.startsWith("h"))!.hasExpr);
  assert.ok(/x \/ 2 \+ y \/ 3/.test(s.masked), "division stays code");
  assert.ok(s.masked.includes(" =begin"), "=begin only counts at column 0");
  // block matching: modifiers and endless defs open nothing
  const b = prepareRb(`class A\n  def f = 1\n  def g\n    return 1 if x\n    while y do\n      z\n    end\n  end\nend\n`);
  assert.deepEqual(b.blocks.map((x) => `${x.word}@${x.line}`), ["class@1", "def@3", "while@5"]);
  assert.ok(b.blocks.every((x) => b.masked.slice(x.end - 3, x.end) === "end"));
});

test("ruby mapper: hostile input stays fast", { timeout: 30_000 }, () => {
  const t0 = Date.now();
  const r = mapFiles([
    gemfile,
    { path: "config/routes.rb", text: `Rails.application.routes.draw do\n${"namespace :a do\n".repeat(3_000)}get "x", to: "a#b"\n${"end\n".repeat(3_000)}end\n` },
    { path: "app/controllers/a_controller.rb", text: `class AController < ApplicationController\n${"  before_action :x, only: [" + ":a, ".repeat(20_000) + "]\n"}${"if a\n".repeat(20_000)}\nend\n` },
    { path: "app/b.rb", text: `x = "${"#{".repeat(50_000)}` + "%q(".repeat(50_000) + "<<~A\n".repeat(20_000) },
    { path: "app/c.rb", text: "/".repeat(100_000) + "?".repeat(100_000) + `"\\`.repeat(50_000) },
    { path: "app/d.rb", text: `def x\n  ${"verify_".repeat(30_000)}signatur\n  ${"current_".repeat(30_000)}\n  ${"head :forbidden unless ".repeat(10_000)}\nend\n` },
    { path: "app/e.rb", text: `require "sinatra"\n${"before \"/a/*/b/*\" do\n  x\nend\n".repeat(2_000)}${"get \"/a/:b\" do\n  y\nend\n".repeat(300)}` },
  ]);
  assert.ok(Date.now() - t0 < 10_000, `took ${Date.now() - t0} ms`);
  assert.equal(r.summary.routes.length + r.coverage.length > 0, true);
});

test("JS apps are unchanged by the Ruby pack; a stray Gemfile (fastlane, Jekyll) is not an app", () => {
  const js = [
    { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0", openai: "4.0.0" } }) },
    { path: "server.js", text: `import express from "express";\nimport OpenAI from "openai";\nconst app = express();\nconst openai = new OpenAI();\napp.post("/api/chat", requireAuth, async (req, res) => {\n  const out = await openai.chat.completions.create({ model: "m", messages: [] });\n  res.json(out);\n});\n` },
  ];
  const alone = mapFiles(js);
  const stray = mapFiles([...js, { path: "Gemfile", text: `gem "fastlane"\ngem "stripe"\n` }, { path: "fastlane/actions/x.rb", text: `get "/never" do\nend\n` }]);
  assert.deepEqual(stray.summary, alone.summary);
  assert.deepEqual(stray.coverage, alone.coverage);
  // a mixed repo keeps the JS facts and finds the Ruby route once
  const mixed = mapFiles([...js, { path: "api/Gemfile", text: `gem "sinatra"\n` }, { path: "api/app.rb", text: `require "sinatra"\npost "/rb/ask" do\n  "x"\nend\n` }]);
  assert.equal(mixed.summary.app.framework, "express");
  assert.equal([...mixed.handles.values()].filter((t) => t.path === "/rb/ask").length, 1);
  const jsRoute = (r: MapResult) => { const [h] = [...r.handles].find(([, t]) => t.path === "/api/chat")!; const { h: _, ...rest } = r.summary.routes.find((x) => x.h === h)!; return rest; };
  assert.deepEqual(jsRoute(mixed), jsRoute(alone));
});

test("planReads: Ruby files have their own budget (manifests first); the JS plan is unchanged", () => {
  const js = Array.from({ length: 5 }, (_, i) => `web/src/f${i}.ts`);
  const rb = Array.from({ length: 5 }, (_, i) => `api/app/c${i}.rb`);
  const plan = planReads(["package.json", "api/Gemfile", "api/Gemfile.lock", ...rb, ...js], 4, 3, 4000, 4000, 4000, 4000, 4000, 3);
  const RB = /\.rb$|Gemfile/;
  assert.deepEqual(plan.read.filter((p) => !RB.test(p)), ["package.json", "web/src/f0.ts", "web/src/f1.ts", "web/src/f2.ts"]);
  assert.deepEqual(plan.read.filter((p) => RB.test(p)), ["api/Gemfile", "api/Gemfile.lock", "api/app/c0.rb"]);
  assert.equal(plan.capped.length, 2 + 4);
});
