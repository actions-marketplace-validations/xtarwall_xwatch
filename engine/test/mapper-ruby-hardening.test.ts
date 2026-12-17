/**
 * The Ruby pack's fix round (review XW-RUBY, 17 Dec 2026): every reviewer probe (P1-P12, L1-L3, t1-t3) as an assert on
 * in-memory files through `mapRuby`, plus the timing budgets and the found-or-covered invariant.
 *
 * The worst outcome is a false "guarded": a probe that used to give a guard on a public route must now give "none" (when
 * the route really is public and everything was read) or "unknown"; never the guard.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapRuby } from "../src/mapper/lang/ruby/index.ts";
import type { RbMapResult } from "../src/mapper/lang/ruby/index.ts";
import { prepareRb } from "../src/mapper/lang/ruby/source.ts";
import { rbDenied } from "../src/mapper/files.ts";

const GEM = { Gemfile: 'gem "rails"\n' };
const SGEM = { Gemfile: 'gem "sinatra"\n' };
const run = (files: Record<string, string>): RbMapResult =>
  mapRuby(Object.entries(files).sort(([a], [b]) => (a < b ? -1 : 1)).map(([path, text]) => ({ path, text, bytes: text.length })));
const routes = (r: string) => ({ "config/routes.rb": `Rails.application.routes.draw do\n${r}\nend\n` });
const AC = (body = "") => ({ "app/controllers/application_controller.rb": `class ApplicationController < ActionController::Base\n${body}\nend\n` });
const SHOW = `class OrdersController < ApplicationController\n  def show\n    render json: Order.find(params[:id])\n  end\nend\n`;
const route = (r: RbMapResult, method: string, path: string) => {
  const f = r.found.find((x) => x.method === method && x.segments.join("/") === path);
  assert.ok(f, `${method} /${path} found (found: ${r.found.map((x) => `${x.method} /${x.segments.join("/")}`).join(", ")})`);
  return f!;
};
const guard = (r: RbMapResult, method: string, path: string) => route(r, method, path).facts.guard;

/** every verb statement in a routes file or a Sinatra file is a found route or a coverage entry (at its line, or the
 *  file is listed whole). */
function accounted(files: Record<string, string>, r: RbMapResult, opts: { allowWalkCut?: boolean } = {}): void {
  for (const [path, text] of Object.entries(files)) {
    if (!/\.rb$|config\.ru$/.test(path) || !(/config\/routes/.test(path) || /sinatra/i.test(text))) continue;
    const whole = r.uncovered.some((u) => u.file === path && u.line === 1);
    text.split("\n").forEach((l, i) => {
      if (!/^\s*(?:get|post|put|patch|delete)\s+["':]/.test(l)) return;
      const line = i + 1;
      const ok = whole || r.found.some((f) => f.file === path && f.line === line) || r.uncovered.some((u) => u.file === path && u.line === line)
        // opt-in: a statement inside a concern or a cut walk is listed at its use / walk site
        || (!!opts.allowWalkCut && r.uncovered.some((u) => u.file === path && u.reason === "mount_unresolved"));
      assert.ok(ok, `${path}:${line} found or covered`);
    });
  }
}

test("XW-RUBY 1 (blocker): `return if` / `x! if` / `y? if` are modifiers; later defs keep their own bodies", () => {
  for (const line of ["return if params[:id].blank?", "@order = Order.find(params[:id])\n    @order.touch! if @order.stale?", "head :unauthorized and return unless params[:id]", "x = 1\n    x.nil? if x"]) {
    const r = run({ ...GEM, ...routes("resources :orders, only: [:show, :update]"), ...AC(),
      "app/controllers/orders_controller.rb": `class OrdersController < ApplicationController\n  def show\n    ${line}\n    render json: Order.find(params[:id])\n  end\n\n  def update\n    authenticate_user!\n    Order.find(params[:id]).update(params.permit(:x))\n  end\nend\n` });
    assert.notEqual(guard(r, "GET", "orders/:id"), "session", line);
    assert.equal(guard(r, "PATCH", "orders/:id"), "session", line);
    assert.equal(route(r, "PATCH", "orders/:id").bodyKnown, true);
  }
  const p1 = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC(),
    "app/controllers/orders_controller.rb": `class OrdersController < ApplicationController\n  def show\n    return if params[:id].blank?\n    render json: Order.find(params[:id])\n  end\nend\n` });
  assert.equal(guard(p1, "GET", "orders/:id"), "none");
});

test("XW-RUBY 1c: a file whose blocks do not balance is listed, never read silently", () => {
  assert.equal(prepareRb("def a\n  1\nend\nend\n").blocksOk, false);
  assert.equal(prepareRb("class A\n  def a\n    1\n  end\n").blocksOk, false);
  const r = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC(),
    "app/controllers/orders_controller.rb": `class OrdersController < ApplicationController\n  before_action :authenticate_user!\n  def show\n    1\n  end\n  end\nend\n` });
  assert.equal(guard(r, "GET", "orders/:id"), "unknown");
  assert.ok(r.uncovered.some((u) => u.file === "app/controllers/orders_controller.rb" && u.reason === "mount_unresolved"));
});

test("XW-RUBY 2 (blocker): concern fan-out stops at the walk budget / route cap, listed at the use site", () => {
  for (const [D, leaf] of [[6, 'get "a", to: "a#a"'], [8, 'get "a", to: "a#a"'], [8, 'mount Foo => "/foo"'], [10, ""]] as const) {
    let r = `concern :c0 do\n  ${leaf}\nend\n`;
    for (let k = 1; k <= D; k++) r += `concern :c${k} do\n${Array.from({ length: 10 }, () => `  concerns :c${k - 1}\n`).join("")}end\n`;
    r += `concerns :c${D}\n`;
    const t = Date.now();
    const res = run({ ...GEM, "config/routes.rb": `Rails.application.routes.draw do\n${r}end\n` });
    assert.ok(Date.now() - t < 4000, `D=${D} ${leaf}: ${Date.now() - t} ms`); // exponential regression is ~220 s at D=8
    assert.ok(res.uncovered.some((u) => u.reason === "mount_unresolved"), "the cut is listed");
  }
});

test("XW-RUBY 3 (blocker) + 14: Sinatra filters × routes and Rails filters × routes stay linear", () => {
  const ids = Array.from({ length: 40 }, (_, i) => `h${i}`).join("; ");
  let s = 'require "sinatra"\n';
  for (let i = 0; i < 40; i++) s += `def h${i}\n  y = ${i}\nend\n`;
  for (let i = 0; i < 300; i++) s += `before do\n  ${ids}\nend\n`;
  for (let i = 0; i < 600; i++) s += `get "/r${i}" do\n  1\nend\n`;
  let t = Date.now();
  const sr = run({ ...SGEM, "app.rb": s });
  assert.ok(Date.now() - t < 1000, `sinatra 300×600: ${Date.now() - t} ms`);
  assert.equal(sr.found.length + sr.uncovered.length >= 600, true);

  let ac = "class ApplicationController < ActionController::Base\n";
  for (let i = 0; i < 2000; i++) ac += `  before_action :f${i}, only: [:a, :b, :c]\n`;
  for (let i = 0; i < 2000; i++) ac += `  def f${i}\n    x = 1\n  end\n`;
  ac += "end\n";
  let rr = "Rails.application.routes.draw do\n";
  for (let i = 0; i < 4000; i++) rr += `  get "p${i}", to: "orders#show"\n`;
  rr += "end\n";
  t = Date.now();
  const r = run({ ...GEM, "config/routes.rb": rr, "app/controllers/application_controller.rb": ac,
    "app/controllers/orders_controller.rb": "class OrdersController < ApplicationController\n  def show\n    1\n  end\nend\n" });
  assert.ok(Date.now() - t < 1000, `rails 2000 filters × 4000 routes: ${Date.now() - t} ms`);
  assert.equal(r.found.length + r.uncovered.length, 4000, "every route found or listed");
});

test("XW-RUBY 4 (blocker): controllers and superclasses resolve inside their own Rails root only", () => {
  const P7 = { ...GEM, ...routes("resources :orders, only: [:show]"), ...AC(),
    "api/config/routes.rb": "Rails.application.routes.draw do\nend\n",
    "api/app/controllers/application_controller.rb": "class ApplicationController < ActionController::API\n  before_action :authenticate_api_key!\nend\n",
    "app/controllers/orders_controller.rb": SHOW };
  assert.equal(guard(run(P7), "GET", "orders/:id"), "none");
  const P7b = { ...GEM, ...routes("resources :orders, only: [:show]"), ...AC(), "app/controllers/orders_controller.rb": SHOW,
    "aaa/docs/example.rb": "class OrdersController < ApplicationController\n  before_action :authenticate_user!\nend\n" };
  assert.equal(guard(run(P7b), "GET", "orders/:id"), "none");
  // a reopened class / decorator under the same root: ambiguous, never one definition's guard
  const dec = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC("  before_action :authenticate_user!"), "app/controllers/orders_controller.rb": SHOW,
    "app/decorators/orders_controller_decorator.rb": "class OrdersController\n  skip_before_action :authenticate_user!\nend\n" });
  assert.equal(guard(dec, "GET", "orders/:id"), "unknown");
  // an engine's routes file is listed, not walked at the host's paths
  const eng = run({ ...GEM, ...routes("mount Blog::Engine => \"/blog\""), ...AC(),
    "engines/blog/config/routes.rb": "Blog::Engine.routes.draw do\n  resources :posts\nend\n",
    "engines/blog/app/controllers/blog/posts_controller.rb": "module Blog\n  class PostsController < ApplicationController\n    def index\n      1\n    end\n  end\nend\n" });
  assert.equal(eng.found.length, 0);
  assert.ok(eng.uncovered.some((u) => u.file === "engines/blog/config/routes.rb"));
});

test("XW-RUBY 5: a before_action inside `if` / a skip inside `if` is never certain", () => {
  const r = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC('  if ENV["AUTH_ON"] == "1"\n    before_action :authenticate_user!\n  end'), "app/controllers/orders_controller.rb": SHOW });
  assert.equal(guard(r, "GET", "orders/:id"), "unknown");
  const s = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC("  before_action :authenticate_user!"),
    "app/controllers/orders_controller.rb": `class OrdersController < ApplicationController\n  unless Rails.env.production?\n    skip_before_action :authenticate_user!\n  end\n  def show\n    1\n  end\nend\n` });
  assert.equal(guard(s, "GET", "orders/:id"), "unknown");
});

test("XW-RUBY 6: a guard call under a modifier is maybe; inline lambdas still count", () => {
  const r = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC(),
    "app/controllers/orders_controller.rb": `class OrdersController < ApplicationController\n  def show\n    authenticate_user! if request.format.html?\n    render json: Order.find(params[:id])\n  end\nend\n` });
  assert.equal(guard(r, "GET", "orders/:id"), "unknown");
  const l = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC("  before_action -> { authenticate_user! }"), "app/controllers/orders_controller.rb": SHOW });
  assert.equal(guard(l, "GET", "orders/:id"), "session");
  const lc = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC("  before_action -> { authenticate_user! if request.format.html? }"), "app/controllers/orders_controller.rb": SHOW });
  assert.equal(guard(lc, "GET", "orders/:id"), "unknown");
  // the block form: a guard nested in `if` is not certain either
  const blk = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC(),
    "app/controllers/orders_controller.rb": `class OrdersController < ApplicationController\n  def show\n    if request.format.html?\n      authenticate_user!\n    end\n    render json: Order.find(params[:id])\n  end\nend\n` });
  assert.equal(guard(blk, "GET", "orders/:id"), "unknown");
  const hb = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC("  before_action :gate\n  def gate\n    unless request.format.json?\n      require_admin!\n    end\n  end"), "app/controllers/orders_controller.rb": SHOW });
  assert.equal(guard(hb, "GET", "orders/:id"), "unknown");
  const sf = run({ ...SGEM, "app.rb": 'require "sinatra"\nbefore do\n  if request.path.start_with?("/admin")\n    authenticate!\n  end\nend\nget "/public" do\n  1\nend\n' });
  assert.equal(guard(sf, "GET", "public"), "unknown");
  const one = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC(),
    "app/controllers/orders_controller.rb": `class OrdersController < ApplicationController\n  def show; authenticate_user!; render json: Order.find(params[:id]); end\nend\n` });
  assert.equal(guard(one, "GET", "orders/:id"), "session");
});

test("XW-RUBY 7 + 8: the filter BODY decides; a stub is no guard; a neutral-named refusal is never 'none'", () => {
  for (const body of ["    # TODO: wire up auth", "    true", "    return if Rails.env.development?"]) {
    const r = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC(`  before_action :require_login\n  def require_login\n${body}\n  end`), "app/controllers/orders_controller.rb": SHOW });
    assert.equal(guard(r, "GET", "orders/:id"), "unknown", body);
  }
  const deny = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC("  before_action :check_access\n  private\n  def check_access\n    head :forbidden unless Gate.open?(request)\n  end"), "app/controllers/orders_controller.rb": SHOW });
  assert.equal(guard(deny, "GET", "orders/:id"), "unknown");
  const real = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC("  before_action :authenticate_user!\n  def authenticate_user!\n    head :unauthorized unless valid_token?\n  end"), "app/controllers/orders_controller.rb": SHOW });
  assert.equal(guard(real, "GET", "orders/:id"), "session");
  const who = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC("  before_action :gate\n  def gate\n    redirect_to login_path unless current_user\n  end"), "app/controllers/orders_controller.rb": SHOW });
  assert.equal(guard(who, "GET", "orders/:id"), "session");
  // a loader filter that redirects or 404s is not a guard and keeps the route's "none"
  const loader = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC("  before_action :set_order\n  def set_order\n    @order = Order.find_by(id: params[:id])\n    redirect_to root_path unless @order\n  end"), "app/controllers/orders_controller.rb": SHOW });
  assert.equal(guard(loader, "GET", "orders/:id"), "none");
});

test("XW-RUBY 9: an old-style `self.included(base)` concern blocks a 'none'; an unread skip lifts certainty", () => {
  const r = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC("  include Authenticated"),
    "app/controllers/concerns/authenticated.rb": "module Authenticated\n  def self.included(base)\n    base.before_action :authenticate_user!\n  end\nend\n", "app/controllers/orders_controller.rb": SHOW });
  assert.equal(guard(r, "GET", "orders/:id"), "unknown");
  const s = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC("  before_action :authenticate_user!"),
    "app/controllers/concerns/public_access.rb": "module PublicAccess\n  def self.included(base)\n    base.skip_before_action :authenticate_user!\n  end\nend\n",
    "app/controllers/orders_controller.rb": SHOW.replace("ApplicationController\n", "ApplicationController\n  include PublicAccess\n") });
  assert.equal(guard(s, "GET", "orders/:id"), "unknown");
});

test("XW-RUBY 10 + 11: Sinatra subclasses, Sinatra.new and route loops are found or listed, never dropped", () => {
  const files = { ...SGEM, "app.rb": 'require "sinatra/base"\nclass Base < Sinatra::Base\n  before do\n    halt 401 unless session[:user_id]\n  end\n  get "/a" do\n    "a"\n  end\nend\nclass Api < Base\n  get "/b" do\n    "b"\n  end\nend\nclass Other < Unknown::Thing\n  get "/z" do\n    1\n  end\nend\n' };
  const r = run(files);
  assert.equal(guard(r, "GET", "a"), "session");
  assert.equal(guard(r, "GET", "b"), "session", "inherits the parent's before filter");
  assert.ok(r.uncovered.some((u) => u.line === 16 && u.reason === "mount_unresolved"));
  accounted(files, r);
  const f9 = { ...SGEM, "app.rb": 'require "sinatra"\nApp = Sinatra.new do\n  get "/c" do\n    "c"\n  end\nend\n%w[x y].each do |n|\n  get "/gen/#{n}" do\n    n\n  end\nend\n' };
  const r9 = run(f9);
  route(r9, "GET", "c");
  assert.ok(r9.uncovered.some((u) => u.line === 8 && u.reason === "dynamic_path"));
  accounted(f9, r9);
});

test("XW-RUBY 12: Sinatra filter conditions (provides:, host_name:) make the filter weak", () => {
  const r = run({ ...SGEM, "app.rb": 'require "sinatra"\nbefore "/admin/*", provides: "html" do\n  halt 401 unless session[:user_id]\nend\nbefore host_name: "internal.example.com" do\n  halt 401 unless session[:user_id]\nend\nget "/admin/users" do\n  User.all.to_json\nend\n' });
  assert.equal(guard(r, "GET", "admin/users"), "unknown");
});

test("XW-RUBY 13: =begin closes only on a line that is exactly =end", () => {
  const r = run({ ...GEM, ...routes("resources :orders, only: [:show]"),
    "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\n=begin\n=endnote\n  before_action :authenticate_user!\n=end\nend\n", "app/controllers/orders_controller.rb": SHOW });
  assert.equal(guard(r, "GET", "orders/:id"), "none");
  assert.equal(prepareRb("=begin\nx\n=end trailing words\nfoo\n").code.includes("foo"), true);
});

test("XW-RUBY 15 + 16: constraints: lambdas block a 'none'; `x /2` and `?'':` do not desync the lexer", () => {
  const ctl = (pre: string, guardLine = "  before_action :authenticate_user!, only: [:destroy]") => ({ ...AC(),
    "app/controllers/orders_controller.rb": `class OrdersController < ApplicationController\n  PAGE = 50\n  ${pre}\n${guardLine}\n  def show\n    render json: Order.find(params[:id])\n  end\nend\n` });
  for (const pre of ["HALF = PAGE /2", "SEP = PAGE > 1 ?'':'x'", "q = page /2"]) {
    const r = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...ctl(pre) });
    assert.equal(route(r, "GET", "orders/:id").bodyKnown, true, pre);
    assert.equal(guard(r, "GET", "orders/:id"), "none", pre);
  }
  // a masked skip would have given a false "session"
  const sk = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...ctl("HALF = PAGE /2", "  skip_before_action :authenticate_user!"),
    "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n" });
  assert.equal(guard(sk, "GET", "orders/:id"), "none");
  const l3 = run({ ...GEM, ...routes('get "admin/orders", to: "orders#show", constraints: ->(r) { r.session[:admin] }\nresources :items, only: [:show], constraints: AdminOnly'), ...ctl(""),
    "app/controllers/items_controller.rb": "class ItemsController < ApplicationController\n  def show\n    1\n  end\nend\n" });
  assert.equal(guard(l3, "GET", "admin/orders"), "unknown");
  assert.equal(guard(l3, "GET", "items/:id"), "unknown");
  assert.equal(prepareRb("x = 4 /2\ny = /ab/\n").literals.filter((l) => l.kind === "regex").length, 1);
});

test("XW-RUBY 17: CanCanCan skips clear authz (no false ownerCheck 'yes')", () => {
  for (const skip of ["skip_load_and_authorize_resource only: :show", "skip_authorize_resource only: :show", "skip_load_resource only: :show"]) {
    const r = run({ ...GEM, ...routes("resources :orders, only: [:show]"), ...AC(),
      "app/controllers/orders_controller.rb": `class OrdersController < ApplicationController\n  load_and_authorize_resource\n  ${skip}\n  def show\n    render json: Order.find(params[:id])\n  end\nend\n` });
    assert.notEqual(route(r, "GET", "orders/:id").facts.ownerCheck, "yes", skip);
  }
});

test("XW-RUBY 18-20: test/ dirs inside app/ and config/ are read; config.ru map is listed; engines are listed", () => {
  assert.equal(rbDenied("app/controllers/test/probe_controller.rb"), false);
  assert.equal(rbDenied("config/routes/test.rb"), false);
  for (const p of ["spec/app.rb", "test/app.rb", "web/tmp/cache/app.rb", "log/app.rb", "lib/app_spec.rb", "vendor/bundle/x/app.rb", "db/migrate/001_x.rb"]) assert.equal(rbDenied(p), true, p);
  const r = run({ ...SGEM, "app.rb": 'require "sinatra/base"\nclass AdminApp < Sinatra::Base\n  get "/users" do\n    1\n  end\nend\n',
    "config.ru": 'require "./app"\nmap "/admin" do\n  use Rack::Auth::Basic do |u, p|\n    u == "a"\n  end\n  run AdminApp\nend\n' });
  assert.ok(r.uncovered.some((u) => u.file === "config.ru" && u.line === 2 && u.reason === "mount_unresolved"));
});

test("XW-RUBY invariant: every verb statement in a probe's routes / Sinatra files is found or covered", () => {
  const probes: Record<string, string>[] = [
    { ...GEM, ...routes('resources :orders\nget "a", to: "orders#show"\nscope ->(r) { r } do\n  get "b", to: "orders#show"\nend\n[1, 2].each do |i|\n  get "c#{i}", to: "orders#show"\nend'), ...AC(), "app/controllers/orders_controller.rb": SHOW },
    { ...SGEM, "app.rb": 'require "sinatra"\nget "/x" do\n  1\nend\nnamespace "/v1" do\n  get "/y" do\n    2\n  end\nend\nif true\n  post "/z" do\n    3\n  end\nend\nconfigure do\n  get "/w" do\n    4\n  end\nend\n' },
  ];
  for (const p of probes) accounted(p, run(p));
});
