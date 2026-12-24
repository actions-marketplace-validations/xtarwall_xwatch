/**
 * Routes that answer every method are assessed as POST (the state-changing method), not dropped to "Not assessed":
 * Next.js Pages API handlers with no method check, Laravel Route::any, ASP.NET Core minimal-API Map, Rails
 * `match ..., via: :all` and actix `web::resource(..).to(h)` / `web::route().to(h)`. Each comes back as one POST route
 * marked anyMethod, so the local checks run on its body and the report says "this handler answers every method".
 * (Go HandleFunc, Django, Spring and axum `any` were done earlier; chi Mount stays listed as any_method.)
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";
import type { RepoFile } from "../src/mapper/files.ts";

const routes = (r: MapResult) => [...r.handles.values()].map((t) => `${t.method} ${t.path}`).sort();
const anyAt = (r: MapResult) => r.anyMethod.map((a) => `${a.file}:${a.line}`).sort();
const kinds = (r: MapResult, path: string) => r.localChecks.filter((c) => c.path === path).map((c) => `${c.kind}${c.anyMethod ? "+any" : ""}`).sort();
const reasons = (r: MapResult) => r.coverage.map((c) => c.reason);
const files = (o: Record<string, string>): RepoFile[] => Object.entries(o).map(([path, text]) => ({ path, text }));

test("Next.js Pages API: a handler with no method check is a POST route that answers every method", () => {
  const r = mapFiles(files({
    "package.json": JSON.stringify({ dependencies: { next: "15.0.0", react: "19.0.0" } }),
    "pages/api/ping.ts": `import { exec } from "node:child_process";\nexport default function handler(req, res) {\n  exec("ping -c 1 " + req.query.host, (e, out) => res.send(out));\n}\n`,
    "pages/api/only-get.ts": `export default function handler(req, res) {\n  if (req.method !== "GET") return res.status(405).end();\n  res.json({ ok: true });\n}\n`,
  }));
  assert.deepEqual(routes(r), ["GET /api/only-get", "POST /api/ping"]);
  assert.deepEqual(anyAt(r), ["pages/api/ping.ts:2"]);
  assert.deepEqual(kinds(r, "/api/ping"), ["cmd_injection+any"]);
  assert.ok(!reasons(r).includes("any_method"));
});

test("Laravel Route::any is a POST route; a dynamic path is still listed", () => {
  const r = mapFiles(files({
    "composer.json": JSON.stringify({ require: { "laravel/framework": "^11.0" } }),
    "routes/web.php": `<?php\nuse Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\Route;\nRoute::any('/legacy', function (Request $request) {\n    return shell_exec('ping -c 1 ' . $request->query('host'));\n});\nRoute::any($dyn, fn () => 'x');\nRoute::get('/plain', fn () => 'x');\n`,
  }));
  assert.deepEqual(routes(r), ["GET /plain", "POST /legacy"]);
  assert.deepEqual(anyAt(r), ["routes/web.php:4"]);
  assert.deepEqual(kinds(r, "/legacy"), ["cmd_injection+any"]);
  assert.deepEqual(r.coverage.map((c) => `${c.reason}:${c.method ?? ""}`), ["dynamic_path:POST"]);
});

test("ASP.NET Core Map(pattern, handler) is a POST route; a middleware branch is listed", () => {
  const r = mapFiles(files({
    "App.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`,
    "Program.cs": `using System.Diagnostics;\nvar builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.Map("/any", (string host) => Process.Start("/bin/sh", "-c ping " + host));\napp.Map("/branch", b => b.Run(async ctx => await ctx.Response.WriteAsync("x")));\napp.MapGet("/plain", () => 1);\napp.Run();\n`,
  }));
  assert.deepEqual(routes(r), ["GET /plain", "POST /any"]);
  assert.deepEqual(anyAt(r), ["Program.cs:4"]);
  assert.deepEqual(reasons(r), ["any_method"]);
});

test("Rails match ..., via: :all is a POST route", () => {
  const r = mapFiles(files({
    "Gemfile": `source "https://rubygems.org"\ngem "rails", "~> 7.1"\n`,
    "config/routes.rb": `Rails.application.routes.draw do\n  match "legacy", to: "legacy#handle", via: :all\n  get "plain", to: "legacy#plain"\nend\n`,
    "app/controllers/legacy_controller.rb": `class LegacyController < ApplicationController\n  def handle\n    render plain: \`ping -c 1 #{params[:host]}\`\n  end\n  def plain\n    render plain: "x"\n  end\nend\n`,
    "app/controllers/application_controller.rb": `class ApplicationController < ActionController::Base\nend\n`,
  }));
  assert.deepEqual(routes(r), ["GET /plain", "POST /legacy"]);
  assert.deepEqual(anyAt(r), ["config/routes.rb:2"]);
  assert.ok(!reasons(r).includes("any_method"));
});

test("actix web::resource(..).to(h) and web::route().to(h) are POST routes", () => {
  const r = mapFiles(files({
    "Cargo.toml": `[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nactix-web = "4"\n`,
    "src/main.rs": `use actix_web::{web, App, HttpServer, HttpResponse};\n\nasync fn any_h() -> HttpResponse { HttpResponse::Ok().finish() }\nasync fn get_h() -> HttpResponse { HttpResponse::Ok().finish() }\n\n#[actix_web::main]\nasync fn main() -> std::io::Result<()> {\n    HttpServer::new(|| {\n        App::new()\n            .service(web::resource("/anything").to(any_h))\n            .route("/also", web::route().to(any_h))\n            .route("/plain", web::get().to(get_h))\n    })\n    .bind(("127.0.0.1", 8080))?\n    .run()\n    .await\n}\n`,
  }));
  assert.deepEqual(routes(r), ["GET /plain", "POST /also", "POST /anything"]);
  assert.deepEqual(anyAt(r), ["src/main.rs:10", "src/main.rs:11"]);
  assert.ok(!reasons(r).includes("any_method"));
});
