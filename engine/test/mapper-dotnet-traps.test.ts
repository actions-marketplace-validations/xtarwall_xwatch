/**
 * XW-NET fix round (REVIEW-XWNET.md, 17 Dec 2026): the reviewer's trap inputs, one assert each. False assurance (an
 * unguarded route reported guarded) is the worst outcome, so every trap pins the guard; a route the pack cannot read
 * must be a coverage entry, never a silent loss; every reader stays linear on hostile shapes (rule 10).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";
import type { MapResult } from "../src/mapper/map.ts";
import { attrNames, validatedTypes } from "../src/mapper/lang/dotnet/facts.ts";

const CSPROJ = { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` };
const map = (files: { path: string; text: string }[], csproj = true) => mapFiles(csproj ? [CSPROJ, ...files] : files);
const routes = (r: MapResult) => [...r.handles].map(([h, t]) => `${t.method} ${t.path} ${r.summary.routes.find((x) => x.h === h)!.guard}`).sort();
const guardOf = (r: MapResult, method: string, path: string) => {
  const hit = [...r.handles].find(([, t]) => t.method === method && t.path === path);
  assert.ok(hit, `${method} ${path} not found; have ${routes(r).join(", ")}`);
  return r.summary.routes.find((x) => x.h === hit[0])!.guard;
};
const why = (r: MapResult) => r.coverage.map((c) => `${c.file}:${c.reason}${c.method ? ":" + c.method : ""}`).sort();
const APP = `var app = WebApplication.CreateBuilder(args).Build();\n`;
const DEL = `(int id, Db db) => db.Items.Remove(db.Items.Find(id))`;

/* ---- item 1 (HIGH): exponential ReDoS on attribute lists ---- */
test("XW-NET 1: attribute lists of 200+ items stay linear (handler body, class attributes, wrap, DTOs)", { timeout: 20_000 }, () => {
  const list = (k: number) => "[" + "P(1),".repeat(k) + "Z]";
  for (const k of [40, 200, 2000]) {
    const t0 = Date.now();
    assert.ok(!attrNames(list(k)).has("AllowAnonymous"));
    assert.deepEqual(validatedTypes(`class D { ${list(k)} public int X { get; set; } }`), []);
    const r = map([{ path: "Program.cs", text: APP + `app.MapGet("/x", (int id) => { var v = grid${list(k)}; return v; });\n` },
      { path: "C.cs", text: `${list(k)} [Route("c")] public class CController : ControllerBase { ${list(k)} [HttpDelete("{id}")] public IActionResult D(int id) => Ok(); }` }]);
    assert.equal(r.summary.routes.length, 2);
    assert.ok(Date.now() - t0 < 1000, `k=${k}: ${Date.now() - t0} ms`);
  }
  // a long real list still counts: [ProducesResponseType(…) ×200, AllowAnonymous] is anonymous
  const many = `[${"ProducesResponseType(200), ".repeat(200)}AllowAnonymous]`;
  const r = map([{ path: "C.cs", text: `[Authorize] [Route("c")] public class CController : ControllerBase { ${many} [HttpDelete("{id}")] public IActionResult D(int id) { _db.Items.Remove(_db.Items.Find(id)); return Ok(); } }` }]);
  assert.equal(guardOf(r, "DELETE", "/c/:id"), "none");
  // many class declarations (validatedTypes windows never overlap)
  const t1 = Date.now();
  validatedTypes("class A{ [Required ".repeat(30_000));
  assert.ok(Date.now() - t1 < 2000, `validatedTypes on 30k classes: ${Date.now() - t1} ms`);
});

/* ---- item 2 (HIGH): group conventions are scoped ---- */
test("XW-NET 2: RequireAuthorization binds to the same variable in the same method scope", () => {
  const two = map([{ path: "Program.cs", text: APP + `MapAdmin(app); MapPublic(app);
static void MapAdmin(WebApplication app) { var g = app.MapGroup("/admin"); g.RequireAuthorization(); g.MapGet("/stats", () => 1); }
static void MapPublic(WebApplication app) { var g = app.MapGroup("/items"); g.MapDelete("/{id}", ${DEL}); }` }]);
  assert.equal(guardOf(two, "DELETE", "/items/:id"), "none");
  assert.equal(guardOf(two, "GET", "/admin/stats"), "session");
  const ext = map([{ path: "Endpoints.cs", text: `public static class Endpoints {
  public static RouteGroupBuilder MapTodos(this RouteGroupBuilder group) { group.MapDelete("/{id}", (int id, Db db) => db.Todos.Remove(db.Todos.Find(id))); return group; }
  public static RouteGroupBuilder MapAdmin(this RouteGroupBuilder group) { group.RequireAuthorization("admin"); group.MapGet("/x", () => 1); return group; }
}` }, { path: "Program.cs", text: APP + `app.MapGroup("/todos").MapTodos();\napp.MapGroup("/admin").MapAdmin();` }]);
  assert.equal(guardOf(ext, "DELETE", "/todos/:id"), "none");
  assert.equal(guardOf(ext, "GET", "/admin/x"), "admin");
  const re = map([{ path: "Program.cs", text: APP + `var g = app.MapGroup("/pub");\ng.MapDelete("/{id}", ${DEL});\ng = app.MapGroup("/sec");\ng.RequireAuthorization();\ng.MapGet("/y", () => 1);` }]);
  assert.equal(guardOf(re, "DELETE", "/pub/:id"), "unknown", "reassigned: never a guard, never none");
  assert.equal(guardOf(re, "GET", "/sec/y"), "unknown");
  // a declaration outside an if block still resolves; a convention inside a nested lambda only blocks "none"
  const nested = map([{ path: "Program.cs", text: APP + `var api = app.MapGroup("/api");\nif (true) { api.MapDelete("/a/{id}", ${DEL}); }\nvoid Later() { api.RequireAuthorization(); }\napi.MapDelete("/b/{id}", ${DEL});` }]);
  assert.equal(guardOf(nested, "DELETE", "/api/a/:id"), "unknown");
  assert.equal(guardOf(nested, "DELETE", "/api/b/:id"), "unknown");
});

/* ---- item 3 (HIGH): fallback policy ---- */
test("XW-NET 3: a fallback policy guards only from code, in its own project, when it refuses anonymous callers", () => {
  const str = map([{ path: "Program.cs", text: APP + `const string Doc = "set options.FallbackPolicy = policy to lock down";\napp.MapDelete("/items/{id}", ${DEL});` }]);
  assert.equal(guardOf(str, "DELETE", "/items/:id"), "none");
  const loose = map([{ path: "Program.cs", text: `var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAssertion(_ => true).Build());
var app = builder.Build();\napp.MapDelete("/items/{id}", ${DEL});` }]);
  assert.equal(guardOf(loose, "DELETE", "/items/:id"), "unknown");
  // a monorepo (each service has its csproj; the reviewer's probe had one root csproj): Admin's policy is not Public's
  const mono = map([
    { path: "src/Admin/Admin.csproj", text: CSPROJ.text }, { path: "src/Public/Public.csproj", text: CSPROJ.text },
    { path: "src/Admin/Program.cs", text: `var b = WebApplication.CreateBuilder(args); b.Services.AddAuthorization(o => o.FallbackPolicy = o.DefaultPolicy); var app = b.Build(); app.MapGet("/a", () => 1);` },
    { path: "src/Public/Program.cs", text: APP + `app.MapDelete("/items/{id}", ${DEL});` }], false);
  assert.equal(guardOf(mono, "GET", "/a"), "session");
  assert.equal(guardOf(mono, "DELETE", "/items/:id"), "unknown", "another project's policy may apply through shared code: never a guard, never none");
  const ifdef = map([{ path: "Program.cs", text: `var builder = WebApplication.CreateBuilder(args);
#if !DEBUG
builder.Services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
#endif
var app = builder.Build();\napp.MapDelete("/items/{id}", ${DEL});` }]);
  assert.equal(guardOf(ifdef, "DELETE", "/items/:id"), "unknown");
});

/* ---- item 4 (HIGH): every [AllowAnonymous] / [Authorize] spelling ---- */
test("XW-NET 4: AllowAnonymousAttribute, fully qualified, global::, WithMetadata all opt out of a class [Authorize]", () => {
  const r = map([{ path: "C.cs", text: `[Authorize]
[Route("api/[controller]")]
public class ItemsController : ControllerBase {
  [HttpDelete("{id}")] [AllowAnonymousAttribute] public IActionResult Del(int id) { _db.Items.Remove(_db.Items.Find(id)); return Ok(); }
  [HttpPut("{id}")] [Microsoft.AspNetCore.Authorization.AllowAnonymous] public IActionResult Put(int id) { _db.Items.Find(id); return Ok(); }
  [HttpPatch("{id}")] [global::Microsoft.AspNetCore.Authorization.AllowAnonymousAttribute] public IActionResult Pat(int id) { _db.Items.Find(id); return Ok(); }
}` }]);
  for (const m of ["DELETE", "PUT", "PATCH"]) assert.equal(guardOf(r, m, "/api/Items/:id"), "none", m);
  const wm = map([{ path: "Program.cs", text: APP + `var api = app.MapGroup("/api").RequireAuthorization();\napi.MapDelete("/items/{id}", ${DEL}).WithMetadata(new AllowAnonymousAttribute());` }]);
  assert.equal(guardOf(wm, "DELETE", "/api/items/:id"), "none");
  const au = map([{ path: "Program.cs", text: APP + `app.MapDelete("/a/{id}", ${DEL}).WithMetadata(new AuthorizeAttribute());` },
    { path: "C.cs", text: `[Microsoft.AspNetCore.Authorization.AuthorizeAttribute] [Route("c")] public class CController : ControllerBase { [HttpDelete("{id}")] public IActionResult D(int id) => Ok(); }` }]);
  assert.equal(guardOf(au, "DELETE", "/a/:id"), "session");
  assert.equal(guardOf(au, "DELETE", "/c/:id"), "session");
});

/* ---- item 5 / 9 (MEDIUM): preprocessor, holes, broken files ---- */
test("XW-NET 5/9: #if / #region / #pragma, comments in holes, and broken files never lose a route silently", () => {
  const region = map([{ path: "C.cs", text: `[Route("api/items")]
public class ItemsController : ControllerBase {
  #region Writes
  #pragma warning disable CS1998
  [Authorize] [HttpDelete("{id}")] public IActionResult Del(int id) { _db.Items.Remove(_db.Items.Find(id)); return Ok(); }
  #endregion
}` }]);
  assert.equal(guardOf(region, "DELETE", "/api/items/:id"), "session");
  const dup = map([{ path: "C.cs", text: `[Route("api/items")]
public class ItemsController : ControllerBase {
#if NET8_0
  [HttpGet] public IActionResult A() {
#else
  [HttpGet] public IActionResult A(int x) {
#endif
    return Ok();
  }
  [HttpDelete("{id}")] public IActionResult Del(int id) { _db.Items.Remove(_db.Items.Find(id)); return Ok(); }
}` }]);
  assert.equal(guardOf(dup, "GET", "/api/items"), "unknown", "its attributes sit in an #if group");
  assert.equal(guardOf(dup, "DELETE", "/api/items/:id"), "none");
  const hidden = map([{ path: "C.cs", text: `[Route("api/items")]
public class ItemsController : ControllerBase {
#if NEVER_DEFINED
  [Authorize]
#endif
  [HttpDelete("{id}")] public IActionResult Del(int id) { _db.Items.Remove(_db.Items.Find(id)); return Ok(); }
  [HttpPut("{id}")]
#if !DEBUG
  [Authorize]
#endif
  public IActionResult Put(int id) { _db.Items.Find(id); return Ok(); }
}` }]);
  assert.equal(guardOf(hidden, "DELETE", "/api/items/:id"), "unknown");
  assert.equal(guardOf(hidden, "PUT", "/api/items/:id"), "unknown");
  // a dropped #else branch between members (or before a class / a method-group handler) may hold the opt-out or the guard
  const els = map([{ path: "C.cs", text: `[Authorize]
[Route("api/items")]
public class ItemsController : ControllerBase {
#if DEBUG
#else
  [AllowAnonymous]
#endif
  [HttpDelete("{id}")] public IActionResult Del(int id) { _db.Items.Remove(_db.Items.Find(id)); return Ok(); }
}` }, { path: "D.cs", text: `#if DEBUG
#else
[Authorize]
#endif
[Route("api/d")]
public class DController : ControllerBase { [HttpDelete("{id}")] public IActionResult Del(int id) { _db.Items.Remove(_db.Items.Find(id)); return Ok(); } }` },
  { path: "Program.cs", text: APP + `app.MapDelete("/h/{id}", H.Del);` },
  { path: "H.cs", text: `static class H {\n#if DEBUG\n#else\n  [Authorize]\n#endif\n  public static IResult Del(int id, Db db) { db.Items.Remove(db.Items.Find(id)); return Results.Ok(); }\n}` }]);
  assert.equal(guardOf(els, "DELETE", "/api/items/:id"), "unknown");
  assert.equal(guardOf(els, "DELETE", "/api/d/:id"), "unknown");
  assert.equal(guardOf(els, "DELETE", "/h/:id"), "unknown");
  const hole = map([{ path: "Program.cs", text: APP + `var s = $"{x /* " */}";\napp.MapDelete("/real/{id}", ${DEL});\napp.MapGet("/real2", () => 1);` }]);
  assert.deepEqual(routes(hole), ["DELETE /real/:id none", "GET /real2 none"]);
  // a literal never closed / an unmatched class brace / a route only in an #else branch: a file-level entry
  const broken = map([
    { path: "A.cs", text: APP + `app.MapGet("/ok", () => 1);\nvar s = @"never closed\napp.MapDelete("/lost/{id}", ${DEL});` },
    { path: "B.cs", text: `[Route("b")] public class BController : ControllerBase { [HttpGet] public int A() { return 1; }` },
    { path: "D.cs", text: APP + `#if DEBUG\napp.MapGet("/dbg", () => 1);\n#else\napp.MapDelete("/prod/{id}", ${DEL});\n#endif\n` }]);
  assert.deepEqual(why(broken), ["A.cs:unparsed_export", "B.cs:unparsed_export", "D.cs:unparsed_export"]);
  assert.equal(guardOf(broken, "GET", "/dbg"), "none");
});

test("XW-NET rule 10: preprocessor groups, broken-file offsets and fallback policies stay linear", { timeout: 30_000 }, () => {
  const cases: [string, string][] = [
    ["100k unclosed #if", "#if A\n".repeat(100_000) + APP + `app.MapGet("/x", () => 1);\n`],
    ["20k #if groups + 5k routes", "#if A\n#endif\n".repeat(20_000) + APP + `app.MapGet("/r/{id}", (int id) => id);\n`.repeat(5_000)],
    ["20k unresolved fallback policies", APP + "o.FallbackPolicy = p;\n".repeat(20_000) + `app.MapGet("/x", () => 1);\n`],
  ];
  for (const [name, text] of cases) {
    const t0 = Date.now();
    const r = map([{ path: "Program.cs", text }]);
    assert.equal(r.stats.summarised + r.stats.notUnderstood, r.stats.candidates, name);
    // Linearity gate. A quadratic regression on these sizes is seconds-to-minutes;
    // GitHub's shared runner is slower than a dev laptop, so CI gets headroom while the
    // local budget stays tight. The point is O(n), not an absolute wall-clock number.
    assert.ok(Date.now() - t0 < (process.env.CI ? 8000 : 2000), `${name}: ${Date.now() - t0} ms`);
  }
});

/* ---- items 6, 7, 8 (MEDIUM): POCO controllers, partial classes, qualified method groups ---- */
test("XW-NET 6/7/8: POCO controllers, partial controllers, qualified handlers", () => {
  const poco = map([{ path: "C.cs", text: `public class PingController : IDisposable { [HttpGet("/ping")] public string Get() => "x"; public void Dispose() {} }` }]);
  assert.deepEqual(routes(poco), ["GET /ping none"]);
  const partial = map([
    { path: "A.cs", text: `[Authorize] [Route("api/items")] public partial class ItemsController : ControllerBase { }` },
    { path: "B.cs", text: `public partial class ItemsController { [HttpDelete("{id}")] public IActionResult Del(int id) { _db.Items.Remove(_db.Items.Find(id)); return Ok(); } [HttpGet] public IActionResult List() => Ok(); }` }]);
  assert.deepEqual(routes(partial), ["DELETE /api/items/:id session", "GET /api/items session"]);
  assert.deepEqual(why(partial), []);
  // ExternalHandlers.Delete (a library) is never read as AdminOps.Delete; AdminOps.Delete is read with its attributes
  const q = map([
    { path: "Admin.cs", text: `public static class AdminOps {\n  [Authorize(Roles = "Admin")]\n  public static IResult Delete(int id, Db db) { db.Items.Remove(db.Items.Find(id)); return Results.Ok(); }\n}` },
    { path: "Program.cs", text: `using Vendor.Handlers;\n` + APP + `app.MapDelete("/items/{id}", ExternalHandlers.Delete);\napp.MapDelete("/admin/{id}", AdminOps.Delete);` }]);
  assert.equal(guardOf(q, "DELETE", "/items/:id"), "unknown");
  assert.equal(guardOf(q, "DELETE", "/admin/:id"), "admin");
});

/* ---- item 11 (LOW): *Test(s).cs files are read unless they belong to a test project ---- */
test("XW-NET 11: route files named *Tests.cs are read; test projects (by csproj) are not", () => {
  const r = map([
    { path: "Endpoints/LabTests.cs", text: APP + `app.MapPost("/lab", () => 1);` },
    { path: "QA/QA.csproj", text: `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.0.0" /></ItemGroup></Project>` },
    { path: "QA/ApiTests.cs", text: APP + `app.MapPost("/never", () => 1);` }]);
  assert.deepEqual(routes(r), ["POST /lab none"]);
});
