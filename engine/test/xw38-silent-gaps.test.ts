/**
 * CARD XW38 (26 Dec 2026): XWatch silent gaps from XWATCH-0.2.10-LIST.md items 10, 11, 3 and 7, in the app shapes the
 * SITE6 stranger test used (STRANGER-TEST-2026-12-26.md: ASP.NET Core minimal API, Program.cs, `/bin/sh -c ping`).
 * Principle (Rules.md 1): never silent. Each case failed before (no hit and no listing) and has a quiet twin.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/ping") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const HIT = { kinds: ["cmd_injection"], skipped: [] };
const QUIET = { kinds: [], skipped: [] };
const LISTED = { kinds: [], skipped: ["calls_unread"] };

const csproj: F = { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` };
const RUN = `static string RunPing(string host)\n{\n    Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n    return "";\n}\n`;
const HEAD = `using System.Diagnostics;\nvar builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\n`;
/** SITE6 app A: top-level statements, a minimal-API lambda, static local functions after app.Run() */
const progA = (param: string, call: string, locals: string): F => ({
  path: "Program.cs",
  text: `${HEAD}app.MapGet("/ping", ${param} => ${call});\napp.Run();\n${locals}${RUN}`,
});
const EXPR = `static string Wrap(string h) => RunPing(h);\n`;
const BLOCK = `static string Wrap(string h)\n{\n    var s = h.Trim();\n    return RunPing(s);\n}\n`;

test("XW38-10: top-level static local functions in Program.cs (expression- and block-bodied) are followed from a minimal-API lambda", () => {
  for (const locals of [EXPR, BLOCK]) {
    // SITE6 app A exactly: an `HttpRequest req` handler reading req.Query["host"] (it was silent: `req` was dropped as
    // a parameter name, so the query read was no input at all)
    assert.deepEqual(at(mapFiles([csproj, progA("(HttpRequest req)", `Wrap(req.Query["host"])`, locals)])), HIT, locals);
    assert.deepEqual(at(mapFiles([csproj, progA("(HttpRequest request)", `Wrap(request.Query["host"].ToString())`, locals)])), HIT, locals);
    assert.deepEqual(at(mapFiles([csproj, progA("(string h)", "Wrap(h)", locals)])), HIT, locals);
    assert.deepEqual(at(mapFiles([csproj, progA("([FromQuery] string h)", "Wrap(h)", locals)])), HIT, locals);
    // twins: a literal argument; the request object present but only a fixed value used
    assert.deepEqual(at(mapFiles([csproj, progA("(HttpRequest req)", `Wrap("8.8.8.8")`, locals)])), QUIET, `twin ${locals}`);
    assert.deepEqual(at(mapFiles([csproj, progA("(string h)", `Wrap("8.8.8.8")`, locals)])), QUIET, `twin ${locals}`);
  }
  // a block-bodied lambda reading the request into a local first
  assert.deepEqual(at(mapFiles([csproj, progA("(HttpRequest req)", `{\n    var h = req.Query["host"].ToString();\n    return Wrap(h);\n}`, EXPR)])), HIT);
  assert.deepEqual(at(mapFiles([csproj, progA("(HttpRequest req)", `{\n    var h = "8.8.8.8";\n    return Wrap(h);\n}`, EXPR)])), QUIET);
});

test("XW38-10: a C# handler parameter is input by its type, whatever its name (req, request, r, ctx were dropped)", () => {
  for (const name of ["req", "request", "r", "ctx", "httpReq"]) {
    assert.deepEqual(at(mapFiles([csproj, progA(`(HttpRequest ${name})`, `RunPing(${name}.Query["host"])`, "")])), HIT, name);
    assert.deepEqual(at(mapFiles([csproj, progA(`(HttpRequest ${name})`, `RunPing("8.8.8.8")`, "")])), QUIET, `twin ${name}`);
  }
  // a request DTO named `request`, and the query collection itself
  assert.deepEqual(at(mapFiles([csproj, progA("([AsParameters] PingRequest request)", "RunPing(request.Host)", "")])), HIT);
  assert.deepEqual(at(mapFiles([csproj, progA("(IQueryCollection query)", `RunPing(query["host"])`, "")])), HIT);
  // HttpContext was already read through ctx.Request.Query; an unrelated service parameter is not input
  assert.deepEqual(at(mapFiles([csproj, progA("(HttpContext ctx)", `RunPing(ctx.Request.Query["host"])`, "")])), HIT);
  assert.deepEqual(at(mapFiles([csproj, progA("(ILogger<Program> log)", "RunPing(log.ToString())", "")])), QUIET);
});

/** SITE6 apps B-E: Svc in a separate Svc.cs */
const svc = (ns = "", extra = ""): F => ({
  path: "Svc.cs",
  text: `using System.Diagnostics;\n${ns}public static class Svc\n{\n    public static string Wrap(string h) => RunPing(h);\n    public static string WrapBlock(string h)\n    {\n        return RunPing(h);\n    }\n${extra}    public static ${RUN.replace(/\n(?!$)/g, "\n    ")}}\n`,
});
const progB = (param: string, call: string, head = ""): F => ({ path: "Program.cs", text: `${head}${HEAD}app.MapGet("/ping", ${param} => ${call});\napp.Run();\n` });

test("XW38-11: a helper in another .cs file called from a minimal-API lambda is followed (SITE6 B-E); twins quiet", () => {
  for (const [param, arg] of [["(string h)", "h"], ["(HttpRequest req)", `req.Query["host"]`]]) {
    for (const call of ["Svc.Wrap", "Svc.WrapBlock", "Svc.RunPing"]) {
      assert.deepEqual(at(mapFiles([csproj, progB(param, `${call}(${arg})`), svc()])), HIT, `${param} ${call}`);
      assert.deepEqual(at(mapFiles([csproj, progB(param, `${call}("8.8.8.8")`), svc()])), QUIET, `twin ${param} ${call}`);
    }
    // with a namespace and `using`, and through `using static` (with and without a namespace)
    assert.deepEqual(at(mapFiles([csproj, progB(param, `Svc.Wrap(${arg})`, "using App;\n"), svc("namespace App;\n")])), HIT, param);
    assert.deepEqual(at(mapFiles([csproj, progB(param, `Wrap(${arg})`, "using static Svc;\n"), svc()])), HIT, param);
    assert.deepEqual(at(mapFiles([csproj, progB(param, `Wrap(${arg})`, "using static App.Svc;\n"), svc("namespace App;\n")])), HIT, param);
    assert.deepEqual(at(mapFiles([csproj, progB(param, `Wrap("8.8.8.8")`, "using static App.Svc;\n"), svc("namespace App;\n")])), QUIET, param);
    // a method the project type does not define is listed, never silent
    assert.deepEqual(at(mapFiles([csproj, progB(param, `Svc.Missing(${arg})`), svc()])), LISTED, param);
    assert.deepEqual(at(mapFiles([csproj, progB(param, `Svc.Missing("x")`), svc()])), QUIET, param);
  }
});

/* ---------------- item 3: QCALL_CS through `!.`, generic arguments and multi-line receivers ---------------- */
const ctl = (call: string): F => ({
  path: "C.cs",
  text: `using Microsoft.AspNetCore.Mvc;\nnamespace App;\npublic class C : ControllerBase\n{\n    private readonly Svc2 _svc;\n    public C(Svc2 svc) { _svc = svc; }\n    [HttpGet("/ping")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        var s = ${call};\n        return Ok();\n    }\n}\n`,
});
const svc2: F = { path: "Svc2.cs", text: `using System.Diagnostics;\nnamespace App;\npublic class Svc2\n{\n    public string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c ping " + host);\n        return "";\n    }\n    public string Run<T>(string host) => RunPing(host);\n}\n` };

test("XW38-3: an injected field's missing method called with generic args, `!.` or a receiver on another line is listed (it was silent)", () => {
  for (const recv of ["_svc.", "_svc!.", "_svc?.", "this._svc.", "this._svc!.", "_svc\n            .", "_svc\n            ?.", "_svc.\n            ", "this\n            ._svc."]) {
    for (const call of ["Missing<string>(h)", "Missing(h)", "Missing<Dictionary<string, int>>(h)", "Missing <string> (h)"]) {
      assert.deepEqual(at(mapFiles([csproj, ctl(recv + call), svc2])), LISTED, JSON.stringify(recv + call));
      assert.deepEqual(at(mapFiles([csproj, ctl(recv + call.replace("(h)", `("8.8.8.8")`)), svc2])), QUIET, `twin ${JSON.stringify(recv + call)}`);
    }
  }
});

test("XW38-3: the same receivers reach a defined method (followed: hit); twins quiet", () => {
  for (const recv of ["_svc.", "_svc!.", "_svc?.", "this._svc!.", "_svc\n            .", "_svc\n            !."]) {
    for (const call of ["RunPing(h)", "RunPing<string>(h)", "Run<int>(h)"]) {
      assert.deepEqual(at(mapFiles([csproj, ctl(recv + call), svc2])), HIT, JSON.stringify(recv + call));
      assert.deepEqual(at(mapFiles([csproj, ctl(recv + call.replace("(h)", `("8.8.8.8")`)), svc2])), QUIET, `twin ${JSON.stringify(recv + call)}`);
    }
  }
  // any blank run or a masked comment before `(` or `<`, and after `>` (main's `\s*\(` had no cap either)
  for (const gap of [" ".repeat(100), " /* " + "x".repeat(300) + " */ ", "\n\n\n            "]) {
    assert.deepEqual(at(mapFiles([csproj, ctl(`_svc.RunPing${gap}(h)`), svc2])), HIT, JSON.stringify(gap));
    assert.deepEqual(at(mapFiles([csproj, ctl(`_svc.Missing${gap}(h)`), svc2])), LISTED, JSON.stringify(gap));
    assert.deepEqual(at(mapFiles([csproj, ctl(`_svc.Missing<string>${gap}(h)`), svc2])), LISTED, JSON.stringify(gap));
    assert.deepEqual(at(mapFiles([csproj, ctl(`_svc.Missing${gap}("x")`), svc2])), QUIET, JSON.stringify(gap));
  }
  // a library receiver (not an injected project field) stays quiet
  assert.deepEqual(at(mapFiles([csproj, ctl("Console.Out!.WriteLine(h)"), svc2])), QUIET);
});

test("XW38-3: many qualified names with unclosed generic arguments or long blank runs stay linear", { timeout: 30_000 }, () => {
  const call = "_svc.Missing<string" + " _svc.Run<".repeat(20_000) + "(h)";
  const blanks = ("_svc.Missing" + " ".repeat(2_000)).repeat(100) + "x";
  const t0 = Date.now();
  mapFiles([csproj, ctl(call), svc2]);
  mapFiles([csproj, ctl(blanks), svc2]);
  assert.ok(Date.now() - t0 < 10_000, `took ${Date.now() - t0} ms`);
});

/* ---------------- item 7: an unreadable / unpreparable handler file emits a coverage line ---------------- */
/** a file whose text reads once (route discovery) and then throws (helper indexing): the read/prepare failure path */
const flaky = (text: string): F => {
  let reads = 0;
  return { path: "Program.cs", get text() { if (++reads > 1) throw new Error("EIO"); return text; } } as F;
};

test("XW38-7: a handler file that cannot be read again or prepared lists its route (it was silent); a call-free handler stays quiet", () => {
  const app = progA("(HttpRequest req)", `Wrap(req.Query["host"])`, EXPR).text;
  // the readable file is followed (hit); the unreadable one is listed, never passed as clean
  assert.deepEqual(at(mapFiles([csproj, { path: "Program.cs", text: app }])), HIT);
  assert.deepEqual(at(mapFiles([csproj, flaky(app)])), LISTED);
  // a helper call with no visible input could read the request itself: listed too
  assert.deepEqual(at(mapFiles([csproj, flaky(progA("()", "Wrap()", `static string Wrap() => "x";\n`).text)])), LISTED);
  // a direct sink is still found beside the listing
  const direct = progA("(HttpRequest req)", `Process.Start("/bin/sh", "-c ping " + req.Query["host"])`, "").text;
  assert.deepEqual(at(mapFiles([csproj, flaky(direct)])), { kinds: ["cmd_injection"], skipped: ["calls_unread"] });
  // twin: a handler that makes no call at all has nothing a helper could hide
  assert.deepEqual(at(mapFiles([csproj, flaky(`${HEAD}app.MapGet("/ping", () => "pong");\napp.Run();\n`)])), QUIET);
});
