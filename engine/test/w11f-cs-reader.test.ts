/** WAVE11 W11F (28 Dec 2026): XWATCH-0.2.10-LIST.md items 3, 9, 10, 11, 12, 13 (C# reader). Rules.md 1: never silent. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const QUIET = { kinds: [], skipped: [] };
const listed = (r: { kinds: string[]; skipped: string[] }) => r.kinds.includes("cmd_injection") || r.skipped.length > 0;
const csproj: F = { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` };
const svc: F = { path: "A/Svc.cs", text: `using System.Diagnostics;\nnamespace App;\npublic class Svc\n{\n    public string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c ping " + host);\n        return "";\n    }\n    public string Run<T>(string host) => RunPing(host);\n}\n` };
const ctl = (extra: string, call: string, usings = ""): F => ({
  path: "C.cs",
  text: `using System.Diagnostics;\nusing Microsoft.AspNetCore.Mvc;\n${usings}namespace App;\npublic class C : ControllerBase\n{\n${extra}    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        var s2 = ${call};\n        return Ok();\n    }\n}\n`,
});
const field = `    private readonly Svc _svc;\n    public C(Svc x) { _svc = x; }\n`;

test("W11F-3: `!.`, generics, multi-line receivers and the SILENT probe `_svc.Missing<string>(h)` hit or list; twins quiet", () => {
  for (const call of ["_svc!.RunPing(h)", "_svc.Run<string>(h)", "_svc?.Run<string>(h)", "_svc!.Run<string>(h)", "_svc\n            .RunPing(h)", "_svc!\n            .Run<string>(h)"]) {
    assert.deepEqual(at(mapFiles([csproj, svc, ctl(field, call)])).kinds, ["cmd_injection"], call);
    assert.deepEqual(at(mapFiles([csproj, svc, ctl(field, call.replace("(h)", `("x")`))])), QUIET, `twin ${call}`);
  }
  for (const call of ["_svc.Missing<string>(h)", "_svc?.Missing<string>(h)", "_svc!.Missing<string>(h)", "this._svc?.Missing<string>(h)", "_svc\n   .Missing<string>(h)"]) {
    assert.ok(listed(at(mapFiles([csproj, svc, ctl(field, call)]))), call);
    assert.deepEqual(at(mapFiles([csproj, svc, ctl(field, call.replace("(h)", `("x")`))])), QUIET, `twin ${call}`);
  }
});

test("W11F-10/11: re-test on main: top-level static local functions and a helper in another file from a minimal-API lambda", () => {
  const prog = (call: string, tail = ""): F => ({ path: "Program.cs", text: `using System.Diagnostics;\nvar builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.MapGet("/x", (string h) => ${call});\napp.Run();\n${tail}` });
  const local = `static string RunPing(string host) { Process.Start("/bin/sh", "-c ping " + host); return ""; }\n`;
  const block = `static string RunPing(string host)\n{\n    Process.Start("/bin/sh", "-c ping " + host);\n    return "";\n}\n`;
  for (const t of [local, block]) {
    assert.deepEqual(at(mapFiles([csproj, prog("RunPing(h)", t)])).kinds, ["cmd_injection"]);
    assert.deepEqual(at(mapFiles([csproj, prog(`RunPing("x")`, t)])), QUIET);
  }
  const helper: F = { path: "Helpers.cs", text: `using System.Diagnostics;\npublic static class Helpers\n{\n    public static string Ping(string host) { Process.Start("/bin/sh", "-c ping " + host); return ""; }\n}\n` };
  assert.deepEqual(at(mapFiles([csproj, helper, prog("Helpers.Ping(h)")])).kinds, ["cmd_injection"]);
  assert.deepEqual(at(mapFiles([csproj, helper, prog(`Helpers.Ping("x")`)])), QUIET);
});

test("W11F-12/13: csAngleEnd-unresolved generics are listed; receiver split over blank lines is matched", () => {
  for (const g of ["<int*>", "<Func<int, int> = null>"]) {
    assert.ok(listed(at(mapFiles([csproj, svc, ctl(field, `_svc.Missing${g}(h)`)]))), g);
    assert.deepEqual(at(mapFiles([csproj, svc, ctl(field, `_svc.Missing${g}("x")`)])), QUIET, g);
  }
  for (const gap of ["\n\n\n", "\n\n\n\n\n\n", " /* a */\n\n /* b */\n\n"]) {
    assert.deepEqual(at(mapFiles([csproj, svc, ctl(field, `_svc${gap}.RunPing(h)`)])).kinds, ["cmd_injection"], JSON.stringify(gap));
  }
});
