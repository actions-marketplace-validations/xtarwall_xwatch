/**
 * CARD XW37 (25 Dec 2026): XWatch silent-gap sweep, XWATCH-0.2.9-LIST items 16, 27, 26, 18, 17, 20, 25, 21.
 * Principle (Rules.md 1): never silent. Each item: a test that failed before (silent or listed only) plus a quiet twin.
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { mapFiles, type MapResult } from "../src/mapper/map.ts";
import { loadYamlLib, scanIacFiles } from "../src/iac/index.ts";

type F = { path: string; text: string };
const at = (r: MapResult, path = "/x") => ({
  kinds: r.localChecks.filter((c) => c.path === path).map((c) => (c.weak ? `~${c.kind}` : c.kind)).sort(),
  skipped: r.localSkipped.filter((s) => s.path === path).map((s) => s.reason),
});
const HIT = { kinds: ["cmd_injection"], skipped: [] };
const QUIET = { kinds: [], skipped: [] };

/* ---------------- 16: TS arrow helpers with a return-type annotation ---------------- */
const pkg: F = { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0" } }) };
const jsApp = (head: string, call: string): F => ({
  path: "src/server.ts",
  text: `import express from "express";\nimport { execSync } from "child_process";\n${head}\nconst app = express();\napp.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(${call});\n});\n`,
});
const TYPED = [
  `const runPing = (host: string): Buffer => execSync("ping -c 1 " + host);`,
  `const runPing = async (host: string): Promise<Map<string, Array<number>>> => {\n  return execSync("ping -c 1 " + host) as any;\n};`,
  `export const runPing = (host: string): { out: Buffer; at: number } => ({ out: execSync("ping -c 1 " + host), at: 1 });`,
  `const runPing = (host: string): Promise<(a: string) => void> => execSync("ping -c 1 " + host) as any;`,
  `const runPing = (host: string):\n  string | Buffer =>\n  execSync("ping -c 1 " + host);`,
];

test("XW37-16: a same-file TS arrow helper with a return-type annotation is followed (hit); literal twin quiet", () => {
  for (const def of TYPED) {
    assert.deepEqual(at(mapFiles([pkg, jsApp(def, "runPing(h)")])), HIT, def);
    assert.deepEqual(at(mapFiles([pkg, jsApp(def, `runPing("localhost")`)])), QUIET, `twin ${def}`);
  }
});

test("XW37-16: a typed arrow helper in another file is followed (it was listed as calls_unread); literal twin quiet", () => {
  const lib = (def: string): F => ({ path: "src/net.ts", text: `import { execSync } from "child_process";\n${def.startsWith("export") ? def : "export " + def}\n` });
  for (const def of TYPED) {
    assert.deepEqual(at(mapFiles([pkg, jsApp(`import { runPing } from "./net";`, "runPing(h)"), lib(def)])), HIT, def);
    assert.deepEqual(at(mapFiles([pkg, jsApp(`import { runPing } from "./net";`, `runPing("x")`), lib(def)])), QUIET, `twin ${def}`);
  }
});

test("XW37-16: a value in brackets is not a function; an annotation past the limit is listed, never silent", () => {
  // `const x = (a): ...` is not valid outside a ternary: a parenthesised value followed by an operator is not indexed
  assert.deepEqual(at(mapFiles([pkg, jsApp(`const n = (1 + 2);\nconst runPing = (host: string): Buffer => execSync("ping " + host);`, "String(n) + runPing(h)")])), HIT);
  const huge = `const runPing = (host: string): Promise<${"A | ".repeat(2_000)}B> => execSync("ping " + host);`;
  const r = at(mapFiles([pkg, jsApp(huge, "runPing(h)")]));
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped.length > 0, JSON.stringify(r));
});

test("XW37-16: walking return types stays linear on a flood of typed arrows", () => {
  const many = Array.from({ length: 4000 }, (_, i) => `const f${i} = (a: string): Promise<Map<string, number>> => a as any;`).join("\n");
  const t0 = performance.now();
  const r = at(mapFiles([pkg, jsApp(many + `\nconst runPing = (host: string): Buffer => execSync("ping " + host);`, "runPing(h)")]));
  const ms = performance.now() - t0;
  assert.deepEqual(r, HIT);
  assert.ok(ms < 5000, `took ${ms} ms`);
  // malformed: an unclosed `<` on every line, with and without `;` (each walk ends at its `;` or its 4,000-char cap)
  for (const tail of [";", ""]) {
    const bad = Array.from({ length: 20_000 }, (_, i) => `const g${i} = (a): Promise<${tail}`).join("\n");
    const t1 = performance.now();
    mapFiles([pkg, jsApp(bad, "String(h)")]);
    const ms1 = performance.now() - t1;
    assert.ok(ms1 < 5000, `unclosed generics${tail ? " with ;" : ""}: took ${ms1} ms`);
  }
});

/* ---------------- 26 + 27: C# expression-bodied helpers; minimal-API helpers in another file ---------------- */
const csproj: F = { path: "App.csproj", text: `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>` };
const ctl = (extra: string, call: string): F => ({
  path: "C.cs",
  text: `using System.Diagnostics;\nusing Microsoft.AspNetCore.Mvc;\npublic class C : ControllerBase\n{\n${extra}    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        var s = ${call};\n        return Ok();\n    }\n    static string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c ping " + host);\n        return "";\n    }\n}\n`,
});

test("XW37-26: a C# expression-bodied helper is followed to its `;` (it was listed over_budget); twins quiet", () => {
  for (const def of [
    `    static string Wrap(string h) => RunPing(h);\n`,
    `    static string Wrap(string h)\n        => RunPing(h.Trim());\n`,
    `    private static string Wrap(string h) => string.Concat("a", RunPing(h), "b");\n`,
  ]) {
    assert.deepEqual(at(mapFiles([csproj, ctl(def, "Wrap(h)")])), HIT, def);
    assert.deepEqual(at(mapFiles([csproj, ctl(def, `Wrap("8.8.8.8")`)])), QUIET, `twin ${def}`);
  }
  // a harmless expression body is read (quiet), no longer listed
  assert.deepEqual(at(mapFiles([csproj, ctl(`    static string Wrap(string h) => h.Trim();\n`, "Wrap(h)")])), QUIET);
  // a long multi-line expression body is read to its `;` (past ~250 continued lines the C# route itself is lost before
  // this reader runs, on main too: XWATCH-0.2.9-LIST item 30)
  assert.deepEqual(at(mapFiles([csproj, ctl(`    static string Wrap(string h) => RunPing(h +\n${"            h +\n".repeat(150)}            h);\n`, "Wrap(h)")])), HIT);
});

const net = (cls = "Net"): F => ({
  path: "Net.cs",
  text: `using System.Diagnostics;\nnamespace App;\npublic static class ${cls}\n{\n    public static string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n}\n`,
});
const minimal = (head: string, call: string): F => ({
  path: "Program.cs",
  text: `${head}\nvar builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.MapGet("/x", (string h) => ${call});\napp.Run();\n`,
});

test("XW37-27: a minimal-API handler calling a helper from another file (using static, or Type.Method) is followed (it was silent)", () => {
  assert.deepEqual(at(mapFiles([csproj, minimal("using static App.Net;", "RunPing(h)"), net()])), HIT);
  assert.deepEqual(at(mapFiles([csproj, minimal("using App;", "Net.RunPing(h)"), net()])), HIT);
  // a controller calling the same type's helper
  assert.deepEqual(at(mapFiles([csproj, ctl("", "Net.RunPing(h)"), net()])), HIT);
  // fully qualified and generic calls (reached by the method name through the type's files)
  for (const call of ["App.Net.RunPing(h)", "global::App.Net.RunPing(h)", "Net.RunPing<string>(h)", "Net .RunPing(h)"]) {
    assert.deepEqual(at(mapFiles([csproj, minimal("", call), net()])), HIT, call);
    assert.deepEqual(at(mapFiles([csproj, minimal("", call.replace("(h)", `("8.8.8.8")`)), net()])), QUIET, `twin ${call}`);
  }
  // twins: a literal argument; a library type (`Console.WriteLine(h)`) is not a project file (not listed)
  assert.deepEqual(at(mapFiles([csproj, minimal("using static App.Net;", `RunPing("8.8.8.8")`), net()])), QUIET);
  assert.deepEqual(at(mapFiles([csproj, minimal("using App;", `Net.RunPing("8.8.8.8")`), net()])), QUIET);
  assert.deepEqual(at(mapFiles([csproj, minimal("using System;", "Console.Out.WriteLine(h)"), net()])), QUIET);
});

test("XW37-27: a project type whose method is not found in its files is listed (calls_unread), never silent", () => {
  assert.deepEqual(at(mapFiles([csproj, minimal("using App;", "Net.Missing(h)"), net()])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([csproj, minimal("using App;", `Net.Missing("x")`), net()])), QUIET);
});

/* ---------------- 18: a base class from another file (PHP, JS `extends ns.Base`), and same-file classes ---------------- */
const comp: F = { path: "composer.json", text: JSON.stringify({ require: { "laravel/framework": "^11.0" } }) };
const phpRoute = (head: string, call: string): F => ({
  path: "routes/web.php",
  text: `<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Http\\Request;\n${head}\nRoute::get('/x', function (Request $request) {\n    $h = $request->query('h');\n    return ${call};\n});\n`,
});
const phpBase = (body: string): F => ({ path: "app/Base.php", text: `<?php\nclass Base {\n    public function __construct($host) {\n        ${body}\n    }\n}\n` });
const SHELL_PHP = "shell_exec('ping ' . $host);";

test("XW37-18: PHP: a class whose base is in another (required) file runs the base's constructor (it was listed); twins quiet", () => {
  const pinger: F = { path: "app/Pinger.php", text: `<?php\nrequire_once __DIR__ . '/Base.php';\nclass Pinger extends Base {\n}\n` };
  const head = `require_once __DIR__ . '/../app/Pinger.php';`;
  assert.deepEqual(at(mapFiles([comp, phpRoute(head, "(new Pinger($h))->x"), pinger, phpBase(SHELL_PHP)])), HIT);
  assert.deepEqual(at(mapFiles([comp, phpRoute(head, "(new Pinger('x'))->x"), pinger, phpBase(SHELL_PHP)])), QUIET);
  assert.deepEqual(at(mapFiles([comp, phpRoute(head, "(new Pinger($h))->x"), pinger, phpBase("$this->host = $host;")])), QUIET);
  // the same class in the handler's own file (it was silent)
  const same = `require_once __DIR__ . '/../app/Base.php';\nclass Pinger extends Base {\n}`;
  assert.deepEqual(at(mapFiles([comp, phpRoute(same, "(new Pinger($h))->x"), phpBase(SHELL_PHP)])), HIT);
  assert.deepEqual(at(mapFiles([comp, phpRoute(same, "(new Pinger('x'))->x"), phpBase(SHELL_PHP)])), QUIET);
});

const jsBase = (ctor: string): F => ({ path: "src/base.ts", text: `import { execSync } from "child_process";\nexport class Base {\n  constructor(host: string) { ${ctor} }\n}\n` });
const SHELL_JS = `execSync("ping " + host);`;

test("XW37-18: JS: `extends ns.Base`, `extends Base` (imported) and a class from another file with an imported base are followed", () => {
  const cases: [string, F[]][] = [
    [`import * as base from "./base";\nclass Pinger extends base.Base {}`, []],
    [`import { Base } from "./base";\nclass Pinger extends Base {}`, []],
    [`import { Pinger } from "./pinger";`, [{ path: "src/pinger.ts", text: `import { Base } from "./base";\nexport class Pinger extends Base {}\n` }]],
  ];
  for (const [head, more] of cases) {
    assert.deepEqual(at(mapFiles([pkg, jsApp(head, "String(new Pinger(h))"), jsBase(SHELL_JS), ...more])), HIT, head);
    assert.deepEqual(at(mapFiles([pkg, jsApp(head, `String(new Pinger("x"))`), jsBase(SHELL_JS), ...more])), QUIET, `twin ${head}`);
    assert.deepEqual(at(mapFiles([pkg, jsApp(head, "String(new Pinger(h))"), jsBase("this.host = host;"), ...more])), QUIET, `store-only ${head}`);
  }
});

test("XW37-18: a same-file class: its own constructor is followed; a library / built-in base is not listed; a mixin base is listed", () => {
  assert.deepEqual(at(mapFiles([pkg, jsApp(`class P {\n  constructor(host: string) { execSync("ping " + host); }\n}`, "String(new P(h))")])), HIT);
  assert.deepEqual(at(mapFiles([pkg, jsApp(`class P {\n  constructor(host: string) { this.host = host; }\n}`, "String(new P(h))")])), QUIET);
  assert.deepEqual(at(mapFiles([pkg, jsApp(`class AppError extends Error {}`, "String(new AppError(h))")])), QUIET);
  assert.deepEqual(at(mapFiles([pkg, jsApp(`import { Base } from "./base";\nclass P extends mixin(Base) {}`, "String(new P(h))"), jsBase(SHELL_JS)])).skipped, ["calls_unread"]);
  assert.deepEqual(at(mapFiles([pkg, jsApp(`import { Base } from "./base";\nclass P extends mixin(Base) {}`, `String(new P("x"))`), jsBase(SHELL_JS)])), QUIET);
});

/* ---------------- 17: one class-index pass per file (behaviour unchanged; flood stays fast) ---------------- */
test("XW37-17: many distinct class names called into a large imported file stay fast (one pass per file)", { timeout: 30_000 }, () => {
  const N = 3000;
  const big: F = { path: "src/models.ts", text: Array.from({ length: N }, (_, i) => `export class M${i} {}\n`).join("") + "// pad\nconst pad = 1;\n".repeat(20_000) };
  const names = Array.from({ length: N }, (_, i) => `M${i}`);
  const t0 = performance.now();
  // through a namespace import, so each name reaches the class lookup in the imported file
  const r = mapFiles([pkg, jsApp(`import * as models from "./models";`, "[" + names.map((n) => `String(new models.${n}(h))`).join(", ") + "]"), big]);
  const ms = performance.now() - t0;
  assert.deepEqual(at(r), QUIET);
  // main (three regexes per name over the whole file) took ~2.9 s on the Mac; one pass per file takes ~65 ms
  assert.ok(ms < 1500, `took ${ms} ms`);
});

/* ---------------- 20 + 25 + 21: Pulumi IAM tokens; an unparsable Main.yaml ---------------- */
before(async () => { assert.equal(await loadYamlLib(), true); });
const res = (name: string, type: string, props?: unknown) => `  ${name}:\n    type: ${type}\n` + (props === undefined ? "" : `    properties: ${JSON.stringify(props)}\n`);
const proj = (head: string, resources = "") => `name: app\nruntime: yaml\n${head}` + (resources ? `resources:\n${resources}` : "");
const pul = (type: string, props: Record<string, unknown>) => scanIacFiles([{ path: "Pulumi.yaml", text: proj("", res("x", type, props)) }]);

test("XW37-20/25: Pulumi IAM tokens with nothing before Iam, and folder / organization grants, are read (they were listed unmapped)", () => {
  const rows: [string, string, boolean][] = [
    ["gcp:cloudrun:IamMember", "roles/run.admin", false],
    ["gcp:cloudrun:IamBinding", "roles/run.admin", true],
    ["gcp:serviceaccount:IAMMember", "roles/iam.serviceAccountUser", false],
    ["gcp:serviceaccount:IAMBinding", "roles/iam.serviceAccountTokenCreator", true],
    ["gcp:folder:IAMMember", "roles/viewer", false],
    ["gcp:folder:IAMBinding", "roles/viewer", true],
    ["gcp:organizations:IAMBinding", "roles/viewer", true],
  ];
  for (const [type, role, binding] of rows) {
    const k = binding ? "members" : "member";
    const hit = pul(type, { role, [k]: binding ? ["user:a@example.com", "allUsers"] : "allUsers" });
    assert.deepEqual(hit.findings.map((f) => f.rule), ["XW-IAC-PUBLIC-IAM"], `${type} ${JSON.stringify(hit.notUnderstood)}`);
    const quiet = pul(type, { role, [k]: binding ? ["user:a@example.com"] : "user:a@example.com" });
    assert.deepEqual(quiet.findings, [], type);
    assert.deepEqual(quiet.notUnderstood, [], type);
  }
});

test("XW37-25: folder / organization = scope mode (an invoker role to everyone IS flagged); one Cloud Run service = invoker exception", () => {
  for (const t of ["gcp:folder:IAMMember", "gcp:folder:IAMBinding", "gcp:organizations:IAMBinding"]) {
    const k = t.endsWith("Binding") ? "members" : "member";
    assert.deepEqual(pul(t, { role: "roles/run.invoker", [k]: t.endsWith("Binding") ? ["allUsers"] : "allUsers" }).findings.map((f) => f.rule), ["XW-IAC-PUBLIC-IAM"], t);
  }
  const inv = pul("gcp:cloudrun:IamMember", { service: "s", role: "roles/run.invoker", member: "allUsers" });
  assert.deepEqual(inv.findings, []);
  assert.deepEqual(inv.notUnderstood, []);
});

test("XW37-21: an unparsable Main.yaml also lists the project (pulumi_yaml_no_resources), beside yaml_unparsed; a good Main does not", () => {
  const broken = scanIacFiles([{ path: "infra/Pulumi.yaml", text: proj("main: src\n") }, { path: "infra/src/Main.yaml", text: "resources: [\n" }]);
  assert.deepEqual(broken.notUnderstood.map((c) => `${c.reason}@${c.file}`).sort(), ["pulumi_yaml_no_resources@infra/Pulumi.yaml", "yaml_unparsed@infra/src/Main.yaml"]);
  // beside Pulumi.yaml (no main: line)
  const beside = scanIacFiles([{ path: "infra/Pulumi.yaml", text: proj("") }, { path: "infra/Main.yaml", text: "resources: [\n" }]);
  assert.deepEqual(beside.notUnderstood.map((c) => `${c.reason}@${c.file}`).sort(), ["pulumi_yaml_no_resources@infra/Pulumi.yaml", "yaml_unparsed@infra/Main.yaml"]);
  const good = scanIacFiles([{ path: "infra/Pulumi.yaml", text: proj("main: src\n") }, { path: "infra/src/Main.yaml", text: "resources:\n" + res("b", "aws:s3:Bucket", { acl: "private" }) }]);
  assert.deepEqual(good.notUnderstood, []);
});
