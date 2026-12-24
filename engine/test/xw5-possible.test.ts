/**
 * CARD XW5 (24 Dec 2026): "possible, never silent". A guard or sanitiser the local checks recognise never clears a
 * finding; it makes it Possible ("a check was seen at <file:line>; confirm it covers this call"). Only structurally
 * certain safe forms say nothing: an argv array with a literal program and no shell, parameterised SQL, a URL or path
 * with no request input. Plus the XW4 leftovers (Ruby %w, .NET ProcessStartInfo, JVM URI / HttpGet, JVM own name, LOWs).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, realpathSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { mapFiles } from "../src/mapper/map.ts";
import { mapJvm } from "../src/mapper/lang/jvm/index.ts";
import { handlerSinks, type SinkLang } from "../src/mapper/sinks.ts";
import { prepare } from "../src/mapper/source.ts";
import { runAppCheck, renderReport } from "../src/app/check-app.ts";
import type { RepoFile } from "../src/mapper/files.ts";

function sinks(body: string, lang: SinkLang): string[] {
  const s = prepare(body);
  return handlerSinks(s.code, s.masked, lang).hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort();
}
const ms = (fn: () => unknown) => { const t0 = performance.now(); fn(); return performance.now() - t0; };
function scalesLinearly(make: (n: number) => () => unknown, n: number) {
  make(n / 4)();
  const a = Math.min(ms(make(n)), ms(make(n)));
  const b = Math.min(ms(make(n * 2)), ms(make(n * 2)));
  assert.ok(b < a * 3 + 40, `x2 input took ${b.toFixed(0)} ms vs ${a.toFixed(0)} ms (quadratic?)`);
}
const files = (o: Record<string, string>): RepoFile[] => Object.entries(o).map(([path, text]) => ({ path, text })) as RepoFile[];
const PKG = JSON.stringify({ name: "x", dependencies: { express: "4.19.2" } });

// ---- 1. the design: guards make a hit Possible, never silent; certain safe forms stay silent
test("1. guard look-alikes from the 13:55 review are Possible, never silent", () => {
  // stale guard after reassignment
  assert.deepEqual(sinks(`(req, res) => { let u = new URL(req.query.a); if (!ALLOWED_HOSTS.includes(u.hostname)) return; u = req.query.b; fetch(u); }`, "js"), ["~ssrf"]);
  // a guard behind && / and
  assert.deepEqual(sinks(`def h():\n    url = request.args["u"]\n    if strict and urlparse(url).hostname not in ALLOWED_HOSTS:\n        abort(400)\n    return requests.get(url).text\n`, "python"), ["~ssrf"]);
  // a conditional sanitiser
  assert.deepEqual(sinks(`(req, res) => { let f = req.query.f; if (safe) f = path.basename(f); fs.readFile(f); }`, "js"), ["~path_traversal"]);
  // indexOf truthiness (-1 is truthy)
  assert.deepEqual(sinks(`(req, res) => { const u = new URL(req.query.u); if (!ALLOWED_HOSTS.indexOf(u.hostname)) return; fetch(u); }`, "js"), ["~ssrf"]);
  // sibling-prefix base (/srv/app vs /srv/app-secrets)
  assert.deepEqual(sinks(`(req, res) => { const f = path.resolve(BASE, req.query.f); if (!f.startsWith(BASE)) return; fs.readFile(f); }`, "js"), ["~path_traversal"]);
});
test("1. certain safe forms say nothing: argv with a literal program, parameterised SQL, no request input", () => {
  assert.deepEqual(sinks(`(req, res) => { execFile("ping", ["-c", "1", req.query.h]); }`, "js"), []);
  assert.deepEqual(sinks(`def h():\n    db.execute("SELECT * FROM users WHERE id = %s", (request.args["id"],))\n`, "python"), []);
  assert.deepEqual(sinks(`(req, res) => { fetch("https://api.example.com/v1"); fs.readFile("/srv/static/index.html"); }`, "js"), []);
});
test("1. a weak hit carries where the check is; mapFiles turns it into file:line (inline, Python decorator, Go, Express hop)", () => {
  const js = mapFiles(files({ "package.json": PKG, "app.js": `const express = require("express");\nconst app = express();\n\napp.get("/p", (req, res) => {\n  const u = new URL(req.query.u);\n  if (!ALLOWED_HOSTS.includes(u.hostname)) return res.end();\n  fetch(u);\n});\n` }));
  assert.deepEqual(js.localChecks.map((c) => `${c.kind} ${c.weak} ${c.guard}`), ["ssrf true app.js:6"]);
  const py = mapFiles(files({ "requirements.txt": "flask\n", "app.py": `from flask import Flask, request\nimport requests\napp = Flask(__name__)\n\n@app.get("/p")\ndef p():\n    url = request.args["u"]\n    if urlparse(url).hostname not in ALLOWED_HOSTS:\n        abort(400)\n    return requests.get(url).text\n` }));
  assert.deepEqual(py.localChecks.map((c) => `${c.kind} ${c.guard}`), ["ssrf app.py:8"]);
  const go = mapFiles(files({ "go.mod": "module x\n\ngo 1.22\n", "main.go": `package main\n\nimport "net/http"\n\nfunc main() {\n\thttp.HandleFunc("GET /p", preview)\n}\n\nfunc preview(w http.ResponseWriter, r *http.Request) {\n\tu, err := url.Parse(r.URL.Query().Get("u"))\n\tif err != nil || !allowedHosts[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(u.String())\n}\n` }));
  assert.deepEqual(go.localChecks.map((c) => `${c.kind} ${c.guard}`), ["ssrf main.go:11"]);
  const hop = mapFiles(files({ "package.json": PKG, "app.js": `const express = require("express");\nconst ctrl = require("./ctrl");\nconst app = express();\napp.get("/f", ctrl.file);\n`, "ctrl.js": `const fs = require("fs");\n\nexports.file = (req, res) => {\n  const name = path.basename(req.query.f);\n  fs.readFile("/srv/" + name, () => {});\n};\n` }));
  assert.deepEqual(hop.localChecks.map((c) => `${c.kind} ${c.weak} ${c.guard}`), ["path_traversal true ctrl.js:4"]);
});

// ---- 2. Ruby %w
test("2. Ruby %w is argv only as a whole literal", () => {
  assert.deepEqual(sinks(`get "/x" do\n  h = params[:h]\n  system(%w[ping -c 1].push(h).join(" "))\nend\n`, "ruby"), ["cmd_injection"]);
  assert.deepEqual(sinks(`get "/x" do\n  h = params[:h]\n  system(%w[ls -l])\nend\n`, "ruby"), []);
});

// ---- 3. XW4 leftovers
test("3. a program name taken from the request is CWE-78 on argv calls (JS, Python, Go, JVM, .NET one-arg Process.Start)", () => {
  assert.deepEqual(sinks(`(req, res) => { spawn(req.query.p, ["-l"]); }`, "js"), ["cmd_injection"]);
  assert.deepEqual(sinks(`def f():\n    h = request.args.get("h")\n    subprocess.run([h, "-c", "1"])\n`, "python"), ["cmd_injection"]);
  assert.deepEqual(sinks(`func h(w http.ResponseWriter, r *http.Request) {\n\tp := r.URL.Query().Get("p")\n\texec.Command(p, "-l").Run()\n}`, "go"), ["cmd_injection"]);
  assert.deepEqual(sinks(`public String f(@RequestParam String prog) throws Exception { new ProcessBuilder(prog, "-l").start(); return ""; }`, "jvm"), ["cmd_injection"]);
  assert.deepEqual(sinks(`(string cmd) => { Process.Start(cmd); return ""; }`, "dotnet"), ["cmd_injection"]);
});
test("3. an argv list held in a variable with a literal program is not CWE-78 (Python, .NET, Java, JS); a tainted head is", () => {
  assert.deepEqual(sinks(`def f():\n    h = request.args.get("h")\n    cmd = ["ping", "-c", "1", h]\n    subprocess.run(cmd)\n`, "python"), []);
  assert.deepEqual(sinks(`(string host) => { var psi = new ProcessStartInfo("ping", host); Process.Start(psi); return ""; }`, "dotnet"), []);
  assert.deepEqual(sinks(`public String f(@RequestParam String host) throws Exception { var cmd = List.of("ping", host); new ProcessBuilder(cmd).start(); return ""; }`, "jvm"), []);
  assert.deepEqual(sinks(`(req, res) => { const args = ["-c", "1", req.query.h]; execFile("ping", args); }`, "js"), []);
  assert.deepEqual(sinks(`def f():\n    h = request.args.get("h")\n    cmd = [h, "-c", "1"]\n    subprocess.run(cmd)\n`, "python"), ["cmd_injection"]);
  assert.deepEqual(sinks(`def f():\n    cmd = request.args.get("c")\n    subprocess.run(cmd)\n`, "python"), ["cmd_injection"]);
});
test("3. .NET ProcessStartInfo object initializer with a shell and request input is CWE-78; the safe twin form is not", () => {
  assert.deepEqual(sinks(`(string host) => { var psi = new ProcessStartInfo { FileName = "bash", Arguments = "-c \\"ping " + host + "\\"" }; Process.Start(psi); return ""; }`, "dotnet"), ["cmd_injection"]);
  assert.deepEqual(sinks(`(string host) => { var psi = new ProcessStartInfo() { FileName = host }; Process.Start(psi); return ""; }`, "dotnet"), ["cmd_injection"]);
  assert.deepEqual(sinks(`(string host) => { var psi = new ProcessStartInfo("ping") { RedirectStandardOutput = true }; psi.ArgumentList.Add(host); return Process.Start(psi)!.StandardOutput.ReadToEnd(); }`, "dotnet"), []);
});
test("3. FIX-LIST 12: JVM URI.create / new URI / new HttpGet / u.toURL().openStream are SSRF; a URI only parsed for its host is not", () => {
  assert.deepEqual(sinks(`public String f(@RequestParam String url) throws Exception { return new String(URI.create(url).toURL().openStream().readAllBytes()); }`, "jvm"), ["ssrf"]);
  assert.deepEqual(sinks(`public String f(@RequestParam String url) throws Exception { client.execute(new HttpGet(URI.create(url))); return ""; }`, "jvm"), ["ssrf"]);
  assert.deepEqual(sinks(`public String f(@RequestParam String url) throws Exception { URI u = new URI(url); u.toURL().openStream(); return ""; }`, "jvm"), ["ssrf"]);
  assert.deepEqual(sinks(`public String f(@RequestParam String url) { String host = URI.create(url).getHost(); return host; }`, "jvm"), []);
});
test("3. JVM: an annotated unguarded handler named verifyWebhook reads as guard none", () => {
  const POM = { path: "pom.xml", text: `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>` };
  const guardOf = (name: string) => {
    const r = mapJvm([POM, { path: "src/main/java/x/C.java", text: `package x;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class C {\n  @PostMapping("/admin/role")\n  public void ${name}(@RequestParam String userId, @RequestParam String role) {\n    jdbc.update("UPDATE users SET role = ? WHERE id = ?", role, userId);\n  }\n}\n` }] as RepoFile[]);
    return r.found.find((f) => f.segments.join("/") === "admin/role")!.facts!.guard;
  };
  assert.equal(guardOf("setRole"), "none");
  assert.equal(guardOf("verifyWebhook"), "none");
  assert.equal(guardOf("validateApiKey"), "none");
});
test("3. LOW: NOT_INPUT names only parameters: `const { state } = req.query` is input", () => {
  assert.deepEqual(sinks(`(req, res) => { const { state } = req.query; fetch(state); }`, "js"), ["ssrf"]);
});
test("3. LOW: unclosed exec( floods stay linear and list the route as not fully checked", () => {
  scalesLinearly((n) => { const s = prepare(`(req, res) => { const h = req.query.h;\n` + "exec(".repeat(n) + `}`); return () => handlerSinks(s.code, s.masked, "js"); }, 20000);
  const s = prepare(`(req, res) => { const h = req.query.h; exec("ping " + h`);
  assert.equal(handlerSinks(s.code, s.masked, "js").skipped, "calls_unread");
});
test("3. LOW: an any-method read handler's baseline title says 'reads or changes'", async () => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw5-any-")));
  try {
    const repo = join(tmp, "r");
    const put = (p: string, t: string) => { mkdirSync(dirname(join(repo, p)), { recursive: true }); writeFileSync(join(repo, p), t); };
    put("package.json", JSON.stringify({ name: "x", dependencies: { next: "14.2.0", "@prisma/client": "5.0.0" } }));
    put("pages/api/users/[id].js", `import { prisma } from "../../../lib/db";\nexport default async function handler(req, res) {\n  const user = await prisma.user.findUnique({ where: { id: req.query.id } });\n  res.json({ email: user.email, phone: user.phone });\n}\n`);
    const g = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", repo, ...a]);
    g("init", "-q", "-b", "main"); g("add", "."); g("commit", "-q", "-m", "i");
    const r = await runAppCheck(repo, { env: { XWATCH_BRAIN_URL: "https://brain.example.invalid", XWATCH_HOME: join(tmp, "h"), XWATCH_NO_TIPS: "1" }, iac: false });
    const f = r.findings.find((x) => x.cwe === "CWE-306");
    assert.ok(f, renderReport(r));
    assert.match(f.title, /^This route reads or changes sensitive data/, renderReport(r));
  } finally { rmSync(tmp, { recursive: true, force: true }); }
});
