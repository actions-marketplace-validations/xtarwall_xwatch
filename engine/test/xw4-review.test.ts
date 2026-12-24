/**
 * Fix round for the independent review of PR #22 (REVIEW-XW-PR22.md) and FIX-LIST-XW1 items 9-12, 24 Dec 2026.
 * Principle: a security checker fails closed. When unsure it REPORTS (lower confidence, "~kind") or lists the route under
 * "Not assessed" with why; it never stays silent.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";
import { handlerSinks, type SinkLang } from "../src/mapper/sinks.ts";
import { prepare } from "../src/mapper/source.ts";
import type { RepoFile } from "../src/mapper/files.ts";

function sinks(body: string, lang: SinkLang): string[] {
  const s = prepare(body);
  const r = handlerSinks(s.code, s.masked, lang);
  return r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort();
}
const ms = (fn: () => unknown) => { const t0 = performance.now(); fn(); return performance.now() - t0; };
/** linear, not quadratic: doubling the input must not come near 4x the time (generous margin for a loaded machine). */
function scalesLinearly(make: (n: number) => () => unknown, n: number) {
  make(n / 4)();
  const a = Math.min(ms(make(n)), ms(make(n)));
  const b = Math.min(ms(make(n * 2)), ms(make(n * 2)));
  assert.ok(b < a * 3 + 40, `x2 input took ${b.toFixed(0)} ms vs ${a.toFixed(0)} ms (quadratic?)`);
}
const PKG = JSON.stringify({ name: "x", dependencies: { express: "4.19.2" } });
const files = (o: Record<string, string>): RepoFile[] => Object.entries(o).map(([path, text]) => ({ path, text })) as RepoFile[];

// ---- HIGH 1: a handler body the checks did not read is listed; a JS handler in another repo file is followed one hop
test("HIGH 1: Express controller in another file (ctrl.ping) is followed and reports CWE-78", () => {
  const r = mapFiles(files({
    "package.json": PKG,
    "app.js": `const express = require("express");\nconst ctrl = require("./ctrl");\nconst app = express();\napp.get("/api/ping", ctrl.ping);\napp.listen(3000);\n`,
    "ctrl.js": `const { exec } = require("child_process");\nexports.ping = (req, res) => { const host = req.query.host; exec("ping -c 1 " + host, (e, o) => res.send(o)); };\n`,
  }));
  assert.deepEqual(r.localChecks.map((c) => c.kind), ["cmd_injection"]);
  assert.equal(r.allRoutes[0].facts.guard, "unknown", "the route's facts are unchanged (body still unknown for guards)");
});

test("HIGH 1: require(\"./ctrl\").ping, a named import and a wrapper call are followed too", () => {
  const ctrl = `import { exec } from "child_process";\nexport function ping(req, res) { exec("ping " + req.query.h); }\nexport const fetchIt = async (req, res) => { await fetch(req.query.u); };\n`;
  const r = mapFiles(files({
    "package.json": PKG,
    "ctrl.js": ctrl,
    "app.js": `import express from "express";\nimport { fetchIt } from "./ctrl.js";\nimport * as c from "./ctrl.js";\nconst app = express();\napp.get("/a", require("./ctrl").ping);\napp.get("/b", fetchIt);\napp.get("/c", asyncHandler(c.ping));\n`,
  }));
  const got = r.localChecks.map((c) => `${c.path}:${c.kind}`).sort();
  assert.deepEqual(got, ["/a:cmd_injection", "/b:ssrf", "/c:cmd_injection"]);
});

test("HIGH 1: a handler that cannot be resolved is listed under Not assessed (body_not_read), never passed", () => {
  const r = mapFiles(files({
    "package.json": PKG,
    "app.js": `const express = require("express");\nconst lib = require("some-package");\nconst app = express();\napp.get("/x", lib.handler);\napp.get("/y", wrap(require("./missing").h));\n`,
  }));
  assert.deepEqual(r.localSkipped.map((k) => `${k.path}:${k.reason}`).sort(), ["/x:body_not_read", "/y:body_not_read"]);
});

// ---- HIGH 2: many sink calls in one handler stay linear (tables built once per handler, first hit of a kind is final)
test("HIGH 2: many fetch / readFile calls with a hint word, and the suppressed (null) path, scale linearly", () => {
  const mk = (head: string, line: string) => (n: number) => { const s = prepare(`(req, res) => { ${head}\n` + line.repeat(n) + `}`); return () => handlerSinks(s.code, s.masked, "js"); };
  scalesLinearly(mk(`const allowed = 1; const u = req.query.u;`, `fetch(u);\n`), 2000);
  scalesLinearly(mk(`const basename = 1; const f = req.query.f;`, `fs.readFile(f);\n`), 2000);
  scalesLinearly(mk(`const u = new URL(req.query.u); if (!ALLOWED_HOSTS.includes(u.hostname)) return;`, `fetch(u);\n`), 2000);
  scalesLinearly(mk(`const full = path.resolve(BASE, req.query.f); if (!full.startsWith(BASE)) return;`, `fs.readFile(full);\nconst a = 1;\n`), 2000);
  const big = prepare(`(req, res) => { const allowed = 1; const u = req.query.u;\n` + `fetch(u);\n`.repeat(25000) + `}`);
  assert.ok(ms(() => handlerSinks(big.code, big.masked, "js")) < 1500, "a ~250 KB handler is read well under the per-route budget");
});

// ---- MEDIUM: ALLOWY ReDoS, deny-list names, membership checks that do not guard the call
test("MEDIUM: one long token full of 'allow' stays linear", () => {
  scalesLinearly((n) => { const s = prepare(`(req, res) => { const u = req.query.u; x = ${"allow".repeat(n / 5)};\nfetch(u); }`); return () => handlerSinks(s.code, s.masked, "js"); }, 40000);
});
test("MEDIUM: a deny-list check never clears SSRF", () => {
  assert.deepEqual(sinks(`(req, res) => { const url = req.query.url; const host = new URL(url).hostname; if (DISALLOWED_HOSTS.includes(host)) return res.sendStatus(403); fetch(url); }`, "js"), ["ssrf"]);
  assert.deepEqual(sinks(`(req, res) => { const url = req.query.url; if (unsafeHosts.includes(url)) return; fetch(url); }`, "js"), ["ssrf"]);
});
test("MEDIUM: an allow-list check that does not guard the call gives a weak hit, not silence", () => {
  assert.deepEqual(sinks(`(req, res) => { const url = req.query.url; if (ALLOWED.includes(url)) console.log("ok"); fetch(url); }`, "js"), ["~ssrf"]);
  assert.deepEqual(sinks(`func h(w http.ResponseWriter, r *http.Request) {\n\tu := r.URL.Query().Get("u")\n\tif allowedHosts[u] { log.Print(u) }\n\thttp.Get(u)\n}`, "go"), ["~ssrf"]);
  // XW5 contract: a guard never clears a hit, it only makes it Possible (a positive block, negated checks that exit)
  assert.deepEqual(sinks(`(req, res) => { const u = new URL(req.query.u); if (ALLOWED_HOSTS.includes(u.hostname)) {\n  fetch(u);\n} }`, "js"), ["~ssrf"]);
  assert.deepEqual(sinks(`def f():\n    url = request.args.get("u")\n    if urlparse(url).hostname not in ALLOWED_HOSTS:\n        abort(400)\n    requests.get(url)\n`, "python"), ["~ssrf"]);
  assert.deepEqual(sinks(`get "/x" do\n  uri = URI(params[:u])\n  halt 400 unless ALLOWED_HOSTS.include?(uri.host)\n  Net::HTTP.get_response(uri)\nend\n`, "ruby"), ["~ssrf"]);
  assert.deepEqual(sinks(`(req, res) => { const u = new URL(req.query.u); if (a && !ALLOWED_HOSTS.includes(u.hostname)) return; fetch(u); }`, "js"), ["~ssrf"]);
});

// ---- FIX-LIST 9 + LOW: base-folder checks count only when they really guard; a reassigned basename name carries input
test("FIX-LIST 9: startsWith with a literal or on an unresolved path is weak, never silence", () => {
  assert.deepEqual(sinks(`(req, res) => { const f = req.query.f; if (!f.startsWith("/")) return; fs.readFile(f); }`, "js"), ["~path_traversal"]);
  assert.deepEqual(sinks(`(req, res) => { const f = req.query.f; if (!f.startsWith(UPLOADS)) return; fs.readFile(f); }`, "js"), ["~path_traversal"]);
  assert.deepEqual(sinks(`(req, res) => { const f = path.resolve(BASE, req.query.f); if (f.startsWith(BASE)) log(f); fs.readFile(f); }`, "js"), ["~path_traversal"]);
  assert.deepEqual(sinks(`(req, res) => { const f = path.resolve(BASE, req.query.f); if (!f.startsWith(BASE)) return; fs.readFile(f); }`, "js"), ["~path_traversal"]);
  assert.deepEqual(sinks(`func h(w http.ResponseWriter, r *http.Request) {\n\tp := filepath.Clean(filepath.Join(base, r.URL.Query().Get("f")))\n\tif !strings.HasPrefix(p, base) {\n\t\treturn\n\t}\n\tos.ReadFile(p)\n}`, "go"), ["~path_traversal"]);
});
test("LOW: a basename name reassigned with raw input is reported", () => {
  assert.deepEqual(sinks(`(req, res) => { let f = path.basename(req.query.a); f = req.query.b; fs.readFile(f); }`, "js"), ["~path_traversal"]);
  assert.deepEqual(sinks(`(req, res) => { const f = path.basename(req.query.a); fs.readFile(f); }`, "js"), ["~path_traversal"]);
});

// ---- MEDIUM: explicit `sh -c` on every pack; require("child_process").exec; promisified exec; Kotlin without `new`
test("MEDIUM: explicit shell -c forms and other exec spellings report CWE-78", () => {
  assert.deepEqual(sinks(`(req, res) => { const x = req.query.x; spawn("sh", ["-c", x]); }`, "js"), ["cmd_injection"]);
  assert.deepEqual(sinks(`(req, res) => { execFile("bash", ["-c", req.query.x]); }`, "js"), ["cmd_injection"]);
  assert.deepEqual(sinks(`(req, res) => { require("child_process").exec("ping " + req.query.h); }`, "js"), ["cmd_injection"]);
  assert.deepEqual(sinks(`async (req, res) => { const h = req.query.h; await execAsync("ping " + h); }`, "js"), ["cmd_injection"]);
  assert.deepEqual(sinks(`def f():\n    h = request.args.get("h")\n    subprocess.run(["sh", "-c", "ping " + h])\n`, "python"), ["cmd_injection"]);
  assert.deepEqual(sinks(`get "/x" do\n  h = params[:h]\n  system("sh", "-c", "ping " + h)\nend\n`, "ruby"), ["cmd_injection"]);
  // still clean: argv arrays without a shell
  assert.deepEqual(sinks(`(req, res) => { spawn("ping", ["-c", "1", req.query.h]); }`, "js"), []);
  assert.deepEqual(sinks(`def f():\n    h = request.args.get("h")\n    subprocess.run(["ping", "-c", "1", h])\n`, "python"), []);
});
test("FIX-LIST 11: Ruby one argument is argv only as a whole array literal; a shell array still counts", () => {
  assert.deepEqual(sinks(`get "/x" do\n  h = params[:h]\n  system(["ping", h].join(" "))\nend\n`, "ruby"), ["cmd_injection"]);
  assert.deepEqual(sinks(`get "/x" do\n  h = params[:h]\n  system(["sh", "-c", "ping " + h])\nend\n`, "ruby"), ["cmd_injection"]);
  assert.deepEqual(sinks(`get "/x" do\n  h = params[:h]\n  system(["ping", h])\nend\n`, "ruby"), []);
});
test("MEDIUM: Kotlin constructors without `new` (ProcessBuilder, URL, File); FIX-LIST 10 two-statement Java URL", () => {
  assert.deepEqual(sinks(`fun ping(@RequestParam host: String): String { val p = ProcessBuilder("sh", "-c", "ping " + host).start(); return "" }`, "jvm"), ["cmd_injection"]);
  assert.deepEqual(sinks(`fun preview(@RequestParam url: String): String { return URL(url).readText() }`, "jvm"), ["ssrf"]);
  assert.deepEqual(sinks(`get("/f") { val name = call.parameters["n"]; File("/srv/" + name).readText() }`, "jvm"), ["path_traversal"]);
  assert.deepEqual(sinks(`public String f(@RequestParam String url) throws Exception { URL u = new URL(url); InputStream in = u.openStream(); return ""; }`, "jvm"), ["ssrf"]);
  assert.deepEqual(sinks(`public String f(@RequestParam String url) throws Exception { URL u = new URL(url); return u.getHost(); }`, "jvm"), []);
});
