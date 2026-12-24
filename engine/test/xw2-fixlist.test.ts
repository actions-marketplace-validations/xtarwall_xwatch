/**
 * Fix round for the XW1 local checks (automatic commit security reviews, 24 Dec 2026): one test per item. Principle:
 * a security checker fails closed. When unsure it REPORTS (lower confidence) or lists the route under "Not assessed"
 * with why; it never stays silent.
 *
 *   1. JVM: a route that answers every method is decided for every method (the weakest answer wins).
 *   2. Python: the handler's own name is never read as a guard.
 *   3. map.ts: the framework label stays linear on a huge blank-line file.
 *   4. sinks.ts: the Go assignment reader is bounded and anchored; Go `if x, err := ...;` still carries taint.
 *   5. CWE-22: normalize / realpath alone never clears a path; only a guard tied to the sink's argument does.
 *   6. CWE-918: only an allow-list membership check of the URL, before the call, clears it; words and strings do not.
 *   7. Handlers the checks do not read come back as skipped and show under "Not assessed".
 *   8. No cap on tainted names; the taint reader stays linear.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mapFiles, packFramework } from "../src/mapper/map.ts";
import { mapJvm } from "../src/mapper/lang/jvm/index.ts";
import { handlerSinks, MAX_HANDLER_BYTES, type SinkLang } from "../src/mapper/sinks.ts";
import { prepare } from "../src/mapper/source.ts";
import { runAppCheck, renderReport, localFindings, weakNote } from "../src/app/check-app.ts";
import type { RepoFile } from "../src/mapper/files.ts";

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-xw2-")));
after(() => rmSync(tmp, { recursive: true, force: true }));

/** handler text -> sink kinds (with "~" for a lower-confidence hit). Uses the same comment / string masking as the packs. */
function sinks(body: string, lang: SinkLang): string[] {
  const s = prepare(body);
  const r = handlerSinks(s.code, s.masked, lang);
  return r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort();
}
const ms = (fn: () => unknown) => { const t0 = performance.now(); fn(); return performance.now() - t0; };
/** linear, not quadratic: doubling the input must not come near 4x the time (generous margin for a loaded machine). */
function scalesLinearly(make: (n: number) => () => unknown, n: number) {
  make(n / 4)(); // warm up
  const a = Math.min(ms(make(n)), ms(make(n)));
  const b = Math.min(ms(make(2 * n)), ms(make(2 * n)));
  assert.ok(b < a * 3 + 60, `time(2n)=${b.toFixed(1)} ms vs time(n)=${a.toFixed(1)} ms: grows faster than linear`);
}

/* ------------------------------------------------------------------ 1. JVM any-method ------------------------------------------------------------------ */
const POM = { path: "pom.xml", text: `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>` };
const chain = (rules: string) => ({ path: "src/main/java/x/Sec.java", text: `package x;\nimport org.springframework.http.HttpMethod;\n@Configuration\npublic class Sec {\n  @Bean SecurityFilterChain f(HttpSecurity http) throws Exception {\n    http.authorizeHttpRequests(a -> a${rules});\n    return http.build();\n  }\n}\n` });
const CTRL = { path: "src/main/java/x/C.java", text: `package x;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class C {\n  @RequestMapping("/x")\n  public String x() { return "x"; }\n}\n` };
const jvmGuard = (files: RepoFile[]) => {
  const r = mapJvm(files);
  const hit = r.found.find((f) => f.segments.join("/") === "x");
  assert.ok(hit, `route /x not mapped: ${r.found.map((f) => f.method + " /" + f.segments.join("/")).join(", ")}`);
  return hit.facts!.guard;
};

test("1. JVM: POST-only authenticated matcher + anyRequest().permitAll() leaves an any-method route open (none)", () => {
  assert.equal(jvmGuard([POM, chain(`.requestMatchers(HttpMethod.POST, "/x").authenticated().anyRequest().permitAll()`), CTRL]), "none");
});
test("1. JVM: every method authenticated still reads as signed in", () => {
  assert.notEqual(jvmGuard([POM, chain(`.anyRequest().authenticated()`), CTRL]), "none");
});

/* ------------------------------------------------------------------ 2. Python own name ------------------------------------------------------------------ */
for (const name of ["verify_webhook", "get_current_user", "validate_api_key"]) {
  test(`2. Python: an unguarded handler named ${name} reads as guard "none"`, () => {
    const r = mapFiles([
      { path: "requirements.txt", text: "flask\n" },
      { path: "app.py", text: `from flask import Flask, request\napp = Flask(__name__)\n\n@app.post("/hooks/x")\ndef ${name}():\n    data = request.get_json()\n    return {"ok": True}\n` },
    ]);
    const route = r.summary.routes.find((x) => r.handles.get(x.h)?.path === "/hooks/x");
    assert.ok(route, "route not mapped");
    assert.equal(route.guard, "none");
  });
}

/* ------------------------------------------------------------------ 3. framework label ------------------------------------------------------------------ */
test("3. framework label: a huge blank-line file stays linear, and a later file still names the framework", () => {
  const files = (n: number): RepoFile[] => [{ path: "a.py", text: "\n".repeat(n) + "x = 1\n" }, { path: "z.py", text: "from flask import Flask\n" }];
  assert.equal(packFramework(files(1000), "python"), "Flask");
  scalesLinearly((n) => () => packFramework(files(n), "python"), 30_000);
  assert.ok(ms(() => packFramework(files(64 * 1024), "python")) < 2000);
});

/* ------------------------------------------------------------------ 4. Go assignment reader ------------------------------------------------------------------ */
test("4. Go: the assignment reader stays linear on a long comma list with no '='", () => {
  const body = (n: number) => `func h(w http.ResponseWriter, r *http.Request) {\n\tx := r.FormValue("x")\n\t${"a , ".repeat(n)}b\n}\n`;
  scalesLinearly((n) => () => sinks(body(n), "go"), 20_000);
});
test("4. Go: taint set in an if-init statement still reaches the sink", () => {
  assert.deepEqual(sinks(`func h(w http.ResponseWriter, r *http.Request) {\n\tif u, err := url.Parse(r.URL.Query().Get("u")); err == nil {\n\t\thttp.Get(u.String())\n\t}\n}\n`, "go"), ["ssrf"]);
});

/* ------------------------------------------------------------------ 5. path traversal ------------------------------------------------------------------ */
test("5. CWE-22: normalize alone does not clear the path (reported, lower confidence)", () => {
  assert.deepEqual(sinks(`(req, res) => {\n  const p = path.normalize(req.query.f);\n  fs.readFile(p, () => {});\n}`, "js"), ["~path_traversal"]);
  assert.deepEqual(sinks(`def h():\n    p = os.path.realpath(request.args["f"])\n    return open(p).read()\n`, "python"), ["~path_traversal"]);
});
test("5. CWE-22 (XW5 contract): a prefix check on the same variable, before the call, makes it Possible, never silent", () => {
  assert.deepEqual(sinks(`(req, res) => {\n  const full = path.resolve(BASE, req.query.f);\n  if (!full.startsWith(BASE)) return res.status(400).end();\n  fs.readFile(full, () => {});\n}`, "js"), ["~path_traversal"]);
});
test("5. CWE-22 (XW5 contract): basename on the argument (or its variable) makes it Possible, never silent", () => {
  assert.deepEqual(sinks(`(req, res) => {\n  res.sendFile(path.join(BASE, path.basename(req.query.f)));\n}`, "js"), ["~path_traversal"]);
  assert.deepEqual(sinks(`def h():\n    name = secure_filename(request.args["f"])\n    return open(os.path.join(BASE, name)).read()\n`, "python"), ["~path_traversal"]);
});
test("5. CWE-22: a guard on ANOTHER variable is not tied to the sink: reported, lower confidence", () => {
  assert.deepEqual(sinks(`(req, res) => {\n  const a = req.query.a;\n  const b = req.query.b;\n  if (!a.startsWith(BASE)) return;\n  fs.readFile(b, () => {});\n}`, "js"), ["~path_traversal"]);
});
test("5. CWE-22: a prefix check AFTER the call does not count", () => {
  assert.deepEqual(sinks(`(req, res) => {\n  const p = req.query.f;\n  fs.readFile(p, () => {});\n  if (!p.startsWith(BASE)) return;\n}`, "js"), ["~path_traversal"]);
});

/* ------------------------------------------------------------------ 6. SSRF ------------------------------------------------------------------ */
test("6. CWE-918: an ALLOWED_* name that is never checked against the URL does not clear it", () => {
  assert.deepEqual(sinks(`async (req, res) => {\n  const ALLOWED_ORIGIN = "https://a.example";\n  res.set("x", ALLOWED_ORIGIN);\n  await fetch(req.query.url);\n}`, "js"), ["~ssrf"]);
});
test("6. CWE-918: allow-list words inside a string never count", () => {
  assert.deepEqual(sinks(`async (req, res) => {\n  const msg = "host is not on the allowlist";\n  await fetch(req.query.url);\n}`, "js"), ["ssrf"]);
});
test("6. CWE-918: a membership check AFTER the call does not count", () => {
  assert.deepEqual(sinks(`async (req, res) => {\n  const u = new URL(req.query.url);\n  const r = await fetch(u);\n  if (!ALLOWED_HOSTS.includes(u.hostname)) return;\n}`, "js"), ["~ssrf"]);
});
test("6. CWE-918: a membership check of a different value does not count", () => {
  assert.deepEqual(sinks(`async (req, res) => {\n  const a = req.query.a;\n  const u = req.query.url;\n  if (!ALLOWED_HOSTS.includes(a)) return;\n  await fetch(u);\n}`, "js"), ["~ssrf"]);
});
test("6. CWE-918 (XW5 contract): membership of the URL's host before the call makes it Possible, never silent (JS, Python, Go, PHP)", () => {
  assert.deepEqual(sinks(`async (req, res) => {\n  const u = new URL(req.query.url);\n  if (!ALLOWED_HOSTS.includes(u.hostname)) return;\n  await fetch(u);\n}`, "js"), ["~ssrf"]);
  assert.deepEqual(sinks(`def h():\n    url = request.args["u"]\n    if urlparse(url).hostname not in SAFE_HOSTS:\n        abort(400)\n    return requests.get(url).text\n`, "python"), ["~ssrf"]);
  assert.deepEqual(sinks(`func h(w http.ResponseWriter, r *http.Request) {\n\tu, err := url.Parse(r.FormValue("u"))\n\tif err != nil || !allowedHosts[u.Hostname()] {\n\t\treturn\n\t}\n\thttp.Get(u.String())\n}\n`, "go"), ["~ssrf"]);
  assert.deepEqual(sinks(`function h($request) {\n  $u = $request->input('u');\n  if (!in_array(parse_url($u, PHP_URL_HOST), self::ALLOWED_HOSTS)) abort(400);\n  return Http::get($u);\n}`, "php"), ["~ssrf"]);
});
test("6. CWE-918: the allow-list readers stay linear on hostile identifier chains", () => {
  const body = (n: number) => `async (req, res) => {\n  const u = req.query.url;\n  x = ${"a.".repeat(n)}b;\n  await fetch(u);\n}`;
  scalesLinearly((n) => () => sinks(body(n), "js"), 20_000);
});

/* ------------------------------------------------------------------ 7. skipped, never silent ------------------------------------------------------------------ */
test("7. a handler over the size cap, or with misaligned text, comes back skipped", () => {
  const big = "x".repeat(MAX_HANDLER_BYTES + 1);
  assert.equal(handlerSinks(big, big, "js").skipped, "too_large");
  assert.equal(handlerSinks("abc", "ab", "js").skipped, "unreadable");
  assert.equal(handlerSinks("const a = 1", "const a = 1", "js").skipped, undefined);
});
test("7. mapFiles lists a too-large handler in localSkipped", () => {
  const huge = `  const pad = [${"1,".repeat(MAX_HANDLER_BYTES / 2 + 10)}];\n`;
  const r = mapFiles([
    { path: "package.json", text: JSON.stringify({ dependencies: { express: "^4.21.0" } }) },
    { path: "app.js", text: `const express = require("express");\nconst app = express();\napp.post("/big", (req, res) => {\n${huge}  res.end();\n});\napp.listen(3000);\n` },
  ]);
  assert.deepEqual(r.localSkipped.map((s) => `${s.method} ${s.path} ${s.reason}`), ["POST /big too_large"]);
});
test("7 + 5/6. the report lists a skipped handler under Not assessed and shows weak hits as medium", async () => {
  const repo = join(tmp, "repo7");
  mkdirSync(repo, { recursive: true }); writeFileSync(join(repo, "README.md"), "x\n");
  const g = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", repo, ...a]);
  g("init", "-q", "-b", "main"); g("add", "."); g("commit", "-q", "-m", "init");
  const mapper = {
    last: {
      coverage: [],
      localChecks: [{ kind: "ssrf" as const, method: "GET", path: "/p", file: "app.js", line: 3, weak: true }],
      localSkipped: [{ method: "POST", path: "/big", file: "app.js", line: 9, reason: "too_large" }],
    },
    async map() { return { framework: "express" as const, routes: [{ method: "GET", path: "/p", file: "app.js", line: 3, guard: "none" as const, touches: [] }, { method: "POST", path: "/big", file: "app.js", line: 9, guard: "none" as const, touches: [] }] }; },
  };
  const r = await runAppCheck(repo, { env: { XWATCH_BRAIN_URL: "https://brain.example.invalid", XWATCH_HOME: join(tmp, "home7"), XWATCH_NO_TIPS: "1" }, mapper, iac: false } as never);
  const na = r.notAssessed.find((a) => a.path === "/big");
  assert.ok(na && /over 256 KB/.test(na.reason), renderReport(r));
  const f = r.findings.find((x) => x.cwe === "CWE-918");
  assert.ok(f && f.sev === "medium" && f.title.includes(weakNote()), renderReport(r));
  assert.equal(r.picture.routes, 2, "a skipped, summarised route is not counted twice");
});

/* ------------------------------------------------------------------ 8. taint names ------------------------------------------------------------------ */
test("8. no cap on tainted names: the 100th name in a chain still reaches the shell", () => {
  const chainOf = (n: number) => `(req, res) => {\n  const v0 = req.query.h;\n${Array.from({ length: n }, (_, i) => `  const v${i + 1} = v${i};`).join("\n")}\n  exec("ping " + v${n});\n}`;
  assert.deepEqual(sinks(chainOf(100), "js"), ["cmd_injection"]);
});
test("8. the taint reader stays linear with many tainted names", () => {
  const many = (n: number) => `(req, res) => {\n  const v0 = req.query.h;\n${Array.from({ length: n }, (_, i) => `  const v${i + 1} = v0;`).join("\n")}\n  exec("ping " + v${n});\n}`;
  scalesLinearly((n) => () => sinks(many(n), "js"), 1500);
});

test("localFindings: a weak hit is medium with the Possible note and the check's file:line; a full hit stays high", () => {
  const [weak, full] = localFindings([
    { kind: "path_traversal", method: "GET", path: "/a", file: "a.js", line: 1, weak: true, guard: "a.js:7" },
    { kind: "path_traversal", method: "GET", path: "/b", file: "a.js", line: 2 },
  ]);
  assert.equal(weak.sev, "medium"); assert.ok(weak.title.endsWith("Possible: a check was seen at a.js:7; confirm it covers this call."), weak.title);
  assert.equal(full.sev, "high"); assert.ok(!full.title.includes("Possible:"));
});
