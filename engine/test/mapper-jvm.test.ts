/**
 * The JVM language pack (engine/src/mapper/lang/jvm): a Spring Boot app (Java + Kotlin controllers, Spring Security URL
 * rules and method security, Maven) and a Ktor app (routing, route(), authenticate { }, rateLimit { }, Route
 * extensions, Gradle Kotlin DSL + version catalog) under engine/test/fixtures/jvm/<name>/ are copied into a temp git
 * repo and mapped through the real confinement path.
 *
 *   • golden: summary, handle map and coverage match <name>.golden.json (UPDATE_GOLDEN=1 rewrites them);
 *   • every route accounted for: each line marked `// @route` is a summarised route or a not-understood entry;
 *   • planted weak spots carry the facts the brain's rules fire on, and their safe twins carry the facts that keep them
 *     quiet (checked on the facts, which are public; the rules themselves live in the brain);
 *   • the summary still validates under schema v1 (framework "unknown"), and only coded values leave;
 *   • the lexer: comments (nested in Kotlin), text blocks, raw strings and templates never drive discovery; hostile
 *     input stays fast; build output, tool caches and test sources are never read; client code is never a route.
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
import { prepareJvm } from "../src/mapper/lang/jvm/source.ts";
import { JVM_DEP_TAGS } from "../src/mapper/lang/jvm/manifest.ts";
import { matchPattern } from "../src/mapper/lang/jvm/index.ts";
import { COVERAGE_REASONS } from "../src/mapper/types.ts";
import { AUTH_KINDS, AUTH_PROVIDERS, DATA_STORES, DEPLOY_HINTS, DEPS, FRAMEWORKS, HANDLE_RE, METHODS, SEGMENT_TAGS, TOUCHES, TRI } from "../src/mapper/summary-v1.ts";
import { DEPS as WIRE_DEPS } from "../src/brain/schema-v1.ts";
import { buildSummary } from "../src/brain/payload.ts";
import { validateSummary, SCHEMA_VERSION } from "../src/brain/schema-v1.ts";
import { assertSummaryBody } from "../src/store/context-port.ts";
import type { MapResult } from "../src/mapper/map.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "fixtures", "jvm");
const NAMES = ["spring", "ktor"];
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-mapper-jvm-")));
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
  if (!r) { r = await mapRepo(repoFrom(`jvm-${name}`, name)); mapped.set(name, r); }
  return r;
}
function factsOf(r: MapResult, method: string, path: string) {
  for (const [h, t] of r.handles) if (t.method === method && t.path === path) return r.summary.routes.find((x) => x.h === h)!;
  assert.fail(`route ${method} ${path} not mapped; have: ${[...r.handles.values()].map((t) => `${t.method} ${t.path}`).join(", ")}`);
}

for (const name of NAMES) {
  test(`jvm mapper golden: ${name}`, async () => {
    const r = await mapFixture(name);
    const goldenPath = join(FIX, `${name}.golden.json`);
    const got = JSON.parse(JSON.stringify(local(r)));
    if (process.env.UPDATE_GOLDEN === "1") writeFileSync(goldenPath, JSON.stringify(got, null, 2) + "\n");
    assert.deepEqual(got, JSON.parse(readFileSync(goldenPath, "utf8")));
    assertCodedOnly(r.summary);
    assert.equal(r.summary.app.framework, "unknown", "schema v1 has no JVM framework names");
  });

  test(`jvm mapper: every route accounted for (${name})`, async () => {
    const r = await mapFixture(name);
    const marked = new Set<string>();
    for (const f of walk(join(FIX, name))) {
      readFileSync(join(FIX, name, f), "utf8").split("\n").forEach((l, i) => { if (/\/\/\s*@route\b/.test(l)) marked.add(`${f}:${i + 1}`); });
    }
    const seen = new Set<string>([...r.handles.values()].map((h) => `${h.file}:${h.line}`));
    for (const c of r.coverage) seen.add(`${c.file}:${c.line}`);
    assert.deepEqual([...seen].sort(), [...marked].sort());
    assert.equal(r.stats.summarised + r.stats.notUnderstood, r.stats.candidates);
    for (const c of r.coverage) assert.ok((COVERAGE_REASONS as readonly string[]).includes(c.reason));
  });

  test(`jvm mapper → L1 payload builder: schema v1 accepts it, coded values only (${name})`, async () => {
    const m = createAppMapper();
    const raw = await m.map(repoFrom(`jvm-l1-${name}`, name));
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
    assert.ok(!/public |class |fun |import |\.java\b|\.kt\b|@\w+Mapping|call\./.test(built.body));
  });
}

/* The facts each planted weak spot and its safe twin carry (the brain's rules fire on these facts). */
const EXPECT: [string, string, string, Record<string, unknown>][] = [
  // Spring (Spring Security URL rules + method security)
  ["spring", "POST", "/api/billing/charge", { guard: "none", touches: ["money"], validatesInput: "no", idempotency: "no" }],
  ["spring", "POST", "/api/billing/topup", { guard: "session", touches: ["money"], validatesInput: "yes", idempotency: "yes" }],
  ["spring", "POST", "/webhooks/stripe-unsigned", { guard: "none", touches: ["money", "webhook"], idempotency: "no" }],
  ["spring", "POST", "/webhooks/stripe", { guard: "signature", idempotency: "yes" }],
  ["spring", "GET", "/api/customers/:id", { guard: "session", ownerCheck: "no", touches: ["personal_data"] }],
  ["spring", "GET", "/api/customers/:id/profile", { guard: "session", ownerCheck: "yes" }],
  ["spring", "POST", "/api/assist", { guard: "session", touches: ["ai_call"], rateLimited: "no", validatesInput: "yes" }],
  ["spring", "POST", "/auth/login", { touches: ["personal_data", "credentials"], rateLimited: "no" }],
  ["spring", "DELETE", "/admin/users/:id", { guard: "session" }],
  ["spring", "DELETE", "/admin/sessions/:sid", { guard: "admin" }],
  ["spring", "GET", "/admin/stats", { guard: "admin" }],
  ["spring", "POST", "/api/orders/:id/refund", { guard: "session", ownerCheck: "no", touches: ["money"], idempotency: "no" }],
  ["spring", "POST", "/api/orders/:id/cancel", { guard: "session", ownerCheck: "yes", touches: ["money"], idempotency: "yes" }],
  ["spring", "GET", "/api/orders/by-id/:id", { guard: "session", ownerCheck: "yes" }],
  ["spring", "GET", "/health", { guard: "none", touches: [] }],
  // Ktor
  ["ktor", "GET", "/", { guard: "none", touches: [] }],
  ["ktor", "POST", "/api/ask", { guard: "none", touches: ["ai_call"], validatesInput: "no" }],
  ["ktor", "POST", "/api/ask-member", { guard: "session", touches: ["ai_call"], rateLimited: "yes" }],
  ["ktor", "GET", "/api/profiles/:pid", { guard: "none", touches: ["personal_data"] }],
  ["ktor", "POST", "/api/orders/:id/refund", { guard: "session", ownerCheck: "no", touches: ["money"], idempotency: "no" }],
  ["ktor", "POST", "/api/orders/:id/cancel", { guard: "session", ownerCheck: "yes", touches: ["money"], idempotency: "yes" }],
  ["ktor", "DELETE", "/api/admin/users/:uid", { guard: "admin" }],
];
test("jvm mapper: planted weak spots and safe twins carry the right facts", async () => {
  for (const [name, method, path, want] of EXPECT) {
    const f = factsOf(await mapFixture(name), method, path) as unknown as Record<string, unknown>;
    for (const [k, v] of Object.entries(want)) assert.deepEqual(f[k], v, `${name} ${method} ${path}: ${k}`);
  }
});

test("jvm mapper: coverage says why (HEAD, any method, constant path, websocket, type-safe resource, uncalled Route extension)", async () => {
  const why = (r: MapResult) => r.coverage.map((c) => `${c.file.split("/").pop()}:${c.reason}${c.method ? ":" + c.method : ""}`).sort();
  assert.deepEqual(why(await mapFixture("spring")), ["BillingController.java:unsupported_method:HEAD", "CustomerController.java:dynamic_path:GET", "LegacyController.java:any_method"]);
  assert.deepEqual(why(await mapFixture("ktor")), ["Application.kt:dynamic_path:GET", "Application.kt:unsupported_method:WEBSOCKET", "Routes.kt:mount_unresolved:GET"]);
});

test("jvm mapper: dependency tags only (never artifact names or versions); app facts from manifests", async () => {
  for (const name of NAMES) {
    const r = await mapFixture(name);
    assert.deepEqual(r.summary.deps, ["stripe", "openai", "pg"]);
    assert.deepEqual(r.summary.app, { framework: "unknown", frameworkMajor: 0, auth: "session", authProvider: "custom", dataStore: "postgres", deployHint: "unknown" });
    const built = buildSummary(toRawAppFacts(r), { repoTag: "c".repeat(32) });
    assert.deepEqual(built.summary.deps, ["stripe", "openai"]); // pg is a local-only tag
    assert.ok(!/springframework|ktor|stripe-java|openai-java|postgresql|twilio|28\.2\.0|3\.0\.3/.test(built.body));
  }
});

test("jvm mapper: every dependency tag is a wire or local DEPS member", () => {
  const known = new Set<string>([...WIRE_DEPS, ...DEPS]);
  for (const [re, t] of JVM_DEP_TAGS) assert.ok(known.has(t), `${re} -> ${t} is in no DEPS list`);
});

test("jvm mapper canary: planted secrets, names, comments and identifiers never reach the summary or the payload", async () => {
  const planted = [
    "sk-" + "live" + "Zq7xP2mN8vB4cL1kJ9hG6fD3",
    "AKIA" + "QZ7X2M8V4B6N1K9J",
    "acme-corp-internal", "zebracanary", "wombat-canary", "quokkaCanaryHandler", "CANARY_COMMENT_ZQX", "globex-billing-team",
  ];
  const dir = repoFrom("jvm-canary", null, (d) => {
    writeFileSync(join(d, "pom.xml"), `<project><dependencies><dependency><groupId>com.acme</groupId><artifactId>acme-corp-internal</artifactId></dependency>`
      + `<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>\n`);
    mkdirSync(join(d, "src/main/java/x"), { recursive: true });
    writeFileSync(join(d, "src/main/java/x/C.java"), [
      `package x;`,
      `// CANARY_COMMENT_ZQX ${planted[0]}`,
      `import org.springframework.web.bind.annotation.*;`,
      `@RestController`,
      `public class C {`,
      `  private static final String KEY = "${planted[1]}";`,
      `  /** globex-billing-team */`,
      `  @PostMapping("/acme-corp-internal/zebracanary/{id}")`,
      `  public String quokkaCanaryHandler(@PathVariable String id) { return KEY + "globex-billing-team"; }`,
      `  @GetMapping("/acme-corp/wombat-canary")`,
      `  public String other() { return "${planted[0]}"; }`,
      `}`,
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

test("jvm mapper: build output, tool caches and test sources are never read", async () => {
  const ctl = (p: string) => `import org.springframework.web.bind.annotation.*;\n@RestController\nclass C {\n  @PostMapping("${p}")\n  public String h() { return "x"; }\n}\n`;
  const dir = repoFrom("jvm-deny", null, (d) => {
    writeFileSync(join(d, "build.gradle.kts"), `dependencies { implementation("org.springframework.boot:spring-boot-starter-web:3.4.1") }\n`);
    mkdirSync(join(d, "src/main/java/a"), { recursive: true });
    writeFileSync(join(d, "src/main/java/a/Real.java"), ctl("/real"));
    for (const p of ["target/classes/a/Gen.java", "build/generated/a/Gen.java", "app/build/tmp/a/Gen.kt", ".gradle/x/Gen.java",
      "src/test/java/a/RealTest.java", "src/integrationTest/kotlin/a/Flow.kt", "src/main/java/a/RealTests.java", "src/main/java/a/RealIT.java"]) {
      mkdirSync(join(d, dirname(p)), { recursive: true });
      writeFileSync(join(d, p), ctl("/never"));
    }
  });
  const r = await mapRepo(dir);
  assert.deepEqual([...r.handles.values()].map((h) => `${h.method} ${h.path} ${h.file}`), ["POST /real src/main/java/a/Real.java"]);
  assert.equal(r.coverage.length, 0);
});

test("jvm mapper: client code (Feign, Retrofit, the Ktor client, Android) is never a route", () => {
  const r = mapFiles([
    { path: "build.gradle.kts", text: `dependencies { implementation("com.squareup.retrofit2:retrofit:2.11.0"); implementation("io.ktor:ktor-client-core:3.0.3") }\n` },
    { path: "app/src/main/java/a/Api.java", text: `import retrofit2.http.GET;\ninterface Api {\n  @GET("/users/{id}")\n  Call<User> user(@Path("id") String id);\n}\n` },
    { path: "app/src/main/kotlin/a/Net.kt", text: `import io.ktor.client.*\nsuspend fun f(client: HttpClient) {\n  client.get("/x") { }\n  get("/y") { }\n}\n` },
  ]);
  assert.equal(r.summary.routes.length, 0);
  assert.equal(r.coverage.length, 0);
});

test("spring security: rule order, ambiguity and unread configs never give a false 'none'", () => {
  const app = (security: string, extra: { path: string; text: string }[] = []) => mapFiles([
    { path: "pom.xml", text: `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>` },
    { path: "src/main/java/a/S.java", text: security },
    { path: "src/main/java/a/C.java", text: `import org.springframework.web.bind.annotation.*;\n@RestController\npublic class C {\n  @GetMapping("/open/{id}") public String a(@PathVariable String id) { return "x"; }\n  @GetMapping("/open/special") public String b() { return "x"; }\n}\n` },
    ...extra,
  ]);
  const guard = (r: MapResult, p: string) => factsOf(r, "GET", p).guard;
  const chain = (rules: string) => `@Configuration\nclass S {\n  @Bean SecurityFilterChain f(HttpSecurity http) throws Exception {\n    http.authorizeHttpRequests(a -> a${rules});\n    return http.build();\n  }\n}\n`;
  // first match wins
  let r = app(chain(`.requestMatchers("/open/**").permitAll().anyRequest().authenticated()`));
  assert.equal(guard(r, "/open/:id"), "none");
  r = app(chain(`.anyRequest().authenticated().requestMatchers("/open/**").permitAll()`));
  assert.equal(guard(r, "/open/:id"), "session");
  // a literal rule that covers only SOME values of a path parameter, deciding differently: unknown
  r = app(chain(`.requestMatchers("/open/special").authenticated().requestMatchers("/open/*").permitAll()`));
  assert.equal(guard(r, "/open/:id"), "unknown");
  assert.equal(guard(r, "/open/special"), "session");
  // a non-literal matcher before the match: unknown
  r = app(chain(`.requestMatchers(PUBLIC).authenticated().requestMatchers("/open/**").permitAll()`));
  assert.equal(guard(r, "/open/:id"), "unknown");
  // security on the classpath, no readable chain (default: everything signed in): never "none"
  r = app(`class S {}\n`);
  assert.equal(guard(r, "/open/:id"), "unknown");
  // two chains, or the Kotlin DSL: not read, never "none"
  r = app(chain(`.anyRequest().permitAll()`) + chain(`.anyRequest().permitAll()`).replace("class S", "class T"));
  assert.equal(guard(r, "/open/:id"), "unknown");
  r = app(`class S { fun f(http: HttpSecurity) { http { authorizeHttpRequests { authorize(anyRequest, permitAll) } } } }\n`);
  assert.equal(guard(r, "/open/:id"), "unknown");
  // @PreAuthorize without @EnableMethodSecurity is not enforced: it blocks a "none" but gives no guard
  r = app(chain(`.anyRequest().permitAll()`), [{ path: "src/main/java/a/D.java", text: `import org.springframework.web.bind.annotation.*;\n@RestController\nclass D {\n  @PreAuthorize("hasRole('ADMIN')")\n  @GetMapping("/d") public String d() { return "x"; }\n}\n` }]);
  assert.equal(guard(r, "/d"), "unknown");
});

test("spring path patterns: **, *, {var}, {*rest} against route templates", () => {
  const seg = (p: string) => p.split("/").filter(Boolean);
  assert.equal(matchPattern("/admin/**", seg("/admin/users/:id")), "full");
  assert.equal(matchPattern("/admin/*", seg("/admin/users/:id")), "none");
  assert.equal(matchPattern("/admin/*", seg("/admin/:id")), "full");
  assert.equal(matchPattern("/api/orders/mine", seg("/api/orders/:id")), "partial");
  assert.equal(matchPattern("/api/{x}/b", seg("/api/a/b")), "full");
  assert.equal(matchPattern("/files/{*rest}", seg("/files/a/b/c")), "full");
  assert.equal(matchPattern("/*.html", seg("/index.html")), "full");
  assert.equal(matchPattern("/**", []), "full");
});

test("jvm lexer: comments (nested in Kotlin), text blocks, raw strings, chars and templates never drive discovery", async () => {
  const sp = await mapFixture("spring");
  const kt = await mapFixture("ktor");
  const paths = [...sp.handles.values(), ...kt.handles.values()].map((h) => h.path);
  assert.ok(!paths.some((p) => /fake|never|remote/.test(p)), paths.join(", "));
  const s = prepareJvm(`/* a /* b */ @GetMapping("/c") */ val t = """\n@GetMapping("/d")\n"""; val q = '"'; val u = "x$y"; val v = "\${a}"\n`, true);
  assert.ok(!/@GetMapping/.test(s.masked), "nested comment and raw string are blanked");
  assert.equal(s.masked.length, s.code.length);
  assert.ok(s.literals.find((l) => l.value === "x$y")!.hasExpr, "a Kotlin template is never a plain path");
  const j = prepareJvm(`char c = '"'; String s = "a\\"b"; // @GetMapping("/x")\nString t = """\n  @PostMapping("/y")\n  """;\n`, false);
  assert.ok(!/Mapping/.test(j.masked));
  assert.equal(j.code.split("\n").length, 5);
});

test("jvm mapper: hostile 200 KB lines stay fast", { timeout: 30_000 }, () => {
  const t0 = Date.now();
  const r = mapFiles([
    { path: "pom.xml", text: `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>` },
    { path: "a/A.java", text: `@RestController class A {\n${"(".repeat(100_000)}@GetMapping(${"\"x".repeat(50_000)}\n}` },
    { path: "a/B.java", text: `@RestController class B { @GetMapping("/b") public String f(${"int a,".repeat(60_000)} int z) { return "x"; } }` },
    { path: "a/C.kt", text: `val s = "${"$".repeat(100_000)}{${"{".repeat(100_000)}` },
    { path: "a/D.kt", text: `fun Application.m() { routing { ${"route(\"/a\") { ".repeat(5_000)} } }` },
    { path: "a/E.java", text: `@Configuration class E { void f(H http) { http.authorizeHttpRequests(a -> a${".requestMatchers(\"/**/**/**/**/**/**/**/**/**\").permitAll()".repeat(2_000)}); } }` },
    { path: "a/F.java", text: "/*".repeat(100_000) + "'".repeat(100_000) },
  ]);
  assert.ok(Date.now() - t0 < 10_000, `took ${Date.now() - t0} ms`);
  assert.ok(r.summary.routes.length <= 1);
});

test("JS apps are unchanged by the JVM pack; a mixed repo keeps each pack's facts and finds each route once", () => {
  const js = [
    { path: "package.json", text: JSON.stringify({ dependencies: { express: "4.21.0", openai: "4.0.0" } }) },
    { path: "server.js", text: `import express from "express";\nimport OpenAI from "openai";\nconst app = express();\nconst openai = new OpenAI();\napp.post("/api/chat", requireAuth, async (req, res) => {\n  const out = await openai.chat.completions.create({ model: "m", messages: [] });\n  res.json(out);\n});\n` },
  ];
  const jvm = [
    { path: "backend/build.gradle", text: `dependencies {\n  implementation 'io.ktor:ktor-server-core:3.0.3'\n  implementation 'io.github.resilience4j:resilience4j-ratelimiter:2.2.0'\n}\n` },
    { path: "backend/src/main/kotlin/App.kt", text: `fun Application.m() {\n  routing {\n    post("/jvm/ask") { call.respondText("x") }\n  }\n}\n` },
  ];
  const alone = mapFiles(js);
  const mixed = mapFiles([...js, ...jvm]);
  const jsRoute = (r: MapResult) => { const [h] = [...r.handles].find(([, t]) => t.path === "/api/chat")!; return r.summary.routes.find((x) => x.h === h)!; };
  const { h: _a, ...a } = jsRoute(alone);
  const { h: _b, ...b } = jsRoute(mixed);
  assert.deepEqual(b, a);
  assert.equal(a.rateLimited, "no");
  assert.equal(mixed.summary.app.framework, "express");
  assert.equal([...mixed.handles.values()].filter((t) => t.path === "/jvm/ask").length, 1);
  // a stray Java file in a JS repo is not an app
  const stray = mapFiles([...js, { path: "tools/Gen.java", text: `class Gen { public static void main(String[] a) {} }` }]);
  assert.deepEqual(stray.summary, alone.summary);
});

test("planReads: JVM files have their own budget (manifests first); the JS plan is unchanged", () => {
  const js = Array.from({ length: 5 }, (_, i) => `web/src/f${i}.ts`);
  const jv = Array.from({ length: 5 }, (_, i) => `api/src/main/java/C${i}.java`);
  const plan = planReads(["package.json", "api/pom.xml", ...jv, ...js], 4, 3, 3);
  assert.deepEqual(plan.read.filter((p) => !JVM.test(p)), ["package.json", "web/src/f0.ts", "web/src/f1.ts", "web/src/f2.ts"]);
  assert.deepEqual(plan.read.filter((p) => JVM.test(p)), ["api/pom.xml", "api/src/main/java/C0.java", "api/src/main/java/C1.java"]);
  assert.equal(plan.capped.length, 2 + 3);
});
const JVM = /\.java$|pom\.xml$/;
