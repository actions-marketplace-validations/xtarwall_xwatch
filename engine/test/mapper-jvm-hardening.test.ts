/**
 * JVM pack fix round (review of PR #12, 17 Dec 2026): one test per review item.
 *
 *   • hostile input: every reader is linear (each case finishes in < 1 s), nothing throws out of the pack, and route
 *     expansion is capped while it is generated;
 *   • false assurance: inputs that are public in reality are never read as a positive guard (admin / session);
 *   • accounting: every mapping annotation and Ktor verb is a route or a coverage entry, whatever the parser missed;
 *   • the leak canary: JVM-only names (packages, roles, Gradle / TOML coordinates, class prefixes, Ktor routes, Feign
 *     names) never reach the summary or the payload.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";
import { mapJvm, matchPattern } from "../src/mapper/lang/jvm/index.ts";
import { prepareJvm } from "../src/mapper/lang/jvm/source.ts";
import { jvmDenied } from "../src/mapper/files.ts";
import { toRawAppFacts } from "../src/mapper/adapter.ts";
import { buildSummary } from "../src/brain/payload.ts";
import type { RepoFile } from "../src/mapper/files.ts";

const POM = { path: "pom.xml", text: `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>` };
const chain = (rules: string, head = "@EnableMethodSecurity") => ({ path: "src/main/java/x/Sec.java", text: `package x;\n${head}\n@Configuration\npublic class Sec {\n  @Bean SecurityFilterChain f(HttpSecurity http) throws Exception {\n    http.authorizeHttpRequests(a -> a${rules});\n    return http.build();\n  }\n}\n` });
const PERMIT = chain(".anyRequest().permitAll()");
const ctrl = (body: string, path = "src/main/java/x/C.java") => ({ path, text: `package x;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class C {\n${body}\n}\n` });
const KTOR_GRADLE = { path: "build.gradle.kts", text: `dependencies {\n  implementation("io.ktor:ktor-server-core:3.0.3")\n  implementation("io.ktor:ktor-server-auth:3.0.3")\n}\n` };
const kt = (body: string) => ({ path: "src/main/kotlin/x/App.kt", text: `package x\nimport io.ktor.server.routing.*\nimport io.ktor.server.auth.*\nfun Application.module() {\n  routing {\n${body}\n  }\n}\n` });

const POSITIVE = new Set(["admin", "session", "api_key", "signature"]);
function routes(files: RepoFile[]) {
  const r = mapJvm(files);
  return { r, list: r.found.map((f) => ({ key: `${f.method} /${f.segments.join("/")}`, guard: f.facts.guard })) };
}
function guardOf(files: RepoFile[], key: string): string {
  const { list } = routes(files);
  const hit = list.find((x) => x.key === key);
  assert.ok(hit, `${key} not mapped; have ${list.map((x) => x.key).join(", ")}`);
  return hit.guard;
}
function notPositive(files: RepoFile[], key: string, why: string) {
  const g = guardOf(files, key);
  assert.ok(!POSITIVE.has(g), `${why}: ${key} read as ${g}, but it is public in reality`);
}
function timed<T>(what: string, fn: () => T, budgetMs = 1000): T {
  const t0 = performance.now();
  const out = fn();
  const ms = performance.now() - t0;
  assert.ok(ms < budgetMs, `${what} took ${ms.toFixed(0)} ms (budget ${budgetMs} ms)`);
  return out;
}

/* ---------------- hostile input (items 1-5, 20) ---------------- */

test("glob: a pattern that is not a valid RegExp never throws; the scan and the JS results survive (item 1)", () => {
  const files = [POM, chain(`.requestMatchers("/a{2,1}").permitAll().anyRequest().authenticated()`), ctrl(`  @GetMapping("/a") public String a() { return "x"; }`)];
  const g = timed("a{2,1}", () => guardOf(files, "GET /a"));
  assert.notEqual(g, "none");
  assert.equal(matchPattern("/a{2,1}", ["a"]), "partial");
  const r = mapFiles([...files, { path: "package.json", text: `{"dependencies":{"express":"4.19.2"}}` }, { path: "server.js", text: `const app = require("express")();\napp.get("/js", (req, res) => res.send("x"));\n` }]);
  assert.ok(r.summary.routes.length >= 2, "the JS route and the JVM route are both mapped");
});

test("the pack never throws into the mapper: a failure is coverage for the JVM files, JS results untouched", () => {
  const bad = { path: "src/main/java/x/Bad.java", get text(): string { throw new Error("boom"); } } as RepoFile;
  const r = mapFiles([POM, bad, { path: "package.json", text: `{"dependencies":{"express":"4.19.2"}}` }, { path: "server.js", text: `const app = require("express")();\napp.get("/js", (req, res) => res.send("x"));\n` }]);
  assert.equal(r.summary.routes.length, 1);
  assert.ok(r.coverage.some((c) => c.file === "src/main/java/x/Bad.java" && c.reason === "mount_unresolved"));
});

test("glob: exponential wildcard patterns stay linear (item 1)", () => {
  const seg = "a".repeat(40);
  for (const k of [8, 12, 16, 40]) timed(`*a x${k}`, () => matchPattern("/" + "*a".repeat(k) + "*b", [seg]));
  assert.equal(matchPattern("/*a*b", ["xxaxxb"]), "full");
  assert.equal(matchPattern("/*a*b", ["xxaxxc"]), "none");
  assert.equal(matchPattern("/file{id}", ["file"]), "none", "{x} needs one character at least");
  timed("glob rules", () => guardOf([POM, chain(`.requestMatchers("/${"*a".repeat(16)}*b").hasRole("ADMIN").anyRequest().permitAll()`), ctrl(`  @GetMapping("/${seg}") public String a() { return "x"; }`)], `GET /${seg}`));
});

test("route expansion is capped while it is generated; facts run once per handler (items 2, 5)", () => {
  const many = (n: number, p: string) => "{" + Array.from({ length: n }, (_, i) => `"/${p}${i}"`).join(",") + "}";
  const files = [POM, PERMIT, { path: "src/main/java/x/C.java", text: `package x;\n@RestController\n@RequestMapping(${many(150, "p")})\npublic class C {\n  @RequestMapping(value = ${many(150, "q")}, method = {RequestMethod.GET, RequestMethod.POST, RequestMethod.PUT, RequestMethod.DELETE})\n  public String h() { return "x"; }\n}\n` }];
  const r = timed("150x150x4", () => mapJvm(files));
  assert.ok(r.found.length <= 1000, `${r.found.length} routes`);
  assert.ok(r.uncovered.some((c) => c.reason === "mount_unresolved"), "the cut is listed");
});

test("annotation, owner-finder and auth-word readers are linear on hostile handlers (items 3, 4, 20)", () => {
  const body = (s: string) => [POM, PERMIT, ctrl(`  @GetMapping("/h") public String h() { ${s} return "x"; }`)];
  timed("@Secured( a*20k (", () => mapJvm(body(`int y = 1; /* */ String z = "@Secured(" ; Object q = ${"a".repeat(20_000)}(;`)));
  timed(".x ByUser*3333", () => mapJvm(body(`.x${"ByUser".repeat(3333)};`)));
  timed(".x ByUser*80000 (480 KB)", () => mapJvm(body(`.x${"ByUser".repeat(80_000)};`)));
  timed(".findByUserId( a*20k", () => mapJvm(body(`repo.findByUserId(${"a".repeat(20_000)};`)));
  timed("auth*5000", () => mapJvm(body(`${"auth".repeat(5_000)} = 1;`)));
  timed("auth*100k", () => mapJvm(body(`${"auth".repeat(100_000)} = 1;`)));
  timed("Webhook( on one line", () => mapJvm(body(`${"Webhook(".repeat(20_000)};`)));
  const ann = [POM, PERMIT, { path: "src/main/java/x/C.java", text: `package x;\n@RestController\npublic class C {\n  @Secured(${"a".repeat(20_000)}(\n  @GetMapping("/h") public String h() { return "x"; }\n}\n` }];
  timed("@Secured( unclosed", () => mapJvm(ann));
});

/* ---------------- false assurance (items 3, 4, 6-9, 14-18, 21, 24) ---------------- */

test("spring security: HttpMethod-only matchers mean every request of that method (item 3)", () => {
  notPositive([POM, chain(`.requestMatchers(HttpMethod.GET).permitAll().requestMatchers("/admin/**").hasRole("ADMIN")`), ctrl(`  @GetMapping("/admin/users") public String a() { return "x"; }`)], "GET /admin/users", "HttpMethod.GET permitAll");
});

test("spring security: web.ignoring() paths skip the filter chain (item 4)", () => {
  const sec = { path: "src/main/java/x/Web.java", text: `package x;\n@Configuration\nclass Web {\n  @Bean WebSecurityCustomizer w() { return (web) -> web.ignoring().requestMatchers("/admin/**"); }\n}\n` };
  notPositive([POM, sec, chain(`.requestMatchers("/admin/**").hasRole("ADMIN").anyRequest().authenticated()`), ctrl(`  @GetMapping("/admin/users") public String a() { return "x"; }`)], "GET /admin/users", "ignoring");
  const odd = { path: "src/main/java/x/Web.java", text: `package x;\nclass Web { WebSecurityCustomizer w() { return web -> web.ignoring().requestMatchers(PATHS); } }\n` };
  notPositive([POM, odd, chain(`.requestMatchers("/admin/**").hasRole("ADMIN").anyRequest().authenticated()`), ctrl(`  @GetMapping("/admin/users") public String a() { return "x"; }`)], "GET /admin/users", "unreadable ignoring");
});

test("method security: only the families switched on are enforced (item 6)", () => {
  const pre = ctrl(`  @PreAuthorize("hasRole('ADMIN')") @GetMapping("/p") public String p() { return "x"; }\n  @Secured("ROLE_ADMIN") @GetMapping("/s") public String s() { return "x"; }\n  @RolesAllowed("ADMIN") @GetMapping("/r") public String r() { return "x"; }`);
  const at = (head: string) => [POM, chain(".anyRequest().permitAll()", head), pre];
  notPositive(at("@EnableGlobalMethodSecurity"), "GET /p", "global defaults: prePost off");
  notPositive(at("@EnableGlobalMethodSecurity"), "GET /s", "global defaults: secured off");
  assert.equal(guardOf(at("@EnableGlobalMethodSecurity(prePostEnabled = true)"), "GET /p"), "admin");
  assert.equal(guardOf(at("@EnableMethodSecurity"), "GET /p"), "admin");
  notPositive(at("@EnableMethodSecurity"), "GET /s", "EnableMethodSecurity: secured off by default");
  notPositive(at("@EnableMethodSecurity"), "GET /r", "EnableMethodSecurity: jsr250 off by default");
  assert.equal(guardOf(at("@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)"), "GET /s"), "admin");
  assert.equal(guardOf(at("@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)"), "GET /r"), "admin");
  notPositive(at("@EnableMethodSecurity(prePostEnabled = false)"), "GET /p", "prePost switched off");
});

test("spring paths: multi-segment tails are never covered by a single-segment rule (item 7)", () => {
  const sec = chain(`.requestMatchers("/files/*").hasRole("ADMIN").anyRequest().permitAll()`);
  notPositive([POM, sec, ctrl(`  @GetMapping("/files/{*rest}") public String a() { return "x"; }`)], "GET /files/:*rest", "{*rest}");
  notPositive([POM, sec, ctrl(`  @GetMapping("/files/**") public String a() { return "x"; }`)], "GET /files/:*rest", "/**");
  assert.equal(guardOf([POM, chain(`.requestMatchers("/files/**").hasRole("ADMIN").anyRequest().permitAll()`), ctrl(`  @GetMapping("/files/{*rest}") public String a() { return "x"; }`)], "GET /files/:*rest"), "admin");
  assert.equal(matchPattern("/files", ["files", ":*rest"]), "partial");
});

test("ktor: AuthenticationStrategy.Optional is optional (item 8)", () => {
  const app = (head: string) => [KTOR_GRADLE, kt(`    authenticate(${head}) {\n      get("/me") { call.respondText("x") }\n    }`)];
  notPositive(app(`"jwt", strategy = AuthenticationStrategy.Optional`), "GET /me", "strategy Optional");
  notPositive(app(`"jwt", optional = true`), "GET /me", "optional = true");
  notPositive(app(`"jwt", optional = flag`), "GET /me", "optional = <expr>");
  assert.equal(guardOf(app(`"jwt"`), "GET /me"), "session");
  assert.equal(guardOf(app(`"jwt", strategy = AuthenticationStrategy.Required`), "GET /me"), "session");
});

test("a lookup that throws when a row is missing is not a sign-in check (item 9)", () => {
  notPositive([POM, PERMIT, ctrl(`  @PostMapping("/password/reset")\n  public String reset(@RequestParam String email) {\n    User user = users.findByEmail(email);\n    if (user == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND);\n    mail.send(user);\n    return "ok";\n  }`)], "POST /password/reset", "user == null 404");
  assert.equal(guardOf([POM, PERMIT, ctrl(`  @GetMapping("/me")\n  public String me(Principal principal) {\n    if (principal == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);\n    return "ok";\n  }`)], "GET /me"), "session");
});

test("java unicode escapes cannot hide a rule from the reader (item 14)", () => {
  const sec = { path: "src/main/java/x/Sec.java", text: `package x;\n@Configuration\npublic class Sec {\n  @Bean SecurityFilterChain f(HttpSecurity http) throws Exception {\n    http.authorizeHttpRequests(a -> a\n      // tidy \\u000a .requestMatchers("/admin/**").permitAll()\n      .requestMatchers("/admin/**").hasRole("ADMIN").anyRequest().authenticated());\n    return http.build();\n  }\n}\n` };
  notPositive([POM, sec, ctrl(`  @GetMapping("/admin/users") public String a() { return "x"; }`)], "GET /admin/users", "\\u000a in a comment");
  const src = prepareJvm(`// a \\u000a @GetMapping("/x")\nclass A {}\n`, false);
  assert.ok(src.opaque && src.masked.includes("@GetMapping"), "the escape is decoded and the file is marked");
  assert.ok(!prepareJvm(`String s = "caf\\u00e9"; String t = "\\\\u000a";`, false).opaque, "a non-ASCII or escaped-backslash escape is not structural");
});

test("role expressions: admin only when every role is an admin word; operators are unknown (items 15, 16, the trap)", () => {
  const one = (anno: string) => [POM, PERMIT, ctrl(`  ${anno} @GetMapping("/h") public String h() { return "x"; }`)];
  for (const a of [
    `@PreAuthorize("hasAnyRole('USER','ADMIN')")`, `@PreAuthorize("!hasRole('ADMIN')")`, `@PreAuthorize("hasRole('ADMIN') || true")`,
    `@PreAuthorize("hasRole('ADMIN') or permitAll()")`, `@PreAuthorize("hasRole('ADMIN') and isAnonymous()")`, `@PreAuthorize("not hasRole('ADMIN')")`,
    `@PreAuthorize("hasRole(@roles.admin())")`, `@PreAuthorize(EXPR)`,
  ]) assert.notEqual(guardOf(one(a), "GET /h"), "admin", a);
  const sec = (anno: string) => [POM, chain(".anyRequest().permitAll()", "@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)"), ctrl(`  ${anno} @GetMapping("/h") public String h() { return "x"; }`)];
  for (const a of [`@Secured({"ROLE_USER","ROLE_ADMIN"})`, `@RolesAllowed({"USER","ADMIN"})`, `@Secured(Roles.ADMIN)`]) assert.notEqual(guardOf(sec(a), "GET /h"), "admin", a);
  for (const a of [`@Secured("IS_AUTHENTICATED_ANONYMOUSLY")`, `@Secured("ROLE_ANONYMOUS")`]) notPositive(sec(a), "GET /h", a);
  assert.equal(guardOf(sec(`@Secured("ROLE_ADMIN")`), "GET /h"), "admin");
  assert.equal(guardOf(sec(`@Secured("ROLE_USER")`), "GET /h"), "session");
  assert.equal(guardOf(one(`@PreAuthorize("hasRole('ADMIN')")`), "GET /h"), "admin");
  assert.notEqual(guardOf([POM, chain(`.requestMatchers("/h").hasAnyRole("USER","ADMIN").anyRequest().permitAll()`), ctrl(`  @GetMapping("/h") public String h() { return "x"; }`)], "GET /h"), "admin");
});

test("annotations are read from parsed declarations only, never from strings in the body (item 17)", () => {
  notPositive([POM, PERMIT, ctrl(`  @GetMapping("/h") public String h() { return "use @PreAuthorize(\\"hasRole('ADMIN')\\") here"; }`)], "GET /h", "annotation inside a string");
});

test("spring 5 ant matchers: an exact pattern misses /x/ and /x.json (item 18)", () => {
  const old = { path: "src/main/java/x/Sec.java", text: `package x;\n@EnableWebSecurity\nclass Sec extends WebSecurityConfigurerAdapter {\n  protected void configure(HttpSecurity http) throws Exception {\n    http.authorizeRequests().antMatchers("/admin").hasRole("ADMIN").anyRequest().permitAll();\n  }\n}\n` };
  notPositive([POM, old, ctrl(`  @GetMapping("/admin") public String a() { return "x"; }`)], "GET /admin", "antMatchers exact");
  const oldAll = { ...old, text: old.text.replace(`"/admin"`, `"/admin/**"`) };
  assert.equal(guardOf([POM, oldAll, ctrl(`  @GetMapping("/admin") public String a() { return "x"; }`)], "GET /admin"), "admin");
});

test("custom auth annotations and private handlers are never 'none' or a trusted guard (items 21, 24)", () => {
  const files = (anno: string, mod = "public") => [POM, PERMIT, ctrl(`  ${anno} @GetMapping("/h") ${mod} String h() { return "x"; }`)];
  assert.equal(guardOf(files("@IsAdmin"), "GET /h"), "unknown");
  assert.equal(guardOf(files("@RequiresPermission(\"x\")"), "GET /h"), "unknown");
  const meta = { path: "src/main/java/x/CanEdit.java", text: `package x;\n@Retention(RUNTIME)\n@PreAuthorize("hasRole('EDITOR')")\npublic @interface CanEdit {}\n` };
  assert.equal(guardOf([...files("@CanEdit"), meta], "GET /h"), "unknown");
  assert.equal(guardOf(files("", "public"), "GET /h"), "none");
  assert.equal(guardOf(files(`@PreAuthorize("hasRole('ADMIN')")`, "private"), "GET /h"), "unknown");
});

/* ---------------- accounting (items 10-13, 23) ---------------- */

function accounted(files: RepoFile[], sites: number) {
  const r = mapJvm(files);
  assert.equal(r.found.length + r.uncovered.length >= sites, true, `found ${r.found.length} + covered ${r.uncovered.length} < ${sites}`);
  return r;
}

test("ktor: unknown lambdas, route(path, HttpMethod.X) { handle } and method(...) { handle } are routes or coverage (item 10)", () => {
  const r = accounted([KTOR_GRADLE, kt(`    withRole(Role.ADMIN) { get("/admin/stats") { call.respondText("x") } }\n    route("/x", HttpMethod.Get) { handle { call.respondText("x") } }\n    route("/y") { method(HttpMethod.Post) { handle { call.respondText("y") } } }`)], 3);
  const keys = r.found.map((f) => `${f.method} /${f.segments.join("/")}`);
  assert.ok(keys.includes("GET /x") && keys.includes("POST /y"), keys.join(","));
  assert.ok(r.uncovered.some((c) => c.reason === "mount_unresolved" && c.method === "GET"), "withRole { get } is listed");
  assert.ok(!keys.includes("GET /admin/stats"), "never emitted under a prefix we cannot vouch for");
});

test("ktor accounting: functions named get/delete/put/handle and property getters are never listed as routes", () => {
  const svc = { path: "src/main/kotlin/x/Svc.kt", text: `package x\nclass Svc : Route {\n  fun delete(id: Long) { repo.remove(id) }\n  fun handle(event: Event) { log(event) }\n  override fun put(k: String, v: String) { map[k] = v }\n  val size: Int get() { return 1 }\n}\n` };
  const r = mapJvm([KTOR_GRADLE, kt(`    get("/ok") { call.respondText("x") }`), svc]);
  assert.deepEqual(r.uncovered.filter((c) => c.file === svc.path), []);
  assert.equal(r.found.length, 1);
});

test("spring: nested controllers, unannotated base classes and unbalanced files are routes or coverage (items 11-13)", () => {
  const nested = { path: "src/main/java/x/Outer.java", text: `package x;\npublic class Outer {\n  @RestController\n  public static class Inner {\n    @GetMapping("/inner") public String a() { return "x"; }\n  }\n}\n` };
  const r1 = mapJvm([POM, PERMIT, nested]);
  assert.deepEqual(r1.found.map((f) => `${f.method} /${f.segments.join("/")}`), ["GET /inner"], "a controller nested in a plain class is read");
  const twice = { path: "src/main/java/x/Two.java", text: `package x;\n@RequestMapping("/v1")\n@RestController\npublic class Two {\n  @GetMapping("/a") public String a() { return "x"; }\n  @RestController public static class In { @GetMapping("/b") public String b() { return "y"; } }\n}\n` };
  assert.deepEqual(mapJvm([POM, PERMIT, twice]).found.map((f) => `/${f.segments.join("/")}`).sort(), ["/b", "/v1/a"], "each controller once, prefixes kept");
  const kotlinTemplate = { path: "src/main/kotlin/x/K.kt", text: `package x\n@RestController\nclass K {\n  @GetMapping("/a") fun a(): String = "\${m["}"]}"\n  @GetMapping("/b") fun b(): String = "b"\n}\n` };
  const r2 = accounted([POM, PERMIT, kotlinTemplate], 2);
  assert.deepEqual(r2.found.map((f) => f.segments.join("/")).sort(), ["a", "b"], "a string inside a template never ends it");
  const broken = { path: "src/main/java/x/B.java", text: `package x;\n@RestController\npublic class B {\n  @GetMapping("/a") public String a() { return "x"; \n  @GetMapping("/b") public String b() { return "y"; }\n` };
  accounted([POM, PERMIT, broken], 2);
  const backtick = { path: "src/main/kotlin/x/T.kt", text: "package x\n@RestController\nclass T {\n  @GetMapping(\"/t\") fun `returns \"ok\"`(): String = \"ok\"\n  @GetMapping(\"/u\") fun u(): String = \"u\"\n}\n" };
  const r3 = accounted([POM, PERMIT, backtick], 2);
  assert.ok(r3.found.some((f) => f.segments.join("/") === "u"), "a backtick name never opens a string");
});

test("skip list: production packages named build/out/bin/generated are read; only build roots and test sets are denied (item 19)", () => {
  for (const p of ["src/main/java/com/acme/build/BuildController.java", "src/main/java/com/acme/out/A.java", "src/main/kotlin/a/ApiSpec.kt", "src/main/java/a/FooTest.java", "app/src/main/java/bin/A.java"]) assert.equal(jvmDenied(p), false, p);
  for (const p of ["target/classes/A.java", "build/generated/A.java", "app/build/tmp/A.kt", "Build/x/A.java", ".gradle/x/A.java", "src/test/java/A.java", "src/test/kotlin/ApiSpec.kt", "lib/FooTest.java"]) assert.equal(jvmDenied(p), true, p);
});

/* ---------------- canary (item 22) ---------------- */

test("jvm canary: packages, roles, Gradle/TOML coordinates, class prefixes, Ktor routes and Feign names never leave", () => {
  const planted = ["comzebrapkg", "ROLE_WOMBATCANARY", "quokka-artifact-zq", "numbat-lib-zq", "/platypusprefix", "echidnaroute", "dingo-feign-zq", "https://dingo.internal.example"];
  const files: RepoFile[] = [
    { path: "build.gradle.kts", text: `dependencies {\n  implementation("org.springframework.boot:spring-boot-starter-web:3.4.1")\n  implementation("org.springframework.boot:spring-boot-starter-security:3.4.1")\n  implementation("io.ktor:ktor-server-core:3.0.3")\n  implementation("com.acme:quokka-artifact-zq:1.0")\n  implementation(libs.numbat)\n}\n` },
    { path: "gradle/libs.versions.toml", text: `[libraries]\nnumbat = { module = "com.acme:numbat-lib-zq", version = "1.2" }\n` },
    { path: "src/main/java/comzebrapkg/Sec.java", text: `package comzebrapkg;\n@EnableMethodSecurity\n@Configuration\nclass Sec {\n  @Bean SecurityFilterChain f(HttpSecurity http) throws Exception {\n    http.authorizeHttpRequests(a -> a.requestMatchers("/platypusprefix/**").hasRole("WOMBATCANARY").anyRequest().permitAll());\n    return http.build();\n  }\n}\n` },
    { path: "src/main/java/comzebrapkg/C.java", text: `package comzebrapkg;\n@RestController\n@RequestMapping("/platypusprefix")\nclass C {\n  @PreAuthorize("hasRole('ROLE_WOMBATCANARY')") @GetMapping("/x") public String x() { return "x"; }\n}\n` },
    { path: "src/main/java/comzebrapkg/F.java", text: `package comzebrapkg;\n@FeignClient(name = "dingo-feign-zq", url = "https://dingo.internal.example")\ninterface F {\n  @GetMapping("/y") String y();\n}\n` },
    { path: "src/main/kotlin/comzebrapkg/App.kt", text: `package comzebrapkg\nimport io.ktor.server.routing.*\nfun Application.m() {\n  routing {\n    get("/echidnaroute") { call.respondText("x") }\n  }\n}\n` },
  ];
  const r = mapFiles(files);
  assert.ok(r.summary.routes.length >= 2);
  const json = JSON.stringify(r.summary);
  for (const p of planted) assert.ok(!json.includes(p), `planted "${p}" leaked into the summary`);
  const built = buildSummary(toRawAppFacts(r), { repoTag: "d".repeat(32) });
  for (const p of planted) assert.ok(!built.body.includes(p), `planted "${p}" leaked into the payload body`);
});
