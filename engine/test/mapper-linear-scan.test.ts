/**
 * Linear scans (push review of the JVM pack, 17 Dec 2026; Rules.md rule 10: every reader of untrusted repo text is
 * linear). Each hostile case is a 512 KB file and must finish in < 1 s; each rewritten reader is checked against the
 * old one on ordinary input so the output stays the same.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mapFiles } from "../src/mapper/map.ts";
import { mapJvm } from "../src/mapper/lang/jvm/index.ts";
import { readJvmManifests, stripBlocks } from "../src/mapper/lang/jvm/manifest.ts";
import { importHits, matchClose, prepare, importsOf } from "../src/mapper/source.ts";
import type { RepoFile } from "../src/mapper/files.ts";

const KB512 = 512 * 1024;
const fill = (unit: string, n = Math.floor(KB512 / unit.length)) => unit.repeat(n);
function timed<T>(what: string, fn: () => T, budgetMs = 1000): T {
  const t0 = performance.now();
  const out = fn();
  const ms = performance.now() - t0;
  assert.ok(ms < budgetMs, `${what} took ${ms.toFixed(0)} ms (budget ${budgetMs} ms)`);
  return out;
}
const POM = (extra = "") => ({ path: "pom.xml", text: `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies>${extra}</project>` });
const KTOR_GRADLE = { path: "build.gradle.kts", text: `dependencies {\n  implementation("io.ktor:ktor-server-core:3.0.3")\n}\n` };
const chain = (rules: string) => ({ path: "src/main/java/x/Sec.java", text: `package x;\n@Configuration\npublic class Sec {\n  @Bean SecurityFilterChain f(HttpSecurity http) throws Exception {\n    http.authorizeHttpRequests(a -> a${rules});\n    return http.build();\n  }\n}\n` });
const ctrl = (body: string) => ({ path: "src/main/java/x/C.java", text: `package x;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class C {\n${body}\n}\n` });
const ADMIN = ctrl(`  @GetMapping("/admin/users") public String a() { return "x"; }`);
const ADMIN_RULES = chain(`.requestMatchers("/admin/**").hasRole("ADMIN").anyRequest().authenticated()`);
const guard = (files: RepoFile[]) => mapJvm(files).found.find((f) => f.segments.join("/") === "admin/users")?.facts.guard;

/* ---------------- 1. manifest comment stripping ---------------- */

test("stripBlocks: same output as the lazy regex on terminated comments; unterminated = rest is comment", () => {
  for (const s of ["a<!--x-->b<!---->c<!-- y --> d", "<!-->x-->y", "plain", "<!--a--><!--b-->", "a-->b<!--c-->"]) assert.equal(stripBlocks(s, "<!--", "-->"), s.replace(/<!--[\s\S]*?-->/g, " "), s);
  for (const s of ["a/*x*/b/**/c", "/*/x*/y", "x*/y/*z*/", "/* a */ /* b */"]) assert.equal(stripBlocks(s, "/*", "*/"), s.replace(/\/\*[\s\S]*?\*\//g, " "), s);
  assert.equal(stripBlocks("keep<!--drop all of this", "<!--", "-->"), "keep ");
  assert.equal(stripBlocks("keep/* drop", "/*", "*/"), "keep ");
});

test("manifests: 50k unterminated `<!--` / `/*` and `//` floods are linear, real coordinates still read", () => {
  const deps = timed("pom <!--", () => readJvmManifests([POM(fill("<!--", 50_000)) as RepoFile]));
  assert.ok(deps.has("org.springframework.boot:spring-boot-starter-security"));
  timed("pom <dependency> flood", () => readJvmManifests([POM(fill("<dependency>")) as RepoFile]));
  const g = timed("gradle /*", () => readJvmManifests([{ path: "build.gradle", text: `implementation "com.stripe:stripe-java:1"\n` + fill("/*", 50_000) } as RepoFile]));
  assert.ok(g.has("com.stripe:stripe-java"));
  timed("gradle //", () => readJvmManifests([{ path: "build.gradle", text: fill(":///\n") } as RepoFile]));
  // an unterminated block comment hides what follows (the rest of the file is comment)
  assert.ok(!readJvmManifests([{ path: "build.gradle", text: `/* x\nimplementation "com.stripe:stripe-java:1"\n` } as RepoFile]).has("com.stripe:stripe-java"));
});

/* ---------------- 2. Ktor `<` window ---------------- */

test("ktor: 100k `<` with no `>` is linear; a generic verb is still read", () => {
  const app = (body: string) => ({ path: "src/main/kotlin/x/App.kt", text: `package x\nimport io.ktor.server.routing.*\nfun Application.module() {\n  routing {\n${body}\n  }\n}\n` });
  timed("ktor <", () => mapJvm([KTOR_GRADLE, app(fill("get <", 100_000))] as RepoFile[]));
  const r = mapJvm([KTOR_GRADLE, app(`    get<Thing>("/t") { call.respond("x") }`)] as RepoFile[]);
  assert.ok(r.found.length + r.uncovered.length >= 1, "the generic verb is a route or a coverage entry");
});

/* ---------------- 3. ignoring() sites: one shared budget ---------------- */

test("spring ignoring(): 5k sites (each a long matcher chain) is linear and the rules become unknown", () => {
  const site = `web.ignoring().requestMatchers("/admin/**")` + `.requestMatchers("/a")`.repeat(4) + " ";
  const sec = { path: "src/main/java/x/Web.java", text: `package x;\nclass Web { void w(WebSecurity web) {\n${fill(site, 5_000).slice(0, KB512)}\n} }\n` };
  const g = timed("5k ignoring sites", () => guard([POM(), sec, ADMIN_RULES, ADMIN] as RepoFile[]));
  assert.equal(g, "unknown");
});

test("spring ignoring(): nested sites whose regions jump to the end of the file share one budget", () => {
  const inner = `.requestMatchers("/a")`.repeat(20_000);
  const sec = { path: "src/main/java/x/Web.java", text: `package x;\nclass Web { void w(WebSecurity web) {\n${"web.ignoring().x(".repeat(40)}${inner}${")".repeat(40)};\n} }\n` };
  const g = timed("nested ignoring", () => guard([POM(), sec, ADMIN_RULES, ADMIN] as RepoFile[]));
  assert.notEqual(g, "admin");
  assert.notEqual(g, "session");
});

test("spring ignoring(): up to the cap, ignored paths still read as public", () => {
  const sites = (n: number) => ({ path: "src/main/java/x/Web.java", text: `package x;\nclass Web { void w(WebSecurity web) {\n${`web.ignoring().requestMatchers("/admin/**");\n`.repeat(n)}} }\n` });
  assert.equal(guard([POM(), sites(3), ADMIN_RULES, ADMIN] as RepoFile[]), "none");
  assert.equal(guard([POM(), sites(51), ADMIN_RULES, ADMIN] as RepoFile[]), "unknown");
});

/* ---------------- siblings on main: the JS / TS readers ---------------- */

const OLD_IMPORT = /\bimport\s+(type\s+)?([^;]*?)\s*\bfrom\s*(?=["'])|\bimport\s*(?=["'])|\brequire\s*\(\s*(?=["'])|\bimport\s*\(\s*(?=["'])/g;
test("importHits: same hits as the old regex on ordinary and shuffled input", () => {
  const parts = ["import ", "import", "type ", "{ a, b as c }", " from ", "from", "'x'", '"y"', ";", "\n", "require(", "(", "* as ns", "d", ", ", "  ", "imports ", "export "];
  let seed = 7;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  const cases = [`import a from "a";\nimport type { T } from './t';\nimport { x, y as z } from "b"\nimport * as ns from 'c';\nimport "side";\nconst q = require("q");\nconst d = await import('d');`];
  for (let n = 0; n < 2000; n++) cases.push(Array.from({ length: 1 + Math.floor(rnd() * 14) }, () => parts[Math.floor(rnd() * parts.length)]).join(""));
  for (const s of cases) {
    const old = [...s.matchAll(OLD_IMPORT)].map((m) => [m.index, m[0], m[1], m[2]]);
    const now = [...importHits(s)].map((m) => [m.index, m[0], m[1], m[2]]);
    assert.deepEqual(now, old, JSON.stringify(s));
  }
});

test("js/ts readers: import, export-const and unclosed-call floods are linear", () => {
  const imps = timed("importsOf flood", () => importsOf(prepare(`import a from "a";\n` + fill("import x "))));
  assert.equal(imps[0]?.spec, "a");
  timed("next export const flood", () => mapFiles([{ path: "package.json", text: '{"dependencies":{"next":"14"}}' }, { path: "app/api/x/route.ts", text: fill("export const GET : ") }] as RepoFile[]));
  timed("express unclosed calls", () => mapFiles([{ path: "package.json", text: '{"dependencies":{"express":"4"}}' }, { path: "src/a.ts", text: "const app = express();\n" + fill("app.get('/x', h(") }] as RepoFile[]));
});

test("matchClose: the bracket table returns what the scan returns", () => {
  const scan = (s: string, open: number) => {
    const pairs: Record<string, string> = { "(": ")", "{": "}", "[": "]" };
    const st: string[] = [];
    for (let k = open; k < s.length; k++) { const c = s[k]; if (c in pairs) st.push(pairs[c]); else if (c === ")" || c === "}" || c === "]") { if (st.pop() !== c) return -1; if (!st.length) return k + 1; } }
    return -1;
  };
  let seed = 11;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  for (let n = 0; n < 6; n++) {
    const s = Array.from({ length: 5000 }, () => "(){}[]x "[Math.floor(rnd() * (n % 2 ? 8 : 6))]).join("");
    for (let k = 0; k < s.length; k++) if ("({[".includes(s[k])) assert.equal(matchClose(s, k), scan(s, k), `case ${n} at ${k}`);
  }
});
