/**
 * CARD XW10 (24 Dec 2026): the last fix round on PR #24 (FIX-LIST-XW8 items 8-14, raised by the automatic review on the
 * XW9 commits) and the dispatcher's decision on constructors (`new Svc(h)` is followed like a helper call; a bodiless
 * data carrier is not followed and never makes the route Not assessed). Principle (Rules.md 1): never silent.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks, type SinkLang } from "../src/mapper/sinks.ts";
import { prepare } from "../src/mapper/source.ts";

function sinks(body: string, lang: SinkLang) {
  const s = prepare(body);
  return handlerSinks(s.code, s.masked, lang);
}
const sqlHit = (r: ReturnType<typeof sinks>) => r.hits.some((h) => h.kind === "sql_concat" && !h.weak);
const HIT = (body: string, lang: SinkLang) => assert.equal(sqlHit(sinks(body, lang)), true, `missed:\n${body}`);
const QUIET = (body: string, lang: SinkLang) => {
  const r = sinks(body, lang);
  assert.equal(sqlHit(r), false, `false positive:\n${body}`);
  assert.equal(r.skipped, undefined, `not assessed on a safe form:\n${body}`);
};

/** the file is `src`; the handler is the text from `marker` to the end of the file. */
function run(src: string, marker: string, lang: SinkLang) {
  const p = prepare(src);
  const at = src.indexOf(marker);
  assert.ok(at >= 0, "marker missing");
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), lang, { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const CMD = (src: string, marker: string, lang: SinkLang) => assert.deepEqual(run(src, marker, lang), { kinds: ["cmd_injection"], skipped: undefined }, src);
/** never silent on a tainted helper call: a hit, or the route listed as not fully checked */
const CMD_OR_OVER = (src: string, marker: string, lang: SinkLang) => {
  const r = run(src, marker, lang);
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "over_budget", `silent: ${JSON.stringify(r)}\n${src}`);
};

const py = (...l: string[]) => `def f():\n    uid = request.args.get("id")\n${l.map((x) => `    ${x}\n`).join("")}`;
const java = (body: string) => `public List<Map<String, Object>> f(@RequestParam String id) {\n${body}\n}`;
const cs = (body: string) => `(string id) =>\n{\n${body}\n}`;
const rb = (...l: string[]) => `def show\n  uid = params[:id]\n${l.map((x) => `  ${x}\n`).join("")}end\n`;
const kt = (...l: string[]) => `get("/u") {\n  val id = call.parameters["id"]\n${l.map((x) => `  ${x}\n`).join("")}}`;

/* 8. a query call joining SQL text with a fragment that holds input (no holder name involved) */
test("item 8: execute(\"SELECT .. WHERE \" + cond) after cond += uid is a hit", () => {
  HIT(py(`cond = "id = "`, `cond += uid`, `cur.execute("SELECT * FROM users WHERE " + cond)`), "python");
  HIT(java(`  StringBuilder where = new StringBuilder("id = ");\n  where.append(id);\n  return jdbc.queryForList("SELECT id FROM users WHERE " + where.toString());`), "jvm");
  HIT(cs(`    var cond = new StringBuilder();\n    cond.Append(id);\n    return db.Query<User>("SELECT id FROM users WHERE id = " + cond.ToString());`), "dotnet");
  QUIET(py(`cond = "id = %s"`, `cur.execute("SELECT * FROM users WHERE " + cond, (uid,))`), "python");
});

/* 9. a joined / holder name used inside an interpolation (masked text blanks it) */
test("item 9: interpolated names reach the query (f-string, Ruby #{}, C# $\"{}\", Kotlin templates)", () => {
  HIT(py(`q = "SELECT * FROM users WHERE id = " + uid`, `cur.execute(f"{q} LIMIT 10")`), "python");
  HIT(py(`q = "SELECT * FROM users WHERE id = " + uid`, `q2 = f"{q} LIMIT 10"`, `cur.execute(q2)`), "python");
  HIT(rb(`sql = "SELECT * FROM users WHERE id = " + uid`, `User.find_by_sql("#{sql} LIMIT 1")`), "ruby");
  HIT(cs(`    var sql = "SELECT id FROM users WHERE id = " + id;\n    return db.Query<User>($"{sql} ORDER BY id");`), "dotnet");
  HIT(kt(`var sql = "SELECT id FROM users WHERE id = " + id`, `db.prepareStatement("$sql LIMIT 1").executeQuery()`), "jvm");
  HIT(kt(`var sql = "SELECT id FROM users WHERE id = " + id`, `val q = "\${sql} LIMIT 1"`, `db.prepareStatement(q).executeQuery()`), "jvm");
  QUIET(py(`q = "SELECT * FROM users WHERE id = %s"`, `cur.execute(f"{q} LIMIT 10", (uid,))`), "python");
});

/* 10. bare reassignment after a brace-less control header, else, do, case / default */
test("item 10: a bare `sql = sql + id` after if (..) / else / case: is a set", () => {
  HIT(java(`  String sql = "SELECT id FROM users";\n  if (id != null) sql = sql + " WHERE id = " + id;\n  return jdbc.queryForList(sql);`), "jvm");
  HIT(java(`  String sql = "SELECT id FROM users";\n  if (id == null) sql = sql + " LIMIT 1";\n  else sql = sql + " WHERE id = " + id;\n  return jdbc.queryForList(sql);`), "jvm");
  HIT(cs(`    var sql = "SELECT id FROM users";\n    switch (mode) {\n      case "one": sql = sql + " WHERE id = " + id; break;\n      default: break;\n    }\n    return db.Query<User>(sql);`), "dotnet");
  HIT(cs(`    var sql = "SELECT id FROM users";\n    switch (mode) {\n      default: sql = sql + " WHERE id = " + id; break;\n    }\n    return db.Query<User>(sql);`), "dotnet");
  QUIET(java(`  String sql = "SELECT id FROM users";\n  if (id != null) sql = sql + " WHERE id = ?";\n  return jdbc.queryForList(sql, id);`), "jvm");
  // a Kotlin typed val is not a bare set of its type name (`String` would then read as input everywhere)
  QUIET(kt(`val n: String = id`, `db.prepareStatement(String.format("SELECT id FROM users WHERE id = %d", 1)).executeQuery()`), "jvm");
});

/* 11. a typed destructured parameter: the names come from the pattern, not its type */
test("item 11: `{ host, count }: { host: string; count: number }` binds host and count", () => {
  const src = `function runPing({ host, count }: { host: string; count: number }) {\n  return execSync("ping -c 1 " + count);\n}\n\n`
    + `app.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(runPing({ host: "x", count: h }));\n});\n`;
  CMD(src, 'app.get("/x"', "js");
});
test("item 11: an unmatched destructuring bracket is unreadable, so a tainted argument is Not assessed", () => {
  const src = `function runPing({ host, count ) {\n  return 1;\n}\n\n`
    + `app.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(runPing(h));\n});\n`;
  CMD_OR_OVER(src, 'app.get("/x"', "js");
});

/* 12. overloads: a candidate whose body cannot be lined up is kept; only certain declarations are dropped */
test("item 12: an overload whose body cannot be lined up is not dropped for a bodied one", () => {
  // the String overload's body cannot be lined up (it opens past the reading window); the int one has a body
  const pad = " ".repeat(500);
  const src = `public class C {\n    private String runPing(int n) {\n        return "x";\n    }\n\n`
    + `    private String runPing(String host) throws Exception${pad}{\n        return read(new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start());\n    }\n\n`
    + `    @GetMapping("/x")\n    public String handler(@RequestParam String h) throws Exception {\n        return runPing(h);\n    }\n}\n`;
  CMD_OR_OVER(src, '@GetMapping("/x")', "jvm");
});
test("item 12: an interface / abstract declaration next to the real body is dropped (no Not assessed)", () => {
  const src = `interface Pinger {\n    String runPing(String host);\n}\n\n`
    + `public class C implements Pinger {\n    public String runPing(String host) {\n        return read(new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start());\n    }\n\n`
    + `    @GetMapping("/x")\n    public String handler(@RequestParam String h) throws Exception {\n        return runPing(h);\n    }\n}\n`;
  CMD(src, '@GetMapping("/x")', "jvm");
});

/* 13. Python *args / **kwargs */
test("item 13: positional arguments at / after *args go to it, not to a keyword-only parameter", () => {
  const src = `def run_ping(*hosts, timeout=1):\n    return subprocess.check_output("ping -c 1 " + hosts[1], shell=True)\n\n`
    + `def handler():\n    h = request.args.get("h")\n    return run_ping("x", h)\n`;
  CMD(src, "def handler", "python");
  const src2 = `def run_ping(*hosts, **opts):\n    return subprocess.check_output("ping -c 1 " + hosts[2], shell=True)\n\n`
    + `def handler():\n    h = request.args.get("h")\n    return run_ping("a", "b", h)\n`;
  CMD(src2, "def handler", "python");
});
test("item 13: an unmatched keyword goes to **kwargs; a ** / * unpack at the call seeds every parameter", () => {
  const src = `def run_ping(host, *rest, **opts):\n    return subprocess.check_output("ping -c 1 " + opts["target"], shell=True)\n\n`
    + `def handler():\n    h = request.args.get("h")\n    return run_ping("x", target=h)\n`;
  CMD(src, "def handler", "python");
  const src2 = `def run_ping(a, host):\n    return subprocess.check_output("ping -c 1 " + host, shell=True)\n\n`
    + `def handler():\n    data = request.get_json()\n    return run_ping(**data)\n`;
  CMD(src2, "def handler", "python");
});

/* 14. nested destructuring */
test("item 14: nested destructuring binds the inner names", () => {
  const src = `function runPing({ opts: { host }, count }) {\n  return execSync("ping -c 1 " + host);\n}\n\n`
    + `app.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(runPing({ opts: { host: h }, count: 1 }));\n});\n`;
  CMD(src, 'app.get("/x"', "js");
  const src2 = `function runPing([[a, host], n]) {\n  return execSync("ping -c 1 " + host);\n}\n\n`
    + `app.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(runPing([["x", h], 1]));\n});\n`;
  CMD(src2, 'app.get("/x"', "js");
});
test("item 14: a destructuring element that cannot be read makes a tainted argument Not assessed", () => {
  const src = `function runPing({ [key]: host }) {\n  return execSync("ping -c 1 " + host);\n}\n\n`
    + `app.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(runPing({ k: h }));\n});\n`;
  CMD_OR_OVER(src, 'app.get("/x"', "js");
});

/* decision (24 Dec): constructors */
test("ctor: tainted `new Svc(h)` whose constructor runs a command is a hit (jvm, dotnet, Kotlin)", () => {
  CMD(`public class C {\n    static class Svc {\n        public Svc(String host) throws Exception {\n            Runtime.getRuntime().exec("ping -c 1 " + host);\n        }\n    }\n\n`
    + `    @GetMapping("/x")\n    public String handler(@RequestParam String h) throws Exception {\n        new Svc(h);\n        return "ok";\n    }\n}\n`, '@GetMapping("/x")', "jvm");
  CMD(`public class Svc\n{\n    public Svc(string host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n    }\n}\n\n`
    + `public class C\n{\n    [HttpGet("/x")]\n    public string Handler([FromQuery] string h)\n    {\n        var s = new Svc(h);\n        return "ok";\n    }\n}\n`, '[HttpGet("/x")]', "dotnet");
  CMD(`class Svc(val host: String) {\n    init {\n        Runtime.getRuntime().exec("ping -c 1 " + host)\n    }\n}\n\n`
    + `fun Route.routes() {\n    get("/x") {\n        val h = call.parameters["h"]\n        Svc(h!!)\n        call.respondText("ok")\n    }\n}\n`, 'get("/x")', "jvm");
});
test("ctor: tainted `new UserDto(h)` of a data carrier is quiet (no hit, not Not assessed)", () => {
  const quiet = (src: string, marker: string, lang: SinkLang) => assert.deepEqual(run(src, marker, lang), { kinds: [], skipped: undefined }, src);
  quiet(`public record UserDto(String id) {}\n\npublic class C {\n    @GetMapping("/x")\n    public String handler(@RequestParam String h) {\n        var u = new UserDto(h);\n        return "ok";\n    }\n}\n`, '@GetMapping("/x")', "jvm");
  quiet(`public class UserDto {\n    private final String id;\n    public UserDto(String id) {\n        this.id = id;\n    }\n}\n\npublic class C {\n    @GetMapping("/x")\n    public String handler(@RequestParam String h) {\n        var u = new UserDto(h);\n        return "ok";\n    }\n}\n`, '@GetMapping("/x")', "jvm");
  quiet(`public record UserDto(string Id);\n\npublic class C\n{\n    [HttpGet("/x")]\n    public string Handler([FromQuery] string h)\n    {\n        var u = new UserDto(h);\n        return "ok";\n    }\n}\n`, '[HttpGet("/x")]', "dotnet");
  // the body search must not walk past a bodiless data class into the next declaration's braces
  quiet(`data class UserDto(val host: String)\n\nfun ping(host: String) {\n    Runtime.getRuntime().exec("ping " + host)\n}\n\nfun Route.routes() {\n    get("/x") {\n        val h = call.parameters["h"]\n        val u = UserDto(h!!)\n        call.respondText("ok")\n    }\n}\n`, 'get("/x")', "jvm");
  quiet(`data class UserDto(val id: String)\n\nfun Route.routes() {\n    get("/x") {\n        val h = call.parameters["h"]\n        val u = UserDto(h!!)\n        call.respondText("ok")\n    }\n}\n`, 'get("/x")', "jvm");
});
test("ctor / spread: many calls to a large inert constructor, and many unpacked arguments, stay linear (hostile)", () => {
  const ctor = `public class UserDto {\n    public UserDto(String id) {\n${"        this.a = id; this.b = id; this.c = id; this.d = id; this.e = id;\n".repeat(2400)}    }\n}\n\n`;
  const handler = `public class C {\n    @GetMapping("/x")\n    public String handler(@RequestParam String h) {\n${"        new UserDto(h); new UserDto(h); new UserDto(h);\n".repeat(3000)}        return "ok";\n    }\n}\n`;
  let t0 = performance.now();
  const r = run(ctor + handler, '@GetMapping("/x")', "jvm");
  assert.ok(performance.now() - t0 < 2000, `took too long: ${performance.now() - t0} ms`);
  assert.deepEqual(r, { kinds: [], skipped: undefined });
  const params = Array.from({ length: 2000 }, (_, i) => `p${i}`).join(", ");
  const src = `def big(${params}):\n    return 1\n\ndef handler():\n    h = request.args.get("h")\n    return big(${"*h, ".repeat(20000)}h)\n`;
  t0 = performance.now();
  run(src, "def handler", "python");
  assert.ok(performance.now() - t0 < 2000, `took too long: ${performance.now() - t0} ms`);
});
test("ctor: a supertype call in the header (`: Base(h)`) is never passed quietly (Kotlin, C# record)", () => {
  CMD_OR_OVER(`open class Base(host: String) {\n    init { Runtime.getRuntime().exec("ping -c 1 " + host) }\n}\nclass Svc(host: String) : Base(host)\n\n`
    + `fun Route.routes() {\n    get("/x") {\n        val h = call.parameters["h"]\n        Svc(h!!)\n    }\n}\n`, 'get("/x")', "jvm");
  CMD_OR_OVER(`public record Base(string Id) { public string X() { Process.Start("/bin/sh", "-c " + Id); return ""; } }\npublic record R(string Id) : Base(Id);\n\n`
    + `public class C\n{\n    [HttpGet("/x")]\n    public string Handler([FromQuery] string h)\n    {\n        var u = new R(h);\n        return "ok";\n    }\n}\n`, '[HttpGet("/x")]', "dotnet");
});
