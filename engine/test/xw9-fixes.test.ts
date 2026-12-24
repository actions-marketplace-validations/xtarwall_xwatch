/**
 * CARD XW9 (24 Dec 2026): fix round on the XW8 multi-statement SQL reading and the same-file helper following
 * (FIX-LIST-XW8 items 1-7). Principle (Rules.md 1): anything the reader cannot follow, or that runs past a budget, is
 * listed as "Not assessed" (calls_unread / over_budget), never passed as clean. Timing tests use the same 2 s bound as
 * the XW8 ones and are sized so the old super-linear walks took far longer.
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
/** never silent: a SQL hit, or the route listed as not fully checked */
const NOT_SILENT = (body: string, lang: SinkLang) => {
  const r = sinks(body, lang);
  assert.ok(sqlHit(r) || r.skipped === "calls_unread" || r.skipped === "over_budget", `silent:\n${body.slice(0, 400)}`);
};

/** the file is `src`; the handler is the text from `marker` to the end of the file. */
function run(src: string, marker: string, lang: SinkLang) {
  const p = prepare(src);
  const at = src.indexOf(marker);
  assert.ok(at >= 0, "marker missing");
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), lang, { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}

const py = (...l: string[]) => `def f():\n    uid = request.args.get("id")\n${l.map((x) => `    ${x}\n`).join("")}`;
const go = (body: string) => `func(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get("id")\n${body}\n}`;
const java = (body: string) => `public List<Map<String, Object>> f(@RequestParam String id) {\n${body}\n}`;
const cs = (body: string) => `(string id) =>\n{\n${body}\n}`;
const rs = (body: string) => `async fn user(Query(q): Query<Q>) -> String {\n    let id = q.id.clone();\n${body}\n}`;

/* 1. a statement read only in part (too many continued lines, a bracket closing past the reading window) */
test("item 1: a SQL statement cut at MULTI_LINES is not passed as clean", () => {
  const cont = Array.from({ length: 34 }, () => `    "AND b = 1 " + \\`);
  NOT_SILENT(py(`q = "SELECT a FROM t WHERE x = 1 " + \\`, ...cont, `    uid`, `cur.execute(q)`), "python");
});
test("item 1: a bracket whose partner is past the reading window is not passed as clean", () => {
  const fill = Array.from({ length: 320 }, () => `\t\t"aaaaaaaaaa",`).join("\n");
  NOT_SILENT(go(`\tq := "SELECT id FROM users WHERE id = " + strings.TrimSpace(fmt.Sprint(\n${fill}\n\t\tid))\n\tdb.Query(q)`), "go");
});
test("item 1: a cut statement that never reaches a query call does not make the route Not assessed", () => {
  const fill = Array.from({ length: 320 }, () => `\t\t"aaaaaaaaaa",`).join("\n");
  QUIET(go(`\tnames := []string{}\n\tnames = append(names, fmt.Sprint(\n${fill}\n\t\tid))\n\tdb.Query("SELECT id FROM users WHERE id = $1", id)`), "go");
});

/* 2. nested query calls: the per-call reading is charged to the shared budget */
test("item 2: nested query calls stay linear (hostile), and are listed when the budget runs out", () => {
  const n = 20000;
  const big = py(`${"cur.execute(".repeat(n)}uid${")".repeat(n)}`);
  const t0 = performance.now();
  const r = sinks(big, "python");
  assert.ok(performance.now() - t0 < 2000, `took too long: ${performance.now() - t0} ms`);
  assert.ok(sqlHit(r) || r.skipped === "over_budget", JSON.stringify(r));
});

/* 3. bare reassignment on jvm / dotnet / rust */
test("item 3: `sql = sql + ... + id` (no declaration) is read as a set, per pack", () => {
  HIT(java(`  String sql = "SELECT id, email FROM users";\n  sql = sql + " WHERE id = " + id;\n  return jdbc.queryForList(sql);`), "jvm");
  HIT(`get("/u") {\n  val id = call.parameters["id"]\n  var sql = "SELECT id, email FROM users"\n  sql = sql + " WHERE id = $id"\n  db.prepareStatement(sql).executeQuery()\n}`, "jvm");
  HIT(cs(`    var sql = "SELECT id, email FROM users";\n    sql = sql + " WHERE id = " + id;\n    return db.Query<User>(sql);`), "dotnet");
  HIT(rs(`    let mut sql = String::from("SELECT id, email FROM users WHERE id = ");\n    sql = sql + &id;\n    sqlx::query(&sql).fetch_one(&db).await;`), "rust");
  QUIET(java(`  String sql = "SELECT id, email FROM users";\n  sql = sql + " WHERE id = ?";\n  return jdbc.queryForList(sql, id);`), "jvm");
  QUIET(cs(`    var sql = "SELECT id, email FROM users";\n    sql = sql + " WHERE id = @id";\n    return db.Query<User>(sql, new { id });`), "dotnet");
  QUIET(rs(`    let mut sql = String::from("SELECT id, email FROM users");\n    sql = sql + " WHERE id = $1";\n    sqlx::query(&sql).bind(id).fetch_one(&db).await;`), "rust");
});

/* 4. a fragment fed input, assembled into the query later */
test("item 4: a fragment fed request input and assembled later is followed", () => {
  HIT(py(`cond = "id = "`, `cond += uid`, `q = "SELECT * FROM users WHERE " + cond`, `cur.execute(q)`), "python");
  HIT(go(`\tcond := "id = " +\n\t\tid\n\tq := "SELECT id FROM users WHERE " + cond\n\tdb.Query(q)`), "go");
  HIT(java(`  StringBuilder sb = new StringBuilder("SELECT id, email FROM users WHERE id = ");\n  sb.append(id);\n  String q = sb.toString();\n  return jdbc.queryForList(q);`), "jvm");
  HIT(py(`parts = ["SELECT id FROM users"]`, `parts.append(f"WHERE id = {uid}")`, `q = " ".join(parts)`, `cur.execute(q)`), "python");
  QUIET(py(`parts = ["SELECT id FROM users"]`, `parts.append("WHERE id = %s")`, `q = " ".join(parts)`, `cur.execute(q, (uid,))`), "python");
  QUIET(py(`cond = "id = %s"`, `args = [uid]`, `q = "SELECT * FROM users WHERE " + cond`, `cur.execute(q, args)`), "python");
});

/* 5. the helper body brace, past Go result lists and TypeScript return types */
test("item 5: Go result lists `(map[string]interface{}, error)` / `interface{}` are not the body", () => {
  for (const ret of ["(map[string]interface{}, error)", "interface{}", "struct{ out []byte }"]) {
    const src = `func runPing(host string) ${ret} {\n\tout, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()\n\treturn nil\n}\n\n`
      + `func(w http.ResponseWriter, r *http.Request) {\n\th := r.URL.Query().Get("h")\n\trunPing(h)\n}\n`;
    assert.deepEqual(run(src, "func(w", "go").kinds, ["cmd_injection"], src);
  }
});
test("item 5: a TypeScript object return type is not the body", () => {
  const src = `function fetchIt(u: string): { body: Promise<Response> } {\n  return { body: fetch(u) };\n}\n\n`
    + `app.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(fetchIt(h));\n});\n`;
  assert.deepEqual(run(src, 'app.get("/x"', "js").kinds, ["ssrf"], src);
});
test("item 5: a body that cannot be lined up makes a tainted call Not assessed", () => {
  const src = `function fetchIt(u: string): { a: 1 } | { b: 2 }\n\n`
    + `app.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(fetchIt(h));\n});\n`;
  const r = run(src, 'app.get("/x"', "js");
  assert.ok(r.kinds.length > 0 || r.skipped === "over_budget", JSON.stringify(r));
});

/* 6. followHelpers exits never drop a tainted call */
test("item 6: an overloaded helper name follows every candidate (jvm)", () => {
  const src = `public class C {\n    private String runPing(int n) {\n        return "x";\n    }\n\n`
    + `    private String runPing(String host) throws Exception {\n        return read(new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start());\n    }\n\n`
    + `    @GetMapping("/x")\n    public String handler(@RequestParam String h) throws Exception {\n        return runPing(h);\n    }\n}\n`;
  assert.deepEqual(run(src, '@GetMapping("/x")', "jvm").kinds, ["cmd_injection"], src);
});
test("item 6: a lambda call `() => RunPing(h)` is not indexed as a second definition (dotnet)", () => {
  const src = `public class C {\n    private string RunPing(string host)\n    {\n        return Read(Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\""));\n    }\n\n`
    + `    [HttpGet("/x")]\n    public string Handler([FromQuery] string h)\n    {\n        var f = new Func<string>(() => RunPing(h));\n        return f();\n    }\n}\n`;
  assert.deepEqual(run(src, '[HttpGet("/x")]', "dotnet"), { kinds: ["cmd_injection"], skipped: undefined }, src);
});
test("item 6: destructured parameters take the input (js)", () => {
  const src = `function runPing({ host, count }) {\n  return execSync("ping -c " + count + " " + host);\n}\n\n`
    + `app.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(runPing({ host: h, count: 1 }));\n});\n`;
  assert.deepEqual(run(src, 'app.get("/x"', "js").kinds, ["cmd_injection"], src);
});
test("item 6: a variadic parameter takes the extra arguments (python)", () => {
  const src = `def run_ping(*hosts):\n    return subprocess.check_output("ping -c 1 " + hosts[0], shell=True)\n\n`
    + `def handler():\n    h = request.args.get("h")\n    return run_ping("x", h)\n`;
  assert.deepEqual(run(src, "def handler", "python").kinds, ["cmd_injection"], src);
});
test("item 6: a tainted argument with no parameter to take it is Not assessed (js)", () => {
  const src = `function runPing() {\n  return execSync("ping -c 1 " + arguments[0]);\n}\n\n`
    + `app.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(runPing(h));\n});\n`;
  const r = run(src, 'app.get("/x"', "js");
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "over_budget", JSON.stringify(r));
});
test("item 6: a helper call whose arguments cannot be read is Not assessed (python)", () => {
  const src = `def run_ping(host):\n    return subprocess.check_output("ping -c 1 " + host, shell=True)\n\n`
    + `def handler():\n    h = request.args.get("h")\n    return run_ping(h\n`;
  const r = run(src, "def handler", "python");
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped !== undefined, JSON.stringify(r));
});

/* 7. followHelpers work budget */
test("item 7: many calls to a large helper stay linear (hostile)", () => {
  const helper = `def big(x):\n${"    y = request_a + request_b + request_c + request_d + request_e + request_f + request_g + request_h\n".repeat(2400)}    return x\n\n`;
  const handler = `def handler():\n    h = request.args.get("h")\n${'    big(1);big(1);big(1);big(1);big(1);big(1)\n'.repeat(5000)}`;
  const src = helper + handler;
  const t0 = performance.now();
  const r = run(src, "def handler", "python");
  assert.ok(performance.now() - t0 < 2000, `took too long: ${performance.now() - t0} ms`);
  assert.deepEqual(r.kinds, []);
});
test("item 7: deeply nested helper calls stay linear (hostile) and are listed when the budget runs out", () => {
  const n = 20000;
  const src = `def f(x):\n    return x\n\ndef handler():\n    h = request.args.get("h")\n    return ${"f(".repeat(n)}h${")".repeat(n)}\n`;
  const t0 = performance.now();
  const r = run(src, "def handler", "python");
  assert.ok(performance.now() - t0 < 2000, `took too long: ${performance.now() - t0} ms`);
  assert.equal(r.skipped, "over_budget");
});
