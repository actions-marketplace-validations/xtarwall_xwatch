/**
 * CARD XW8 item 2 (24 Dec 2026): SQL text joined with request input over SEVERAL statements, on the language packs
 * (CWE-89). Before this only a join inside the query call or a one-line assignment was seen. Each pack: `+=` / `.=` /
 * `<<`, a concatenation spread over several lines, a builder fed piece by piece (StringBuilder / strings.Builder /
 * StringBuffer / push_str / a list of parts), text built over several statements (f-string, format, Sprintf), each
 * reaching a query call in the same handler. Safe forms (placeholders + a separate parameter list) stay quiet.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks, type SinkLang } from "../src/mapper/sinks.ts";
import { prepare } from "../src/mapper/source.ts";

function sql(body: string, lang: SinkLang): boolean {
  const s = prepare(body);
  const r = handlerSinks(s.code, s.masked, lang);
  return r.hits.some((h) => h.kind === "sql_concat" && !h.weak);
}
const HIT = (body: string, lang: SinkLang) => assert.equal(sql(body, lang), true, `missed:\n${body}`);
const QUIET = (body: string, lang: SinkLang) => assert.equal(sql(body, lang), false, `false positive:\n${body}`);

const py = (...l: string[]) => `def f():\n    uid = request.args.get("id")\n${l.map((x) => `    ${x}\n`).join("")}`;
test("python: +=, multi-line, list of parts, f-string / format / % over several statements", () => {
  HIT(py(`q = "SELECT id, email FROM users"`, `q += " WHERE id = " + uid`, `cur.execute(q)`), "python");
  HIT(py(`q = "SELECT id, email FROM users"`, `q += f" WHERE id = {uid}"`, `cur.execute(q)`), "python");
  HIT(py(`q = ("SELECT id, email FROM users "`, `     "WHERE id = " + uid)`, `cur.execute(q)`), "python");
  HIT(py(`q = ("SELECT id, email FROM users WHERE id = {}"`, `     .format(uid))`, `db.session.execute(text(q))`), "python");
  HIT(py(`parts = ["SELECT id, email FROM users"]`, `parts.append(f"WHERE id = {uid}")`, `cur.execute(" ".join(parts))`), "python");
  HIT(py(`q = "SELECT id, email FROM users WHERE id = %s"`, `cur.execute(q % uid)`), "python");
  HIT(py(`where = f"id = {uid}"`, `q = "SELECT id FROM users WHERE " + where`, `cur.execute(q)`), "python");
  QUIET(py(`q = "SELECT id, email FROM users WHERE 1 = 1"`, `args = []`, `q += " AND id = %s"`, `args.append(uid)`, `cur.execute(q, args)`), "python");
  QUIET(py(`q = "SELECT id, email FROM users WHERE id = %s"`, `cur.execute(q, (uid,))`), "python");
});

const go = (body: string) => `func(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get("id")\n${body}\n}`;
test("go: +=, multi-line +, strings.Builder, fmt.Fprintf / Sprintf over several statements", () => {
  HIT(go(`\tq := "SELECT id, email FROM users"\n\tq += " WHERE id = " + id\n\tdb.Query(q)`), "go");
  HIT(go(`\tq := "SELECT id, email FROM users " +\n\t\t"WHERE id = " + id\n\tdb.QueryRow(q)`), "go");
  HIT(go(`\tvar b strings.Builder\n\tb.WriteString("SELECT id, email FROM users WHERE id = ")\n\tb.WriteString(id)\n\tdb.Query(b.String())`), "go");
  HIT(go(`\tvar b strings.Builder\n\tb.WriteString("SELECT id, email FROM users")\n\tfmt.Fprintf(&b, " WHERE id = %s", id)\n\tdb.Query(b.String())`), "go");
  HIT(go(`\tcond := fmt.Sprintf("id = %s", id)\n\tq := "SELECT id FROM users WHERE " + cond\n\tdb.Query(q)`), "go");
  QUIET(go(`\tq := "SELECT id, email FROM users WHERE 1 = 1"\n\targs := []any{}\n\tq += " AND id = $1"\n\targs = append(args, id)\n\tdb.Query(q, args...)`), "go");
  QUIET(go(`\tvar b strings.Builder\n\tb.WriteString("SELECT id, email FROM users WHERE id = $1")\n\tdb.Query(b.String(), id)`), "go");
});

const php = (body: string) => `function (Request $request) {\n    $id = $request->query('id');\n${body}\n}`;
test("php: .=, multi-line concatenation, sprintf over several statements", () => {
  HIT(php(`    $sql = 'SELECT id, email FROM users';\n    $sql .= ' WHERE id = ' . $id;\n    return DB::select($sql);`), "php");
  HIT(php(`    $sql = 'SELECT id, email FROM users '\n        . 'WHERE id = ' . $id;\n    return $pdo->query($sql);`), "php");
  HIT(php(`    $sql = "SELECT id, email FROM users";\n    $sql .= " WHERE id = $id";\n    return $pdo->query($sql);`), "php");
  HIT(php(`    $sql = 'SELECT id, email FROM users WHERE id = ' . $id;\n    return $pdo->query($sql);`), "php");
  QUIET(php(`    $sql = 'SELECT id, email FROM users WHERE 1 = 1';\n    $sql .= ' AND id = ?';\n    return DB::select($sql, [$id]);`), "php");
});

const rb = (body: string) => `get "/u" do\n  id = params[:id]\n${body}\nend`;
test("ruby: <<, +=, multi-line + reaching execute / find_by_sql", () => {
  HIT(rb(`  sql = "SELECT id, email FROM users"\n  sql << " WHERE id = #{id}"\n  ActiveRecord::Base.connection.execute(sql)`), "ruby");
  HIT(rb(`  sql = "SELECT id, email FROM users"\n  sql += " WHERE id = " + id\n  User.find_by_sql(sql)`), "ruby");
  HIT(rb(`  sql = "SELECT id, email FROM users " +\n    "WHERE id = #{id}"\n  DB.execute(sql)`), "ruby");
  QUIET(rb(`  sql = "SELECT id, email FROM users WHERE 1 = 1"\n  sql << " AND id = ?"\n  User.find_by_sql([sql, id])`), "ruby");
});

const java = (body: string) => `public List<Map<String, Object>> f(@RequestParam String id) {\n${body}\n}`;
test("jvm (Java): +=, multi-line +, StringBuilder / StringBuffer append chains, String.format over statements", () => {
  HIT(java(`  String sql = "SELECT id, email FROM users";\n  sql += " WHERE id = " + id;\n  return jdbc.queryForList(sql);`), "jvm");
  HIT(java(`  String sql = "SELECT id, email FROM users "\n      + "WHERE id = " + id;\n  return jdbc.queryForList(sql);`), "jvm");
  HIT(java(`  StringBuilder sb = new StringBuilder("SELECT id, email FROM users");\n  sb.append(" WHERE id = ").append(id);\n  return jdbc.queryForList(sb.toString());`), "jvm");
  HIT(java(`  StringBuffer sb = new StringBuffer();\n  sb.append("SELECT id, email FROM users WHERE id = ");\n  sb.append(id);\n  return em.createNativeQuery(sb.toString()).getResultList();`), "jvm");
  HIT(java(`  String cond = String.format("id = %s", id);\n  String sql = "SELECT id FROM users WHERE " + cond;\n  return jdbc.queryForList(sql);`), "jvm");
  QUIET(java(`  StringBuilder sb = new StringBuilder("SELECT id, email FROM users WHERE 1 = 1");\n  sb.append(" AND id = ?");\n  return jdbc.queryForList(sb.toString(), id);`), "jvm");
  QUIET(java(`  String sql = "SELECT id, email FROM users";\n  sql += " WHERE id = ?";\n  return jdbc.queryForList(sql, id);`), "jvm");
});
test("jvm (Kotlin): += with a $name template, buildString-style append", () => {
  HIT(`get("/u") {\n  val id = call.parameters["id"]\n  var sql = "SELECT id, email FROM users"\n  sql += " WHERE id = $id"\n  db.prepareStatement(sql).executeQuery()\n}`, "jvm");
  HIT(`get("/u") {\n  val id = call.parameters["id"]\n  val sb = StringBuilder("SELECT id, email FROM users WHERE id = ")\n  sb.append(id)\n  db.createStatement().executeQuery(sb.toString())\n}`, "jvm");
  QUIET(`get("/u") {\n  val id = call.parameters["id"]\n  val st = db.prepareStatement("SELECT id, email FROM users WHERE id = ?")\n  st.setString(1, id)\n  st.executeQuery()\n}`, "jvm");
});

const cs = (body: string) => `(string id) =>\n{\n${body}\n}`;
test("dotnet: +=, multi-line +, StringBuilder Append / AppendFormat", () => {
  HIT(cs(`    var sql = "SELECT id, email FROM users";\n    sql += " WHERE id = " + id;\n    return db.Query<User>(sql);`), "dotnet");
  HIT(cs(`    var sql = "SELECT id, email FROM users "\n        + "WHERE id = " + id;\n    using var cmd = new SqlCommand(sql, conn);`), "dotnet");
  HIT(cs(`    var sb = new StringBuilder("SELECT id, email FROM users");\n    sb.AppendFormat(" WHERE id = {0}", id);\n    return db.Query<User>(sb.ToString());`), "dotnet");
  QUIET(cs(`    var sb = new StringBuilder("SELECT id, email FROM users WHERE 1 = 1");\n    sb.Append(" AND id = @id");\n    return db.Query<User>(sb.ToString(), new { id });`), "dotnet");
});

const rs = (body: string) => `async fn user(Query(q): Query<Q>) -> String {\n    let id = q.id.clone();\n${body}\n}`;
test("rust: push_str, += and format! over several statements", () => {
  HIT(rs(`    let mut sql = String::from("SELECT id, email FROM users WHERE id = ");\n    sql.push_str(&id);\n    sqlx::query(&sql).fetch_one(&db).await;`), "rust");
  HIT(rs(`    let mut sql = String::from("SELECT id, email FROM users");\n    sql += &format!(" WHERE id = {}", id);\n    sqlx::query(&sql).fetch_one(&db).await;`), "rust");
  HIT(rs(`    let cond = format!("id = {}", id);\n    let sql = format!("SELECT id FROM users WHERE {}", cond);\n    client.query(&sql, &[]).await;`), "rust");
  QUIET(rs(`    let mut sql = String::from("SELECT id, email FROM users WHERE 1 = 1");\n    sql.push_str(" AND id = $1");\n    sqlx::query(&sql).bind(id).fetch_one(&db).await;`), "rust");
});

test("the multi-statement reading stays linear on a hostile handler (many continued lines)", () => {
  const big = py(...Array.from({ length: 4000 }, (_, i) => `q${i} = "SELECT a FROM t WHERE x = " + \\`), `cur.execute(q0)`);
  const t0 = performance.now();
  const p = prepare(big);
  const r = handlerSinks(p.code, p.masked, "python");
  assert.ok(performance.now() - t0 < 2000, "took too long");
  // past the reading budget the route is listed as not fully checked, never passed silently
  assert.equal(r.skipped, "over_budget");
});
