/**
 * CARD XW11 (24 Dec 2026): the last three silent misses before 0.2.7. Principle (Rules.md 1): never silent.
 * 1. Ruby keyword arguments at a helper call (`f("x", target: params[:h])`) go to the matching parameter or **opts.
 * 2. A Java arrow switch arm / Kotlin `when` arm (`case "one" -> sql = sql + id;`) starts a statement.
 * 3. A call in a parameter's default expression (`class S(h: String, val o: String = ping(h))`) is followed;
 *    annotations in the parameter list (`@JsonProperty("id")`) are never read as calls.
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
const NONE = (src: string, marker: string, lang: SinkLang) => assert.deepEqual(run(src, marker, lang), { kinds: [], skipped: undefined }, src);

const java = (body: string) => `public List<Map<String, Object>> f(@RequestParam String id, @RequestParam String mode) {\n${body}\n}`;
const kt = (...l: string[]) => `get("/u") {\n  val id = call.parameters["id"]\n  val mode = call.parameters["mode"]\n${l.map((x) => `  ${x}\n`).join("")}}`;

/* 1. Ruby keyword arguments */
test("1: a Ruby keyword argument no parameter names goes to **opts (hit)", () => {
  const helper = `def run_ping(host, *rest, **opts)\n  system("ping -c 1 " + opts[:target])\nend\n\n`;
  CMD(helper + `def show\n  run_ping("x", target: params[:h])\nend\n`, "def show", "ruby");
  CMD(helper + `def show\n  h = params[:h]\n  run_ping("x", target: h)\nend\n`, "def show", "ruby");
});
test("1: a Ruby keyword argument goes to its named keyword parameter (hit), a literal one stays quiet", () => {
  const helper = `def run_ping(host, target: nil)\n  system("ping -c 1 " + target)\nend\n\n`;
  CMD(helper + `def show\n  run_ping("x", target: params[:h])\nend\n`, "def show", "ruby");
  NONE(helper + `def show\n  h = params[:h]\n  run_ping("x", target: "8.8.8.8")\nend\n`, "def show", "ruby");
  // the input goes to `host`, which the helper never uses in the command: quiet, not misplaced onto `target`
  NONE(helper + `def show\n  run_ping(params[:h], target: "8.8.8.8")\nend\n`, "def show", "ruby");
  // a scoped constant (`Foo::BAR`) is not a keyword
  CMD(`def run_ping(host, *rest)\n  system("ping -c 1 " + rest[0])\nend\n\ndef show\n  run_ping(Net::HOST, params[:h])\nend\n`, "def show", "ruby");
});

/* 2. Java arrow switch arms + Kotlin when arms */
test("2: `case \"one\" -> sql = sql + id;` and a Kotlin when arm are sets (hit)", () => {
  HIT(java(`  String sql = "SELECT id FROM users";\n  switch (mode) {\n    case "one" -> sql = sql + " WHERE id = " + id;\n    default -> { }\n  }\n  return jdbc.queryForList(sql);`), "jvm");
  HIT(java(`  String sql = "SELECT id FROM users";\n  switch (mode) {\n    case "a", "b" -> sql = sql + " WHERE id = " + id;\n    default -> sql = sql + " LIMIT 1";\n  }\n  return jdbc.queryForList(sql);`), "jvm");
  HIT(kt(`var sql = "SELECT id FROM users"`, `when (mode) {`, `  "one" -> sql = sql + " WHERE id = " + id`, `  else -> {}`, `}`, `db.prepareStatement(sql).executeQuery()`), "jvm");
});
test("2: lambdas with `->` stay quiet (placeholders, comparisons)", () => {
  QUIET(java(`  String sql = "SELECT id FROM users";\n  switch (mode) {\n    case "one" -> sql = sql + " WHERE id = ?";\n    default -> { }\n  }\n  return jdbc.queryForList(sql, id);`), "jvm");
  QUIET(java(`  List<String> ids = new ArrayList<>();\n  ids.removeIf(x -> x == id);\n  return jdbc.queryForList("SELECT id FROM users WHERE id = ?", id);`), "jvm");
  // a Kotlin function type's result is not a set of `String` (it would then read as input everywhere)
  QUIET(kt(`val f: (String) -> String = { x -> call.parameters["q"] ?: x }`, `db.prepareStatement(String.format("SELECT id FROM users WHERE id = %d", 1)).executeQuery()`), "jvm");
  QUIET(kt(`var sql = "SELECT id FROM users WHERE id IN (?"`, `ids.forEach { i -> sql = sql + ", ?" }`, `rows.filter { r -> r.id == id }`, `db.prepareStatement(sql + ")").executeQuery()`), "jvm");
});

/* 3. Kotlin default argument calling a function */
const ping = `fun ping(host: String): String {\n    Runtime.getRuntime().exec("ping -c 1 " + host)\n    return ""\n}\n\n`;
const route = (call: string) => `fun Route.routes() {\n    get("/x") {\n        val h = call.parameters["h"]\n        ${call}\n        call.respondText("ok")\n    }\n}\n`;
test("3: a call in a parameter's default expression is followed (hit)", () => {
  CMD(ping + `class S(val h: String, val o: String = ping(h))\n\n` + route(`S(h!!)`), 'get("/x")', "jvm");
  CMD(ping + `data class S(val h: String, val o: String = ping(h)) {\n    fun x() = 1\n}\n\n` + route(`val s = S(h!!)`), 'get("/x")', "jvm");
  // a plain Kotlin function with a default argument
  CMD(ping + `fun svc(h: String, o: String = ping(h)): String {\n    return o\n}\n\n` + route(`svc(h!!)`), 'get("/x")', "jvm");
  // JavaScript default parameters are evaluated with the earlier parameters in scope too
  CMD(`function ping(host) {\n  return execSync("ping -c 1 " + host);\n}\n\nfunction svc(h, o = ping(h)) {\n  return o;\n}\n\n`
    + `app.get("/x", (req, res) => {\n  res.send(svc(req.query.h));\n});\n`, 'app.get("/x"', "js");
  // Ruby: a positional default and a keyword parameter's default
  const rping = `def ping(host)\n  system("ping -c 1 " + host)\nend\n\n`;
  CMD(rping + `def svc(h, o = ping(h))\n  o\nend\n\ndef show\n  svc(params[:h])\nend\n`, "def show", "ruby");
  CMD(rping + `def svc(h, target: ping(h))\n  target\nend\n\ndef show\n  svc(params[:h])\nend\n`, "def show", "ruby");
});
test("3: Ruby keyword parameters with literal defaults stay quiet", () => {
  const rping = `def ping(host)\n  system("ping -c 1 " + host)\nend\n\n`;
  NONE(rping + `def svc(h, target: nil, n: 1)\n  h.to_s\nend\n\ndef show\n  svc(params[:h])\nend\n`, "def show", "ruby");
});
test("3: annotations in the parameter list and call-free defaults stay quiet", () => {
  NONE(ping + `data class UserDto(@JsonProperty("id") val id: String, @field:Size(max = 10) val n: String = "x", val t: Int = 1)\n\n` + route(`val u = UserDto(h!!)`), 'get("/x")', "jvm");
  // a default calling a function that never sees the input
  NONE(ping + `class S(val h: String, val o: String = ping("8.8.8.8"))\n\n` + route(`S(h!!)`), 'get("/x")', "jvm");
  NONE(`fun JsonProperty(v: String): String {\n    Runtime.getRuntime().exec("x " + v)\n    return v\n}\n\ndata class UserDto(@JsonProperty("id") val id: String)\n\n` + route(`val u = UserDto(h!!)`), 'get("/x")', "jvm");
});
