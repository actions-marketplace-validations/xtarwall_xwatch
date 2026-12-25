/**
 * CARD XW13 (24 Dec 2026): last round on PR #25 (FIX-LIST-XW12 items 1-7). Principle (Rules.md 1): never silent; when a
 * case is ambiguous the route is listed as not fully checked rather than parsed further.
 * 1. A sink written inside a string template (`"${Runtime.getRuntime().exec(..)}"`) is checked like any other code, with
 *    or without same-file helpers.
 * 2. Triple-quoted / multi-line templates are read (Kotlin `"""`, Python `f"""`); a literal whose kind cannot be told
 *    (a Ruby heredoc, `%Q(..)`, a C# `$$"""` raw string) with a call on input in an interpolation is listed.
 * 3. A Ruby keyword argument to a method with no keyword parameter and no **opts goes to the options hash, never to a
 *    positional parameter that merely shares its name.
 * 4. Ruby calls without brackets: arguments continue after a trailing operator or a next line starting with `.` / `&.`;
 *    `self.f x` is a call; an ambiguous first argument (`f -h`) carrying input is listed.
 * 5. Interpolations are lexed with the pack's own lexer (Python `//` is not a comment); unbalanced ones are listed.
 * 6. Java / Kotlin arrow arms assign names declared without an initializer (`String sql;`, `val sql: String`).
 * 7. Parameter defaults run in order: a default carrying input seeds its parameter for later defaults and the body.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import type { SinkLang } from "../src/mapper/sinks.ts";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { prepare } from "../src/mapper/source.ts";
import { prepareRb } from "../src/mapper/lang/ruby/source.ts";
import { preparePy } from "../src/mapper/lang/python/source.ts";
import { prepareJvm } from "../src/mapper/lang/jvm/source.ts";
import { prepareCs } from "../src/mapper/lang/dotnet/source.ts";

/** each pack's own lexer, as the mapper uses it (JavaScript uses the shared one). */
const lex = (src: string, lang: SinkLang) => lang === "ruby" ? prepareRb(src) : lang === "python" ? preparePy(src)
  : lang === "jvm" ? prepareJvm(src, true) : lang === "dotnet" ? prepareCs(src) : prepare(src);

/** the file is `src`; the handler is the text from `marker` to the end of the file. helpers=false: no file given. */
function run(src: string, marker: string, lang: SinkLang, helpers = true) {
  const p = lex(src, lang);
  const at = src.indexOf(marker);
  assert.ok(at >= 0, "marker missing");
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), lang, helpers ? { code: p.code, masked: p.masked } : undefined);
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const CMD = (src: string, marker: string, lang: SinkLang, helpers = true) => assert.deepEqual(run(src, marker, lang, helpers), { kinds: ["cmd_injection"], skipped: undefined }, src);
const NONE = (src: string, marker: string, lang: SinkLang, helpers = true) => assert.deepEqual(run(src, marker, lang, helpers), { kinds: [], skipped: undefined }, src);
/** listed as not fully checked (either reason), and nothing claimed */
const LISTED = (src: string, marker: string, lang: SinkLang, helpers = true) => {
  const r = run(src, marker, lang, helpers);
  assert.deepEqual(r.kinds, [], src);
  assert.ok(r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${src}\n${JSON.stringify(r)}`);
};

const kroute = (line: string) => `fun Route.routes() {\n    get("/x") {\n        val h = call.parameters["h"]\n        ${line}\n    }\n}\n`;
const kping = `fun ping(host: String): String {\n    Runtime.getRuntime().exec("ping -c 1 " + host)\n    return ""\n}\n\n`;
const rping = `def ping(host)\n  system("ping -c 1 " + host)\nend\n\n`;
const pping = `def ping(host):\n    os.system("ping -c 1 " + host)\n\n`;
const pyroute = (ret: string) => `@app.route("/x")\ndef show():\n    h = request.args.get("h")\n    return ${ret}\n`;

/* 1. direct sinks inside templates */
test("1: a sink written inside a string template is checked, with or without helpers (hit)", () => {
  for (const helpers of [true, false]) {
    CMD(kroute(`call.respondText("out: \${Runtime.getRuntime().exec("ping -c 1 " + h)}")`), 'get("/x")', "jvm", helpers);
    CMD(`def show\n  h = params[:h]\n  render plain: "out: #{system("ping -c 1 " + h)}"\nend\n`, "def show", "ruby", helpers);
    CMD(pyroute(`f"out: {os.system('ping -c 1 ' + h)}"`), "@app.route", "python", helpers);
    // the request read only inside the interpolation
    CMD(pyroute(`f"out: {os.system('ping -c 1 ' + request.args.get('h'))}"`), "@app.route", "python", helpers);
  }
});
test("1: a sink inside a template with no input stays quiet", () => {
  NONE(pyroute(`f"out: {os.system('ping -c 1 8.8.8.8')} {h}"`), "@app.route", "python");
  NONE(`def show\n  h = params[:h]\n  render plain: "out: #{system("uptime")} #{h}"\nend\n`, "def show", "ruby");
});

/* 2. triple-quoted / multi-line / unknown literals */
test("2: multi-line and triple-quoted templates are read (Kotlin raw string, Python f\"\"\")", () => {
  CMD(kping + kroute(`call.respondText("""\n            out: \${ping(h!!)}\n        """)`), 'get("/x")', "jvm");
  CMD(pping + pyroute(`f"""out:\n    {ping(h)}\n"""`), "@app.route", "python");
  CMD(pping + pyroute(`f"""out: {ping(h)}"""`), "@app.route", "python");
  CMD(pyroute(`f'''out: {os.system("ping -c 1 " + h)}'''`), "@app.route", "python");
  // a plain triple-quoted Python string does not interpolate
  NONE(pping + pyroute(`"""out: {ping(h)}"""`), "@app.route", "python");
});
test("2: a literal of unknown kind with a call on input is listed (heredoc, %Q, C# $$ raw)", () => {
  LISTED(rping + `def show\n  h = params[:h]\n  render plain: <<~TXT\n    out: #{ping(h)}\n  TXT\nend\n`, "def show", "ruby");
  LISTED(rping + `def show\n  h = params[:h]\n  render plain: %Q(out: #{ping(h)})\nend\n`, "def show", "ruby");
  const svc = `public class Svc\n{\n    public static string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n}\n\n`;
  // 0.2.9 item 9 (XW24) SUPERSEDES the C# line here: the C# lexer records `$$"""` holes, so this one is read (hit)
  CMD(svc + `public class C\n{\n    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        return Ok($$"""\n            out: {{RunPing(h)}}\n            """);\n    }\n}\n`, '[HttpGet("/x")]', "dotnet");
});
test("2: unknown literals with no call, or no input, stay quiet", () => {
  NONE(rping + `def show\n  h = params[:h]\n  render plain: <<~TXT\n    out: #{h}\n  TXT\nend\n`, "def show", "ruby");
  // XW21 item b SUPERSEDES the quiet twin here: unsure template text that names a same-file helper lists the route
  // (the helper may read the request itself), even with no visible input: listed, never claimed
  LISTED(rping + `def show\n  h = params[:h]\n  render plain: %Q(out: #{ping("8.8.8.8")} #{h})\nend\n`, "def show", "ruby");
});

/* 3. Ruby options hash */
test("3: a keyword argument goes to the options hash, not a positional parameter of the same name (hit)", () => {
  CMD(`def run_ping(host, opts = {})\n  system("ping -c 1 " + opts.values.join)\nend\n\ndef show\n  run_ping("x", host: params[:h])\nend\n`, "def show", "ruby");
  NONE(`def run_ping(host, opts = {})\n  system("ping -c 1 " + host)\nend\n\ndef show\n  run_ping("8.8.8.8", host: params[:h])\nend\n`, "def show", "ruby");
});

/* 4. Ruby calls without brackets */
const rrun = `def run_ping(host)\n  system("ping -c 1 " + host)\nend\n\n`;
test("4: bracket-less arguments continue after an operator or a leading `.`; `self.f x` is a call (hit)", () => {
  CMD(rrun + `def show\n  run_ping "-c 1 " +\n    params[:h]\nend\n`, "def show", "ruby");
  CMD(rrun + `def show\n  run_ping "8.8.8.8"\n    .concat(params[:h])\nend\n`, "def show", "ruby");
  CMD(rrun + `def show\n  run_ping "8.8.8.8"\n    &.concat(params[:h])\nend\n`, "def show", "ruby");
  CMD(rrun + `def show\n  self.run_ping params[:h]\nend\n`, "def show", "ruby");
});
test("4: an ambiguous first argument carrying input is listed; without input quiet", () => {
  LISTED(rrun + `def show\n  h = params[:h]\n  run_ping -h\nend\n`, "def show", "ruby");
  NONE(rrun + `def show\n  h = params[:h]\n  run_ping -1\nend\n`, "def show", "ruby");
});

/* 5. the pack's own lexer for interpolations */
test("5: a Python `//` inside an interpolation is division, not a comment (hit)", () => {
  CMD(pping + pyroute(`f"out: {ping(h + str(n // 2))}"`), "@app.route", "python");
});

/* 6. arrow arms on names declared without an initializer */
const java = (body: string) => `public List<Map<String, Object>> f(@RequestParam String id, @RequestParam String mode) {\n${body}\n}`;
const sqlHit = (src: string, lang: SinkLang) => { const s = lex(src, lang); return handlerSinks(s.code, s.masked, lang).hits.some((h) => h.kind === "sql_concat" && !h.weak); };
test("6: `String sql;` / `val sql: String` set in arrow arms are read (hit)", () => {
  assert.ok(sqlHit(java(`  String sql;\n  switch (mode) {\n    case "one" -> sql = "SELECT id FROM users WHERE id = " + id;\n    default -> sql = "SELECT id FROM users";\n  }\n  return jdbc.queryForList(sql);`), "jvm"));
  assert.ok(sqlHit(`get("/u") {\n  val id = call.parameters["id"]\n  val mode = call.parameters["mode"]\n  val sql: String\n  when (mode) {\n    "one" -> sql = "SELECT id FROM users WHERE id = " + id\n    else -> sql = "SELECT id FROM users"\n  }\n  db.prepareStatement(sql).executeQuery()\n}`, "jvm"));
  // a handler parameter reassigned in an arm
  assert.ok(sqlHit(`public List<Map<String, Object>> f(@RequestParam String id, @RequestParam String mode, String sql) {\n  switch (mode) {\n    case "one" -> sql = "SELECT id FROM users WHERE id = " + id;\n    default -> { }\n  }\n  return jdbc.queryForList(sql);\n}`, "jvm"));
});

/* 7. parameter defaults in order */
test("7: a default carrying input seeds its parameter for later defaults and the body (hit)", () => {
  CMD(`function svc(h, cmd = "ping -c 1 " + h) {\n  return execSync(cmd);\n}\n\napp.get("/x", (req, res) => {\n  res.send(svc(req.query.h));\n});\n`, 'app.get("/x"', "js");
  CMD(`function svc(h, a = h + "", cmd = "ping -c 1 " + a) {\n  return execSync(cmd);\n}\n\napp.get("/x", (req, res) => {\n  res.send(svc(req.query.h));\n});\n`, 'app.get("/x"', "js");
  CMD(`def svc(h, cmd = "ping -c 1 #{h}")\n  system(cmd)\nend\n\ndef show\n  svc(params[:h])\nend\n`, "def show", "ruby");
  CMD(`fun svc(h: String, cmd: String = "ping -c 1 " + h): String {\n    Runtime.getRuntime().exec(cmd)\n    return ""\n}\n\n` + kroute(`svc(h!!)`), 'get("/x")', "jvm");
  // a default that reads the request itself, with no input passed
  CMD(`def svc(cmd = "ping -c 1 " + params[:h])\n  system(cmd)\nend\n\ndef show\n  svc()\nend\n`, "def show", "ruby");
});
test("7: literal defaults stay quiet", () => {
  NONE(`function svc(h, cmd = "ping -c 1 8.8.8.8") {\n  return execSync(cmd);\n}\n\napp.get("/x", (req, res) => {\n  res.send(svc(req.query.h));\n});\n`, 'app.get("/x"', "js");
});

/* review of this round (20:20 IST): predicate / regex line ends, Python t-strings, many templates stay linear */
test("4: a trailing predicate name (`quiet?`) or regex (`/re/`) ends the arguments (quiet)", () => {
  // the second parameter reaches the command: swallowing the next line would be a false hit
  const two = `def run_ping(host, flag)\n  system("ping -c 1 " + host + flag.to_s)\nend\n\n`;
  NONE(two + `def show\n  run_ping "8.8.8.8", quiet?\n  log params[:h]\nend\n`, "def show", "ruby");
  NONE(two + `def show\n  run_ping "8.8.8.8", /x/\n  log params[:h]\nend\n`, "def show", "ruby");
});
test("2: a Python t-string interpolates like an f-string (hit)", () => {
  CMD(pyroute(`t"out: {os.system('ping -c 1 ' + h)}"`), "@app.route", "python");
});
test("1: a handler with many tainted names and many templates stays linear (hostile)", { timeout: 20_000 }, () => {
  const make = (n: number) => {
    let b = `def show\n`;
    for (let i = 0; i < n; i++) b += `  v${i} = params[:h${i}]\n`;
    for (let i = 0; i < n; i++) b += `  render plain: "out: #{f(v${i})}"\n`;
    return b + `end\n`;
  };
  const time = (n: number) => { const src = make(n), t0 = performance.now(); run(src, "def show", "ruby", false); return performance.now() - t0; };
  time(200);
  const small = time(1000), big = time(4000);
  // 4x the input: a linear walk takes about 4x; a quadratic one about 16x
  assert.ok(big < Math.max(50, small) * 10, `${small.toFixed(1)} ms -> ${big.toFixed(1)} ms`);
});
