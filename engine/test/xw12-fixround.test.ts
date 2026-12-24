/**
 * CARD XW12 (24 Dec 2026): fix round on PR #25 (FIX-LIST-XW11 items 1-2, plus Ruby calls without brackets).
 * Principle (Rules.md 1): never silent; when unsure, Not assessed.
 * 1. A Ruby keyword argument no parameter names, with no **opts, goes to the last positional parameter (the implicit
 *    options hash: `def run_ping(host, opts = {})`) before the route is marked not fully checked.
 * 2. A call inside a string template (`"${ping(h)}"`, Ruby `"#{ping(h)}"`, Python `f"{ping(h)}"`) is read as code: in a
 *    parameter's default expression (a bodiless Kotlin class) and in a body.
 * 3. A Ruby call without brackets at the start of a statement (`run_ping params[:h]`, `f "x", target: h`) is followed
 *    when `f` is a same-file def; `puts "x"` / `render json: x` are never followed unless defined in the file.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import type { SinkLang } from "../src/mapper/sinks.ts";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { prepare } from "../src/mapper/source.ts";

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
const LISTED = (src: string, marker: string, lang: SinkLang) => assert.deepEqual(run(src, marker, lang), { kinds: [], skipped: "over_budget" }, src);

/* 1. Ruby implicit options hash */
test("1: a Ruby keyword argument goes to the last positional parameter when no keyword / **opts takes it (hit)", () => {
  CMD(`def run_ping(host, opts = {})\n  system("ping -c 1 " + opts[:target])\nend\n\ndef show\n  run_ping("x", target: params[:h])\nend\n`, "def show", "ruby");
  CMD(`def run_ping(host, opts)\n  system("ping -c 1 " + opts[:target])\nend\n\ndef show\n  h = params[:h]\n  run_ping("x", target: h)\nend\n`, "def show", "ruby");
});
test("1: the options hash unused stays quiet (not lost); an unknown keyword on a keyword method is listed", () => {
  NONE(`def run_ping(host, opts = {})\n  system("ping -c 1 " + host)\nend\n\ndef show\n  run_ping("8.8.8.8", target: params[:h])\nend\n`, "def show", "ruby");
  // a method with keyword parameters raises on an unknown keyword: which parameter takes it is not known, so listed
  LISTED(`def run_ping(host, target: nil)\n  system("ping -c 1 " + target)\nend\n\ndef show\n  run_ping("x", other: params[:h])\nend\n`, "def show", "ruby");
  // a block parameter never takes the hash
  LISTED(`def run_ping(host, &blk)\n  system("ping -c 1 " + host)\nend\n\ndef show\n  run_ping("x", target: params[:h])\nend\n`, "def show", "ruby");
});

/* 2. calls inside string templates */
const ping = `fun ping(host: String): String {\n    Runtime.getRuntime().exec("ping -c 1 " + host)\n    return ""\n}\n\n`;
const route = (call: string) => `fun Route.routes() {\n    get("/x") {\n        val h = call.parameters["h"]\n        ${call}\n        call.respondText("ok")\n    }\n}\n`;
test("2: a call inside a templated default of a bodiless Kotlin class is followed (hit)", () => {
  CMD(ping + `class S(val h: String, val o: String = "\${ping(h)}")\n\n` + route(`S(h!!)`), 'get("/x")', "jvm");
  CMD(ping + `data class S(val h: String, val o: String = "pre-\${ping(h)}-post")\n\n` + route(`val s = S(h!!)`), 'get("/x")', "jvm");
  CMD(ping + `fun svc(h: String, o: String = "\${ping(h)}"): String {\n    return o\n}\n\n` + route(`svc(h!!)`), 'get("/x")', "jvm");
});
test("2: templated defaults with no call on the input stay quiet", () => {
  NONE(ping + `class S(val h: String, val o: String = "$h-x")\n\n` + route(`S(h!!)`), 'get("/x")', "jvm");
  NONE(ping + `class S(val h: String, val o: String = "\${ping(DEFAULT_HOST)}")\n\n` + route(`S(h!!)`), 'get("/x")', "jvm");
  // an escaped `\${` is literal text
  NONE(ping + `class S(val h: String, val o: String = "\\\${ping(h)}")\n\n` + route(`S(h!!)`), 'get("/x")', "jvm");
});
test("2: a helper call inside a string template in a body is followed (Kotlin, Ruby, Python)", () => {
  CMD(ping + route(`call.respondText("\${ping(h!!)}")`), 'get("/x")', "jvm");
  const rping = `def ping(host)\n  system("ping -c 1 " + host)\nend\n\n`;
  CMD(rping + `def show\n  h = params[:h]\n  render plain: "out: #{ping(h)}"\nend\n`, "def show", "ruby");
  // a single-quoted Ruby string does not interpolate
  NONE(rping + `def show\n  h = params[:h]\n  render plain: 'out: #{ping(h)}'\nend\n`, "def show", "ruby");
  const pping = `def ping(host):\n    os.system("ping -c 1 " + host)\n\n`;
  CMD(pping + `@app.route("/x")\ndef show():\n    h = request.args.get("h")\n    return f"out: {ping(h)}"\n`, "@app.route", "python");
  // a plain Python string does not interpolate
  NONE(pping + `@app.route("/x")\ndef show():\n    h = request.args.get("h")\n    return "out: {ping(h)}"\n`, "@app.route", "python");
});

/* 3. Ruby calls without brackets */
const rping = `def run_ping(host)\n  system("ping -c 1 " + host)\nend\n\n`;
test("3: a Ruby call without brackets at a statement start is followed (hit)", () => {
  CMD(rping + `def show\n  run_ping params[:h]\nend\n`, "def show", "ruby");
  CMD(rping + `def show\n  h = params[:h]\n  out = run_ping h\n  render plain: out\nend\n`, "def show", "ruby");
  CMD(rping + `def show\n  run_ping params[:h] if params[:go]\nend\n`, "def show", "ruby");
  CMD(`def f(x, target: nil)\n  system("ping -c 1 " + target)\nend\n\ndef show\n  h = params[:h]\n  f "x", target: h\nend\n`, "def show", "ruby");
  // arguments continued on the next line after a comma
  CMD(`def f(a, b)\n  system("ping -c 1 " + b)\nend\n\ndef show\n  f "x",\n    params[:h]\nend\n`, "def show", "ruby");
  // `render` defined in the same file is a helper like any other
  CMD(`def render(opts)\n  system("ping -c 1 " + opts[:json])\nend\n\ndef show\n  render json: params[:h]\nend\n`, "def show", "ruby");
});
test("3: puts / render / a local named like a helper are never followed unless defined in the file (quiet)", () => {
  NONE(rping + `def show\n  puts "x"\n  puts params[:h]\n  render json: params[:h]\nend\n`, "def show", "ruby");
  NONE(rping + `def show\n  run_ping "8.8.8.8"\n  x = params[:h]\n  y = x == "a" ? 1 : 2\nend\n`, "def show", "ruby");
});
test("2: a helper call inside a C# interpolated string is followed; a plain string is not", () => {
  const svc = `public class Svc\n{\n    public static string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n}\n\n`;
  const ctl = (ret: string) => `public class C\n{\n    [HttpGet("/x")]\n    public IActionResult Handler([FromQuery] string h)\n    {\n        return Ok(${ret});\n    }\n}\n`;
  CMD(svc + ctl(`$"out: {RunPing(h)}"`), '[HttpGet("/x")]', "dotnet");
  NONE(svc + ctl(`"out: {RunPing(h)}"`), '[HttpGet("/x")]', "dotnet");
});
