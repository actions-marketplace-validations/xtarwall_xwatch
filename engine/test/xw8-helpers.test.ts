/**
 * CARD XW8 item 3 (24 Dec 2026): request input handed to a same-file helper function. The helper is read with the
 * parameters its caller fed input to, up to MAX_HELPERS bodies and MAX_HELPER_DEPTH deep; a tainted call past that
 * budget lists the route as "over_budget" (Not assessed), never clean. A literal argument stays quiet, and a guard in
 * the handler still makes a helper's SSRF hit Possible (Rules.md rule 1).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks, MAX_HELPER_DEPTH, type SinkLang } from "../src/mapper/sinks.ts";
import { prepare } from "../src/mapper/source.ts";

/** the file is `src`; the handler is the text from `marker` to the end of the file. */
function run(src: string, marker: string, lang: SinkLang) {
  const p = prepare(src);
  const at = src.indexOf(marker);
  assert.ok(at >= 0, "marker missing");
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), lang, { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}

interface Pack {
  lang: SinkLang; mark: string; join: string;
  helper: (name: string, param: string, sink: string) => string;
  handler: (expr: string) => string;
  cmd: (p: string) => string; ssrf: (p: string) => string;
  call: (name: string, arg: string) => string;
  guard: string;
}
const D = "$";
const PACKS: Pack[] = [
  { lang: "python", mark: "def handler", join: " + ",
    helper: (n, p, s) => `def ${n}(${p}):\n    return ${s}\n\n`,
    handler: (e) => `def handler():\n    h = request.args.get("h")\n    return ${e}\n`,
    cmd: (p) => `subprocess.check_output("ping -c 1 " + ${p}, shell=True)`, ssrf: (p) => `requests.get(${p})`,
    call: (n, a) => `${n}(${a})`, guard: `    if h not in ALLOWED_HOSTS:\n        abort(400)` },
  { lang: "go", mark: "func(w", join: " + ",
    helper: (n, p, s) => `func ${n}(${p} string) string {\n\treturn ${s}\n}\n\n`,
    handler: (e) => `func(w http.ResponseWriter, r *http.Request) {\n\th := r.URL.Query().Get("h")\n\tw.Write(${e})\n}\n`,
    cmd: (p) => `run(exec.Command("sh", "-c", "ping -c 1 "+${p}))`, ssrf: (p) => `get(http.Get(${p}))`,
    call: (n, a) => `${n}(${a})`, guard: `\tif !allowedHosts[h] { return }` },
  { lang: "php", mark: "function (Request", join: " . ",
    helper: (n, p, s) => `function ${n}(${D}${p}) {\n    return ${s};\n}\n\n`,
    handler: (e) => `function (Request ${D}request) {\n    ${D}h = ${D}request->query('h');\n    return ${e};\n}\n`,
    cmd: (p) => `shell_exec('ping -c 1 ' . ${D}${p})`, ssrf: (p) => `Http::get(${D}${p})`,
    call: (n, a) => `${n}(${a.startsWith('"') ? a : D + a})`, guard: `    if (!in_array(${D}h, ALLOWED_HOSTS, true)) { abort(400); }` },
  { lang: "ruby", mark: 'get "/x"', join: " + ",
    helper: (n, p, s) => `def ${n}(${p})\n  ${s}\nend\n\n`,
    handler: (e) => `get "/x" do\n  h = params[:h]\n  ${e}\nend\n`,
    cmd: (p) => `system("ping -c 1 #{${p}}")`, ssrf: (p) => `Net::HTTP.get(URI(${p}))`,
    call: (n, a) => `${n}(${a})`, guard: `  halt 400 unless ALLOWED_HOSTS.include?(h)` },
  { lang: "jvm", mark: '@GetMapping("/x")', join: " + ",
    helper: (n, p, s) => `    private String ${n}(String ${p}) throws Exception {\n        return ${s};\n    }\n\n`,
    handler: (e) => `    @GetMapping("/x")\n    public String handler(@RequestParam String h) throws Exception {\n        return ${e};\n    }\n`,
    cmd: (p) => `read(new ProcessBuilder("sh", "-c", "ping -c 1 " + ${p}).start())`, ssrf: (p) => `restTemplate.getForObject(${p}, String.class)`,
    call: (n, a) => `${n}(${a})`, guard: `        if (!ALLOWED_HOSTS.contains(h)) throw new IllegalArgumentException();` },
  { lang: "dotnet", mark: '[HttpGet("/x")]', join: " + ",
    helper: (n, p, s) => `    private string ${n}(string ${p})\n    {\n        return ${s};\n    }\n\n`,
    handler: (e) => `    [HttpGet("/x")]\n    public string Handler([FromQuery] string h)\n    {\n        return ${e};\n    }\n`,
    cmd: (p) => `Read(Process.Start("/bin/sh", "-c \\"ping -c 1 " + ${p} + "\\""))`, ssrf: (p) => `_httpClient.GetStringAsync(${p}).Result`,
    call: (n, a) => `${n}(${a})`, guard: `        if (!AllowedHosts.Contains(h)) throw new ArgumentException();` },
  { lang: "rust", mark: "async fn handler", join: " + &",
    helper: (n, p, s) => `fn ${n}(${p}: &str) -> String {\n    ${s}\n}\n\n`,
    handler: (e) => `async fn handler(Query(q): Query<Q>) -> String {\n    let h = q.h.clone();\n    ${e}\n}\n`,
    cmd: (p) => `out(Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", ${p})).output())`, ssrf: (p) => `body(reqwest::blocking::get(${p}))`,
    call: (n, a) => `${n}(${a === "h" ? "&h" : a})`, guard: `    if !ALLOWED_HOSTS.contains(&h.as_str()) { return String::new(); }` },
  { lang: "js", mark: 'app.get("/x"', join: " + ",
    helper: (n, p, s) => `function ${n}(${p}) {\n  return ${s};\n}\n\n`,
    handler: (e) => `app.get("/x", (req, res) => {\n  const h = req.query.h;\n  res.send(${e});\n});\n`,
    cmd: (p) => `execSync("ping -c 1 " + ${p})`, ssrf: (p) => `fetch(${p})`,
    call: (n, a) => `${n}(${a})`, guard: `  if (!allowedHosts.has(h)) return res.status(400).end();` },
];
const cls = (p: Pack, body: string) => (p.lang === "jvm" || p.lang === "dotnet" ? `public class C {\n${body}}\n` : body);
/** the guard goes right after the line that reads the input (the third line of every handler template). */
const guarded = (p: Pack, handler: string) => { const l = handler.split("\n"); l.splice(3, 0, p.guard); return l.join("\n"); };

for (const p of PACKS) {
  test(`${p.lang}: request input through a helper reaches a shell / an outbound URL`, () => {
    const src = cls(p, p.helper("runPing", "host", p.cmd("host")) + p.helper("fetchIt", "u", p.ssrf("u"))
      + p.handler(p.call("runPing", "h") + p.join + p.call("fetchIt", "h")));
    assert.deepEqual(run(src, p.mark, p.lang).kinds, ["cmd_injection", "ssrf"], src);
  });
  test(`${p.lang}: the same helper given a literal stays quiet`, () => {
    const src = cls(p, p.helper("runPing", "host", p.cmd("host")) + p.handler(p.call("runPing", `"example.com"`)));
    assert.deepEqual(run(src, p.mark, p.lang), { kinds: [], skipped: undefined }, src);
  });
  test(`${p.lang}: an allow-list check in the handler makes the helper's SSRF Possible, never silent`, () => {
    const src = cls(p, p.helper("fetchIt", "u", p.ssrf("u")) + guarded(p, p.handler(p.call("fetchIt", "h"))));
    assert.deepEqual(run(src, p.mark, p.lang).kinds, ["~ssrf"], src);
  });
  test(`${p.lang}: a chain deeper than the budget is listed as not fully checked`, () => {
    let src = p.helper(`h${MAX_HELPER_DEPTH + 1}`, "v", p.cmd("v"));
    for (let i = MAX_HELPER_DEPTH; i >= 1; i--) src += p.helper(`h${i}`, "v", p.call(`h${i + 1}`, "v"));
    src = cls(p, src + p.handler(p.call("h1", "h")));
    const r = run(src, p.mark, p.lang);
    assert.deepEqual(r.kinds, [], src);
    assert.equal(r.skipped, "over_budget", src);
  });
}
