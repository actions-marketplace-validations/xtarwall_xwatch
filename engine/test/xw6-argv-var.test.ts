/**
 * CARD XW6 (24 Dec 2026): an argv list held in a variable. XW5's programOf read only element 0 and trusted any last
 * assignment, which re-opened fail-open edges. A literal program is silent only when the list is structurally CERTAIN
 * (one plain assignment, the literal is the whole right-hand side, no write to the name before the sink). Otherwise
 * the variable itself is tested: request input reaching it = Possible (weak); a literal shell program at the call
 * (`execFile("sh", args)`) given such a list = HIGH. A certain list with a tainted head or `sh -c <input>` = HIGH.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks, type SinkLang } from "../src/mapper/sinks.ts";
import { prepare } from "../src/mapper/source.ts";

function sinks(body: string, lang: SinkLang): string[] {
  const s = prepare(body);
  return handlerSinks(s.code, s.masked, lang).hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort();
}
const py = (...lines: string[]) => `def f():\n    h = request.args.get("h")\n${lines.map((l) => `    ${l}\n`).join("")}`;
const java = (body: string) => `public String f(@RequestParam String host) throws Exception { ${body} return ""; }`;
const HIGH = ["cmd_injection"], WEAK = ["~cmd_injection"];

test("1. a shell -c list held in a variable is HIGH (Python, Java List.of / Arrays.asList / String[], JS, .NET)", () => {
  assert.deepEqual(sinks(py(`cmd = ["sh", "-c", h]`, `subprocess.run(cmd)`), "python"), HIGH);
  assert.deepEqual(sinks(py(`cmd = ["/bin/bash", "-c", "ping " + h]`, `subprocess.check_output(cmd)`), "python"), HIGH);
  assert.deepEqual(sinks(java(`var cmd = List.of("sh", "-c", "ping " + host); new ProcessBuilder(cmd).start();`), "jvm"), HIGH);
  assert.deepEqual(sinks(java(`List<String> cmd = Arrays.asList("bash", "-c", "ping " + host); new ProcessBuilder(cmd).start();`), "jvm"), HIGH);
  assert.deepEqual(sinks(java(`String[] cmd = {"sh", "-c", "ping " + host}; new ProcessBuilder(cmd).start();`), "jvm"), HIGH);
  assert.deepEqual(sinks(`(req, res) => { const args = ["-c", "ping " + req.query.h]; execFile("sh", args); }`, "js"), HIGH);
  assert.deepEqual(sinks(`(string host) => { var psi = new ProcessStartInfo("ping"); psi.FileName = "bash"; psi.Arguments = "-c \\"ping " + host + "\\""; Process.Start(psi); return ""; }`, "dotnet"), WEAK);
});

test("2. index / pop / subList / concatenation after the list literal: not certain, never silent", () => {
  assert.deepEqual(sinks(py(`cmd = ["ls", h][1:]`, `subprocess.run(cmd)`), "python"), WEAK);
  assert.deepEqual(sinks(py(`cmd = ["ls", h].pop()`, `subprocess.run(cmd)`), "python"), WEAK);
  assert.deepEqual(sinks(py(`cmd = ["sh", "-c"] + [h]`, `subprocess.run(cmd)`), "python"), WEAK);
  assert.deepEqual(sinks(py(`cmd = ["echo"] + [h]`, `subprocess.run(cmd)`), "python"), WEAK);
  assert.deepEqual(sinks(java(`var cmd = List.of("ls", host).subList(1, 2); new ProcessBuilder(cmd).start();`), "jvm"), WEAK);
  assert.deepEqual(sinks(`def f():\n    h = request.args.get("h")\n    cmd = ["ls", h] \\\n        [1:]\n    subprocess.run(cmd)\n`, "python"), WEAK);
});

test("2b. a list literal over several lines is read whole (tainted head, sh -c)", () => {
  assert.deepEqual(sinks(`def f():\n    h = request.args.get("h")\n    cmd = [\n        h,\n        "-c",\n    ]\n    subprocess.run(cmd)\n`, "python"), HIGH);
  assert.deepEqual(sinks(`def f():\n    h = request.args.get("h")\n    cmd = [\n        "sh",\n        "-c",\n        h,\n    ]\n    subprocess.run(cmd)\n`, "python"), HIGH);
  assert.deepEqual(sinks(java(`String[] cmd = {\n  "bash", "-c",\n  "ping " + host\n}; new ProcessBuilder(cmd).start();`), "jvm"), HIGH);
});

test("3. a reassignment or a write to the list before the sink: not certain, never silent", () => {
  assert.deepEqual(sinks(py(`cmd = ["ping", "-c", "1", "x"]`, `cmd = [h]`, `subprocess.run(cmd)`), "python"), HIGH);
  assert.deepEqual(sinks(py(`cmd = [h]`, `if ok:`, `    cmd = ["ping", "x"]`, `subprocess.run(cmd)`), "python"), WEAK);
  assert.deepEqual(sinks(py(`cmd = ["sh", "-c"]`, `cmd.append(h)`, `subprocess.run(cmd)`), "python"), WEAK);
  assert.deepEqual(sinks(py(`cmd = ["ping"]`, `cmd.insert(0, h)`, `subprocess.run(cmd)`), "python"), WEAK);
  assert.deepEqual(sinks(py(`cmd = ["ping", "x"]`, `cmd[0] = h`, `subprocess.run(cmd)`), "python"), WEAK);
  assert.deepEqual(sinks(py(`cmd = ["ping", "x"]`, `add_host(cmd, h)`, `subprocess.run(cmd)`), "python"), WEAK);
  assert.deepEqual(sinks(java(`var cmd = List.of("ls"); cmd = List.of("sh", "-c", host); new ProcessBuilder(cmd).start();`), "jvm"), WEAK);
  assert.deepEqual(sinks(java(`List<String> cmd = new ArrayList<>(List.of("ls")); cmd.add(0, host); new ProcessBuilder(cmd).start();`), "jvm"), WEAK);
  assert.deepEqual(sinks(`(string host) => { var psi = new ProcessStartInfo("ping"); psi.FileName = host; Process.Start(psi); return ""; }`, "dotnet"), WEAK);
  assert.deepEqual(sinks(`(req, res) => { let args = ["-c", "ls"]; args.push(req.query.h); execFile("sh", args); }`, "js"), HIGH);
});

test("4. Python tuple unpacking and JS array destructuring are not a single plain assignment", () => {
  assert.deepEqual(sinks(py(`cmd, n = ["sh", "-c", h], 1`, `subprocess.run(cmd)`), "python"), WEAK);
  assert.deepEqual(sinks(py(`n, cmd = ["ls"], [h]`, `subprocess.run(cmd)`), "python"), WEAK);
  assert.deepEqual(sinks(`(req, res) => { const [args] = [["-c", req.query.h]]; execFile("sh", args); }`, "js"), HIGH);
  assert.deepEqual(sinks(`(req, res) => { let args = ["-c", "ls"]; [args] = [["-c", req.query.h]]; execFile("sh", args); }`, "js"), HIGH);
  assert.deepEqual(sinks(`(req, res) => { const [prog] = [req.query.p]; execFile(prog, []); }`, "js"), HIGH);
});

test("5. certain safe forms stay silent (literal program, whole literal, no write before the sink)", () => {
  assert.deepEqual(sinks(py(`cmd = ["ping", "-c", "1", h]`, `subprocess.run(cmd)`, `subprocess.run(cmd)`), "python"), []);
  assert.deepEqual(sinks(`def f():\n    h = request.args.get("h")\n    cmd = [\n        "ping",\n        "-c", "1",\n        h,\n    ]\n    subprocess.run(cmd, check=True)\n`, "python"), []);
  assert.deepEqual(sinks(java(`String[] cmd = {"ping", "-c", "1", host}; new ProcessBuilder(cmd).start();`), "jvm"), []);
  assert.deepEqual(sinks(java(`List<String> cmd = List.of("ping", "-c", "1", host); new ProcessBuilder(cmd).start();`), "jvm"), []);
  assert.deepEqual(sinks(`(req, res) => { const args = ["-c", "1", req.query.h]; execFile("ping", args); }`, "js"), []);
  assert.deepEqual(sinks(`(req, res) => { const args = ["-c", "ls"]; execFile("sh", args); }`, "js"), []);
  assert.deepEqual(sinks(py(`cmd = ["ls"]`, `cmd.append("-l")`, `subprocess.run(cmd)`), "python"), []);
});

test("6. many writes and many command calls on one list stay linear", () => {
  const ms = (fn: () => unknown) => { const t0 = performance.now(); fn(); return performance.now() - t0; };
  const make = (n: number) => () => sinks(py(`cmd = ["ls"]`, ...Array.from({ length: n }, () => `cmd.append(h)\n    subprocess.run(cmd)`)), "python");
  make(500)();
  const a = Math.min(ms(make(2000)), ms(make(2000))), b = Math.min(ms(make(4000)), ms(make(4000)));
  assert.ok(b < a * 3 + 40, `x2 input took ${b.toFixed(0)} ms vs ${a.toFixed(0)} ms (quadratic?)`);
  assert.deepEqual(make(3)(), WEAK);
});
