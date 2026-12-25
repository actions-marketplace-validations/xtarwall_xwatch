/**
 * CARD XW25 (25 Dec 2026): the fix round on PR #33 (REVIEW-XW-PR33.md). Principle (Rules.md 1): never silent.
 * 1. (HIGH, regression) A format clause reads escapes as C# does: in a regular `$"…"` a backslash pairs with the next
 *    character (`{d:a\"b}` is an escaped quote), in a verbatim `$@"…"` a doubled `""` is text. Only an unescaped quote
 *    ends the string there (unsure: the literal is listed through the end of its line).
 * 2. (HIGH) A qualified C# helper call is followed with a null-forgiving `!`, white space or line breaks around the
 *    `.`, and explicit generic arguments before `(` (`_svc!.RunPing(h)`, `Svc⏎ .RunPing(h)`, `Svc.RunPing<string>(h)`).
 * 3. (MEDIUM) A `//` comment ends at any C# line terminator: LF, a bare CR, U+0085, U+2028, U+2029.
 * 4. (LOW, invalid C# only) A line break in a regular string's format clause and a multi-dollar literal without raw
 *    quotes are listed. (XW27: a line break in a verbatim or raw format clause is valid C#, read as text: a hit.)
 * 5. (LOW, perf) Lexed C# bodies are reused (no re-lex per call); budgets unchanged.
 * XW28 (round 3, fail closed): any quote in a raw format clause, a `{` in any clause and white space before a clause's
 *    closing brace are unsure; a quote run that ends a raw string in its clause is listed to the end of the file.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { handlerSinks } from "../src/mapper/sinks.ts";
import { prepareCs } from "../src/mapper/lang/dotnet/source.ts";

function run(src: string, marker: string) {
  const p = prepareCs(src);
  const at = src.indexOf(marker);
  assert.ok(at >= 0, "marker missing");
  const r = handlerSinks(p.code.slice(at), p.masked.slice(at), "dotnet", { code: p.code, masked: p.masked });
  return { kinds: r.hits.map((h) => (h.weak ? `~${h.kind}` : h.kind)).sort(), skipped: r.skipped };
}
const svc = `public class Svc\n{\n    public static string RunPing(string host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n    public static string Ping()\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + Request.Query["h"] + "\\"");\n        return "";\n    }\n    public static string Gen<T>(T host)\n    {\n        Process.Start("/bin/sh", "-c \\"ping -c 1 " + host + "\\"");\n        return "";\n    }\n}\n\n`;
const head = (params: string) => svc + `public class C\n{\n    private Svc _svc;\n    [HttpGet("/x")]\n    public IActionResult Handler(${params})\n    {\n`;
const cs = (lit: string, params = "[FromQuery] string h") => head(params) + `        return Ok(${lit});\n    }\n}\n`;
const body = (stmts: string, params = "[FromQuery] string h") => head(params) + `        ${stmts}\n        return Ok();\n    }\n}\n`;
const MK = '[HttpGet("/x")]';
const CMD = (src: string) => assert.deepEqual(run(src, MK), { kinds: ["cmd_injection"], skipped: undefined }, src);
const NONE = (src: string) => assert.deepEqual(run(src, MK), { kinds: [], skipped: undefined }, src);
const LISTED = (src: string) => {
  const r = run(src, MK);
  assert.ok(r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${src}\n${JSON.stringify(r)}`);
};

/* item 1: escapes in a format clause (valid C#: main hits every one of these) */
test("1: an escaped quote in a regular format clause never ends the string (hit, as on main)", () => {
  const a = body(`var a = $"{d:a\\"b}"; Process.Start("/bin/sh", h);`);
  assert.ok(a.includes('{d:a\\"b}'), "the C# source must hold a backslash-quote");
  CMD(a);
  CMD(body(`var a = $"{d:a\\"b}"; var b = RunPing(h);`));
});
test("1: a doubled quote in a verbatim format clause is text (hit, as on main)", () => {
  const v = cs(`$@"{d:a""b} {RunPing(h)}"`);
  assert.ok(v.includes('{d:a""b}'));
  CMD(v);
  CMD(cs(`@$"{d:a""b} {RunPing(h)}"`));
});
test("1: an escaped quote then `$@` never swallows later lines into a verbatim string (hit, as on main)", () => {
  const ml = body(`var a = $"{d:a\\"b}$@";\n        var r = RunPing(h);\n        Process.Start(cmd + h);\n        var t = "x";`);
  assert.ok(ml.includes('{d:a\\"b}$@"'));
  CMD(ml);
  // the twin without the escaped quote
  CMD(body(`var a = $"{d:ab}$@";\n        var r = RunPing(h);\n        Process.Start(cmd + h);\n        var t = "x";`));
});
test("1: the lexer pairs the escape: the literal ends at its real closing quote, the code after it is code", () => {
  const t = 'var a = $"{d:a\\"b}"; Process.Start("/bin/sh", h);';
  const p = prepareCs(t);
  assert.equal(p.tpls.length, 1);
  assert.equal(p.tpls[0].unsure, false);
  assert.equal(p.tpls[0].end, t.indexOf("; Process"));
  assert.ok(p.masked.includes('Process.Start("xxxxxxx", h);'), p.masked);
  // `\\` before the closing brace is a pair too (`{ts:hh\\:mm}`)
  const q = 'var a = $"{ts:hh\\\\:mm}"; Process.Start("/bin/sh", h);';
  assert.equal(prepareCs(q).tpls[0].unsure, false);
});
test("1: an unescaped quote in a format clause is unsure and listed through the end of its line", () => {
  // invalid C#: the string ends at the quote; the text after it on that line is listed, never masked silently
  LISTED(body(`var a = $"{d:a"b} {RunPing(h)}";`));
  LISTED(body(`var a = $@"{d:a"b} {RunPing(h)}";`));
  const p = prepareCs('var a = $"{d:a"b} {RunPing(h)}";\nvar z = 1;');
  assert.equal(p.tpls[0].unsure, true);
  assert.ok((p.tpls[0].to ?? p.tpls[0].end) >= 'var a = $"{d:a"b} {RunPing(h)}";'.length);
});

/* item 2: qualified calls with `!`, line breaks and generic arguments */
test("2: null-forgiving, line-broken and generic qualified calls to a same-file helper are followed (hit)", () => {
  CMD(body(`var s = _svc!.RunPing(h);`));
  CMD(body(`var s = Svc\n            .RunPing(h);`));
  CMD(body(`var s = Svc.RunPing<string>(h);`));
  CMD(body(`var s = Svc\n .Ping();`, ""));
  CMD(cs(`Svc.Ping<int>()`, ""));
  CMD(body(`var s = Svc.\n            RunPing(h);`));
  CMD(body(`var s = _svc!?.RunPing(h);`));
  CMD(body(`var s = Svc /* c */ .RunPing(h);`));
});
test("2: generic helpers: a generic definition is indexed, bare and qualified generic calls are followed (hit)", () => {
  CMD(body(`var s = RunPing<string>(h);`));
  CMD(body(`var s = Svc.Gen<string>(h);`));
  CMD(body(`var s = Gen<List<string>>(h);`));
  CMD(body(`var s = Svc.Gen(h);`));
});
test("2: quiet twins: constant arguments and unrelated generic calls stay quiet", () => {
  NONE(body(`var s = _svc!.RunPing("8.8.8.8");`));
  NONE(body(`var s = Svc\n            .RunPing("8.8.8.8");`));
  NONE(body(`var s = Svc.RunPing<string>("8.8.8.8");`));
  NONE(body(`var l = new List<string>(); var n = Enumerable.Empty<int>();`, ""));
});
test("2: qualified-call scanning stays bounded on white space, dot and angle-bracket floods", () => {
  const floods = [
    body(`var s = Svc${" \n".repeat(60000)}.RunPing(h);`),
    body(`var s = ${"x .\n".repeat(30000)}RunPing(h);`),
    body(`var s = Svc.RunPing${"<".repeat(60000)}(h);`),
    body(`var s = ${"Svc.RunPing<string, ".repeat(8000)}(h);`),
  ];
  for (const f of floods) {
    const t0 = performance.now();
    run(f, MK);
    const ms = performance.now() - t0;
    assert.ok(ms < 3000, `took ${ms} ms`);
  }
});

/* item 3: every C# line terminator ends a `//` comment */
test("3: code after a bare CR, U+0085, U+2028 or U+2029 that ends a `//` comment is read (hit)", () => {
  for (const nl of ["\r", "\u0085", "\u2028", "\u2029"]) {
    CMD(body(`// c${nl}Process.Start("/bin/sh", h);`));
    CMD(body(`// c${nl}var s = RunPing(h);`));
  }
  NONE(body(`// c Process.Start("/bin/sh", h);`));
});
test("3: a preprocessor line ends at any line terminator too (hit)", () => {
  for (const nl of ["\r", "\u0085", "\u2028", "\u2029"]) {
    CMD(body(`#region r${nl}Process.Start("/bin/sh", h);`));
    CMD(body(`#pragma warning disable${nl}var s = RunPing(h);`));
  }
});
test("3: a line terminator ends a `//` comment inside a raw hole too (hit)", () => {
  for (const nl of ["\r", "\u0085", "\u2028", "\u2029"]) CMD(cs(`$"""\n            out: { F() // c${nl}RunPing(h) }\n            """`));
});
test("3: a regular string ends at any line terminator (unsure, listed)", () => {
  for (const nl of ["\r", "\u0085", "\u2028", "\u2029"]) {
    const p = prepareCs(`var a = $"{RunPing(h)} x${nl}var b = "q";\nvar c = 1;`);
    assert.equal(p.tpls[0].unsure, true, JSON.stringify(nl));
  }
});

/* item 4: invalid C# is listed, never masked silently */
test("4: a multi-dollar literal without raw quotes, and a line break in a regular format clause, are listed", () => {
  LISTED(cs(`$$"{{RunPing(h)}}"`));
  // invalid C# (a regular string cannot hold a line break): never silent, a hit or listed
  const r = run(cs(`$"{d:yy\nMM} {RunPing(h)}"`), MK);
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "over_budget" || r.skipped === "calls_unread", JSON.stringify(r));
});
/* XW27 (review round 2, finding 6): a line break in a verbatim or raw format clause is valid C#: text, a later hole is read */
test("4 (XW27): a line break in a verbatim or raw format clause is text; a tainted call in a later hole is a hit", () => {
  CMD(cs(`$@"{d:yy\nMM} {RunPing(h)}"`));
  CMD(cs(`$"""\n            {d:yy\nMM} {RunPing(h)}\n            """`));
  CMD(body(`var s = $@"{d:yy\nMM} x";\n        Process.Start("/bin/sh", "-c " + h);`));
});

/* XW27: with line breaks now text in a raw format clause, a clause that runs into its string's closing quote run is the
 * string's end (C# rejects it): unsure, rest of the line listed, and code after the literal is read (never silent) */
test("4 (XW27): a raw format clause that runs into the closing quotes ends the string; code after it is read", () => {
  const t = (stmts: string) => assert.ok(run(body(stmts), MK).kinds.includes("cmd_injection"), stmts);
  t(`var s = $"""\n            {d:yy\n            """;\n        Process.Start("/bin/sh", "-c " + h); // }`);
  t(`var s = $"""\n            {d:yy\n            """;\n        Process.Start("/bin/sh", "-c " + h); // }\n        var t = """\n            ok\n            """;`);
  t(`var s = $"""\n            {d:yy"""; Process.Start("/bin/sh", "-c " + h); var u = 1; }\n            """;`);
});

/* XW28 (review round 3): fail closed in format clauses. Every repro below is invalid C# (Roslyn: CS8076 for any quote in
 * a raw clause, CS1056 for a `{` in a clause, CS8088 for white space before the closing brace): a hit or listed, never
 * silent. Valid shapes (line breaks in verbatim / raw clauses, CRLF, `$$`, nested literals) stay hits. */
const NOT_SILENT = (src: string) => {
  const r = run(src, MK);
  assert.ok(r.kinds.includes("cmd_injection") || r.skipped === "over_budget" || r.skipped === "calls_unread", `silent:\n${src}\n${JSON.stringify(r)}`);
};
test("XW28 finding 1: a quote run ending a multi-line raw string in its format clause lists to the end of the file", () => {
  NOT_SILENT(body(`var a = $"""\n    <{d:a"""b}>\n    """;\n        Process.Start("/bin/sh", h);`));
  NOT_SILENT(body(`var a = $"""\n    <{d:a"""b}>\n    """;\n        var r = RunPing(h);`));
  const p = prepareCs(`var a = $"""\n    <{d:a"""b}>\n    """;\nX();`);
  assert.equal(p.tpls.length, 1);
  assert.equal(p.tpls[0].unsure, true);
  assert.equal(p.tpls[0].to, p.code.length);
});
test("XW28 finding 2: a `{` in a format clause, or white space before its closing brace, is unsure (listed)", () => {
  LISTED(body(`var a = $@"{d:yy\n        var r = RunPing(h);\n        }";`));
  LISTED(body(`var a = $@"{d:yy\n        if (x) { var r = RunPing(h); }\n        }";`));
  LISTED(body(`var a = $"""\n    {d:yy\n        if (x) { var r = RunPing(h); }\n    }\n    """;`));
  LISTED(body(`var a = $"""\n    {d:a""\n    {RunPing(h)}\n    """;`));
  assert.equal(prepareCs(`var a = $"{d:yy }";`).tpls[0].unsure, true);
  assert.equal(prepareCs(`var a = $"{d:a{b}";`).tpls[0].unsure, true);
});
test("XW28 finding 3: any quote in a raw format clause is unsure, `$$` too", () => {
  NOT_SILENT(cs(`$"""{d:a"{RunPing(h)}"""`));
  NOT_SILENT(cs(`$$"""{{d:a"}} {{RunPing(h)}}"""`));
  NOT_SILENT(cs(`$"""{d:a""""} {RunPing(h)} """`));
  assert.equal(prepareCs(`var a = $"""{d:a"b}""";`).tpls[0].unsure, true);
});
test("XW28: valid format clauses still hit (line breaks, CRLF, bare CR, `$$`, verbatim \"\", nested literals)", () => {
  CMD(cs(`$"""{d:yy}{RunPing(h)}"""`));
  CMD(cs(`$"""\n    {d:yy\n    MM} {RunPing(h)}\n    """`));
  CMD(cs(`$"""{d:yy\nMM} {RunPing(h)}"""`));
  CMD(cs(`$"""\r\n    {d:yy\r\n    MM} {RunPing(h)}\r\n    """`));
  CMD(cs(`$"""{d:yy\rMM} {RunPing(h)}"""`));
  CMD(cs(`$$"""{{d:yy\nMM}} {{RunPing(h)}}"""`));
  CMD(cs(`$@"{d:a""\nb} {RunPing(h)}"`));
  CMD(cs(`$"""{F("a:b")} {(c ? "x" : "y"):yy} {RunPing(h)}"""`));
  CMD(cs(`$""""{ $"""{d:yy}""" } {RunPing(h)}""""`));
  CMD(body(`var a = $"""\n    {d:yy\n    MM}\n    """;\n        Process.Start("/bin/sh", h);`));
  for (const t of [`var a = $"""{d:yy\nMM}""";`, `var a = $@"{d:yy\nMM}";`, `var a = $"{d:hh\\:mm}";`]) assert.equal(prepareCs(t).tpls[0].unsure, false, t);
});

/* item 5: the lexed body is reused; results do not change between calls */
test("5: repeated templates() reads give the same result, and a large helper stays fast", () => {
  const big = body(`var s = $"{RunPing(h)}";`).replace("    public static string Ping()", `    public static string Pad()\n    {\n${'        var q = $"{F(1)}";\n'.repeat(4000)}        return "";\n    }\n    public static string Ping()`);
  const t0 = performance.now();
  CMD(big);
  CMD(big);
  assert.ok(performance.now() - t0 < 3000);
});
