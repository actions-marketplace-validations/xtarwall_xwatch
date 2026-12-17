/**
 * A bounded HCL reader for Terraform: blocks, attributes, literal strings / numbers / bools, lists, objects, heredocs and
 * `jsonencode(...)`. Anything else (references, function calls, conditionals, `for` expressions, string templates with
 * `${...}`) is kept as `unknown` with a short slice of its text, never evaluated. One linear tokenizer pass; the parser
 * spends one budget unit per token and nests at most MAX_DEPTH deep. Nested blocks become lists under their name.
 */
import { Budget, DepthExceeded, MAX_DEPTH, type Value } from "./model.ts";

type Tok = { t: "id" | "str" | "tmpl" | "num" | "p" | "nl"; v: string; line: number; s: number; e: number };

export class HclUnreadable extends Error {}

const ID_START = /[A-Za-z_]/;
const ID_CHAR = /[A-Za-z0-9_-]/;

/** Deepest `"${ "${ ... }" }"` nesting read; deeper is a coverage entry. */
const MAX_TMPL_NEST = 32;

/** A quoted string at src[i] === '"'. Inside `${...}` / `%{...}` braces are counted AND nested quoted strings are
 *  lexed (they may hold braces and their own `${...}`), so `"${replace(var.x, "{", "")}"` ends where HCL ends it
 *  (REVIEW-XWIAC M1). A string body never spans lines: a newline outside an interpolation, or the end of the file,
 *  throws HclUnreadable (a coverage entry), never a silent swallow of the next line. `$${` / `%%{` are literal. */
function lexQuoted(src: string, i: number, budget: Budget, nest: number): { end: number; v: string; tmpl: boolean } {
  if (nest > MAX_TMPL_NEST) throw new HclUnreadable("string");
  const n = src.length;
  let v = "", tmpl = false;
  i++;
  for (;;) {
    budget.spend();
    if (i >= n) throw new HclUnreadable("string");
    const d = src[i]!;
    if (d === '"') return { end: i + 1, v, tmpl };
    if (d === "\n") throw new HclUnreadable("string");
    if (d === "\\" && i + 1 < n) {
      const e = src[i + 1]!;
      v += e === "n" ? "\n" : e === "t" ? "\t" : e === "u" ? "" : e;
      i += 2; continue;
    }
    if ((d === "$" || d === "%") && src[i + 1] === d && src[i + 2] === "{") { v += d + "{"; i += 3; continue; } // escaped
    if ((d === "$" || d === "%") && src[i + 1] === "{") { tmpl = true; i = skipInterp(src, i + 2, budget, nest); continue; }
    v += d; i++;
  }
}

/** From just after `${` to just after its matching `}`: nested quoted strings are lexed, braces counted. */
function skipInterp(src: string, i: number, budget: Budget, nest: number): number {
  const n = src.length;
  let depth = 1;
  for (;;) {
    budget.spend();
    if (i >= n) throw new HclUnreadable("string");
    const x = src[i]!;
    if (x === '"') { i = lexQuoted(src, i, budget, nest + 1).end; continue; }
    if (x === "{") depth++;
    else if (x === "}") { if (--depth === 0) return i + 1; }
    i++;
  }
}

export function tokenize(src: string, budget: Budget): Tok[] {
  const out: Tok[] = [];
  let i = 0, line = 1;
  const n = src.length;
  while (i < n) {
    budget.spend();
    const c = src[i]!;
    if (c === "\n") { out.push({ t: "nl", v: "", line, s: i, e: i + 1 }); line++; i++; continue; }
    if (c === " " || c === "\t" || c === "\r") { i++; continue; }
    if (c === "#" || (c === "/" && src[i + 1] === "/")) { while (i < n && src[i] !== "\n") i++; continue; }
    if (c === "/" && src[i + 1] === "*") {
      const end = src.indexOf("*/", i + 2);
      const stop = end < 0 ? n : end + 2;
      for (let j = i; j < stop; j++) if (src.charCodeAt(j) === 10) line++;
      i = stop; continue;
    }
    if (c === '"') {
      const s = i, l0 = line;
      const q = lexQuoted(src, i, budget, 0);
      for (let j = s; j < q.end; j++) if (src.charCodeAt(j) === 10) line++; // only inside ${...}: a string body never spans lines
      i = q.end;
      out.push({ t: q.tmpl ? "tmpl" : "str", v: q.v, line: l0, s, e: i });
      continue;
    }
    if (c === "<" && src[i + 1] === "<" && (src[i + 2] === "-" || ID_START.test(src[i + 2] ?? ""))) {
      // heredoc: <<EOF or <<-EOF ... a line that is just EOF
      const s = i, l0 = line;
      let j = i + 2 + (src[i + 2] === "-" ? 1 : 0);
      const ms = j;
      while (j < n && ID_CHAR.test(src[j]!)) j++;
      const marker = src.slice(ms, j);
      const nl = src.indexOf("\n", j);
      if (!marker || nl < 0) throw new HclUnreadable("heredoc");
      let k = nl + 1, body: string[] = [];
      line++;
      for (;;) {
        budget.spend();
        if (k >= n) throw new HclUnreadable("heredoc");
        const eol = src.indexOf("\n", k);
        const ln = src.slice(k, eol < 0 ? n : eol);
        if (ln.trim() === marker) { i = eol < 0 ? n : eol; break; }
        body.push(ln);
        line++;
        k = eol < 0 ? n : eol + 1;
      }
      const text = body.join("\n");
      out.push({ t: text.includes("${") ? "tmpl" : "str", v: text, line: l0, s, e: i });
      // the heredoc's own last value is a string even with ${} inside: JSON policies keep working (see policyValue)
      out[out.length - 1]!.t = "str";
      body = [];
      continue;
    }
    if (ID_START.test(c)) {
      const s = i;
      while (i < n && ID_CHAR.test(src[i]!)) i++;
      out.push({ t: "id", v: src.slice(s, i), line, s, e: i });
      continue;
    }
    if (c >= "0" && c <= "9") {
      const s = i;
      while (i < n && /[0-9.eE]/.test(src[i]!)) i++;
      out.push({ t: "num", v: src.slice(s, i), line, s, e: i });
      continue;
    }
    // == and => are kept as one token so "=" alone means an attribute
    if ((c === "=" || c === "!" || c === "<" || c === ">") && src[i + 1] === "=") { out.push({ t: "p", v: c + "=", line, s: i, e: i + 2 }); i += 2; continue; }
    if (c === "=" && src[i + 1] === ">") { out.push({ t: "p", v: "=>", line, s: i, e: i + 2 }); i += 2; continue; }
    out.push({ t: "p", v: c, line, s: i, e: i + 1 });
    i++;
  }
  return out;
}

const OPEN = new Set(["(", "[", "{"]);
const CLOSE = new Set([")", "]", "}"]);

class Parser {
  i = 0;
  readonly toks: Tok[];
  readonly src: string;
  readonly budget: Budget;
  constructor(toks: Tok[], src: string, budget: Budget) { this.toks = toks; this.src = src; this.budget = budget; }
  peek(o = 0): Tok | undefined { return this.toks[this.i + o]; }
  next(): Tok | undefined { this.budget.spend(); return this.toks[this.i++]; }
  skipNl(): void { while (this.peek()?.t === "nl") this.i++; }
  isP(t: Tok | undefined, v: string): boolean { return !!t && t.t === "p" && t.v === v; }

  /** a block body: attributes and nested blocks, until "}" (depth > 0) or the end. */
  body(depth: number, line: number): Value {
    if (depth > MAX_DEPTH) throw new DepthExceeded("depth");
    const m = new Map<string, Value>();
    for (;;) {
      this.budget.spend();
      this.skipNl();
      const at = this.i;
      const t = this.peek();
      if (!t) { if (depth > 0) throw new HclUnreadable("eof"); break; }
      if (this.isP(t, "}")) { if (depth === 0) throw new HclUnreadable("brace"); this.next(); break; }
      if (t.t !== "id" && t.t !== "str") { this.skipLine(); if (this.i === at) this.next(); continue; } // always move on
      this.next();
      if (this.isP(this.peek(), "=")) {
        this.next();
        m.set(t.v, this.expr(depth + 1));
        continue;
      }
      // a block: labels, then "{"
      const labels: string[] = [];
      while (this.peek() && (this.peek()!.t === "str" || this.peek()!.t === "id")) labels.push(this.next()!.v);
      if (!this.isP(this.peek(), "{")) { this.skipLine(); if (this.i === at) this.next(); continue; }
      this.next();
      const b = this.body(depth + 1, t.line);
      if (b.k === "obj" && labels.length) b.entries.set("__labels", { k: "list", items: labels.map((v) => ({ k: "str", v, line: t.line })), line: t.line });
      const prev = m.get(t.v);
      if (prev && prev.k === "list" && prev.line === -1) prev.items.push(b);
      else m.set(t.v, { k: "list", items: [b], line: -1 }); // -1 marks "a list of blocks"
    }
    for (const v of m.values()) if (v.k === "list" && v.line === -1) v.line = v.items[0]?.line ?? line;
    return { k: "obj", entries: m, line };
  }

  skipLine(): void { let d = 0; for (;;) { const t = this.peek(); if (!t) return; if (t.t === "nl" && d === 0) return; if (t.t === "p" && OPEN.has(t.v)) d++; if (t.t === "p" && CLOSE.has(t.v)) { if (d === 0) return; d--; } this.next(); } }

  /** consume the rest of an expression (balanced) and return it as unknown. */
  rest(startTok: Tok): Value {
    let d = 0;
    let last = startTok;
    for (;;) {
      const t = this.peek();
      if (!t) break;
      if (d === 0 && (t.t === "nl" || (t.t === "p" && (t.v === "," || CLOSE.has(t.v))))) break;
      if (t.t === "p" && OPEN.has(t.v)) d++;
      else if (t.t === "p" && CLOSE.has(t.v)) d--;
      else if (t.t === "nl" && d > 0) { /* multi-line inside brackets */ }
      last = this.next()!;
    }
    return { k: "unknown", ref: this.src.slice(startTok.s, Math.min(last.e, startTok.s + 200)), line: startTok.line };
  }

  atEnd(): boolean {
    const t = this.peek();
    return !t || t.t === "nl" || (t.t === "p" && (t.v === "," || CLOSE.has(t.v)));
  }

  expr(depth: number): Value {
    if (depth > MAX_DEPTH) throw new DepthExceeded("depth");
    const t = this.peek();
    if (!t) throw new HclUnreadable("eof");
    let v: Value | null = null;
    if (t.t === "str") { this.next(); v = { k: "str", v: t.v, line: t.line }; }
    else if (t.t === "num") { this.next(); v = { k: "num", v: Number(t.v), line: t.line }; }
    else if (t.t === "id" && (t.v === "true" || t.v === "false")) { this.next(); v = { k: "bool", v: t.v === "true", line: t.line }; }
    else if (t.t === "id" && t.v === "null") { this.next(); v = { k: "null", line: t.line }; }
    else if (this.isP(t, "[") && this.peek(1)?.v !== "for") v = this.list(depth);
    else if (this.isP(t, "{") && this.peek(1)?.v !== "for") v = this.object(depth);
    else if (t.t === "id" && t.v === "jsonencode" && this.isP(this.peek(1), "(")) {
      this.next(); this.next(); this.skipNl();
      const inner = this.expr(depth + 1);
      this.skipNl();
      if (this.isP(this.peek(), ")")) { this.next(); v = inner; }
      else return this.rest(t);
    } else if (t.t === "id" && this.isP(this.peek(1), "(")) {
      // another function call: the whole call is a reference
      this.next();
      return this.rest(t);
    }
    if (v === null) {
      // an opening bracket is left for rest() to count; a close / end of line means an empty value
      if (t.t === "nl" || (t.t === "p" && (CLOSE.has(t.v) || t.v === ","))) return { k: "unknown", ref: "", line: t.line };
      if (!(t.t === "p" && OPEN.has(t.v))) this.next();
      return this.rest(t);
    }
    if (!this.atEnd()) return this.rest(t); // an operator follows: the whole thing is an expression
    return v;
  }

  list(depth: number): Value {
    const open = this.next()!;
    const out: Value[] = [];
    for (;;) {
      this.skipNl();
      const t = this.peek();
      if (!t) throw new HclUnreadable("eof");
      if (this.isP(t, "]")) { this.next(); break; }
      if (this.isP(t, ",")) { this.next(); continue; }
      out.push(this.expr(depth + 1));
      this.skipNl();
      if (this.isP(this.peek(), ",")) this.next();
      else if (!this.isP(this.peek(), "]")) throw new HclUnreadable("list");
    }
    return { k: "list", items: out, line: open.line };
  }

  object(depth: number): Value {
    const open = this.next()!;
    const m = new Map<string, Value>();
    for (;;) {
      this.skipNl();
      const t = this.peek();
      if (!t) throw new HclUnreadable("eof");
      if (this.isP(t, "}")) { this.next(); break; }
      if (this.isP(t, ",")) { this.next(); continue; }
      let key: string | null = null;
      if (t.t === "id" || t.t === "str" || t.t === "num") { this.next(); key = t.v; }
      else if (t.t === "tmpl") { this.next(); key = null; } // "${var.p}-x" = ...: the key is not known, the value is read (M3)
      else if (this.isP(t, "(")) { this.rest(t); key = null; }
      else throw new HclUnreadable("object key");
      if (!(this.isP(this.peek(), "=") || this.isP(this.peek(), ":"))) throw new HclUnreadable("object");
      this.next();
      const v = this.expr(depth + 1);
      if (key !== null) m.set(key, v);
    }
    return { k: "obj", entries: m, line: open.line };
  }
}

/** One HCL file → its top-level body (an obj whose block types are lists of block bodies with `__labels`). */
export function parseHcl(src: string, budget: Budget): Value {
  const toks = tokenize(src, budget);
  return new Parser(toks, src, budget).body(0, 1);
}
