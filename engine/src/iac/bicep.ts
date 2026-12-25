/**
 * A bounded Bicep reader: `resource sym 'Type@version' = { ... }` (also `existing`, `if (...)`, `[for ...: { ... }]`
 * and nested child resources), turned into the ARM resource list arm.ts checks. Objects, arrays and literal strings /
 * numbers / bools are read; everything else (expressions, interpolated strings, function calls, ternaries) is
 * `unknown`. One linear tokenizer pass, one budget unit per token, nesting capped. `module` calls are not followed.
 */
import type { ArmResource } from "./arm.ts";
import { Budget, DepthExceeded, MAX_DEPTH, bracketDepthOver, get, str, type Value } from "./model.ts";

type Tok = { t: "id" | "str" | "tmpl" | "num" | "p" | "nl"; v: string; line: number; s: number; e: number };
export class BicepUnreadable extends Error {}

const MAX_TMPL_NEST = 32;

/** A '...' string at src[i]. Inside `${...}` braces are counted and nested '...' strings lexed, so
 *  `'${replace(p, '}', '')}'` ends where Bicep ends it (REVIEW-XWIAC M2). A newline outside an interpolation, or the
 *  end of the file, throws BicepUnreadable (a coverage entry). Escapes (`\'`, `\\`, `\${`) are read first. */
function lexQuoted(src: string, i: number, budget: Budget, nest: number): { end: number; v: string; tmpl: boolean } {
  if (nest > MAX_TMPL_NEST) throw new BicepUnreadable("string");
  const n = src.length;
  let v = "", tmpl = false;
  i++;
  for (;;) {
    budget.spend();
    if (i >= n) throw new BicepUnreadable("string");
    const d = src[i]!;
    if (d === "'") return { end: i + 1, v, tmpl };
    if (d === "\n") throw new BicepUnreadable("string");
    if (d === "\\" && i + 1 < n) { const e = src[i + 1]!; v += e === "n" ? "\n" : e === "t" ? "\t" : e; i += 2; continue; }
    if (d === "$" && src[i + 1] === "{") {
      tmpl = true;
      let depth = 1; i += 2;
      for (;;) {
        budget.spend();
        if (i >= n) throw new BicepUnreadable("string");
        const x = src[i]!;
        if (x === "'") { i = lexQuoted(src, i, budget, nest + 1).end; continue; }
        if (x === "{") depth++;
        else if (x === "}") { if (--depth === 0) { i++; break; } }
        i++;
      }
      continue;
    }
    v += d; i++;
  }
}

function tokenize(src: string, budget: Budget): Tok[] {
  const out: Tok[] = [];
  let i = 0, line = 1;
  const n = src.length;
  while (i < n) {
    budget.spend();
    const c = src[i]!;
    if (c === "\n") { out.push({ t: "nl", v: "", line, s: i, e: i + 1 }); line++; i++; continue; }
    if (c === " " || c === "\t" || c === "\r") { i++; continue; }
    if (c === "/" && src[i + 1] === "/") { while (i < n && src[i] !== "\n") i++; continue; }
    if (c === "/" && src[i + 1] === "*") { const e = src.indexOf("*/", i + 2); const stop = e < 0 ? n : e + 2; for (let j = i; j < stop; j++) if (src.charCodeAt(j) === 10) line++; i = stop; continue; }
    if (c === "'" && src.startsWith("'''", i)) {
      const e = src.indexOf("'''", i + 3);
      if (e < 0) throw new BicepUnreadable("string");
      const v = src.slice(i + 3, e);
      out.push({ t: "str", v, line, s: i, e: e + 3 });
      for (let j = i; j < e; j++) if (src.charCodeAt(j) === 10) line++;
      i = e + 3; continue;
    }
    if (c === "'") {
      const s = i, l0 = line;
      const q = lexQuoted(src, i, budget, 0);
      for (let j = s; j < q.end; j++) if (src.charCodeAt(j) === 10) line++; // only inside ${...}
      i = q.end;
      out.push({ t: q.tmpl ? "tmpl" : "str", v: q.v, line: l0, s, e: i });
      continue;
    }
    if (/[A-Za-z_]/.test(c)) { const s = i; while (i < n && /[A-Za-z0-9_]/.test(src[i]!)) i++; out.push({ t: "id", v: src.slice(s, i), line, s, e: i }); continue; }
    if (c >= "0" && c <= "9") { const s = i; while (i < n && /[0-9.]/.test(src[i]!)) i++; out.push({ t: "num", v: src.slice(s, i), line, s, e: i }); continue; }
    out.push({ t: "p", v: c, line, s: i, e: i + 1 });
    i++;
  }
  return out;
}

const OPEN = new Set(["(", "[", "{"]);
const CLOSE = new Set([")", "]", "}"]);

class Parser {
  i = 0;
  out: ArmResource[] = [];
  modules = 0;
  moduleCalls: BicepModuleCall[] = [];
  strays = 0;
  /** lines of `existing` resources whose body was not read (a `[for ...]` loop or another form). */
  existingUnread: number[] = [];
  readonly toks: Tok[];
  readonly src: string;
  readonly budget: Budget;
  constructor(toks: Tok[], src: string, budget: Budget) { this.toks = toks; this.src = src; this.budget = budget; }
  peek(o = 0) { return this.toks[this.i + o]; }
  next() { this.budget.spend(); return this.toks[this.i++]; }
  isP(t: Tok | undefined, v: string) { return !!t && t.t === "p" && t.v === v; }
  skipNl() { while (this.peek()?.t === "nl") this.i++; }

  /** skip to the end of a statement, across balanced brackets. */
  skipStatement() {
    let d = 0;
    for (;;) { const t = this.peek(); if (!t) return; if (t.t === "nl" && d === 0) return; if (t.t === "p" && OPEN.has(t.v)) d++; if (t.t === "p" && CLOSE.has(t.v)) { if (d === 0) return; d--; } this.next(); } // never below 0 (M2)
  }

  file() {
    for (;;) {
      this.budget.spend();
      this.skipNl();
      const t = this.peek();
      if (!t) break;
      if (t.t === "id" && t.v === "resource" && this.peek(1)?.t === "id" && this.peek(2)?.t === "str") { this.resource("", 0); continue; }
      if (t.t === "id" && t.v === "module") {
        this.modules++;
        // `module sym 'path' = ...`: a literal path is kept (followed one level by the caller); a template is not
        const pt = this.peek(1)?.t === "id" ? this.peek(2) : undefined;
        if (this.moduleCalls.length < 256) this.moduleCalls.push({ path: pt && pt.t === "str" ? pt.v : null, line: t.line });
      }
      const at = this.i;
      this.skipStatement();
      if (this.i === at) { this.next(); this.strays++; } // a stray close bracket: step over it, counted (always move on)
    }
  }

  /** at `resource sym 'Type@ver' [existing] = [if (...)] {obj} | [for ...: {obj}]` */
  /** nested child resources, counted apart from object depth (REVIEW-XWIAC L1: object() restarts its own depth). */
  resDepth = 0;
  resource(parentType: string, depth: number) {
    if (depth > 8 || this.resDepth > 8) throw new DepthExceeded("depth");
    this.resDepth++;
    try { this.resourceBody(parentType); } finally { this.resDepth--; }
  }
  resourceBody(parentType: string) {
    const kw = this.next()!; this.next();
    const typeTok = this.next()!;
    const rawType = typeTok.v.split("@")[0]!;
    const type = parentType && !rawType.includes(".") ? `${parentType}/${rawType}` : rawType;
    if (this.peek()?.t === "id" && this.peek()!.v === "existing") {
      // a reference to something declared elsewhere: never checked itself, but the child resources declared in its body
      // (a Front Door security policy, a blob container) are ours, so the body is walked for them (REVIEW-XW-PR34 3)
      // `existing = if (cond) { ... }` is walked like the normal path; a `[for ...]` loop or any other form is not read,
      // so its line is returned for a coverage note (its children may hold a security policy)
      this.next();
      if (this.isP(this.peek(), "=")) {
        this.next();
        if (this.peek()?.t === "id" && this.peek()!.v === "if") { this.next(); if (this.isP(this.peek(), "(")) this.balanced(); }
        if (this.isP(this.peek(), "{")) { this.object(1, type); this.skipStatement(); return; }
      }
      if (this.existingUnread.length < 256) this.existingUnread.push(kw.line);
      this.skipStatement();
      return;
    }
    if (!this.isP(this.peek(), "=")) { this.skipStatement(); return; }
    this.next();
    if (this.peek()?.t === "id" && this.peek()!.v === "if") { this.next(); if (this.isP(this.peek(), "(")) this.balanced(); }
    let body: Value | null = null;
    if (this.isP(this.peek(), "{")) body = this.object(1, type);
    else if (this.isP(this.peek(), "[") && this.peek(1)?.v === "for") {
      // [for x in xs: { ... }] or [for x in xs: if (...) { ... }]
      this.next();
      let d = 0;
      while (this.peek() && !(d === 0 && this.isP(this.peek(), ":"))) { const t = this.next()!; if (t.t === "p" && OPEN.has(t.v)) d++; if (t.t === "p" && CLOSE.has(t.v) && --d < 0) throw new BicepUnreadable("for"); }
      this.next();
      if (this.peek()?.v === "if") { this.next(); if (this.isP(this.peek(), "(")) this.balanced(); }
      if (this.isP(this.peek(), "{")) body = this.object(1, type);
      this.skipStatement();
    } else { this.skipStatement(); return; }
    if (!body) return;
    const nm = get(body, "name");
    this.out.push({ type: type.toLowerCase(), name: str(nm) ?? (nm && nm.k === "unknown" ? nm.ref.slice(0, 60) : "?"), props: get(body, "properties"), line: kw.line, body });
  }

  balanced() {
    let d = 0;
    for (;;) { const t = this.next(); if (!t) throw new BicepUnreadable("eof"); if (t.t === "p" && OPEN.has(t.v)) d++; if (t.t === "p" && CLOSE.has(t.v)) { d--; if (d === 0) return; } }
  }

  rest(start: Tok): Value {
    let d = 0, last = start;
    for (;;) {
      const t = this.peek();
      if (!t) break;
      if (d === 0 && (t.t === "nl" || (t.t === "p" && (t.v === "," || CLOSE.has(t.v))))) break;
      if (t.t === "p" && OPEN.has(t.v)) d++;
      else if (t.t === "p" && CLOSE.has(t.v)) d--;
      last = this.next()!;
    }
    return { k: "unknown", ref: this.src.slice(start.s, Math.min(last.e, start.s + 200)), line: start.line };
  }

  atEnd() { const t = this.peek(); return !t || t.t === "nl" || (t.t === "p" && (t.v === "," || CLOSE.has(t.v))); }

  value(depth: number, type: string): Value {
    if (depth > MAX_DEPTH) throw new DepthExceeded("depth");
    const t = this.peek();
    if (!t) throw new BicepUnreadable("eof");
    let v: Value | null = null;
    if (t.t === "str") { this.next(); v = { k: "str", v: t.v, line: t.line }; }
    else if (t.t === "num") { this.next(); v = { k: "num", v: Number(t.v), line: t.line }; }
    else if (t.t === "id" && (t.v === "true" || t.v === "false")) { this.next(); v = { k: "bool", v: t.v === "true", line: t.line }; }
    else if (t.t === "id" && t.v === "null") { this.next(); v = { k: "null", line: t.line }; }
    else if (this.isP(t, "{")) v = this.object(depth + 1, type);
    else if (this.isP(t, "[") && this.peek(1)?.v !== "for") v = this.array(depth + 1, type);
    if (v === null) {
      if (t.t === "nl" || (t.t === "p" && (CLOSE.has(t.v) || t.v === ","))) return { k: "unknown", ref: "", line: t.line };
      if (!(t.t === "p" && OPEN.has(t.v))) this.next();
      return this.rest(t);
    }
    if (!this.atEnd()) return this.rest(t);
    return v;
  }

  array(depth: number, type: string): Value {
    const open = this.next()!;
    const items: Value[] = [];
    for (;;) {
      this.skipNl();
      const t = this.peek();
      if (!t) throw new BicepUnreadable("eof");
      if (this.isP(t, "]")) { this.next(); break; }
      if (this.isP(t, ",")) { this.next(); continue; }
      const at = this.i;
      items.push(this.value(depth + 1, type));
      if (this.i === at) throw new BicepUnreadable("array"); // no progress: a stray close bracket
    }
    return { k: "list", items, line: open.line };
  }

  object(depth: number, type: string): Value {
    if (depth > MAX_DEPTH) throw new DepthExceeded("depth");
    const open = this.next()!;
    const m = new Map<string, Value>();
    for (;;) {
      this.skipNl();
      const t = this.peek();
      if (!t) throw new BicepUnreadable("eof");
      if (this.isP(t, "}")) { this.next(); break; }
      if (this.isP(t, ",")) { this.next(); continue; }
      if (t.t === "id" && t.v === "resource" && this.peek(1)?.t === "id" && this.peek(2)?.t === "str") { this.resource(type, depth); continue; }
      if (t.t !== "id" && t.t !== "str") { const at = this.i; this.skipStatement(); if (this.i === at) throw new BicepUnreadable("object"); continue; }
      this.next();
      if (!this.isP(this.peek(), ":")) { this.skipStatement(); continue; }
      this.next();
      m.set(t.v, this.value(depth + 1, type));
    }
    return { k: "obj", entries: m, line: open.line };
  }
}

/** a `module` statement: its literal path ('./x.bicep', 'br:...', 'ts:...'), or null for an interpolated one. */
export interface BicepModuleCall { path: string | null; line: number }

export function parseBicep(src: string, budget: Budget): { resources: ArmResource[]; modules: number; moduleCalls: BicepModuleCall[]; strays: number; existingUnread: number[] } {
  if (bracketDepthOver(src, MAX_DEPTH * 4)) throw new DepthExceeded("depth"); // cheap, before any recursion (L1)
  const p = new Parser(tokenize(src, budget), src, budget);
  p.file();
  return { resources: p.out, modules: p.modules, moduleCalls: p.moduleCalls, strays: p.strays, existingUnread: p.existingUnread };
}
