/**
 * C# source text for the mapper, in the same shape as the JS helper (../../source.ts), so `lineAt` and `literalAt`
 * work unchanged. One linear pass with an explicit stack (no recursion, no parsing library):
 *
 *   • `code`   = the file with `//` and `/* *\/` comments blanked (same length, newlines kept);
 *   • `masked` = `code` with every string and char body blanked to "x" (prefixes and quotes kept), so regexes over it
 *                never match inside text: regular "…", verbatim @"…" ("" escapes), interpolated $"…{expr}…" (holes may
 *                hold strings of their own), raw """…""" (any quote run, $$-interpolation) and 'c' chars;
 *   • `literals` = each outermost string literal: offsets (from its first `$` / `@`), value, and `hasExpr` when it
 *                has an interpolation hole (its value is never a plain path).
 *
 * Values read back from `literals` (route templates, policy names) stay in the local handle map; they never enter
 * the summary.
 */
import type { Literal, Source } from "../../source.ts";

/** C# source: the shared shape plus what the preprocessor and a broken file leave behind. */
export interface CsSource extends Source {
  /** `#if … #endif` groups: the first branch is kept as code (blanked #elif / #else branches are dropped), but text in
   *  these ranges is conditional, so it may never give a guard or a "none". */
  cond: [number, number][];
  /** offsets where something could not be read: a literal unterminated at the end of the file, an `#if` never closed,
   *  a blanked #elif / #else branch holding route-like code. Each becomes a file-level coverage entry, never silent. */
  broken: number[];
  /** 0.2.9 item 9 (XW24): each outermost INTERPOLATED literal, with the spans of its own holes (the expression only:
   *  up to an alignment `,` or a format `:` at the hole's top level, never the closing braces). `unsure` = something
   *  C# would reject or this lexer cannot line up (a hole that never closes, an opening brace run of twice the dollars
   *  or more, a short closing run in a `$$` hole, a regular string or a format clause that ends at a line break, a
   *  line break in a regular string's format clause (XW27: in a verbatim or raw one it is text, valid C#), an
   *  unescaped quote in a non-raw format clause (XW25: `\"` in a regular one and `""` in a verbatim one are escapes,
   *  read as text), any quote in a raw format clause (XW28; a run as long as its string's closing run also ends the
   *  string, listed to the end of the file), a `{` in any format clause, white space right before a format clause's
   *  closing brace (XW28), two or more dollars without raw quotes, a
   *  raw string closed by too many quotes, the file ending inside it): the caller then reads the whole literal as
   *  unsure text (listed when it carries input), never its holes. Holes of strings nested in a hole are part of that
   *  hole's code (found when the hole is read as code of its own). */
  tpls: CsTpl[];
}

/** `to` (XW25): where an unsure literal's listed text ends when that is past `end` (a quote that ends a string inside a
 *  format clause: the rest of its line is listed too, fail closed; XW28: for a quote run in a raw format clause, the
 *  rest of the file; the lexer itself resumes at `end`). */
export interface CsTpl { start: number; end: number; holes: [number, number][]; unsure: boolean; to?: number }

/** XW25 (review item 3): a C# line terminator: LF, CR, U+0085, U+2028, U+2029. A `//` comment and a regular string
 *  end at any of them. */
export function isCsNl(ch: string | undefined): boolean {
  return ch === "\n" || ch === "\r" || ch === "\u0085" || ch === " " || ch === " ";
}

/** Does [a, b) overlap a conditional range? (a file has few, so a plain loop) */
export function condIn(src: CsSource, a: number, b: number): boolean {
  if (a >= b) return false;
  for (const [s, e] of src.cond) if (s < b && a < e) return true;
  return false;
}

interface StrCtx { kind: "str"; verbatim: boolean; raw: number; dollars: number }
/** depth = open braces, par = open ( / [, fmt = in the format clause (text up to the closing braces), at = first
 *  character of the expression, exprEnd = where the expression stopped (alignment / format), outer = a hole of the
 *  outermost literal (recorded). */
interface HoleCtx { kind: "hole"; depth: number; par: number; fmt: boolean; at: number; exprEnd: number; outer: boolean; dollars: number; raw: boolean; regular: boolean }

const MAX_IF_GROUPS = 256;

export function prepareCs(text: string): CsSource {
  const n = text.length;
  const code = text.split("");
  const masked = text.split("");
  const literals: Literal[] = [];
  const tpls: CsTpl[] = [];
  const cond: [number, number][] = [];
  const broken: number[] = [];
  const ifStack: number[] = [];
  let ifs = 0;
  const lineStarts = [0];
  for (let k = 0; k < n; k++) if (text[k] === "\n") lineStarts.push(k + 1);
  const blank = (a: number, b: number, both: boolean) => {
    for (let k = a; k < b && k < n; k++) if (text[k] !== "\n") { masked[k] = both ? " " : "x"; if (both) code[k] = " "; }
  };
  /** a string opener at `q` (a `"`), with its `$` / `@` prefix starting at `p`. */
  /** `bad` (XW25, review item 4): two or more dollars without raw quotes (`$$"{{x}}"`), which C# rejects */
  const opener = (p: number, q: number): { ctx: StrCtx; len: number; bad: boolean } => {
    const pre = text.slice(p, q);
    const dollars = (pre.match(/\$/g) ?? []).length;
    let quotes = 0;
    while (q + quotes < n && text[q + quotes] === '"') quotes++;
    const verbatim = pre.includes("@");
    // XW35 (0.2.9 item 23, HIGH): `@` makes a literal verbatim even before three or more quotes (`@"""a"`, `$@"""{x}"""`:
    // C# has no verbatim raw string). Only a prefix WITHOUT `@` opens a raw string; a verbatim one opens with one quote
    // and its `""` escapes find the real end (read as raw, the end was missed and the code after it swallowed silently)
    if (quotes >= 3 && !verbatim) return { ctx: { kind: "str", verbatim: false, raw: quotes, dollars }, len: q - p + quotes, bad: false };
    return { ctx: { kind: "str", verbatim, raw: 0, dollars }, len: q - p + 1, bad: dollars > 1 };
  };
  const prefixStart = (q: number) => {
    let p = q;
    while (p > 0 && q - p < 12 && (text[p - 1] === "$" || text[p - 1] === "@")) p--;
    return p;
  };
  /** past a char literal at `i` ('a', '\n', 'A', '"'), or i + 1 when it is not one. */
  const charEnd = (i: number) => {
    if (text[i + 1] === "\\") { for (let k = i + 2; k < n && k < i + 12; k++) if (text[k] === "'") return k + 1; return i + 1; }
    return text[i + 2] === "'" && text[i + 1] !== "\n" ? i + 3 : i + 1;
  };

  // XW25 (review item 3): a preprocessor line ends at any C# line terminator, like a `//` comment (code after a bare CR
  // or U+2028 is code, never blanked as part of the directive)
  const lineEnd = (k: number) => { let e = k; while (e < n && !isCsNl(text[e])) e++; return e; };
  /** XW35 (0.2.9 item 22): the end of the line holding k, cached across literals: many unsure literals on one line
   *  (a `$"{:"` flood) share one scan to the line's end instead of one rescan each (quadratic). The cache holds
   *  [eolFrom, eolAt]: no line terminator stands in [eolFrom, eolAt), so any k in that range ends at eolAt too. */
  let eolFrom = -1, eolAt = -1;
  const lineEndAt = (k: number) => {
    if (k >= eolFrom && k <= eolAt) return eolAt;
    eolFrom = k; eolAt = lineEnd(k);
    return eolAt;
  };
  const atLineStart = (k: number) => { let b = k - 1; while (b >= 0 && (text[b] === " " || text[b] === "\t")) b--; return b < 0 || isCsNl(text[b]); };
  const keyword = (k: number) => /^#\s{0,16}(\w{1,16})/.exec(text.slice(k, k + 40))?.[1] ?? "";
  /** a preprocessor line at k (outside strings and comments): blanked in code and masked; inactive #elif / #else
   *  branches are blanked whole (not lexed, as the compiler does), nested #if groups inside them included. */
  const directive = (k: number): number => {
    const e = lineEnd(k);
    const kw = keyword(k);
    blank(k, e, true);
    if (kw === "if") { ifs++; ifStack.push(k); return e; }
    if (kw === "endif") { const s = ifStack.pop(); if (s !== undefined) cond.push([s, e]); return e; }
    if (kw !== "elif" && kw !== "else") return e; // region, endregion, pragma, nullable, define, line, …
    // skip the inactive branch(es) up to this group's #endif
    let depth = 0, q = e;
    let routeLike = false;
    while (q < n) {
      const ls = q + 1, le = lineEnd(ls);
      if (ls >= n) { q = n; break; }
      let fs = ls; while (fs < le && (text[fs] === " " || text[fs] === "\t")) fs++;
      const w = text[fs] === "#" ? keyword(fs) : "";
      if (w === "if") depth++;
      else if (w === "endif") { if (depth === 0) { blank(ls, le, true); const s = ifStack.pop(); if (s !== undefined) cond.push([s, le]); if (routeLike) broken.push(k); return le; } depth--; }
      if (!routeLike && /\bMap\w{0,20}\s*\(|\[\s*Http\w{0,10}|Authoriz|AllowAnonymous|FallbackPolicy/.test(text.slice(ls, Math.min(le, ls + 2000)))) routeLike = true;
      blank(ls, le, true);
      q = le;
    }
    // ran off the end: an #if never closed
    const s = ifStack.pop();
    cond.push([s ?? k, n]);
    broken.push(k);
    return n;
  };

  let i = 0;
  while (i < n) {
    const c = text[i];
    if (c === "#" && atLineStart(i)) { i = directive(i); continue; }
    // XW25 (review item 3): a `//` comment ends at any line terminator (a bare CR, U+0085, U+2028, U+2029 too)
    if (c === "/" && text[i + 1] === "/") { let e = i; while (e < n && !isCsNl(text[e])) e++; blank(i, e, true); i = e; continue; }
    if (c === "/" && text[i + 1] === "*") { const e = text.indexOf("*/", i + 2); const end = e < 0 ? n : e + 2; blank(i, end, true); i = end; continue; }
    if (c === "'") { const e = charEnd(i); if (e > i + 1) blank(i + 1, e - 1, false); i = e; continue; }
    if (c !== '"') { i++; continue; }

    // an outermost string literal: walk it (and any strings nested in its holes) with an explicit stack
    const start = prefixStart(i);
    const first = opener(start, i);
    const stack: (StrCtx | HoleCtx)[] = [first.ctx];
    let j = start + first.len;
    const bodyStart = j;
    let hasExpr = false;
    let bodyEnd = n;
    // 0.2.9 item 9 (XW24): the outermost literal's hole spans, and whether anything in it could not be lined up
    let unsure = first.bad;
    /** XW25: the end of the line where a string ended on a quote inside a format clause (listed up to there; XW28: the end
     *  of the file for a quote run in a raw format clause) */
    let listTo = -1;
    /** XW29: this literal already put the file on the broken list */
    let fileListed = false;
    const holes: [number, number][] = [];
    const pushHole = (s: StrCtx, at: number) => {
      stack.push({ kind: "hole", depth: 0, par: 0, fmt: false, at, exprEnd: -1, outer: stack.length === 1, dollars: s.dollars, raw: s.raw > 0, regular: !s.raw && !s.verbatim });
      hasExpr = true;
    };
    /** the string on top ends at `at` (its closing quote, or the line break of an unterminated one) */
    const endStr = (at: number) => { stack.pop(); if (!stack.length) bodyEnd = at; };
    /** the hole on top closes with `len` braces at `at` */
    const closeHole = (h: HoleCtx, at: number, len: number) => {
      if (h.par > 0) unsure = true;
      if (h.outer) holes.push([h.at, h.exprEnd >= 0 ? h.exprEnd : at]);
      stack.pop(); j = at + len;
    };
    const runOf = (ch: string, k: number) => { let e = k; while (e < n && text[e] === ch) e++; return e - k; };
    while (j < n && stack.length) {
      const top = stack[stack.length - 1];
      const d = text[j];
      if (top.kind === "str") {
        if (top.raw) {
          if (d === '"') {
            const q = runOf('"', j);
            // more quotes than the opener's run cannot close it cleanly (C# rejects it): unsure
            if (q >= top.raw) { if (q > top.raw) unsure = true; j += top.raw; endStr(j - top.raw); continue; }
            j += q; continue;
          }
          // n dollars: a run of fewer than n braces is text; n..2n-1 braces = the extra ones are text, then the hole
          // opens; 2n or more is rejected by C# (unsure)
          if (top.dollars && d === "{") {
            const r = runOf("{", j);
            if (r < top.dollars) { j += r; continue; }
            if (r >= 2 * top.dollars) unsure = true;
            j += r; pushHole(top, j); continue;
          }
          j++; continue;
        }
        if (top.verbatim) {
          if (d === '"') { if (text[j + 1] === '"') { j += 2; continue; } j++; endStr(j - 1); continue; }
        } else {
          if (d === "\\") { if (isCsNl(text[j + 1])) { unsure = true; j++; endStr(j); continue; } j += 2; continue; }
          if (d === '"') { j++; endStr(j - 1); continue; }
          // unterminated: ends at the line (C# rejects it); any C# line terminator (XW25, review item 3)
          if (isCsNl(d)) { unsure = true; endStr(j); continue; }
        }
        if (top.dollars && d === "{") { if (text[j + 1] === "{") { j += 2; continue; } j++; pushHole(top, j); continue; }
        j++; continue;
      }
      // inside an interpolation hole. The format clause (after a top-level `:`) is text up to the closing braces: a
      // `//` in `{d:yyyy//MM}` is not a comment
      if (top.fmt) {
        if (d === "}") {
          const r = top.raw ? runOf("}", j) : 1;
          if (r < top.dollars) unsure = true;
          // XW28 (review round 3, finding 2): white space right before the closing brace is rejected (CS8088), e.g. a
          // stray `:` whose clause runs over lines to an indented `}`: unsure, so the text it swallowed is listed
          if (j - 1 > top.exprEnd && /\s/.test(text[j - 1])) unsure = true;
          closeHole(top, j, Math.max(1, Math.min(r, top.dollars)));
          continue;
        }
        // XW25 (review item 1): escapes are read as C# reads them. A regular string's format clause processes escapes:
        // `\` pairs with the next character (`{d:a\"b}` is an escaped quote, `{ts:hh\\:mm}` a backslash); `\{` / `\}`
        // are not C# escapes (rejected: unsure, still paired); `\` before a line break, or a line break, ends the string
        if (top.regular) {
          if (d === "\\") {
            if (isCsNl(text[j + 1])) { unsure = true; stack.pop(); j++; endStr(j); continue; }
            if (text[j + 1] === "{" || text[j + 1] === "}") unsure = true;
            j += 2; continue;
          }
          if (isCsNl(d)) { unsure = true; stack.pop(); endStr(j); continue; }
        }
        // XW27 (review round 2, finding 6): a line break in a verbatim or raw format clause is valid C# (`$@"{d:yy⏎MM}"`
        // compiles and prints the break): it is text, read on like any other character.
        // XW28 (review round 3, finding 2): a `{` in any format clause is rejected (CS1056): unsure, read on as text
        if (d === "{") { unsure = true; j++; continue; }
        // XW28 (review round 3, findings 1 and 3): ANY quote in a raw format clause is rejected (CS8076, whatever its
        // length, `$$` too): unsure. A run as long as its string's closing run ends the string there, and everything
        // from there to the END OF THE FILE is listed (fail closed: the string's own closing run, left over, would
        // otherwise open a new literal that silently swallows the code after it)
        if (d === '"' && top.raw) {
          unsure = true;
          const s = stack[stack.length - 2];
          const q = runOf('"', j);
          if (s && s.kind === "str" && q >= s.raw) {
            stack.pop(); j += s.raw; endStr(j - s.raw);
            // XW29: and the FILE is listed (unparsed_export), once per literal: routes written after this literal are read
            // with code and text possibly swapped, so a later route is never passed on this file's reading alone
            if (!fileListed) { fileListed = true; broken.push(start); }
            listTo = n;
            continue;
          }
          j += q; continue;
        }
        if (d === '"' && !top.raw) {
          // a verbatim string's `""` is a doubled, escaped quote: text
          if (!top.regular && text[j + 1] === '"') { j += 2; continue; }
          // only an unescaped quote ends the string (rejected): unsure, and the rest of its line is listed too, since
          // the text after this false end is read with code and text swapped (fail closed)
          unsure = true; stack.pop(); j++; endStr(j - 1);
          const e = lineEndAt(j);
          if (e > listTo) listTo = e;
          continue;
        }
        j++; continue;
      }
      // the expression: code, with comments, brackets and nested strings / chars
      if (d === "/" && text[j + 1] === "/") { while (j < n && !isCsNl(text[j])) j++; continue; }
      if (d === "/" && text[j + 1] === "*") { const e = text.indexOf("*/", j + 2); j = e < 0 ? n : e + 2; continue; }
      if (d === "(" || d === "[") { top.par++; j++; continue; }
      if (d === ")" || d === "]") { if (top.par > 0) top.par--; else unsure = true; j++; continue; }
      if (d === "{") { top.depth++; j++; continue; }
      if (d === "}") {
        if (top.depth > 0) { top.depth--; j++; continue; }
        // n dollars close with n braces; a shorter run cannot close a `$$` hole (rejected: unsure)
        const r = top.raw ? runOf("}", j) : 1;
        if (r < top.dollars) unsure = true;
        closeHole(top, j, Math.max(1, Math.min(r, top.dollars)));
        continue;
      }
      // a top-level `:` starts the format clause (C# needs a conditional in a hole in brackets; `::` is an alias
      // qualifier). An alignment `,` stays in the expression (`h,10` reads as code just the same; `F<A, B>(h)` is a call)
      if (d === ":" && top.depth === 0 && top.par === 0 && text[j + 1] !== ":" && text[j - 1] !== ":") { top.exprEnd = j; top.fmt = true; j++; continue; }
      if (d === "'") { j = charEnd(j); continue; }
      if (d === '"') { const p = prefixStart(j); const o = opener(p, j); if (o.bad) unsure = true; stack.push(o.ctx); j = p + o.len; continue; }
      j++;
    }
    const end = Math.min(j, n);
    if (stack.length) { bodyEnd = end; unsure = true; if (end >= n && !fileListed) broken.push(start); }
    if (first.ctx.dollars) tpls.push(listTo > end ? { start, end, holes, unsure, to: Math.min(listTo, n) } : { start, end, holes, unsure });
    blank(bodyStart, bodyEnd, false);
    let value = text.slice(bodyStart, bodyEnd);
    if (first.ctx.verbatim) value = value.replace(/""/g, '"');
    else if (!first.ctx.raw) value = value.replace(/\\(.)/g, (_m, x: string) => (x === "n" ? "\n" : x === "t" ? "\t" : x));
    literals.push({ start, end, quote: '"', value, hasExpr });
    i = end;
  }
  for (const s of ifStack) { cond.push([s, n]); broken.push(s); }
  // past MAX_IF_GROUPS the whole file is conditional (one range, one entry): condIn stays bounded per call
  if (ifs > MAX_IF_GROUPS || cond.length > MAX_IF_GROUPS) { const first = broken.length ? broken[0] : 0; cond.length = 0; cond.push([0, n]); broken.length = 0; broken.push(first); }
  return { code: code.join(""), masked: masked.join(""), literals, lineStarts, cond, broken, tpls };
}

/** Matching brackets of masked text in one pass: pair[k] = index of the partner of the bracket at k, or -1. Linear,
 *  so unclosed brackets in hostile input never cost more than one scan. */
export function bracketTable(masked: string): Int32Array {
  const pair = new Int32Array(masked.length).fill(-1);
  const stack: number[] = [];
  const open: Record<string, string> = { ")": "(", "]": "[", "}": "{" };
  for (let k = 0; k < masked.length; k++) {
    const c = masked[k];
    if (c === "(" || c === "[" || c === "{") stack.push(k);
    else if (c === ")" || c === "]" || c === "}") {
      // drop unmatched openers of another kind (a stray "(" must not swallow the rest of the file)
      let s = stack.length - 1;
      while (s >= 0 && masked[stack[s]] !== open[c] && stack.length - s < 64) s--;
      if (s >= 0 && masked[stack[s]] === open[c]) { const o = stack[s]; stack.length = s; pair[o] = k; pair[k] = o; }
    }
  }
  return pair;
}

/** Split [open+1, close) of a bracketed span at depth-0 commas (using the bracket table). */
export function splitTop(masked: string, pair: Int32Array, open: number): { start: number; end: number }[] | null {
  const close = pair[open];
  if (close < 0) return null;
  const out: { start: number; end: number }[] = [];
  let start = open + 1;
  for (let k = open + 1; k < close; k++) {
    const c = masked[k];
    if ((c === "(" || c === "[" || c === "{") && pair[k] > k) { k = pair[k]; continue; }
    if (c === ",") { out.push({ start, end: k }); start = k + 1; }
  }
  if (masked.slice(start, close).trim() !== "") out.push({ start, end: close });
  return out;
}

/** Index of the first non-space character at or after k. */
export function skipWs(s: string, k: number): number {
  while (k < s.length && /\s/.test(s[k])) k++;
  return k;
}
/** Index just past the last non-space character before k. */
export function skipWsBack(s: string, k: number): number {
  while (k > 0 && /\s/.test(s[k - 1])) k--;
  return k;
}
