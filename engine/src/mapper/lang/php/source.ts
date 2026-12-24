/**
 * PHP source text for the mapper, in the same shape as the JS and Python helpers, so `literalAt` and `lineOf` work
 * unchanged. One linear pass, no parsing library.
 *
 *   • `code`   = the file with comments (`//`, `#`, `/* *\/`) and inline HTML (outside `<?php ... ?>`) blanked
 *                (same length, newlines kept). `#[` is a PHP 8 attribute, never a comment;
 *   • `masked` = `code` with every string body blanked to "x" (quotes kept): single / double quoted, backtick,
 *                heredoc and nowdoc, so regexes over it never match inside text;
 *   • `literals` = each string literal: offsets, value, and `hasExpr` for a double-quoted / heredoc string that
 *                interpolates a variable (its value is never a plain path).
 *
 * Values read back from `literals` (route paths, class names) stay in the local handle map; they never enter the
 * summary.
 */
import type { Literal, Source } from "../../source.ts";
import { closeTable } from "../python/source.ts";
import type { BracketTable } from "../python/source.ts";

/** `unbalanced`: some bracket in the code has no partner (or the wrong one), so bracket spans past it cannot be trusted:
 *  callers list the file instead of reading it with a half-wiped table. */
export interface PhpSource extends Source { closeAt: BracketTable; unbalanced: boolean }

const ID_START = /[A-Za-z_\u0080-￿]/;
const ID_CHAR = /[A-Za-z0-9_\u0080-￿]/;

export function preparePhp(text: string): PhpSource {
  const n = text.length;
  const code = text.split("");
  const masked = text.split("");
  const literals: Literal[] = [];
  const lineStarts = [0];
  for (let k = 0; k < n; k++) if (text[k] === "\n") lineStarts.push(k + 1);
  const blank = (a: number, b: number) => { for (let k = a; k < b && k < n; k++) if (text[k] !== "\n") { code[k] = " "; masked[k] = " "; } };
  const hide = (k: number) => { if (text[k] !== "\n") masked[k] = "x"; };
  /** inline HTML up to the next open tag is blanked; returns the index just past the tag (n when none). */
  const toPhp = (from: number): number => {
    const k = text.indexOf("<?", from);
    if (k < 0) { blank(from, n); return n; }
    let e = k + 2;
    if (text.slice(e, e + 3).toLowerCase() === "php") e += 3;
    else if (text[e] === "=") e += 1;
    blank(from, e);
    return e;
  };
  let i = toPhp(0);
  while (i < n) {
    const c = text[i];
    // a close tag ends the statement (PHP reads `?>` as an implied `;`): written as `;` so the statement walkers stop
    // there (XWatch 0.2.9 item 1), never running through the blanked HTML into the next `<?php` block
    if (c === "?" && text[i + 1] === ">") { const at = i; i = toPhp(i); code[at] = ";"; masked[at] = ";"; continue; }
    if ((c === "#" && text[i + 1] !== "[") || (c === "/" && text[i + 1] === "/")) {
      let k = i;
      while (k < n && text[k] !== "\n" && !(text[k] === "?" && text[k + 1] === ">")) k++;
      blank(i, k);
      i = k;
      continue;
    }
    if (c === "/" && text[i + 1] === "*") {
      const e = text.indexOf("*/", i + 2);
      const end = e < 0 ? n : e + 2;
      blank(i, end);
      i = end;
      continue;
    }
    if (c === "<" && text[i + 1] === "<" && text[i + 2] === "<") {
      const end = heredoc(i);
      if (end > 0) { i = end; continue; }
      i += 3;
      continue;
    }
    if (c === "'" || c === '"' || c === "`") { i = quoted(i, c); continue; }
    i++;
  }

  /** `<<<ID`, `<<<"ID"` or `<<<'ID'` (nowdoc). The closing label may be indented (PHP 7.3) and followed by `)`, `,` or
   *  `;`: found with a per-line check, never a backtracking regex. Returns -1 when this is not a heredoc start. */
  function heredoc(at: number): number {
    let k = at + 3;
    while (k < n && (text[k] === " " || text[k] === "\t")) k++;
    let q = "";
    if (text[k] === "'" || text[k] === '"') { q = text[k]; k++; }
    if (k >= n || !ID_START.test(text[k])) return -1;
    const s = k;
    while (k < n && ID_CHAR.test(text[k])) k++;
    const id = text.slice(s, k);
    if (q) { if (text[k] !== q) return -1; k++; }
    if (text[k] === "\r") k++;
    if (text[k] !== "\n") return -1;
    const bodyStart = k + 1;
    let ls = bodyStart;
    let bodyEnd = n;
    let end = n;
    while (ls < n) {
      let p = ls;
      while (p < n && (text[p] === " " || text[p] === "\t")) p++;
      if (text.startsWith(id, p) && !(p + id.length < n && ID_CHAR.test(text[p + id.length]))) { bodyEnd = Math.max(bodyStart, ls - 1); end = p + id.length; break; }
      const nl = text.indexOf("\n", ls);
      if (nl < 0) break;
      ls = nl + 1;
    }
    for (let j = at + 3; j < end; j++) hide(j);
    const value = text.slice(bodyStart, bodyEnd);
    literals.push({ start: at, end, quote: q === "'" ? "'" : '"', value, hasExpr: q !== "'" && /\$[A-Za-z_{]|\{\$/.test(value) });
    return end;
  }

  /** A quoted string. Inside `"…"` / backtick, `{$…}` and `${…}` hold PHP expressions that may contain their own quoted
   *  strings (`"Total {$f->format("%d)")}"`): an explicit stack of open contexts (a quote char, or "{" for an expression
   *  brace) follows them, so the outer string ends at its own quote. No recursion: hostile nesting stays linear. */
  function quoted(at: number, q: string): number {
    let j = at + 1;
    const parts: string[] = [];
    let expr = q === "`";
    let closed = false;
    const stack: string[] = [q];
    while (j < n) {
      const d = text[j];
      const top = stack[stack.length - 1];
      const outer = stack.length === 1;
      if (top !== "{") {
        if (d === "\\") {
          if (outer) {
            const nx = j + 1 < n ? text[j + 1] : "";
            if (q === "'") parts.push(nx === "'" || nx === "\\" ? nx : d + nx);
            else parts.push(nx === "n" ? "\n" : nx === "t" ? "\t" : nx === "$" || nx === q || nx === "\\" ? nx : d + nx);
          }
          hide(j);
          if (j + 1 < n) hide(j + 1);
          j += 2;
          continue;
        }
        if (d === top) { stack.pop(); if (!stack.length) { closed = true; break; } hide(j); j++; continue; }
        if (top !== "'" && ((d === "{" && text[j + 1] === "$") || (d === "$" && text[j + 1] === "{"))) {
          expr = true;
          stack.push("{");
          if (outer) parts.push(d, text[j + 1]);
          hide(j); hide(j + 1);
          j += 2;
          continue;
        }
        if (outer && top !== "'" && d === "$" && /[A-Za-z_]/.test(text[j + 1] ?? "")) expr = true;
        hide(j);
        if (outer) parts.push(d);
        j++;
        continue;
      }
      // inside an interpolated expression
      if (d === "{") stack.push("{");
      else if (d === "}") stack.pop();
      else if (d === "'" || d === '"' || d === "`") stack.push(d);
      hide(j);
      j++;
    }
    const end = closed ? j + 1 : j;
    literals.push({ start: at, end, quote: q as "'" | '"' | "`", value: parts.join(""), hasExpr: expr });
    return end;
  }

  const m = masked.join("");
  return { code: code.join(""), masked: m, literals, lineStarts, closeAt: closeTable(m), unbalanced: !balanced(m) };
}

/** every bracket closes with its own partner and none is left open (one pass). */
function balanced(m: string): boolean {
  const st: string[] = [];
  for (let k = 0; k < m.length; k++) {
    const c = m[k];
    if (c === "(") st.push(")"); else if (c === "[") st.push("]"); else if (c === "{") st.push("}");
    else if ((c === ")" || c === "]" || c === "}") && st.pop() !== c) return false;
  }
  return st.length === 0;
}

/** Index just past the bracket matching the opener at `open` (binary search in the table), or -1. */
export function closeOf(src: { closeAt: BracketTable }, open: number): number {
  const t = src.closeAt;
  let lo = 0, hi = t.at.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const v = t.at[mid];
    if (v === open) return t.close[mid];
    if (v < open) lo = mid + 1; else hi = mid - 1;
  }
  return -1;
}

/** Top-level elements of the call / array whose opener is at `open`: [start, end) ranges. Nested brackets are jumped
 *  through the table, so the work is the number of top-level characters. */
export function splitArgs(src: PhpSource, open: number): { start: number; end: number }[] | null {
  const close = closeOf(src, open);
  if (close < 0) return null;
  const m = src.masked;
  const out: { start: number; end: number }[] = [];
  let start = open + 1;
  for (let k = open + 1; k < close - 1; k++) {
    const c = m[k];
    if (c === "(" || c === "{" || c === "[") { const e = closeOf(src, k); if (e < 0) return null; k = e - 1; }
    else if (c === ",") { out.push({ start, end: k }); start = k + 1; }
  }
  if (m.slice(start, close - 1).trim() !== "") out.push({ start, end: close - 1 });
  return out;
}
