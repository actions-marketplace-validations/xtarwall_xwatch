/**
 * Rust source text for the mapper, in the same shape as the JS helper (../../source.ts), so `lineAt`, `literalAt`,
 * `matchClose` and `splitArgs` work unchanged. One linear pass, no parsing library, no toolchain.
 *
 *   • `code`   = the file with comments blanked (`//`, `///`, `//!`, and nested block comments, slash-star inside slash-star; same
 *                length, newlines kept);
 *   • `masked` = `code` with every string and char body blanked to "x" (quotes kept): "…", b"…", c"…", raw strings
 *                r"…" / r#"…"# / br##"…"## with up to 255 hashes, and char literals ('a', '\n', '\u{1F600}', b'x').
 *                Lifetimes and labels ('a, 'static, 'outer:) are left alone; `r#type` is a raw identifier, not a string;
 *   • `literals` = each string literal: offsets and value (local only; route paths never enter the summary).
 *
 * `#[cfg(test)]` items of any kind (mod / fn / impl with a body, or up to the `;`) are blanked in both texts: test routers
 * are not the app's routes. `testMods` lists `#[cfg(test)] mod name;` declarations (their files are skipped).
 *
 * Brackets: one linear stack pass over the final `masked` builds a pair table, so `rsClose` / `rsOpen` / `rsArgs` are
 * O(log n) lookups (never a scan per candidate: an unclosed `(` repeated 20,000 times stays linear). `lost` = a string,
 * raw string or block comment that runs to the end of the file (the lexer's place is unsure: one file-level coverage row).
 */
import type { Literal, Source } from "../../source.ts";

export interface BracketTable { at: number[]; close: number[]; cat: number[]; open: number[] }
export interface RsSource extends Source { table: BracketTable; lost: boolean; unbalanced: boolean; testMods: string[] }

/** one stack pass; same answers as matchClose (a mismatched closer means none of the brackets open at that point close). */
export function bracketTable(m: string): BracketTable {
  const at: number[] = [], close: number[] = [], cat: number[] = [], open: number[] = [];
  const stack: number[] = [];
  for (let k = 0; k < m.length; k++) {
    const c = m[k];
    if (c === "(" || c === "[" || c === "{") { stack.push(at.length); at.push(k); close.push(-1); }
    else if (c === ")" || c === "]" || c === "}") {
      const want = c === ")" ? "(" : c === "]" ? "[" : "{";
      const top = stack.length ? stack[stack.length - 1] : -1;
      if (top >= 0 && m[at[top]] === want) { stack.pop(); close[top] = k + 1; cat.push(k); open.push(at[top]); }
      else stack.length = 0;
    }
  }
  return { at, close, cat, open };
}
function find(arr: number[], v: number): number {
  let lo = 0, hi = arr.length - 1;
  while (lo <= hi) { const mid = (lo + hi) >> 1; const x = arr[mid]; if (x === v) return mid; if (x < v) lo = mid + 1; else hi = mid - 1; }
  return -1;
}
/** index just past the bracket matching the opener at `open`, or -1. */
export function rsClose(src: RsSource, open: number): number { const i = find(src.table.at, open); return i < 0 ? -1 : src.table.close[i]; }
/** index of the opener matching the closer AT `closer`, or -1. */
export function rsOpen(src: RsSource, closer: number): number { const i = find(src.table.cat, closer); return i < 0 ? -1 : src.table.open[i]; }
/** the innermost opener before `pos` whose pair encloses `pos` (walks at most `limit` openers back), or -1. */
export function rsEnclosing(src: RsSource, pos: number, limit = 400): number {
  const t = src.table;
  let lo = 0, hi = t.at.length - 1, i = -1;
  while (lo <= hi) { const mid = (lo + hi) >> 1; if (t.at[mid] < pos) { i = mid; lo = mid + 1; } else hi = mid - 1; }
  for (let n = 0; i >= 0 && n < limit; i--, n++) if (t.close[i] < 0 || t.close[i] > pos) return t.at[i];
  return -1;
}
/** arguments of a call whose "(" is at `open`: [start, end) ranges at depth 1, nested brackets jumped through the table. */
export function rsArgs(src: RsSource, open: number): { start: number; end: number }[] | null {
  const close = rsClose(src, open);
  if (close < 0) return null;
  const m = src.masked;
  const out: { start: number; end: number }[] = [];
  let start = open + 1;
  for (let k = open + 1; k < close - 1; k++) {
    const c = m[k];
    if (c === "(" || c === "{" || c === "[") { const e = rsClose(src, k); if (e < 0) return null; k = e - 1; }
    else if (c === ",") { out.push({ start, end: k }); start = k + 1; }
  }
  if (m.slice(start, close - 1).trim() !== "") out.push({ start, end: close - 1 });
  return out;
}

const IDENT = /[A-Za-z0-9_]/;
const MAX_HASHES = 255;

export function prepareRust(text: string): RsSource {
  const n = text.length;
  const code = text.split("");
  const masked = text.split("");
  const literals: Literal[] = [];
  const lineStarts = [0];
  for (let k = 0; k < n; k++) if (text[k] === "\n") lineStarts.push(k + 1);
  const blank = (a: number, b: number, both: boolean) => {
    for (let k = a; k < b && k < n; k++) if (text[k] !== "\n") { masked[k] = both ? " " : "x"; if (both) code[k] = " "; }
  };
  let i = 0, lost = false;
  while (i < n) {
    const c = text[i];
    if (c === "/" && text[i + 1] === "/") {
      let j = i;
      while (j < n && text[j] !== "\n") j++;
      blank(i, j, true); i = j; continue;
    }
    if (c === "/" && text[i + 1] === "*") {
      let depth = 1, j = i + 2;
      while (j < n && depth > 0) {
        if (text[j] === "/" && text[j + 1] === "*") { depth++; j += 2; }
        else if (text[j] === "*" && text[j + 1] === "/") { depth--; j += 2; }
        else j++;
      }
      if (depth > 0) lost = true;
      blank(i, j, true); i = j; continue;
    }
    // raw string: r"…", r#"…"#, br"…", cr#"…"# — the r must not be the tail of a longer identifier (r#type is an identifier)
    if (c === "r" && (text[i + 1] === '"' || text[i + 1] === "#")) {
      const p = i > 0 && (text[i - 1] === "b" || text[i - 1] === "c") ? i - 1 : i;
      if (p === 0 || !IDENT.test(text[p - 1])) {
        let h = 0, j = i + 1;
        while (j < n && text[j] === "#" && h <= MAX_HASHES) { h++; j++; }
        if (text[j] === '"' && h <= MAX_HASHES) {
          const bodyStart = j + 1;
          let k = bodyStart, end = -1;
          while (k < n) {
            if (text[k] === '"') {
              let m = 0;
              while (m < h && text[k + 1 + m] === "#") m++;
              if (m === h) { end = k; break; }
            }
            k++;
          }
          if (end < 0) lost = true;
          const stop = end < 0 ? n : end;
          literals.push({ start: j, end: end < 0 ? n : end + 1, quote: '"', value: text.slice(bodyStart, stop), hasExpr: false });
          blank(bodyStart, stop, false);
          i = end < 0 ? n : end + 1 + h; continue;
        }
      }
    }
    if (c === '"') {
      const parts: string[] = [];
      let j = i + 1;
      while (j < n && text[j] !== '"') {
        if (text[j] === "\\") {
          const nx = text[j + 1] ?? "";
          parts.push(nx === "n" ? "\n" : nx === "t" ? "\t" : nx === "\n" ? "" : nx);
          j += 2; continue;
        }
        parts.push(text[j]); j++;
      }
      if (j >= n) lost = true;
      literals.push({ start: i, end: Math.min(j + 1, n), quote: '"', value: parts.join(""), hasExpr: false });
      blank(i + 1, j, false);
      i = j + 1; continue;
    }
    if (c === "'") {
      // a char literal ('a', '\n', '\u{..}', '😀') or a lifetime / label ('a, 'static, 'outer:)
      if (text[i + 1] === "\\") {
        // decode the escape first: \x41 (2 hex), \u{…} (to the brace), anything else is ONE character ('\'' and '\\')
        let j: number;
        if (text[i + 2] === "x") j = i + 5;
        else if (text[i + 2] === "u" && text[i + 3] === "{") { j = i + 4; while (j < n && j < i + 14 && text[j] !== "}") j++; j++; }
        else j = i + 3;
        if (j < n && text[j] === "'") { blank(i + 1, j, false); i = j + 1; continue; }
        i++; continue;
      }
      const cp = text.codePointAt(i + 1);
      const w = cp !== undefined && cp > 0xffff ? 2 : 1;
      if (cp !== undefined && text[i + 1] !== "\n" && text[i + 1 + w] === "'") { blank(i + 1, i + 1 + w, false); i = i + 2 + w; continue; }
      i++; continue;
    }
    i++;
  }
  const pre: Source = { code: code.join(""), masked: masked.join(""), literals, lineStarts };
  const { src: out, testMods } = blankTestItems(pre);
  const table = bracketTable(out.masked);
  return { ...out, table, lost, unbalanced: table.close.some((x) => x < 0), testMods };
}

/** blank `#[cfg(test)]` items (both texts, newlines kept): the item after the attribute (and any further attributes) runs
 *  to its body's closing brace, or to its `;`. Linear: one regex pass, a bounded head scan and one table lookup per hit. */
function blankTestItems(src: Source): { src: Source; testMods: string[] } {
  const re = /#\[\s*cfg\s*\(\s*test\s*\)\s*\]/g;
  const m = src.masked;
  const testMods: string[] = [];
  const cuts: [number, number][] = [];
  let t: BracketTable | null = null;
  for (const a of m.matchAll(re)) {
    if (a.index! < (cuts.length ? cuts[cuts.length - 1][1] : 0)) continue;
    t ??= bracketTable(m);
    let k = a.index! + a[0].length, d = 0, end = -1;
    const stop = Math.min(m.length, k + 2000);
    for (; k < stop; k++) {
      const c = m[k];
      if (c === "(" || c === "[") d++;
      else if (c === ")" || c === "]") d--;
      else if (d <= 0 && c === ";") { end = k + 1; break; }
      else if (d <= 0 && c === "{") { const i = find(t.at, k); end = i < 0 || t.close[i] < 0 ? m.length : t.close[i]; break; }
    }
    if (end < 0) continue;
    const head = /^\s*(?:#\s*\[[^\]]{0,200}\]\s*)*(?:pub(?:\s*\([\w\s:]{0,40}\))?\s+)?mod\s+([A-Za-z_]\w{0,99})\s*;/.exec(m.slice(a.index! + a[0].length, end));
    if (head) testMods.push(head[1]);
    cuts.push([a.index!, end]);
  }
  if (!cuts.length) return { src, testMods };
  const code = src.code.split(""), masked = src.masked.split("");
  for (const [a, b] of cuts) for (let k = a; k < b; k++) if (code[k] !== "\n") { code[k] = " "; masked[k] = " "; }
  return { src: { ...src, code: code.join(""), masked: masked.join("") }, testMods };
}
