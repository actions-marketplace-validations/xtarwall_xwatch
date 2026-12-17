/**
 * Java / Kotlin source text for the mapper, in the same shape as the JS helper (../../source.ts), so `literalAt` and
 * `lineAt` work unchanged. One linear pass, no parsing library, no compiler.
 *
 *   • `code`   = the file with `//` and `/* *\/` comments blanked (Kotlin block comments nest), same length, newlines kept;
 *   • `masked` = `code` with every string and char body blanked to "x" (quotes kept): Java text blocks, Kotlin raw
 *                strings and Kotlin templates included, so regexes over it never match inside text;
 *   • `literals` = each string literal: offsets, value, and `hasExpr` when it is not a plain constant (a Kotlin `$x` /
 *                `${...}` template, an escape, or a text block): such a value is never read as a route path.
 *   • `closeAt` = the bracket table (linear matching, never a rescan per opener). `<` / `>` are never brackets.
 *
 * Values read back from `literals` (route paths) stay in the local handle map; they never enter the summary.
 *
 * Java decodes `\uXXXX` escapes BEFORE lexing, so `// note \u000a code` makes `code` live. An ASCII escape is decoded
 * here in place (the character, then spaces to the same length; line numbers come from the original text), and a file
 * whose escapes encode structure (a newline, quote, slash, star, backslash or bracket) is marked `opaque`: its guards
 * are never read as positive. Kotlin backtick names (`` `a name` ``) are one identifier, never a string.
 */
import type { Literal, Source } from "../../source.ts";
import { closeTable } from "../python/source.ts";
import type { BracketTable } from "../python/source.ts";

export interface JvmSource extends Source {
  closeAt: BracketTable;
  /** Java unicode escapes encode structure: what the lexer sees may not be what javac compiles. */
  opaque: boolean;
  /** some bracket never closes: declarations past it may not be read (the pack lists them as coverage). */
  unbalanced: boolean;
}

const STRUCTURAL = new Set(["\n", "\r", '"', "'", "/", "*", "\\", "{", "}", "(", ")", ";", "@"]);

/** Java: decode ASCII `\\u+XXXX` escapes in place (same length). Returns the text and whether any was structural. */
function decodeJavaEscapes(text: string): { text: string; opaque: boolean } {
  if (!text.includes("\\u")) return { text, opaque: false };
  let opaque = false;
  const out = text.replace(/\\u+([0-9a-fA-F]{4})/g, (m: string, hex: string, at: number) => {
    let bs = 0;
    for (let k = at - 1; k >= 0 && text[k] === "\\"; k--) bs++;
    if (bs % 2 === 1) return m; // `\\u0041` is an escaped backslash, not an escape
    const code = parseInt(hex, 16);
    if (code >= 0x80) return m;
    const ch = String.fromCharCode(code);
    if (STRUCTURAL.has(ch)) opaque = true;
    return ch + " ".repeat(m.length - 1);
  });
  return { text: out, opaque };
}

export function prepareJvm(original: string, kotlin: boolean): JvmSource {
  const lineStarts = [0];
  for (let k = 0; k < original.length; k++) if (original[k] === "\n") lineStarts.push(k + 1);
  const dec = kotlin ? { text: original, opaque: false } : decodeJavaEscapes(original);
  const text = dec.text;
  const n = text.length;
  const code = text.split("");
  const masked = text.split("");
  const literals: Literal[] = [];
  const blank = (arr: string[], a: number, b: number, ch: string) => { for (let k = a; k < b; k++) if (arr[k] !== "\n" && arr[k] !== "\r") arr[k] = ch; };
  let i = 0;
  while (i < n) {
    const c = text[i];
    if (c === "/" && text[i + 1] === "/") {
      let e = i;
      while (e < n && text[e] !== "\n") e++;
      blank(code, i, e, " "); blank(masked, i, e, " ");
      i = e; continue;
    }
    if (c === "/" && text[i + 1] === "*") {
      let depth = 1, e = i + 2;
      while (e < n && depth > 0) {
        if (text[e] === "*" && text[e + 1] === "/") { depth--; e += 2; continue; }
        if (kotlin && text[e] === "/" && text[e + 1] === "*") { depth++; e += 2; continue; }
        e++;
      }
      blank(code, i, e, " "); blank(masked, i, e, " ");
      i = e; continue;
    }
    if (kotlin && c === "`") {
      // a backtick name: one identifier (never a string), masked to word characters
      let e = i + 1;
      while (e < n && e < i + 400 && text[e] !== "`" && text[e] !== "\n") e++;
      if (e < n && text[e] === "`") { blank(masked, i, e + 1, "x"); i = e + 1; continue; }
      i++; continue;
    }
    if (c === "'") {
      // a char literal: 'x', '\n', '\'', 'A' (never spans a line)
      let e = i + 1;
      while (e < n && e < i + 12 && text[e] !== "'" && text[e] !== "\n") { if (text[e] === "\\") e++; e++; }
      if (e < n && text[e] === "'") { blank(masked, i + 1, e, "x"); i = e + 1; continue; }
      i++; continue;
    }
    if (c === '"') {
      const triple = text.startsWith('"""', i);
      const q = triple ? 3 : 1;
      let e = i + q;
      let hasExpr = triple;
      let closed = false;
      while (e < n) {
        const ch = text[e];
        if (!triple && ch === "\n") break; // unterminated: ends at the line
        if (ch === "\\" && !(kotlin && triple)) { hasExpr = true; e += 2; continue; }
        if (kotlin && ch === "$") {
          if (text[e + 1] === "{") {
            hasExpr = true;
            let d = 0, j = e + 1;
            for (; j < n && j < e + 4000; j++) {
              const cj = text[j];
              if (cj === '"') {
                // a string inside the template: its braces never count (`"${m["}"]}"`)
                let k = j + 1;
                while (k < n && k < e + 4000 && text[k] !== '"' && text[k] !== "\n") { if (text[k] === "\\") k++; k++; }
                j = k; continue;
              }
              if (cj === "{") d++;
              else if (cj === "}" && --d === 0) break;
              else if (cj === "\n" && !triple) break;
            }
            e = j + 1; continue;
          }
          if (/[A-Za-z_]/.test(text[e + 1] ?? "")) hasExpr = true;
        }
        if (triple ? text.startsWith('"""', e) : ch === '"') { closed = true; break; }
        e++;
      }
      const bodyEnd = Math.min(e, n);
      let end = bodyEnd;
      if (closed) { end = e + q; if (triple) while (end < n && text[end] === '"') end++; }
      literals.push({ start: i, end, quote: '"', value: text.slice(i + q, bodyEnd), hasExpr });
      blank(masked, i + q, bodyEnd, "x");
      i = end; continue;
    }
    i++;
  }
  const m = masked.join("");
  const closeAt = closeTable(m);
  return { code: code.join(""), masked: m, literals, lineStarts, closeAt, opaque: dec.opaque, unbalanced: closeAt.close.some((x) => x < 0) };
}

/** Index just past the bracket matching the opener at `open`, or -1 (binary search in the table). */
export function jvmClose(src: JvmSource, open: number): number {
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

/** Arguments of a call whose "(" is at `open`: [start, end) ranges at depth 1, nested brackets jumped. */
export function jvmArgs(src: JvmSource, open: number): { start: number; end: number }[] | null {
  const close = jvmClose(src, open);
  if (close < 0) return null;
  const m = src.masked;
  const out: { start: number; end: number }[] = [];
  let start = open + 1;
  for (let k = open + 1; k < close - 1; k++) {
    const c = m[k];
    if (c === "(" || c === "{" || c === "[") { const e = jvmClose(src, k); if (e < 0) return null; k = e - 1; }
    else if (c === ",") { out.push({ start, end: k }); start = k + 1; }
  }
  if (m.slice(start, close - 1).trim() !== "") out.push({ start, end: close - 1 });
  return out;
}
