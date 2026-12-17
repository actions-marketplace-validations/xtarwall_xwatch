/**
 * Go source text for the mapper, in the same shape as the JS helper (../../source.ts), so `lineAt` and `literalAt` work
 * unchanged. One linear pass, no parsing library.
 *
 *   • `code`     = the file with `//` and `/* *\/` comments blanked (same length, newlines kept);
 *   • `masked`   = `code` with every string, raw `backtick` string and rune body blanked to "x" (quotes kept), so
 *                  regexes over it never match inside text;
 *   • `literals` = each interpreted ("...") or raw (`...`) string literal: offsets and value. Runes are masked but are
 *                  never paths, so they are not listed.
 *   • `closeAt`  = a linear bracket table over `masked` (shared with the Python pack), so matching a bracket never
 *                  rescans the file.
 *
 * Values read back from `literals` (route paths) stay in the local handle map; they never enter the summary.
 */
import type { Literal, Source } from "../../source.ts";
import { closeTable } from "../python/source.ts";
import type { BracketTable } from "../python/source.ts";

export interface GoSource extends Source {
  closeAt: BracketTable;
}

export function prepareGo(text: string): GoSource {
  const n = text.length;
  const code = text.split("");
  const masked = text.split("");
  const literals: Literal[] = [];
  let i = 0;
  while (i < n) {
    const c = text[i];
    if (c === "/" && text[i + 1] === "/") {
      while (i < n && text[i] !== "\n") { code[i] = " "; masked[i] = " "; i++; }
      continue;
    }
    if (c === "/" && text[i + 1] === "*") {
      const e = text.indexOf("*/", i + 2);
      const end = e < 0 ? n : e + 2;
      for (let k = i; k < end; k++) if (text[k] !== "\n") { code[k] = " "; masked[k] = " "; }
      i = end;
      continue;
    }
    if (c === "`") {
      // raw string: no escapes, may span lines
      const e = text.indexOf("`", i + 1);
      const end = e < 0 ? n : e + 1;
      for (let k = i + 1; k < (e < 0 ? n : e); k++) if (text[k] !== "\n") masked[k] = "x";
      literals.push({ start: i, end, quote: "`", value: text.slice(i + 1, e < 0 ? n : e), hasExpr: false });
      i = end;
      continue;
    }
    if (c === '"' || c === "'") {
      // interpreted string or rune: backslash escapes, ends at the quote or the line end (unterminated)
      let j = i + 1;
      const parts: string[] = [];
      let closed = false;
      while (j < n) {
        const d = text[j];
        if (d === "\n") break;
        if (d === "\\") {
          const nx = j + 1 < n ? text[j + 1] : "";
          parts.push(nx === "n" ? "\n" : nx === "t" ? "\t" : nx);
          masked[j] = "x";
          if (j + 1 < n && nx !== "\n") masked[j + 1] = "x";
          j += nx === "\n" ? 1 : 2;
          continue;
        }
        if (d === c) { closed = true; break; }
        masked[j] = "x";
        parts.push(d);
        j++;
      }
      const end = closed ? j + 1 : j;
      if (c === '"') literals.push({ start: i, end, quote: '"', value: parts.join(""), hasExpr: false });
      i = end;
      continue;
    }
    i++;
  }
  const lineStarts = [0];
  for (let k = 0; k < n; k++) if (text[k] === "\n") lineStarts.push(k + 1);
  const m = masked.join("");
  return { code: code.join(""), masked: m, literals, lineStarts, closeAt: closeTable(m) };
}

function closeOf(t: BracketTable, open: number): number {
  let lo = 0, hi = t.at.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const v = t.at[mid];
    if (v === open) return t.close[mid];
    if (v < open) lo = mid + 1; else hi = mid - 1;
  }
  return -1;
}

/** Index just past the bracket matching the opener at `open`, or -1 (a binary search in the table, never a scan). */
export function goMatchClose(src: GoSource, open: number): number {
  return closeOf(src.closeAt, open);
}

/** Split the arguments of a call whose "(" is at `open`: [start, end) ranges at depth 1 (nested brackets jumped). */
export function goSplitArgs(src: GoSource, open: number): { start: number; end: number }[] | null {
  const close = goMatchClose(src, open);
  if (close < 0) return null;
  const m = src.masked;
  const out: { start: number; end: number }[] = [];
  let start = open + 1;
  for (let k = open + 1; k < close - 1; k++) {
    const c = m[k];
    if (c === "(" || c === "{" || c === "[") { const e = closeOf(src.closeAt, k); if (e < 0) return null; k = e - 1; }
    else if (c === ",") { out.push({ start, end: k }); start = k + 1; }
  }
  if (m.slice(start, close - 1).trim() !== "") out.push({ start, end: close - 1 });
  return out;
}

/**
 * The body "{" of a func whose parameter list closes at `afterParams`: the first "{" at depth 0 that is not the brace of
 * an `interface{...}` / `struct{...}` type in the result list. -1 when none is found within a bounded window.
 */
export function funcBodyOpen(src: GoSource, afterParams: number): number {
  const m = src.masked;
  for (let k = afterParams; k < m.length && k < afterParams + 2000; k++) {
    const c = m[k];
    if (c === "(" || c === "[") { const e = goMatchClose(src, k); if (e < 0) return -1; k = e - 1; continue; }
    if (c === "{") {
      if (/\b(interface|struct)\s*$/.test(m.slice(Math.max(0, k - 20), k))) { const e = goMatchClose(src, k); if (e < 0) return -1; k = e - 1; continue; }
      return k;
    }
    if (c === ")" || c === "}" || c === ";" || c === "\n") return -1;
  }
  return -1;
}
