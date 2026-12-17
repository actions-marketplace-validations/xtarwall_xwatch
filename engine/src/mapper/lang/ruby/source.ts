/**
 * Ruby source text for the mapper, in the same shape as the JS helper (../../source.ts), so `lineAt` and `literalAt`
 * work unchanged. One linear pass, no parsing library.
 *
 *   • `code`   = the file with `#` comments, `=begin` / `=end` blocks and the `__END__` data blanked (same length,
 *                newlines kept);
 *   • `masked` = `code` with every literal body blanked to "x" (delimiters kept): '…', "…", `…`, %q / %Q / %w / %W /
 *                %i / %I / %s / %x / %r with any delimiter (same-bracket nesting counted), heredocs (<<~, <<-, <<ID,
 *                quoted ids, several on one line), `#{}` interpolation (nested strings stepped over up to a depth cap),
 *                regex literals and `?a` character literals; so regexes over it never match inside text;
 *   • `literals` = each literal: offsets, value, kind, and `hasExpr` when it interpolates (never a plain path);
 *   • `blocks`  = every keyword block (def / class / module / if / unless / while / until / case / begin / do / for)
 *                with its matching `end`, modifiers (`x if y`) and endless defs (`def f = 1`) excluded.
 *
 * Values read back from `literals` (route paths, controller names) stay in the local handle map; they never enter the
 * summary. Every loop advances; every regex here runs on a bounded slice or has no overlapping quantifiers.
 */
import type { Literal, Source } from "../../source.ts";

export type RbLitKind = "str" | "words" | "symbols" | "regex" | "cmd" | "heredoc";
export interface RbLiteral extends Literal { kind: RbLitKind }
export interface RbBlock { word: string; start: number; end: number; parent: number; line: number }
export interface RbSource extends Source {
  literals: RbLiteral[];
  /** keyword blocks in start order; `end` is just past the closing `end` (the file length when unclosed). */
  blocks: RbBlock[];
  /** false when the file has more blocks than the cap or its blocks do not balance (an `end` with nothing open, a
   *  block open at EOF): its statements are not read and the file is listed as not understood. */
  blocksOk: boolean;
}

const MAX_NEST = 8;
const MAX_BLOCKS = 20_000;
/** previous significant character after which `/` starts a regex and `%(` a literal (a value is expected). */
const VALUE_PREV = new Set(["", "\n", "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "+", "-", "*", "%", "<", ">", "~", "^"]);
const VALUE_KW = new Set(["if", "unless", "elsif", "when", "and", "or", "not", "return", "while", "until", "then", "else", "do", "in", "yield", "case", "puts", "p", "print", "raise", "begin"]);
const WORD = /[A-Za-z0-9_@$]/;
/** words after which `if` / `unless` / `while` / `until` OPENS a block (a value or statement starts). After `return`,
 *  `yield`, `raise`, `puts`, `p`, `print`, `break`, `next`, `and`, `or`, `not` … it is always a modifier. */
const OPENER_KW = new Set(["if", "unless", "elsif", "when", "while", "until", "then", "else", "do", "in", "case", "begin"]);
const END_LINE = /\n=end(?:[ \t\r]|$)/gm;

export function prepareRb(text: string): RbSource {
  const n = text.length;
  const code = text.split("");
  const masked = text.split("");
  const literals: RbLiteral[] = [];
  const lineStarts = [0];
  for (let k = 0; k < n; k++) if (text.charCodeAt(k) === 10) lineStarts.push(k + 1);
  const pending: { id: string; indent: boolean; interp: boolean; lit: RbLiteral }[] = [];
  const maskRange = (a: number, b: number) => { for (let k = a; k < b && k < n; k++) if (text[k] !== "\n") masked[k] = "x"; };
  const blankRange = (a: number, b: number) => { for (let k = a; k < b && k < n; k++) if (text[k] !== "\n") { code[k] = " "; masked[k] = " "; } };

  // a literal body from `i` (just past the opener) to just past the closing delimiter
  const body = (i: number, open: string, close: string, interp: boolean, depth: number, flag: { expr: boolean }, parts: string[] | null): number => {
    let nest = 0;
    while (i < n) {
      const c = text[i];
      if (c === "\\") { if (parts && i + 1 < n) parts.push(text[i + 1]); i += 2; continue; }
      if (interp && c === "#" && text[i + 1] === "{") { flag.expr = true; if (parts) parts.push("#{}"); i = inner(i + 2, depth + 1); continue; }
      if (open !== close && c === open) nest++;
      else if (c === close) { if (nest === 0) return i + 1; nest--; }
      if (parts) parts.push(c);
      i++;
    }
    return n;
  };
  // code inside #{ }: up to the matching "}", stepping over nested strings (to a depth cap, then braces only)
  const inner = (i: number, depth: number): number => {
    let d = 1;
    while (i < n) {
      const c = text[i];
      if (c === "\\") { i += 2; continue; }
      if (c === "{") d++;
      else if (c === "}") { if (--d === 0) return i + 1; }
      else if ((c === '"' || c === "'" || c === "`") && depth < MAX_NEST) { i = body(i + 1, c, c, c !== "'", depth, { expr: false }, null); continue; }
      i++;
    }
    return n;
  };
  const lit = (start: number, from: number, open: string, close: string, interp: boolean, kind: RbLitKind): number => {
    const flag = { expr: false };
    const parts: string[] = [];
    const end = body(from, open, close, interp, 0, flag, parts);
    const closed = end - 1 >= from && end <= n && text[end - 1] === close;
    maskRange(from, closed ? end - 1 : n);
    literals.push({ start, end, quote: interp ? '"' : "'", value: parts.join(""), hasExpr: flag.expr, kind });
    return end;
  };
  const heredocs = (i: number): number => {
    for (const h of pending) {
      const parts: string[] = [];
      while (i < n) {
        let e = text.indexOf("\n", i);
        if (e < 0) e = n;
        let line = text.slice(i, e);
        if (line.endsWith("\r")) line = line.slice(0, -1);
        const done = (h.indent ? line.trim() : line) === h.id;
        maskRange(i, e);
        i = e < n ? e + 1 : n;
        if (done) break;
        parts.push(line);
      }
      h.lit.value = parts.join("\n");
      h.lit.hasExpr = h.interp && h.lit.value.includes("#{");
    }
    pending.length = 0;
    return i;
  };

  let prevSig = "";
  let prevWord = "";
  const operand = () => prevSig === "a" || prevSig === ")" || prevSig === "]" || prevSig === '"';
  let i = 0;
  while (i < n) {
    const c = text[i];
    const col0 = i === 0 || text[i - 1] === "\n";
    if (c === "\n") {
      i++;
      prevSig = "\n"; prevWord = "";
      if (pending.length) i = heredocs(i);
      continue;
    }
    if (col0 && c === "=" && text.startsWith("=begin", i) && (i + 6 >= n || /\s/.test(text[i + 6]))) {
      // Ruby closes the comment only on a line that is exactly `=end` (optionally followed by whitespace and text)
      END_LINE.lastIndex = i;
      const mm = END_LINE.exec(text);
      let e = n;
      if (mm) { e = text.indexOf("\n", mm.index + 1); if (e < 0) e = n; }
      blankRange(i, e); i = e; continue;
    }
    if (col0 && c === "_" && text.startsWith("__END__", i) && (i + 7 >= n || text[i + 7] === "\n" || text[i + 7] === "\r")) { blankRange(i, n); break; }
    if (c === "#") { let e = text.indexOf("\n", i); if (e < 0) e = n; blankRange(i, e); i = e; continue; }
    if (c === " " || c === "\t" || c === "\r" || c === "\f" || c === "\v") { i++; continue; }
    if (c === '"' || c === "`") { i = lit(i, i + 1, c, c, true, c === "`" ? "cmd" : "str"); prevSig = '"'; prevWord = ""; continue; }
    if (c === "'") { i = lit(i, i + 1, c, c, false, "str"); prevSig = '"'; prevWord = ""; continue; }
    if (c === "%") {
      const t = i + 1 < n ? text[i + 1] : "";
      let k = -1, type = "";
      if (/[qQwWiIrsx]/.test(t) && i + 2 < n && /[^\w\s]/.test(text[i + 2])) { type = t; k = i + 2; }
      else if (/[([{<|!/^]/.test(t)) k = i + 1;
      const spaced = (i > 0 && (text[i - 1] === " " || text[i - 1] === "\t")) && k >= 0 && k + 1 < n && !/\s/.test(text[k + 1]);
      if (k >= 0 && (!operand() || VALUE_KW.has(prevWord) || spaced)) {
        const open = text[k];
        const close = open === "(" ? ")" : open === "[" ? "]" : open === "{" ? "}" : open === "<" ? ">" : open;
        const kind: RbLitKind = type === "w" || type === "W" ? "words" : type === "i" || type === "I" ? "symbols" : type === "r" ? "regex" : type === "x" ? "cmd" : "str";
        i = lit(i, k + 1, open, close, type === "" || /[QWIrx]/.test(type), kind);
        if (kind === "regex") while (i < n && /[a-z]/.test(text[i])) i++;
        prevSig = '"'; prevWord = "";
        continue;
      }
    }
    if (c === "/") {
      const ok = VALUE_PREV.has(prevSig) || (prevSig === "a" && VALUE_KW.has(prevWord))
        || (prevSig === "a" && i > 0 && (text[i - 1] === " " || text[i - 1] === "\t") && i + 1 < n && text[i + 1] !== " " && text[i + 1] !== "="
          && !/^[A-Z]/.test(prevWord) && closesOnLine(text, i + 1));
      if (ok) {
        i = lit(i, i + 1, "/", "/", true, "regex");
        while (i < n && /[a-z]/.test(text[i])) i++;
        prevSig = '"'; prevWord = "";
        continue;
      }
    }
    if (c === "<" && text[i + 1] === "<") {
      const m = /^<<([~-]?)(["'`]?)([A-Za-z_]\w{0,63})\2/.exec(text.slice(i, i + 72));
      const before = i > 0 ? text[i - 1] : "";
      if (m && (m[1] || m[2] || /^[A-Z_]/.test(m[3])) && (!operand() || before === " " || before === "\t" || before === "(" || before === ",")) {
        const end = i + m[0].length;
        const l: RbLiteral = { start: i, end, quote: m[2] === "'" ? "'" : '"', value: "", hasExpr: false, kind: "heredoc" };
        literals.push(l);
        pending.push({ id: m[3], indent: m[1] !== "", interp: m[2] !== "'", lit: l });
        i = end; prevSig = '"'; prevWord = "";
        continue;
      }
    }
    if (c === "?" && !(i > 0 && WORD.test(text[i - 1])) && i + 1 < n && !/\s/.test(text[i + 1]) && (i + 2 >= n || !/\w/.test(text[i + 2]) || text[i + 1] === "\\")
      && !((text[i + 1] === "'" || text[i + 1] === '"') && text[i + 2] === text[i + 1])) {
      const w = text[i + 1] === "\\" ? 3 : 2;
      maskRange(i + 1, i + w);
      i += w; prevSig = '"'; prevWord = "";
      continue;
    }
    if (c === "$" && i + 1 < n && /[!@&`'"+~=/\\,;.<>_*$?:0-9]/.test(text[i + 1])) { i += 2; prevSig = "a"; prevWord = ""; continue; }
    if (WORD.test(c)) {
      let e = i;
      while (e < n && WORD.test(text[e])) e++;
      if (e < n && (text[e] === "?" || text[e] === "!") && text[e + 1] !== "=") e++;
      prevWord = text.slice(i, Math.min(e, i + 32));
      prevSig = "a";
      i = e;
      continue;
    }
    prevSig = c; prevWord = "";
    i++;
  }
  if (pending.length) heredocs(n);

  const m = masked.join("");
  const src: RbSource = { code: code.join(""), masked: m, literals, lineStarts, blocks: [], blocksOk: true };
  const b = blocksOf(src);
  src.blocks = b.blocks;
  src.blocksOk = b.ok;
  return src;
}

/** a `/` at `from` has an unescaped closing `/` before the end of its line (ambiguous `x /2` is division otherwise). */
function closesOnLine(text: string, from: number): boolean {
  for (let k = from; k < text.length && k < from + 4000; k++) {
    const c = text[k];
    if (c === "\\") { k++; continue; }
    if (c === "\n") return false;
    if (c === "/") return true;
  }
  return false;
}

function lineIndex(src: Source, idx: number): number {
  let lo = 0, hi = src.lineStarts.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (src.lineStarts[mid] <= idx) lo = mid; else hi = mid - 1; }
  return lo;
}

const KW = /(?<![\w.:$@])(def|class|module|if|unless|while|until|case|begin|do|for|end)(?![\w?!:])/g;
const ENDLESS_DEF = /^def[ \t]+(?:self\.)?[A-Za-z_]\w{0,80}[?!]?(?:\([^()\n]{0,300}\)[ \t]*|[ \t]+)=(?![=~>])/;

/** keyword blocks with their `end`: one pass over the masked text with a stack. */
function blocksOf(src: Source): { blocks: RbBlock[]; ok: boolean } {
  const m = src.masked;
  const blocks: RbBlock[] = [];
  const stack: number[] = [];
  let loopLine = -1;
  for (const x of m.matchAll(KW)) {
    const w = x[1];
    const idx = x.index!;
    if (w === "end") {
      const top = stack.pop();
      // an `end` with nothing open: the lexer lost its place, so nothing in this file is trusted
      if (top === undefined) return { blocks, ok: false };
      blocks[top].end = idx + 3;
      continue;
    }
    if (w === "if" || w === "unless" || w === "while" || w === "until") {
      // a modifier (`x if y`) follows a value on the same line; an opener starts a statement or a value
      let k = idx - 1;
      while (k >= 0 && (m[k] === " " || m[k] === "\t")) k--;
      const p = k >= 0 ? m[k] : "\n";
      let opener = p === "\n" || p === ";" || "=([{,|&:+-*/<>~^%".includes(p);
      // `!` / `?` open only as operators, never as a method-name suffix (`touch! if x`, `blank? if y`)
      if ((p === "!" || p === "?") && !(k > 0 && /[\w]/.test(m[k - 1]))) opener = true;
      if (!opener && /\w/.test(p)) {
        let s = k;
        while (s > 0 && k - s < 16 && /\w/.test(m[s - 1])) s--;
        opener = OPENER_KW.has(m.slice(s, k + 1)) && (s === 0 || !/[.\w]/.test(m[s - 1]));
      }
      if (!opener) continue;
    }
    if (w === "do" && loopLine >= 0 && lineIndex(src, idx) === loopLine) { loopLine = -1; continue; }
    if (w === "def" && ENDLESS_DEF.test(m.slice(idx, idx + 420))) continue;
    if (w === "while" || w === "until" || w === "for") loopLine = lineIndex(src, idx);
    if (blocks.length >= MAX_BLOCKS) return { blocks, ok: false };
    blocks.push({ word: w, start: idx, end: m.length, parent: stack.length ? stack[stack.length - 1] : -1, line: lineIndex(src, idx) + 1 });
    stack.push(blocks.length - 1);
  }
  // a block still open at the end of the file: same (statements would be mis-nested)
  return { blocks, ok: stack.length === 0 };
}

/** End of the statement starting at `from` (masked): the first line break at bracket depth 0 that does not follow a
 *  `,` or `\`; capped. */
export function stmtEnd(masked: string, from: number, cap = 4000): number {
  let depth = 0;
  let last = "";
  const lim = Math.min(masked.length, from + cap);
  for (let k = from; k < lim; k++) {
    const c = masked[k];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { if (depth > 0) depth--; }
    else if (c === "\n") { if (depth === 0 && last !== "," && last !== "\\") return k; continue; }
    if (c !== " " && c !== "\t" && c !== "\r") last = c;
  }
  return lim;
}

/** Top-level comma-separated spans of masked[a, b). */
export function splitTop(masked: string, a: number, b: number): { start: number; end: number }[] {
  const out: { start: number; end: number }[] = [];
  let depth = 0, s = a;
  for (let k = a; k < b; k++) {
    const c = masked[k];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === "," && depth === 0) { out.push({ start: s, end: k }); s = k + 1; }
  }
  if (masked.slice(s, b).trim() !== "") out.push({ start: s, end: b });
  return out;
}

/** Index just past the bracket matching the opener at `open`, looking no further than `limit`; -1 when not closed. */
export function closeWithin(masked: string, open: number, limit: number): number {
  let depth = 0;
  for (let k = open; k < limit && k < masked.length; k++) {
    const c = masked[k];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { depth--; if (depth === 0) return k + 1; }
  }
  return -1;
}
