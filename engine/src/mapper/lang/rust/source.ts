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
 * `#[cfg(test)] mod … { … }` blocks are blanked in both texts: test routers are not the app's routes.
 */
import type { Literal, Source } from "../../source.ts";
import { matchClose } from "../../source.ts";

const IDENT = /[A-Za-z0-9_]/;
const MAX_HASHES = 255;

export function prepareRust(text: string): Source {
  const n = text.length;
  const code = text.split("");
  const masked = text.split("");
  const literals: Literal[] = [];
  const lineStarts = [0];
  for (let k = 0; k < n; k++) if (text[k] === "\n") lineStarts.push(k + 1);
  const blank = (a: number, b: number, both: boolean) => {
    for (let k = a; k < b && k < n; k++) if (text[k] !== "\n") { masked[k] = both ? " " : "x"; if (both) code[k] = " "; }
  };
  let i = 0;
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
      literals.push({ start: i, end: Math.min(j + 1, n), quote: '"', value: parts.join(""), hasExpr: false });
      blank(i + 1, j, false);
      i = j + 1; continue;
    }
    if (c === "'") {
      // a char literal ('a', '\n', '\u{..}', '😀') or a lifetime / label ('a, 'static, 'outer:)
      if (text[i + 1] === "\\") {
        let j = i + 2;
        while (j < n && j < i + 14 && text[j] !== "'" && text[j] !== "\n") j++;
        if (text[j] === "'") { blank(i + 1, j, false); i = j + 1; continue; }
        i++; continue;
      }
      const cp = text.codePointAt(i + 1);
      const w = cp !== undefined && cp > 0xffff ? 2 : 1;
      if (cp !== undefined && text[i + 1] !== "\n" && text[i + 1 + w] === "'") { blank(i + 1, i + 1 + w, false); i = i + 2 + w; continue; }
      i++; continue;
    }
    i++;
  }
  const out: Source = { code: code.join(""), masked: masked.join(""), literals, lineStarts };
  return blankTestModules(out);
}

/** blank `#[cfg(test)] mod x { … }` (both texts, newlines kept). Linear: one regex pass, one bracket match per hit. */
function blankTestModules(src: Source): Source {
  const re = /#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\s*\([\w\s:]{0,40}\))?\s+)?mod\s+[A-Za-z_]\w{0,99}\s*\{/g;
  const cuts: [number, number][] = [];
  for (const m of src.masked.matchAll(re)) {
    const open = m.index! + m[0].length - 1;
    const close = matchClose(src.masked, open);
    cuts.push([m.index!, close < 0 ? src.masked.length : close]);
    re.lastIndex = close < 0 ? src.masked.length : close;
  }
  if (!cuts.length) return src;
  const code = src.code.split(""), masked = src.masked.split("");
  for (const [a, b] of cuts) for (let k = a; k < b; k++) if (code[k] !== "\n") { code[k] = " "; masked[k] = " "; }
  return { ...src, code: code.join(""), masked: masked.join("") };
}
