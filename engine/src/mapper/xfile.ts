/**
 * XW33 (25 Dec 2026): follow request input into a helper defined in ANOTHER file of the same project. This module
 * resolves what a file imports from the project itself (never a library) and hands the follower in sinks.ts a `link`
 * per file. Local, deterministic, no network.
 *
 *   JS / TS   import { f, g as h } from "./db" · import d from "./db" · import * as db from "./db" ·
 *             const { f } = require("./db") · const db = require("./db") · export { f } from / export * from (barrels) ·
 *             tsconfig / jsconfig `paths` aliases (`@/lib/db`); a `.js` specifier also finds the `.ts` file
 *   Python    from .db import f · from ..pkg.db import f as g · from . import db · from pkg.db import f (a package in
 *             the project) · import pkg.db as db · from .db import *
 *   Go        functions in the other files of the same package (folder), and `import "<module>/pkg"` packages of the
 *             same module (go.mod)
 *   PHP       functions from require / include / require_once / include_once of a literal project path
 *   Ruby      methods from require_relative "x"
 *
 * Fail closed (Rules.md rule 1): a project import whose file or name cannot be read is "unresolved" (the follower lists
 * the call when it carries input: calls_unread); past the scan's budget it is "over_budget". A library import
 * (`express`, `subprocess`, `requests`) stays undefined: unchanged behaviour.
 */
import { definesName, type HelperFile, type SinkLang, type XLink } from "./sinks.ts";

/** foreign files one scan may prepare for cross-file following, and their total size: past either, listed. */
export const MAX_XFILES = 256, MAX_XBYTES = 16 * 1024 * 1024;

export interface Linker {
  /** add `link` / `nsNames` to a prepared file (lazily parsed on first use). */
  attach(hf: HelperFile, path: string, lang: SinkLang): void;
}

type Target = { path: string; name: string };
interface Links { bare: Map<string, Target[] | "unresolved">; ns: Map<string, string[] | "unresolved">; star: string[]; siblings: string[]; nsNames: Set<string> }

const JS_EXT = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"];
const dirOf = (p: string) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
function norm(p: string): string | null {
  const out: string[] = [];
  for (const s of p.split("/")) {
    if (s === "" || s === ".") continue;
    if (s === "..") { if (!out.length) return null; out.pop(); } else out.push(s);
  }
  return out.join("/");
}
const join = (a: string, b: string) => norm(a ? `${a}/${b}` : b);

/** the specifier text at a masked-text match: the masked text blanks the string, the code text keeps it. */
const live = (masked: string, at: number) => masked[at] !== " " && masked[at] !== undefined;

export function makeLinker(paths: ReadonlySet<string>, textOf: (p: string) => string | undefined, prepared: (p: string, lang: SinkLang) => HelperFile | undefined): Linker {
  let files = 0, bytes = 0;
  const seenForeign = new Set<string>();
  /** a foreign file for the follower: counted against the scan budget the first time it is read */
  const open = (p: string, lang: SinkLang): HelperFile | "unresolved" | "over_budget" => {
    if (!seenForeign.has(p)) {
      const t = textOf(p);
      if (t === undefined) return "unresolved";
      if (files + 1 > MAX_XFILES || bytes + t.length > MAX_XBYTES) return "over_budget";
      files++; bytes += t.length; seenForeign.add(p);
    }
    return prepared(p, lang) ?? "unresolved";
  };
  const dirFiles = new Map<string, string[]>();
  for (const p of paths) { const d = dirOf(p); let l = dirFiles.get(d); if (!l) dirFiles.set(d, (l = [])); l.push(p); }
  const tsconfigs = new Map<string, { base: string; paths: [string, string[]][] } | null>();
  const tsconfigFor = (dir: string): { base: string; paths: [string, string[]][] } | null => {
    for (let d: string | null = dir; d !== null; d = d === "" ? null : dirOf(d)) {
      for (const n of ["tsconfig.json", "jsconfig.json"]) {
        const p = d ? `${d}/${n}` : n;
        if (!paths.has(p)) continue;
        if (!tsconfigs.has(p)) {
          let v: { base: string; paths: [string, string[]][] } | null = null;
          try {
            const raw = (textOf(p) ?? "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "").replace(/,(\s*[}\]])/g, "$1");
            const co = JSON.parse(raw)?.compilerOptions ?? {};
            const base = join(d, typeof co.baseUrl === "string" ? co.baseUrl : ".") ?? d;
            const ps = co.paths && typeof co.paths === "object" ? Object.entries(co.paths).filter((e): e is [string, string[]] => Array.isArray(e[1])) : [];
            v = { base, paths: ps };
          } catch { v = null; }
          tsconfigs.set(p, v);
        }
        return tsconfigs.get(p) ?? null;
      }
    }
    return null;
  };
  const jsFile = (stem: string): string | null => {
    const c = [stem, ...JS_EXT.map((e) => stem + e), ...JS_EXT.map((e) => `${stem}/index${e}`)];
    const m = /\.(m|c)?jsx?$/.exec(stem);
    if (m) { const s = stem.slice(0, -m[0].length); c.push(...[".ts", ".tsx", ".mts", ".cts"].map((e) => s + e)); }
    return c.find((p) => paths.has(p) && /\.[mc]?[jt]sx?$/.test(p)) ?? null;
  };
  /** a JS specifier: a project path, "unresolved" (a relative or alias path not found), or null (a library) */
  const jsResolve = (from: string, spec: string): string | "unresolved" | null => {
    if (spec.startsWith("./") || spec.startsWith("../") || spec === "." || spec === "..") {
      const s = join(dirOf(from), spec);
      return (s !== null && jsFile(s)) || "unresolved";
    }
    if (spec.startsWith("/")) return "unresolved";
    const tc = tsconfigFor(dirOf(from));
    if (tc) {
      for (const [pat, subs] of tc.paths) {
        const star = pat.indexOf("*");
        const hit = star < 0 ? (spec === pat ? "" : null) : spec.startsWith(pat.slice(0, star)) && spec.endsWith(pat.slice(star + 1)) && spec.length >= pat.length - 1 ? spec.slice(star, spec.length - (pat.length - star - 1)) : null;
        if (hit === null) continue;
        for (const sub of subs) { const s = join(tc.base, sub.replace("*", hit)); const f = s !== null ? jsFile(s) : null; if (f) return f; }
        return "unresolved";
      }
      const s = join(tc.base, spec); const f = s !== null ? jsFile(s) : null; if (f) return f;
    }
    // `@/x`, `~/x`, `#x`: a local alias that no config line resolves
    return /^(?:@\/|~\/|#)/.test(spec) ? "unresolved" : null;
  };
  const pyMod = (base: string, mod: string): string | null => {
    const s = join(base, mod.split(".").join("/"));
    if (s === null) return null;
    return paths.has(`${s}.py`) ? `${s}.py` : paths.has(`${s}/__init__.py`) ? `${s}/__init__.py` : null;
  };
  const firstSegs = new Set<string>();
  for (const p of paths) if (p.endsWith(".py")) for (const seg of p.split("/")) firstSegs.add(seg.replace(/\.py$/, ""));
  /** an absolute Python module: the file, "unresolved" (its package is in the project, the module is not), or null */
  const pyAbs = (from: string, mod: string): string | "unresolved" | null => {
    for (let d: string | null = dirOf(from); d !== null; d = d === "" ? null : dirOf(d)) { const f = pyMod(d, mod); if (f) return f; }
    for (const r of ["src", "app"]) { const f = pyMod(r, mod); if (f) return f; }
    return firstSegs.has(mod.split(".")[0]) && dirFiles.has(mod.split(".")[0]) ? "unresolved" : null;
  };
  const goModule = (dir: string): { root: string; name: string } | null => {
    for (let d: string | null = dir; d !== null; d = d === "" ? null : dirOf(d)) {
      const p = d ? `${d}/go.mod` : "go.mod";
      if (paths.has(p)) { const m = /^module\s+(\S+)/m.exec(textOf(p) ?? ""); return m ? { root: d, name: m[1] } : null; }
    }
    return null;
  };
  const goPkgFiles = (dir: string) => (dirFiles.get(dir) ?? []).filter((p) => p.endsWith(".go") && !p.endsWith("_test.go"));

  function parse(hf: HelperFile, path: string, lang: SinkLang): Links {
    const L: Links = { bare: new Map(), ns: new Map(), star: [], siblings: [], nsNames: new Set() };
    const { code, masked } = hf;
    const addBare = (local: string, t: Target[] | "unresolved") => { if (/^[A-Za-z_$][\w$]*$/.test(local)) { L.bare.set(local, t); L.nsNames.add(local); } };
    const addNs = (local: string, t: string[] | "unresolved") => { if (/^[A-Za-z_$][\w$]*$/.test(local)) { L.ns.set(local, t); L.nsNames.add(local); } };
    if (lang === "js") {
      const names = (clause: string, file: string | "unresolved") => {
        for (const part of clause.split(",")) {
          const m = /^\s*(?:type\s+)?([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$/.exec(part);
          if (m && !/^\s*type\s/.test(part)) addBare(m[2] ?? m[1], file === "unresolved" ? file : [{ path: file, name: m[1] }]);
        }
      };
      const reqNames = (clause: string, file: string | "unresolved") => {
        for (const part of clause.split(",")) {
          const m = /^\s*([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*$/.exec(part);
          if (m) addBare(m[2] ?? m[1], file === "unresolved" ? file : [{ path: file, name: m[1] }]);
        }
      };
      for (const m of code.matchAll(/\bimport\s+(?!type\s)([\w$*{}\s,]{1,2000}?)\s*from\s*(["'])([^"'\n]{1,500})\2/g)) {
        if (!live(masked, m.index!)) continue;
        const f = jsResolve(path, m[3]);
        if (f === null) continue;
        let clause = m[1].trim();
        const br = /\{([^}]*)\}/.exec(clause);
        if (br) { names(br[1], f); clause = clause.replace(br[0], ""); }
        const ns = /\*\s*as\s+([A-Za-z_$][\w$]*)/.exec(clause);
        if (ns) { addNs(ns[1], f === "unresolved" ? f : [f]); clause = clause.replace(ns[0], ""); }
        const d = /^\s*([A-Za-z_$][\w$]*)\s*,?\s*$/.exec(clause);
        if (d) addBare(d[1], f === "unresolved" ? f : [{ path: f, name: "default" }]);
      }
      for (const m of code.matchAll(/\bexport\s+(?:\{([^}]{0,2000})\}|\*(?:\s+as\s+([A-Za-z_$][\w$]*))?)\s*from\s*(["'])([^"'\n]{1,500})\3/g)) {
        if (!live(masked, m.index!)) continue;
        const f = jsResolve(path, m[4]);
        if (f === null) continue;
        if (m[1] !== undefined) names(m[1], f);
        else if (m[2]) addNs(m[2], f === "unresolved" ? f : [f]);
        else if (f !== "unresolved") L.star.push(f);
      }
      for (const m of code.matchAll(/\b(?:const|let|var)\s+(\{[^}]{0,2000}\}|[A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*(["'])([^"'\n]{1,500})\2\s*\)/g)) {
        if (!live(masked, m.index!)) continue;
        const f = jsResolve(path, m[3]);
        if (f === null) continue;
        if (m[1].startsWith("{")) reqNames(m[1].slice(1, -1), f);
        else { addNs(m[1], f === "unresolved" ? f : [f]); addBare(m[1], f === "unresolved" ? f : [{ path: f, name: "default" }]); }
      }
    } else if (lang === "python") {
      for (const m of masked.matchAll(/^[ \t]*from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+(\([^)]{0,4000}\)|[^\n#]{1,2000})/gm)) {
        const dots = m[1].length, mod = m[2];
        let base: string | null = dirOf(path);
        for (let i = 1; i < dots && base !== null; i++) base = base === "" ? null : dirOf(base);
        const file = dots ? (base === null ? "unresolved" : mod ? (pyMod(base, mod) ?? "unresolved") : (pyMod(base, "__init__") ?? null)) : mod ? pyAbs(path, mod) : null;
        if (file === null && !(dots && !mod)) continue;
        const pkgDir = dots ? (base === null ? null : join(base, mod.split(".").join("/"))) : file && file !== "unresolved" && file.endsWith("/__init__.py") ? dirOf(file) : null;
        for (const part of m[3].replace(/[()]/g, "").split(",")) {
          const n = /^\s*([A-Za-z_]\w*|\*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
          if (!n) continue;
          if (n[1] === "*") { if (file && file !== "unresolved") L.star.push(file); continue; }
          const local = n[2] ?? n[1];
          // `from . import db` / `from .pkg import mod`: a submodule is a module, called as `db.find(x)`
          const sub = pkgDir !== null ? pyMod(pkgDir, n[1]) : null;
          if (sub) { addNs(local, [sub]); continue; }
          if (file === null) continue;
          addBare(local, file === "unresolved" ? file : [{ path: file, name: n[1] }]);
        }
      }
      for (const m of masked.matchAll(/^[ \t]*import[ \t]+([\w.]+)(?:[ \t]+as[ \t]+([A-Za-z_]\w*))?[ \t]*$/gm)) {
        if (!m[2] && m[1].includes(".")) continue; // `import a.b` is called as `a.b.f(x)`: not read (no such call shape here)
        const f = pyAbs(path, m[1]);
        if (f === null) continue;
        addNs(m[2] ?? m[1], f === "unresolved" ? f : [f]);
      }
    } else if (lang === "go") {
      L.siblings.push(...goPkgFiles(dirOf(path)).filter((p) => p !== path));
      const mod = goModule(dirOf(path));
      if (mod) {
        const block = (s: string) => { for (const m of s.matchAll(/(?:^|\n)[ \t]*(?:([A-Za-z_]\w*|\.)[ \t]+)?"([^"\n]{1,300})"/g)) one(m[1], m[2]); };
        const one = (alias: string | undefined, spec: string) => {
          if (spec !== mod.name && !spec.startsWith(mod.name + "/")) return;
          const dir = join(mod.root, spec.slice(mod.name.length + 1));
          const fs = dir === null ? [] : goPkgFiles(dir);
          const local = alias && alias !== "." && alias !== "_" ? alias : spec.slice(spec.lastIndexOf("/") + 1);
          addNs(local, fs.length ? fs : "unresolved");
        };
        for (const m of code.matchAll(/\bimport[ \t]*\(([^)]{0,20000})\)/g)) if (live(masked, m.index!)) block("\n" + m[1]);
        for (const m of code.matchAll(/\bimport[ \t]+(?:([A-Za-z_]\w*|\.)[ \t]+)?"([^"\n]{1,300})"/g)) if (live(masked, m.index!)) one(m[1], m[2]);
      }
    } else if (lang === "php") {
      for (const m of code.matchAll(/\b(?:require|include)(?:_once)?\b[ \t(]*(?:__DIR__[ \t]*\.[ \t]*)?(["'])([^"'\n]{1,300})\1/g)) {
        if (!live(masked, m.index!)) continue;
        const rel = m[2].replace(/^\//, "");
        const f = [join(dirOf(path), rel), norm(rel)].find((p) => p !== null && paths.has(p));
        if (f) L.siblings.push(f);
      }
    } else if (lang === "ruby") {
      for (const m of code.matchAll(/\brequire_relative[ \t(]*(["'])([^"'\n]{1,300})\1/g)) {
        if (!live(masked, m.index!)) continue;
        const s = join(dirOf(path), m[2]);
        const f = s === null ? undefined : [s, `${s}.rb`].find((p) => paths.has(p));
        if (f) L.siblings.push(f);
      }
    }
    return L;
  }

  const linked = new WeakSet<HelperFile>();
  return {
    attach(hf, path, lang) {
      if (linked.has(hf) || !["js", "python", "go", "php", "ruby"].includes(lang)) return;
      linked.add(hf);
      let L: Links | null = null;
      const get = () => (L ??= parse(hf, path, lang));
      // nsNames is read before any link call: parse now (cheap, linear regexes over one file)
      hf.nsNames = get().nsNames;
      /** the files in `ps` that define `name`; "over_budget" / "unresolved" when one cannot be opened */
      const definers = (ps: string[], name: string): HelperFile[] | "over_budget" | "unresolved" => {
        const out: HelperFile[] = [];
        for (const p of ps) {
          const f = open(p, lang);
          if (typeof f === "string") return f;
          if (definesName(f, lang, name)) out.push(f);
        }
        return out;
      };
      // cached per name: each import is resolved once per file (a handler with many calls stays linear)
      const cache = new Map<string, XLink | undefined>();
      hf.link = (name: string, ns?: string): XLink | undefined => {
        const k = `${ns ?? ""}\0${name}`;
        if (cache.has(k)) return cache.get(k);
        const v = resolve(name, ns);
        cache.set(k, v);
        return v;
      };
      const resolve = (name: string, ns?: string): XLink | undefined => {
        const l = get();
        if (ns !== undefined) {
          const t = l.ns.get(ns);
          if (t === undefined) {
            // a method on an imported project object or class (`userRepo.findById(id)`, `UserRepo.find(uid)`): followed
            // when that file defines it, else listed (an object literal's method, an inherited ORM method)
            const b = l.bare.get(ns);
            if (b === undefined) return undefined;
            if (b === "unresolved") return b;
            const out: { file: HelperFile; name: string }[] = [];
            for (const t2 of b) {
              const f = open(t2.path, lang);
              if (typeof f === "string") return f;
              if (definesName(f, lang, name)) out.push({ file: f, name });
            }
            return out.length ? out : "unresolved";
          }
          if (t === "unresolved") return t;
          if (lang === "go") { const d = definers(t, name); return typeof d === "string" ? d : d.length ? d.map((file) => ({ file, name })) : "unresolved"; }
          const f = open(t[0], lang);
          return typeof f === "string" ? f : [{ file: f, name }];
        }
        const b = l.bare.get(name);
        if (b !== undefined) {
          if (b === "unresolved") return b;
          const out: { file: HelperFile; name: string }[] = [];
          for (const t of b) {
            const f = open(t.path, lang);
            if (typeof f === "string") return f;
            let n = t.name;
            if (n === "default") {
              const raw = textOf(t.path) ?? "";
              n = /\bexport\s+default\s+(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/.exec(raw)?.[1]
                ?? /\bexport\s+default\s+(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)/.exec(raw)?.[1]
                ?? /\bexport\s+default\s+([A-Za-z_$][\w$]*)\s*;?\s*(?:$|\n)/.exec(raw)?.[1]
                ?? /\bmodule\.exports\s*=\s*([A-Za-z_$][\w$]*)\s*;?\s*(?:$|\n)/.exec(raw)?.[1] ?? "default";
            }
            out.push({ file: f, name: n });
          }
          return out;
        }
        // a wildcard (`export * from`, `from .x import *`) or a same-package / required file: only when it defines it
        const pool = [...l.star, ...l.siblings];
        if (!pool.length) return undefined;
        const d = definers(pool, name);
        if (typeof d === "string") return d;
        return d.length ? d.map((file) => ({ file, name })) : undefined;
      };
    },
  };
}
