/**
 * YAML → Value, through the `yaml` package (zero dependencies, pinned with integrity). Safe parse: no custom tags, merge
 * keys off, small alias cap, YAML 1.2 core schema; the AST is walked directly (never toJS), so a tagged node (`!Ref`,
 * `!GetAtt`, `!Sub` ...) or an alias becomes `unknown` and aliases are never expanded. Document count and depth capped.
 */
import type * as YamlLib from "yaml";
import { readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** The `yaml` package is loaded on first use, not at import time: the GitHub Action runs XWatch from source with no
 *  install, so without it the YAML formats are listed as not understood instead of failing the whole run. */
let lib: typeof YamlLib | null | undefined;
export async function loadYamlLib(): Promise<boolean> {
  if (lib === undefined) lib = await loadPinnedYaml().catch(() => null);
  return lib !== null;
}

/** The package's own root: the nearest folder upward whose package.json is ours (source and dist sit at different
 *  depths, so this is walked, not hard-coded). */
export function findPackageRoot(start: string): string | null {
  let d = start;
  for (let k = 0; k < 16; k++) {
    try { if ((JSON.parse(readFileSync(join(d, "package.json"), "utf8")) as { name?: unknown }).name === "@xtarwall/xwatch") return d; } catch { /* not here */ }
    const up = dirname(d);
    if (up === d) return null;
    d = up;
  }
  return null;
}

/** Is a resolved (realpath) module file inside the package's own tree? Allowed: `<root>/node_modules/`, or, when the
 *  package itself is installed inside a node_modules folder, that outermost node_modules folder (npm hoists `yaml`
 *  next to us). A copy planted in a parent folder (a shared runner's `/home/runner/work/node_modules`) is refused
 *  (REVIEW-XWIAC M7). Pure. */
export function yamlPathAllowed(resolved: string, root: string): boolean {
  const own = join(root, "node_modules") + sep;
  if (resolved.startsWith(own)) return true;
  const nm = `${sep}node_modules${sep}`;
  const i = root.indexOf(nm);
  return i >= 0 && resolved.startsWith(root.slice(0, i) + nm);
}

/** Resolve `yaml` from the package root only, realpath both sides, and check the tree; null when it is not ours. */
export function resolvePinnedYaml(root: string): string | null {
  try {
    const realRoot = realpathSync(root);
    const resolved = realpathSync(createRequire(join(realRoot, "package.json")).resolve("yaml"));
    return yamlPathAllowed(resolved, realRoot) ? resolved : null;
  } catch { return null; }
}

async function loadPinnedYaml(): Promise<typeof YamlLib | null> {
  const root = findPackageRoot(dirname(fileURLToPath(import.meta.url)));
  const file = root ? resolvePinnedYaml(root) : null;
  if (!file) return null;
  const m = (await import(pathToFileURL(file).href)) as typeof YamlLib & { default?: typeof YamlLib };
  const api = typeof m.parseAllDocuments === "function" ? m : m.default;
  return api && typeof api.parseAllDocuments === "function" ? api : null;
}
import { Budget, DepthExceeded, MAX_DEPTH, bracketDepthOver, type Value } from "./model.ts";

export const MAX_YAML_DOCS = 200;

export class YamlUnreadable extends Error {
  readonly reason: "yaml_unparsed" | "too_many_documents" | "too_deep" | "yaml_reader_unavailable";
  constructor(reason: "yaml_unparsed" | "too_many_documents" | "too_deep" | "yaml_reader_unavailable") { super(reason); this.reason = reason; }
}

const STD_TAG = /^tag:yaml\.org,2002:(str|int|float|bool|null|map|seq)$/;

/** Parse every document; returns one Value per document (null contents skipped). */
export function readYaml(text: string, budget: Budget): Value[] {
  if (!lib) throw new YamlUnreadable("yaml_reader_unavailable");
  const { parseAllDocuments, LineCounter } = lib;
  if (bracketDepthOver(text, MAX_DEPTH)) throw new YamlUnreadable("too_deep");
  // a cheap document-count pre-check (the separator at a line start), before the parser does any work
  let seps = 0;
  for (let i = text.indexOf("\n---"); i >= 0; i = text.indexOf("\n---", i + 4)) if (++seps > MAX_YAML_DOCS) throw new YamlUnreadable("too_many_documents");
  const lc = new LineCounter();
  let docs;
  try {
    docs = parseAllDocuments(text, { lineCounter: lc, customTags: [], maxAliasCount: 10, merge: false, uniqueKeys: false, prettyErrors: false, strict: false, version: "1.2", schema: "core", keepSourceTokens: false });
  } catch (e) {
    if (e instanceof RangeError) throw new YamlUnreadable("too_deep");
    throw new YamlUnreadable("yaml_unparsed");
  }
  const list = Array.isArray(docs) ? docs : [docs];
  if (list.length > MAX_YAML_DOCS) throw new YamlUnreadable("too_many_documents");
  const out: Value[] = [];
  for (const d of list) {
    if (d.errors.length) throw new YamlUnreadable("yaml_unparsed");
    if (d.contents == null) continue;
    budget.spend();
    out.push(toValue(d.contents, lc, budget, 0));
  }
  return out;
}

function lineAt(node: unknown, lc: YamlLib.LineCounter): number {
  const r = (node as { range?: [number, number, number] }).range;
  return r ? lc.linePos(r[0]).line : 0;
}

/** maps that had a key dropped while reading (a merge key `<<` or a complex key): a reader that must know every key (a
 *  Pulumi stack settings file, XW34B) checks this and fails closed. A WeakSet, so the Value shape is unchanged. */
export const SKIPPED_KEYS = new WeakSet<Value>();

function toValue(node: unknown, lc: YamlLib.LineCounter, budget: Budget, depth: number): Value {
  const { isMap, isSeq, isScalar, isAlias, isPair } = lib!;
  budget.spend();
  if (depth > MAX_DEPTH) throw new DepthExceeded("depth");
  const line = lineAt(node, lc);
  if (node == null) return { k: "null", line };
  if (isAlias(node)) return { k: "unknown", ref: "*alias", line };
  const tag = (node as { tag?: string }).tag;
  if (tag && !STD_TAG.test(tag)) {
    // an intrinsic such as !Ref Foo / !GetAtt [Foo, Arn]: kept as a short reference text (local only)
    let ref = tag.slice(0, 32);
    if (isScalar(node)) ref += " " + String(node.value).slice(0, 200);
    else if (isSeq(node)) ref += " " + node.items.slice(0, 4).map((i) => (isScalar(i) ? String(i.value).slice(0, 100) : "")).join(".");
    return { k: "unknown", ref, line };
  }
  if (isScalar(node)) {
    const v = node.value;
    if (v === null || v === undefined) return { k: "null", line };
    if (typeof v === "string") return { k: "str", v, line };
    if (typeof v === "number") return { k: "num", v, line };
    if (typeof v === "boolean") return { k: "bool", v, line };
    return { k: "unknown", ref: "", line };
  }
  if (isSeq(node)) return { k: "list", items: node.items.map((i) => toValue(i, lc, budget, depth + 1)), line };
  if (isMap(node)) {
    const m = new Map<string, Value>();
    let skipped = false;
    for (const p of node.items) {
      if (!isPair(p)) { skipped = true; continue; }
      const key = isScalar(p.key) ? String(p.key.value ?? "") : null;
      if (key === null || key === "<<") { skipped = true; continue; } // complex keys and merge keys are not understood
      m.set(key, toValue(p.value, lc, budget, depth + 1));
    }
    const out: Value = { k: "obj", entries: m, line };
    if (skipped) SKIPPED_KEYS.add(out);
    return out;
  }
  return { k: "unknown", ref: "", line };
}
