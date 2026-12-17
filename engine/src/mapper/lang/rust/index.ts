/**
 * Rust language pack for the XWatch mapper: axum (Router::new().route / nest / merge / layer / route_layer, method routers
 * get(h).post(h2), middleware::from_fn, tower-http auth layers, extractor guards) and actix-web (#[get("/x")] macros,
 * App / web::scope / web::resource, .service / .route / .configure / .wrap). Reads files only; runs nothing (no cargo);
 * no network.
 *
 * Output is the same as the other packs: FoundRoute (facts worked out by the Rust extractor) and CoverageEntry for every
 * route candidate it could not summarise. Schema v1 has no Rust framework names, so the app facts say framework "unknown".
 *
 * Model: every method-call chain on a router value is a node (`Router::new()…`, `app.layer(…)`, `routes().nest(…)`,
 * `App::new()…`, `web::scope("/x")…`, `cfg.service(…)`); a node's base (a variable bound earlier in the same function, or
 * a function that returns a router) and the routers it nests / merges / registers are resolved by name from a one-time
 * index. Layer order follows each framework: in axum `.layer` / `.route_layer` cover only the routes added BEFORE them
 * (nested and merged ones included); in actix-web `.wrap` covers every service of that App / Scope / Resource. Nodes
 * nothing consumes are roots. Expansion is memoised, cycle-safe and capped while it runs; every route site that was never
 * emitted (a cycle, the cap, a router nothing reaches) is listed as `mount_unresolved`, never dropped.
 */
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method, Tri } from "../../summary-v1.ts";
import { LIMITS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import { lineAt, literalAt, matchClose, splitArgs } from "../../source.ts";
import type { Source } from "../../source.ts";
import { prepareRust } from "./source.ts";
import { readCargo, rsDepTags, rsLayout, rsAppFacts, RS_RATE_CRATES } from "./manifest.ts";
import { rsHandlerFacts, classifyGuardBody, RS_RATE } from "./facts.ts";
import type { WrapFact, WrapKind } from "./facts.ts";

export interface RsMapResult {
  detected: boolean;
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  app: AppFacts | null;
  depTags: string[];
}

interface Span { start: number; end: number }
interface Attr { start: number; end: number; name: string; open: number }
interface FnDecl { rf: RsFile; name: string; at: number; params: Span; body: Span | null; attrs: Attr[] }
interface RsFile { path: string; src: Source; uses: string[]; axum: boolean; actix: boolean; fns: FnDecl[] }
type Fw = "axum" | "app" | "scope" | "resource" | "cfg";
type Base = { kind: "new"; pathArg: Span | null } | { kind: "var"; name: string } | { kind: "call"; name: string; qual: string } | { kind: "none" };
interface Op { name: string; dot: number; open: number; args: Span[] }
interface Chain { id: number; rf: RsFile; fw: Fw; start: number; end: number; base: Base; ops: Op[]; fn: FnDecl | null; bind: string | null }
interface HRef { rf: RsFile; code: Span; params: Span | null; extra: WrapFact[] }
interface Entry { method: Method | null; cov?: CoverageReason; covMethod?: string; path: string | null; file: string; line: number; h: HRef | null; wraps: WrapFact[] }

const MAX_EXPANDED = LIMITS.maxRoutes * 2;
const MAX_STEPS = 50_000;
const METHOD_FNS: Record<string, Method> = { get: "GET", post: "POST", put: "PUT", patch: "PATCH", delete: "DELETE" };
const UNSUPPORTED = new Set(["head", "options", "trace", "connect"]);
const AXUM_OP = /\.\s*(?:route|nest|merge|layer|route_layer|nest_service|route_service)\s*\(/g;
const ACTIX_OP = /\.\s*(?:service|route|configure|wrap|wrap_fn)\s*\(/g;
const IDENT_CH = /[A-Za-z0-9_]/;
const CLEAR_LAYERS = new Set(["TraceLayer", "CorsLayer", "Cors", "CompressionLayer", "Compress", "TimeoutLayer", "Logger", "NormalizePath",
  "DefaultHeaders", "RequestIdLayer", "SetRequestIdLayer", "PropagateRequestIdLayer", "CatchPanicLayer", "RequestBodyLimitLayer",
  "DefaultBodyLimit", "HandleErrorLayer", "SetResponseHeaderLayer", "SetSensitiveHeadersLayer", "SetSensitiveRequestHeadersLayer",
  "AddExtensionLayer", "CookieManagerLayer", "SessionManagerLayer", "SessionMiddleware", "IdentityMiddleware", "ErrorHandlers",
  "GovernorLayer", "Governor", "RateLimitLayer", "Extension", "PayloadConfig", "JsonConfig"]);
const CLEAR_TYPES = new Set(["State", "Data", "Path", "Query", "Multipart", "MultipartForm", "HeaderMap", "HttpRequest", "Request", "Method", "Uri",
  "OriginalUri", "ConnectInfo", "Host", "MatchedPath", "RawQuery", "Body", "CookieJar", "PrivateCookieJar", "SignedCookieJar", "Html", "WebSocketUpgrade",
  "u8", "u16", "u32", "u64", "i32", "i64", "usize", "bool", "Version", "Extensions", "RawPathParams"]);
const ID_NAME = /User|Claims|Session|Identity|Principal|Auth|Account|Caller|Member|Admin/;

export function mapRust(files: RepoFile[]): RsMapResult {
  const crates = readCargo(files);
  const lay = rsLayout(files, crates);
  const depTags = rsDepTags(crates);
  const detected = lay.axum || lay.actix;
  if (!detected) return { detected, found: [], uncovered: [], app: null, depTags };
  const app = rsAppFacts(files, crates);
  const rsFiles: RsFile[] = files.filter((f) => f.path.endsWith(".rs")).map((f) => {
    const src = prepareRust(f.text);
    return { path: f.path, src, uses: usesOf(src), axum: lay.axum && /\baxum\b/.test(src.masked), actix: lay.actix && /\bactix_web\b|\bweb\s*::/.test(src.masked), fns: [] };
  });
  const rateLimitAnywhere = [...crates.keys()].some((n) => RS_RATE_CRATES.test(n)) || rsFiles.some((f) => RS_RATE.test(f.src.masked));

  // ---- one-time index: functions (+ attributes), request-model structs, extractor impls
  const byName = new Map<string, FnDecl[]>();
  const models = new Set<string>();
  const extractors = new Map<string, WrapKind>();
  for (const rf of rsFiles) indexFile(rf, byName, models, extractors);

  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  const seen = new Set<string>();
  const cover = (file: string, line: number, reason: CoverageReason, method?: string) => {
    seen.add(`${file}:${line}`);
    uncovered.push(method ? { file, line, reason, method } : { file, line, reason });
  };

  const resolveFn = (name: string, qual: string, from: RsFile): FnDecl | null => {
    const list = byName.get(name) ?? [];
    if (!list.length) return null;
    const same = list.filter((d) => d.rf === from);
    if (same.length === 1) return same[0];
    if (list.length === 1) return list[0];
    const q = qual.split("::").filter((s) => s && s !== "crate" && s !== "self" && s !== "super").pop();
    if (q) {
      const hit = list.filter((d) => d.rf.path === `${q}.rs` || d.rf.path.endsWith(`/${q}.rs`) || d.rf.path.includes(`/${q}/`) || d.rf.path.startsWith(`${q}/`));
      if (hit.length === 1) return hit[0];
    }
    return null;
  };

  // ---- chains
  const chains: Chain[] = [];
  const chainAt = new Map<string, Chain>();
  const routeSites = new Set<string>();
  for (const rf of rsFiles) findChains(rf, chains, chainAt, cover);
  for (const ch of chains) {
    for (const op of ch.ops) {
      const routeOp = op.name === "route" || (ch.fw === "resource" && METHOD_FNS[op.name] !== undefined);
      if (routeOp && op.args.length) routeSites.add(`${ch.rf.path}:${lineAt(ch.rf.src, firstNonWs(ch.rf.src.masked, op.args[0].start))}`);
    }
  }

  const fnScope = (rf: RsFile, pos: number): FnDecl | null => {
    let best: FnDecl | null = null;
    for (const d of rf.fns) if (d.body && d.body.start < pos && pos < d.body.end && (!best || d.body.start > best.body!.start)) best = d;
    return best;
  };
  for (const ch of chains) { ch.fn = fnScope(ch.rf, ch.start); ch.bind = bindingOf(ch.rf.src.masked, ch.start); }

  const varRef = (rf: RsFile, name: string, pos: number): Chain | null => {
    const scope = fnScope(rf, pos);
    let best: Chain | null = null;
    for (const c of chains) if (c.rf === rf && c.bind === name && c.fn === scope && c.start < pos && (!best || c.start > best.start)) best = c;
    return best;
  };
  const returnedMemo = new Map<FnDecl, Chain | null>();
  const returned = (d: FnDecl): Chain | null => {
    if (returnedMemo.has(d)) return returnedMemo.get(d)!;
    returnedMemo.set(d, null);
    let out: Chain | null = null;
    if (d.body) {
      const m = d.rf.src.masked;
      for (const c of chains) {
        if (c.fn !== d || c.bind) continue;
        const after = firstNonWs(m, c.end);
        if (after === d.body.end - 1 || /\breturn\s*$/.test(m.slice(Math.max(d.body.start, c.start - 20), c.start))) out = c;
      }
      if (!out) {
        const tail = /([a-z_]\w{0,60})\s*$/.exec(m.slice(Math.max(d.body.start + 1, d.body.end - 200), d.body.end - 1));
        if (tail) out = varRef(d.rf, tail[1], d.body.end - 1);
      }
    }
    returnedMemo.set(d, out);
    return out;
  };
  /** an actix ServiceConfig function: every `cfg.op(…)` chain on its `&mut ServiceConfig` parameter, as one node. */
  const cfgMemo = new Map<FnDecl, Chain | null>();
  const cfgNode = (d: FnDecl): Chain | null => {
    if (cfgMemo.has(d)) return cfgMemo.get(d)!;
    const m = /\b([a-z_]\w{0,60})\s*:\s*&\s*mut\s+(?:[\w]{1,40}\s*::\s*){0,3}ServiceConfig\b/.exec(d.rf.src.masked.slice(d.params.start, d.params.end));
    let out: Chain | null = null;
    if (m) {
      const ops = chains.filter((c) => c.fn === d && c.base.kind === "var" && c.base.name === m[1]).flatMap((c) => c.ops);
      out = { id: -1 - cfgMemo.size, rf: d.rf, fw: "cfg", start: d.at, end: d.at, base: { kind: "none" }, ops, fn: d, bind: null };
      for (const c of chains) if (c.fn === d && c.base.kind === "var" && c.base.name === m[1]) consumed.add(c);
    }
    cfgMemo.set(d, out);
    return out;
  };
  const consumed = new Set<Chain>();
  const baseOf = (c: Chain): Chain | null => {
    if (c.base.kind === "var") return varRef(c.rf, c.base.name, c.start);
    if (c.base.kind === "call") { const d = resolveFn(c.base.name, c.base.qual, c.rf); return d ? returned(d) : null; }
    return null;
  };
  /** what an argument expression names: a chain written there, a variable, or a function returning a router. */
  const exprRef = (rf: RsFile, sp: Span): { chain: Chain | null; fn: FnDecl | null; ident: string | null } => {
    let pos = firstNonWs(rf.src.masked, sp.start);
    while (rf.src.masked[pos] === "&") pos = firstNonWs(rf.src.masked, pos + 1);
    const direct = chainAt.get(`${rf.path}:${pos}`);
    if (direct) return { chain: direct, fn: null, ident: null };
    const m = /^((?:[A-Za-z_]\w{0,60}\s*::\s*){0,8})([A-Za-z_]\w{0,99})\s*(\()?/.exec(rf.src.masked.slice(pos, Math.min(sp.end, pos + 600)));
    if (!m) return { chain: null, fn: null, ident: null };
    if (m[3]) { const d = resolveFn(m[2], m[1].replace(/\s+/g, ""), rf); return { chain: d ? returned(d) : null, fn: d, ident: m[2] }; }
    if (!m[1]) { const v = varRef(rf, m[2], pos); return { chain: v, fn: v ? null : resolveFn(m[2], "", rf), ident: m[2] }; }
    const d = resolveFn(m[2], m[1].replace(/\s+/g, ""), rf);
    return { chain: null, fn: d, ident: m[2] };
  };

  // pre-pass: which nodes something else consumes (the rest are roots)
  const registered = new Set<FnDecl>();
  for (const c of chains) {
    const b = baseOf(c);
    if (b && b !== c) consumed.add(b);
    for (const op of c.ops) {
      if (c.fw === "axum" && (op.name === "nest" || op.name === "merge")) {
        const r = exprRef(c.rf, op.args[op.name === "nest" ? 1 : 0] ?? { start: op.open + 1, end: op.open + 1 });
        if (r.chain && r.chain !== c) consumed.add(r.chain);
      } else if (c.fw !== "axum" && op.name === "service" && op.args[0]) {
        for (const it of tupleItems(c.rf, op.args[0])) {
          const r = exprRef(c.rf, it);
          if (r.chain && r.chain !== c) consumed.add(r.chain);
          if (r.fn && routeAttrs(r.fn).length) registered.add(r.fn);
        }
      } else if (c.fw !== "axum" && op.name === "configure" && op.args[0]) {
        const r = exprRef(c.rf, op.args[0]);
        if (r.fn) cfgNode(r.fn);
      }
    }
  }
  for (const list of byName.values()) for (const d of list) if (d.body) cfgNode(d); // ServiceConfig fns: their cfg.* chains are consumed

  // ---- expansion
  let budget = MAX_EXPANDED, steps = 0;
  const memo = new Map<Chain, Entry[]>();
  const fnHref = (d: FnDecl): HRef => ({ rf: d.rf, code: { start: d.at, end: d.body ? d.body.end : d.params.end + 1 }, params: d.params, extra: guardAttrs(d) });
  const handlerRef = (rf: RsFile, sp: Span | undefined): HRef | null => {
    if (!sp) return null;
    const start = firstNonWs(rf.src.masked, sp.start);
    const t = rf.src.masked.slice(start, sp.end);
    const cl = /^(?:async\s+)?(?:move\s+)?\|/.exec(t);
    if (cl) {
      const p1 = start + cl[0].length;
      const p2 = rf.src.masked.indexOf("|", p1);
      return { rf, code: { start, end: sp.end }, params: p2 > 0 && p2 < sp.end ? { start: p1, end: p2 } : null, extra: [] };
    }
    const m = /^((?:[A-Za-z_]\w{0,60}\s*::\s*){0,8})([A-Za-z_]\w{0,99})\s*(?:::\s*<[^<>]{0,100}>\s*)?$/.exec(t.trimEnd());
    if (!m) return null;
    const d = resolveFn(m[2], m[1].replace(/\s+/g, ""), rf);
    return d && d.body ? fnHref(d) : null;
  };
  const take = (n: number, site: { file: string; line: number }): boolean => {
    if (budget - n < 0) { if (!seen.has(`${site.file}:${site.line}`)) cover(site.file, site.line, "mount_unresolved"); budget = -1; return false; }
    budget -= n; return true;
  };
  const clone = (es: Entry[], prefix: string | null | undefined): Entry[] =>
    es.map((e) => ({ ...e, wraps: [...e.wraps], path: prefix === undefined ? e.path : prefix === null || e.path === null ? null : joinPath(prefix, e.path) }));

  const expand = (c: Chain, stack: Set<Chain>): Entry[] => {
    const hit = memo.get(c);
    if (hit) return hit;
    if (stack.has(c) || ++steps > MAX_STEPS || budget < 0) return [];
    stack.add(c);
    const rf = c.rf, src = rf.src;
    let out: Entry[] = [];
    const b = baseOf(c);
    if (b && b !== c) out = clone(expand(b, stack), undefined);
    const nodeWraps: WrapFact[] = [];
    const lineOf = (sp: Span) => lineAt(src, firstNonWs(src.masked, sp.start));
    const site = (sp: Span) => ({ file: rf.path, line: lineOf(sp) });
    const add = (es: Entry[], at: { file: string; line: number }) => { if (take(es.length, at)) out.push(...es); };
    const sub = (sp: Span | undefined, prefix: string | null | undefined, opSp: Span) => {
      const r = sp ? exprRef(rf, sp) : { chain: null, fn: null, ident: null };
      if (!r.chain) { cover(rf.path, lineOf(opSp), "mount_unresolved"); return; }
      add(clone(expand(r.chain, stack), prefix), site(opSp));
    };
    for (const op of c.ops) {
      const a = op.args;
      const opSp = { start: op.dot, end: op.open };
      if (c.fw === "axum") {
        if (op.name === "route" && a.length >= 2) add(methodRouter(rf, a[1], literalPath(src, a[0]), lineOf(a[0]), handlerRef), site(a[0]));
        else if (op.name === "nest" && a.length >= 2) sub(a[1], literalPath(src, a[0]), opSp);
        else if (op.name === "merge") sub(a[0], undefined, opSp);
        else if (op.name === "nest_service" || op.name === "route_service") cover(rf.path, lineOf(opSp), /\b(?:ServeDir|ServeFile)\b/.test(src.masked.slice(op.open, op.open + 400)) ? "framework_owned" : "mount_unresolved");
        else if ((op.name === "layer" || op.name === "route_layer") && a[0]) { const w = classifyLayer(rf, a[0]); for (const e of out) e.wraps.push(w); }
      } else {
        if (op.name === "service" && a[0]) {
          for (const it of tupleItems(rf, a[0])) {
            const t = src.masked.slice(it.start, it.end);
            if (/\bFiles\s*::\s*new\b/.test(t)) { cover(rf.path, lineOf(it), "framework_owned"); continue; }
            const r = exprRef(rf, it);
            if (r.chain) add(clone(expand(r.chain, stack), undefined), site(it));
            else if (r.fn && routeAttrs(r.fn).length) add(attrEntries(r.fn), site(it));
            else cover(rf.path, lineOf(it), "mount_unresolved");
          }
        } else if (op.name === "route" && a.length >= 2) add(actixRoute(rf, a[1], literalPath(src, a[0]), lineOf(a[0]), handlerRef), site(a[0]));
        else if (op.name === "route" && a.length === 1) add(actixRoute(rf, a[0], "", lineOf(a[0]), handlerRef), site(a[0]));
        else if (op.name === "to" && c.fw === "resource") cover(rf.path, lineOf(opSp), "any_method");
        else if (METHOD_FNS[op.name] && c.fw === "resource" && a[0]) add([{ method: METHOD_FNS[op.name], path: "", file: rf.path, line: lineOf(a[0]), h: handlerRef(rf, a[0]), wraps: [] }], site(a[0]));
        else if (op.name === "configure" && a[0]) {
          const r = exprRef(rf, a[0]);
          const n = r.fn ? cfgNode(r.fn) : null;
          if (n) add(clone(expand(n, stack), undefined), site(a[0])); else cover(rf.path, lineOf(opSp), "mount_unresolved");
        } else if ((op.name === "wrap" || op.name === "wrap_fn") && a[0]) nodeWraps.push(op.name === "wrap_fn" ? closureWrap(rf, a[0]) : classifyLayer(rf, a[0]));
      }
    }
    if (c.fw !== "axum") {
      for (const e of out) e.wraps.push(...nodeWraps); // actix: wrap covers every service of the node, whatever the order
      if ((c.fw === "scope" || c.fw === "resource") && c.base.kind === "new") {
        const p = c.base.pathArg ? literalPath(src, c.base.pathArg) : null;
        out = clone(out, p);
      }
    }
    stack.delete(c);
    memo.set(c, out);
    return out;
  };

  /** axum method router: get(h).post(h2).layer(x) — a layer covers the methods before it. */
  function methodRouter(rf: RsFile, sp: Span, path: string | null, line: number, href: typeof handlerRef): Entry[] {
    const calls = callSeq(rf, sp);
    if (!calls) return [{ method: null, cov: "unparsed_export", path, file: rf.path, line, h: null, wraps: [] }];
    const out: Entry[] = [];
    for (const k of calls) {
      const n = k.name;
      if (METHOD_FNS[n]) out.push({ method: METHOD_FNS[n], path, file: rf.path, line, h: href(rf, k.args[0]), wraps: [] });
      else if (UNSUPPORTED.has(n)) out.push({ method: null, cov: "unsupported_method", covMethod: n.toUpperCase(), path, file: rf.path, line, h: null, wraps: [] });
      else if (n === "any") out.push({ method: null, cov: "any_method", path, file: rf.path, line, h: null, wraps: [] });
      else if (n === "on" || n === "method") out.push({ method: null, cov: "dynamic_method", path, file: rf.path, line, h: null, wraps: [] });
      else if (/_service$/.test(n)) out.push({ method: null, cov: /\b(?:ServeDir|ServeFile)\b/.test(rf.src.masked.slice(sp.start, sp.end)) ? "framework_owned" : "unparsed_export", path, file: rf.path, line, h: null, wraps: [] });
      else if ((n === "layer" || n === "route_layer") && k.args[0]) { const w = classifyLayer(rf, k.args[0]); for (const e of out) e.wraps.push(w); }
      else if (n === "with_state" || n === "fallback" || n === "into") continue;
      else if (!out.length) return [{ method: null, cov: "unparsed_export", path, file: rf.path, line, h: null, wraps: [] }];
    }
    return out.length ? out : [{ method: null, cov: "unparsed_export", path, file: rf.path, line, h: null, wraps: [] }];
  }

  /** actix route: web::get().to(h), web::route().guard(guard::Post()).to(h), web::method(..).to(h). */
  function actixRoute(rf: RsFile, sp: Span, path: string | null, line: number, href: typeof handlerRef): Entry[] {
    const calls = callSeq(rf, sp);
    const base = { path, file: rf.path, line, wraps: [] as WrapFact[] };
    if (!calls || !calls.length) return [{ ...base, method: null, cov: "unparsed_export", h: null }];
    let method: Method | null = null, cov: CoverageReason | undefined, covMethod: string | undefined, h: HRef | null = null, sawTo = false;
    const first = calls[0].name;
    if (METHOD_FNS[first]) method = METHOD_FNS[first];
    else if (UNSUPPORTED.has(first)) { cov = "unsupported_method"; covMethod = first.toUpperCase(); }
    else if (first === "method") cov = "dynamic_method";
    else if (first !== "route" && first !== "new") cov = "unparsed_export";
    for (const k of calls.slice(1)) {
      if (k.name === "to" || k.name === "to_async") { sawTo = true; h = href(rf, k.args[0]); }
      else if (k.name === "guard" && k.args[0] && first === "route" && !method) {
        const g = /\bguard\s*::\s*(Get|Post|Put|Patch|Delete|Head|Options|Trace|Connect)\s*\(\s*\)/.exec(rf.src.masked.slice(k.args[0].start, k.args[0].end));
        if (g && METHOD_FNS[g[1].toLowerCase()]) method = METHOD_FNS[g[1].toLowerCase()];
        else if (g) { cov = "unsupported_method"; covMethod = g[1].toUpperCase(); }
      } else if (k.name === "method" && first === "route") cov = "dynamic_method";
    }
    if (!cov && !method) cov = sawTo ? "any_method" : "unparsed_export";
    if (cov) return [{ ...base, method: null, cov, covMethod, h: null }];
    return [{ ...base, method, h }];
  }

  /** an actix macro handler: one entry per route attribute (#[get("/x")], #[route("/x", method = "GET", …)]). */
  function attrEntries(d: FnDecl): Entry[] {
    registered.add(d);
    const out: Entry[] = [];
    const src = d.rf.src;
    const extra = guardAttrs(d);
    for (const a of routeAttrs(d)) {
      const line = lineAt(src, a.start);
      const args = a.open >= 0 ? splitArgs(src.masked, a.open) : null;
      const path = args && args[0] ? literalPath(src, args[0]) : null;
      const wraps: WrapFact[] = [];
      for (const w of src.code.slice(a.start, a.end).matchAll(/\bwrap\s*=\s*"([^"\n]{0,200})"/g)) wraps.push(classifyLayerText(w[1], w[1], d.rf));
      const href = d.body ? { rf: d.rf, code: { start: d.at, end: d.body.end }, params: d.params, extra } : null;
      const methods: string[] = a.name === "route"
        ? [...src.code.slice(a.start, a.end).matchAll(/\bmethod\s*=\s*"([A-Za-z]{1,10})"/g)].map((m) => m[1].toLowerCase())
        : [a.name];
      if (!methods.length) out.push({ method: null, cov: "any_method", path, file: d.rf.path, line, h: null, wraps });
      for (const m of methods) {
        if (METHOD_FNS[m]) out.push({ method: METHOD_FNS[m], path, file: d.rf.path, line, h: href, wraps: [...wraps] });
        else out.push({ method: null, cov: "unsupported_method", covMethod: m.toUpperCase(), path, file: d.rf.path, line, h: null, wraps });
      }
    }
    return out;
  }

  function classifyLayer(rf: RsFile, sp: Span): WrapFact {
    return classifyLayerText(rf.src.masked.slice(sp.start, sp.end), rf.src.code.slice(sp.start, sp.end), rf);
  }
  function classifyLayerText(t: string, code: string, rf: RsFile): WrapFact {
    const rate = RS_RATE.test(t);
    if (/\bServiceBuilder\b/.test(t)) {
      // each inner .layer(…): the strongest guard wins; anything unknown keeps a "maybe"
      const parts: WrapFact[] = [];
      for (const m of t.matchAll(/\.\s*layer\s*\(/g)) {
        const open = m.index! + m[0].length - 1;
        const close = matchClose(t, open);
        if (close > 0) parts.push(classifyLayerText(t.slice(open + 1, close - 1), code.slice(open + 1, close - 1), rf));
      }
      return combine(parts, rate);
    }
    const ff = /\b(from_fn|from_fn_with_state|map_request|map_request_with_state|from_extractor|from_extractor_with_state)\s*(?:::\s*<\s*([A-Za-z_][\w:]{0,100})\s*(?:,[^<>]{0,100})?>\s*)?\(/.exec(t);
    if (ff) {
      if (ff[1].startsWith("from_extractor")) {
        const ty = (ff[2] ?? "").split("::").pop() ?? "";
        return { kind: extractors.get(ty) ?? "maybe", rate };
      }
      const open = ff.index + ff[0].length - 1;
      const args = splitArgs(t, open);
      const last = args && args.length ? t.slice(args[args.length - 1].start, args[args.length - 1].end).trim() : "";
      const m = /^((?:[A-Za-z_]\w{0,60}\s*::\s*){0,8})([A-Za-z_]\w{0,99})$/.exec(last);
      const d = m ? resolveFn(m[2], m[1].replace(/\s+/g, ""), rf) : null;
      if (!d || !d.body) return { kind: "maybe", rate };
      return { kind: classifyGuardBody(d.rf.src.masked.slice(d.body.start, d.body.end), d.rf.src.code.slice(d.body.start, d.body.end)), rate };
    }
    if (/\b(?:ValidateRequestHeaderLayer|RequireAuthorizationLayer)\s*::\s*bearer\b/.test(t)) return { kind: "api_key", rate };
    if (/\b(?:ValidateRequestHeaderLayer|RequireAuthorizationLayer)\s*::\s*basic\b/.test(t)) return { kind: "session", rate };
    if (/\bAsyncRequireAuthorizationLayer\b|\bRequireAuthorizationLayer\s*::\s*custom\b|\blogin_required!\s*\(/.test(t)) return { kind: "session", rate };
    if (/\bpermission_required!\s*\(/.test(t)) return { kind: "admin", rate };
    const ha = /\bHttpAuthentication\s*::\s*(?:bearer|basic|with_fn)\s*\(\s*((?:[A-Za-z_]\w{0,60}\s*::\s*){0,8})([A-Za-z_]\w{0,99})/.exec(t);
    if (ha) {
      const d = resolveFn(ha[2], ha[1].replace(/\s+/g, ""), rf);
      const k = d && d.body ? classifyGuardBody(d.rf.src.masked.slice(d.body.start, d.body.end), d.rf.src.code.slice(d.body.start, d.body.end)) : "session";
      return { kind: k === "admin" || k === "api_key" ? k : "session", rate };
    }
    const head = /\b([A-Z][A-Za-z0-9_]{0,60})\b/.exec(t);
    if (head && CLEAR_LAYERS.has(head[1])) {
      if (head[1] === "Extension" && /\b\w{0,40}(?:auth|Auth|user|User|session|Session|token|Token|claims|Claims)\w{0,40}\b/.test(t)) return { kind: "maybe", rate };
      return { kind: "clear", rate };
    }
    return { kind: "maybe", rate };
  }
  function closureWrap(rf: RsFile, sp: Span): WrapFact {
    const t = rf.src.masked.slice(sp.start, sp.end);
    return { kind: classifyGuardBody(t, rf.src.code.slice(sp.start, sp.end)), rate: RS_RATE.test(t) };
  }

  /** actix-web-grants / guard attributes on a handler: #[protect("ROLE_ADMIN")], #[has_roles(..)], #[has_permissions(..)]. */
  function guardAttrs(d: FnDecl): WrapFact[] {
    const out: WrapFact[] = [];
    for (const a of d.attrs) {
      if (!/^(?:protect|has_roles|has_permissions|has_any_role|has_any_permission|authorize|requires_auth|login_required)$/.test(a.name)) continue;
      out.push({ kind: /admin|superuser|staff/i.test(d.rf.src.code.slice(a.start, a.end)) ? "admin" : "session", rate: false });
    }
    return out;
  }

  // roots: nodes nothing consumes; then every unemitted route site and every unregistered macro handler is listed
  for (const c of chains) {
    if (consumed.has(c)) continue;
    for (const e of expand(c, new Set())) emit(e);
  }
  for (const list of byName.values()) for (const d of list) {
    if (registered.has(d)) continue;
    for (const a of routeAttrs(d)) cover(d.rf.path, lineAt(d.rf.src, a.start), "mount_unresolved");
  }
  for (const s of routeSites) if (!seen.has(s)) { const i = s.lastIndexOf(":"); cover(s.slice(0, i), Number(s.slice(i + 1)), "mount_unresolved"); }

  return { detected, found, uncovered, app, depTags };

  function emit(e: Entry): void {
    if (e.cov) { cover(e.file, e.line, e.cov, e.covMethod); return; }
    if (e.path === null || e.method === null) { cover(e.file, e.line, "dynamic_path", e.method ?? undefined); return; }
    seen.add(`${e.file}:${e.line}`);
    const segments = e.path.split("/").filter((s) => s !== "");
    const shape = shapeOf(segments);
    const h = e.h;
    const code = h ? h.rf.src.code.slice(h.code.start, h.code.end) : "";
    const masked = h ? h.rf.src.masked.slice(h.code.start, h.code.end) : "";
    const p = h && h.params ? params(h.rf, h.params) : { wraps: [], ids: new Set<string>(), pathParam: false, body: "unknown" as Tri };
    const facts = rsHandlerFacts({
      method: e.method, shape, segments, code, masked, wraps: [...e.wraps, ...p.wraps, ...(h ? h.extra : [])], ids: p.ids,
      pathParam: p.pathParam, body: p.body, imports: h ? h.rf.uses : [], bodyKnown: !!h,
    }, { rateLimitAnywhere });
    found.push({ file: e.file, line: e.line, method: e.method, segments, code, masked, wrappers: "", imports: h ? h.rf.uses : [], bodyKnown: !!h, facts, lang: "rust" });
  }

  /** handler arguments: extractor guards (only arguments count), identity names, path parameters and the body type. */
  function params(rf: RsFile, sp: Span): { wraps: WrapFact[]; ids: Set<string>; pathParam: boolean; body: Tri } {
    const wraps: WrapFact[] = [];
    const ids = new Set<string>();
    let pathParam = false;
    let body: Tri = "unknown";
    for (const p of splitTop(rf.src.masked, sp)) {
      const colon = topColon(p);
      if (colon < 0) continue;
      const pat = p.slice(0, colon);
      const ty = p.slice(colon + 1).replace(/^\s*&\s*(?:'\w{1,40}\s*)?(?:mut\s+)?/, "");
      const k = typeKind(ty, 0);
      if (k.path) pathParam = true;
      if (k.body === "yes" || (k.body === "no" && body !== "yes")) body = k.body;
      if (k.kind !== "clear") wraps.push({ kind: k.kind, rate: false });
      if (k.kind !== "clear" && k.id) for (const m of pat.matchAll(/\b([a-z_]\w{0,60})\b/g)) if (m[1] !== "mut" && m[1] !== "ref") ids.add(m[1]);
    }
    return { wraps, ids, pathParam, body };
  }
  function typeKind(ty: string, depth: number): { kind: WrapKind; id: boolean; path: boolean; body: Tri } {
    const m = /^\s*(?:[A-Za-z_]\w{0,60}\s*::\s*){0,8}([A-Za-z_]\w{0,60})\s*(<)?/.exec(ty);
    const none = { kind: "clear" as WrapKind, id: false, path: false, body: "unknown" as Tri };
    if (!m) return /^\s*\(/.test(ty) ? none : { ...none, kind: "maybe" };
    const head = m[1];
    const inner = m[2] ? ty.slice(m.index + m[0].length, ty.lastIndexOf(">")) : "";
    const innerHead = (/^\s*(?:[A-Za-z_]\w{0,60}\s*::\s*){0,8}([A-Za-z_]\w{0,60})/.exec(inner) ?? [])[1] ?? "";
    if (head === "Option" || head === "Result") {
      const k = depth < 4 ? typeKind(inner, depth + 1) : none;
      return { ...k, kind: k.kind === "clear" ? "clear" : "maybe" };
    }
    if (head === "Path") return { ...none, path: true };
    if (head === "Json" || head === "Form") {
      if (/^(?:Value|HashMap|BTreeMap|Map)$/.test(innerHead)) return { ...none, body: "no" };
      if (models.has(innerHead)) return { ...none, body: "yes" };
      if (/^(?:Valid|Validated)\w{0,20}$/.test(innerHead)) return { ...none, body: "yes" };
      return none;
    }
    if (/^(?:Valid|Validated|ValidatedJson|ValidatedForm|Garde)$/.test(head)) return { ...none, body: "yes" };
    if (head === "Bytes" || head === "String" || head === "Payload") return { ...none, body: "no" };
    if (head === "Extension" || head === "ReqData") return ID_NAME.test(innerHead) ? { ...none, kind: "maybe", id: true } : none;
    if (head === "TypedHeader" || head === "Header") return /\bAuthorization\b/.test(inner) ? { ...none, kind: "maybe" } : none;
    if (head === "Identity") return { ...none, kind: "session", id: true };
    if (head === "AuthSession") return { ...none, kind: "maybe", id: true };
    if (head === "Query" || CLEAR_TYPES.has(head)) return none;
    const ex = extractors.get(head);
    if (ex) return { ...none, kind: ex, id: ex !== "clear" };
    return { ...none, kind: "maybe", id: ID_NAME.test(head) };
  }
}

/* ------------------------------------------------------------------ index ------------------------------------------------------------------ */

function usesOf(src: Source): string[] {
  const out: string[] = [];
  for (const m of src.masked.matchAll(/^[ \t]*(?:pub(?:\([\w\s:]{0,40}\))?\s+)?use\s+([^;]{1,300});/gm)) out.push(m[1].replace(/\s+/g, ""));
  return out.slice(0, 500);
}

function indexFile(rf: RsFile, byName: Map<string, FnDecl[]>, models: Set<string>, extractors: Map<string, WrapKind>): void {
  const m = rf.src.masked, code = rf.src.code;
  // attributes, then what each one is attached to (a fn, or a struct / enum for #[derive(Deserialize)])
  const attrs: Attr[] = [];
  for (const a of m.matchAll(/#\s*\[/g)) {
    const open = a.index! + a[0].length - 1;
    const close = matchClose(m, open);
    if (close < 0) continue;
    const nm = /^\s*((?:[A-Za-z_]\w{0,60}\s*::\s*){0,6}[A-Za-z_]\w{0,60})\s*(\()?/.exec(m.slice(open + 1, Math.min(close, open + 400)));
    if (!nm) continue;
    const name = nm[1].replace(/\s+/g, "").split("::").pop()!;
    attrs.push({ start: a.index!, end: close, name, open: nm[2] ? open + 1 + nm[0].length - 1 : -1 });
  }
  const attrTarget = new Map<number, number | string>(); // attr start -> fn keyword index, or struct name
  for (let k = attrs.length - 1; k >= 0; k--) {
    const a = attrs[k];
    const pos = firstNonWs(m, a.end);
    if (m[pos] === "#") { const t = attrTarget.get(pos); if (t !== undefined) attrTarget.set(a.start, t); continue; }
    const head = m.slice(pos, pos + 300);
    const f = /^(?:pub(?:\s*\([^()]{0,40}\))?\s+)?(?:(?:async|unsafe|const|extern(?:\s+"x{0,10}")?)\s+){0,3}fn\b/.exec(head);
    if (f) { attrTarget.set(a.start, pos + f[0].length - 2); continue; }
    const s = /^(?:pub(?:\s*\([^()]{0,40}\))?\s+)?(?:struct|enum)\s+([A-Za-z_]\w{0,99})/.exec(head);
    if (s) attrTarget.set(a.start, s[1]);
  }
  const fnAttrs = new Map<number, Attr[]>();
  for (const a of attrs) {
    const t = attrTarget.get(a.start);
    if (typeof t === "number") { const l = fnAttrs.get(t) ?? []; l.push(a); fnAttrs.set(t, l); }
    else if (typeof t === "string" && a.name === "derive" && /\bDeserialize\b/.test(m.slice(a.start, a.end))) models.add(t);
  }
  for (const f of m.matchAll(/\bfn\s+([A-Za-z_]\w{0,99})/g)) {
    let k = firstNonWs(m, f.index! + f[0].length);
    if (m[k] === "<") {
      let d = 0;
      const stop = Math.min(m.length, k + 1000);
      for (; k < stop; k++) {
        if (m[k] === "-" && m[k + 1] === ">") { k++; continue; }
        if (m[k] === "<") d++;
        else if (m[k] === ">" && --d === 0) { k++; break; }
      }
      k = firstNonWs(m, k);
    }
    if (m[k] !== "(") continue;
    const pclose = matchClose(m, k);
    if (pclose < 0) continue;
    let body: Span | null = null;
    let d = 0;
    for (let j = pclose; j < m.length && j < pclose + 2000; j++) {
      const c = m[j];
      if (c === "(" || c === "[") d++;
      else if (c === ")" || c === "]") d--;
      else if (d <= 0 && c === ";") break;
      else if (d <= 0 && c === "{") { const e = matchClose(m, j); if (e > 0) body = { start: j, end: e }; break; }
    }
    const decl: FnDecl = { rf, name: f[1], at: f.index!, params: { start: k + 1, end: pclose - 1 }, body, attrs: fnAttrs.get(f.index!) ?? [] };
    rf.fns.push(decl);
    const l = byName.get(f[1]) ?? [];
    l.push(decl);
    byName.set(f[1], l);
  }
  // extractor impls: impl<S> FromRequestParts<S> for AuthUser { … } (axum), impl FromRequest for AuthUser { … } (actix)
  for (const im of m.matchAll(/\bimpl\b/g)) {
    let brace = -1;
    for (let j = im.index! + 4; j < m.length && j < im.index! + 600; j++) { if (m[j] === "{") { brace = j; break; } if (m[j] === ";") break; }
    if (brace < 0) continue;
    const header = m.slice(im.index!, brace);
    if (!/\bFromRequest(?:Parts)?\b/.test(header) || /\bOptionalFromRequest/.test(header)) continue;
    const ty = /\bfor\s+([A-Za-z_]\w{0,99})/.exec(header);
    if (!ty) continue;
    const end = matchClose(m, brace);
    if (end < 0) continue;
    const kind = classifyGuardBody(m.slice(brace, end), code.slice(brace, end));
    const prev = extractors.get(ty[1]);
    if (!prev || prev === "clear" || (prev === "maybe" && kind !== "clear")) extractors.set(ty[1], kind);
  }
}

/** route attributes of a fn (actix-web macros). */
function routeAttrs(d: FnDecl): Attr[] {
  return d.rf.actix || /\bactix_web\b/.test(d.rf.src.masked) ? d.attrs.filter((a) => /^(?:get|post|put|patch|delete|head|options|trace|connect|route)$/.test(a.name) && a.open >= 0) : [];
}

/** every router chain in a file: constructor-based ones first, then chains on a variable or a call that a router op follows. */
function findChains(rf: RsFile, chains: Chain[], chainAt: Map<string, Chain>, cover: (f: string, l: number, r: CoverageReason) => void): void {
  const m = rf.src.masked;
  const dots = new Set<number>();
  const push = (fw: Fw, start: number, baseEnd: number, base: Base) => {
    if (chainAt.has(`${rf.path}:${start}`)) return;
    const { ops, end } = parseOps(m, baseEnd);
    for (const o of ops) dots.add(o.dot);
    const c: Chain = { id: chains.length, rf, fw, start, end, base, ops, fn: null, bind: null };
    chains.push(c);
    chainAt.set(`${rf.path}:${start}`, c);
  };
  if (rf.axum) {
    for (const x of m.matchAll(/\bRouter\s*(?:::\s*<[^<>;{}]{0,200}(?:<[^<>;{}]{0,200}>[^<>;{}]{0,200})?>\s*)?::\s*new\s*\(\s*\)/g)) push("axum", x.index!, x.index! + x[0].length, { kind: "new", pathArg: null });
  }
  if (rf.actix) {
    for (const x of m.matchAll(/\bApp\s*::\s*new\s*\(\s*\)/g)) push("app", x.index!, x.index! + x[0].length, { kind: "new", pathArg: null });
    for (const x of m.matchAll(/\bweb\s*::\s*(scope|resource)\s*\(|\b(Scope|Resource)\s*::\s*new\s*\(/g)) {
      const open = x.index! + x[0].length - 1;
      const close = matchClose(m, open);
      if (close < 0) continue;
      const fw: Fw = (x[1] ?? x[2]).toLowerCase() === "scope" ? "scope" : "resource";
      push(fw, x.index!, close, { kind: "new", pathArg: { start: open + 1, end: close - 1 } });
    }
  }
  const scan = (re: RegExp, fw: Fw) => {
    for (const x of m.matchAll(re)) {
      if (dots.has(x.index!)) continue;
      const b = receiver(m, x.index!);
      if (!b) { cover(rf.path, lineAt(rf.src, x.index!), "unparsed_export"); continue; }
      push(fw, b.start, b.end, b.base);
    }
  };
  if (rf.axum) scan(AXUM_OP, "axum");
  if (rf.actix) scan(ACTIX_OP, "cfg");
}

/** walk back from a `.op(` to the start of its receiver: a variable, or a call (method calls in between are skipped). */
function receiver(m: string, dot: number): { start: number; end: number; base: Base } | null {
  let k = dot;
  for (let guard = 0; guard < 200; guard++) {
    let j = k - 1;
    while (j >= 0 && /\s/.test(m[j])) j--;
    if (j >= 0 && m[j] === "?") j--;
    let callOpen = -1;
    if (m[j] === ")") {
      let d = 0, p = j;
      for (; p >= 0 && p > j - 4000; p--) { if (m[p] === ")" || m[p] === "]" || m[p] === "}") d++; else if ((m[p] === "(" || m[p] === "[" || m[p] === "{") && --d === 0) break; }
      if (p < 0 || m[p] !== "(") return null;
      callOpen = p;
      j = p - 1;
      while (j >= 0 && /\s/.test(m[j])) j--;
    }
    if (j < 0 || !IDENT_CH.test(m[j])) return null;
    let s = j;
    while (s > 0 && (IDENT_CH.test(m[s - 1]) || (m[s - 1] === ":" && m[s - 2] === ":"))) s -= m[s - 1] === ":" ? 2 : 1;
    const path = m.slice(s, j + 1);
    if (/^\d/.test(path) || path === "await") { k = s; continue; }
    let q = s - 1;
    while (q >= 0 && /\s/.test(m[q])) q--;
    if (m[q] === ".") { k = q; continue; } // a method call on something earlier: keep walking back
    const parts = path.split("::");
    const name = parts.pop()!;
    if (callOpen >= 0) return { start: s, end: matchClose(m, callOpen), base: { kind: "call", name, qual: parts.join("::") } };
    if (parts.length || !/^[a-z_]/.test(name) || name === "self") return null;
    return { start: s, end: j + 1, base: { kind: "var", name } };
  }
  return null;
}

/** `.name(args)` calls after `from`; `?` and `.await` are skipped; stops at anything else. */
function parseOps(m: string, from: number): { ops: Op[]; end: number } {
  const ops: Op[] = [];
  let k = from, end = from;
  while (ops.length < 500) {
    k = firstNonWs(m, k);
    if (m[k] === "?") { k++; end = k; continue; }
    if (m[k] !== ".") break;
    const dot = k;
    const id = /^\.\s*([A-Za-z_]\w{0,60})\s*(?:::\s*<[^<>;{}]{0,200}>\s*)?/.exec(m.slice(k, k + 300));
    if (!id) break;
    if (id[1] === "await") { k += id[0].length; end = k; continue; }
    const open = k + id[0].length;
    if (m[open] !== "(") break;
    const close = matchClose(m, open);
    if (close < 0) break;
    ops.push({ name: id[1], dot, open, args: splitArgs(m, open) ?? [] });
    k = close; end = close;
  }
  return { ops, end };
}

/** `name(args).name2(args)…` starting at a span (a method router or an actix Route): null when it is not such a chain. */
function callSeq(rf: RsFile, sp: Span): { name: string; args: Span[] }[] | null {
  const m = rf.src.masked;
  const s = firstNonWs(m, sp.start);
  const head = /^((?:[A-Za-z_]\w{0,60}\s*::\s*){0,8})([A-Za-z_]\w{0,60})\s*(?:::\s*<[^<>;{}]{0,200}>\s*)?\(/.exec(m.slice(s, Math.min(sp.end, s + 600)));
  if (!head) return null;
  const open = s + head[0].length - 1;
  const close = matchClose(m, open);
  if (close < 0 || close > sp.end) return null;
  const out = [{ name: head[2], args: splitArgs(m, open) ?? [] }];
  const { ops, end } = parseOps(m, close);
  if (m.slice(end, sp.end).trim() !== "") return null;
  for (const o of ops) out.push({ name: o.name, args: o.args });
  return out;
}

function tupleItems(rf: RsFile, sp: Span): Span[] {
  const s = firstNonWs(rf.src.masked, sp.start);
  if (rf.src.masked[s] !== "(") return [sp];
  const close = matchClose(rf.src.masked, s);
  if (close < 0 || rf.src.masked.slice(close, sp.end).trim() !== "") return [sp];
  return splitArgs(rf.src.masked, s) ?? [sp];
}

/** a route path argument that is one plain string literal, else null (dynamic). */
function literalPath(src: Source, sp: Span): string | null {
  const lit = literalAt(src, sp.start);
  if (!lit || src.masked.slice(lit.end, sp.end).trim() !== "" || lit.value.length > 2000) return null;
  return lit.value;
}

/** `let [mut] name[: T] = <here>` or `name = <here>`, within the same statement. */
function bindingOf(m: string, start: number): string | null {
  let s = start - 1;
  while (s >= 0 && start - s < 400 && m[s] !== ";" && m[s] !== "{" && m[s] !== "}") s--;
  const seg = m.slice(s + 1, start);
  const a = /^\s*let\s+(?:mut\s+)?([a-z_]\w{0,60})\s*(?::[^=;]{0,200})?=\s*$/.exec(seg) ?? /^\s*([a-z_]\w{0,60})\s*=\s*$/.exec(seg);
  return a ? a[1] : null;
}

function firstNonWs(m: string, k: number): number {
  while (k < m.length && /\s/.test(m[k])) k++;
  return k;
}

function joinPath(a: string, b: string): string {
  if (!b) return a;
  return a.replace(/\/+$/, "") + "/" + b.replace(/^\/+/, "");
}

/** split a parameter list at top-level commas (angle brackets count, `->` does not). */
function splitTop(m: string, sp: Span): string[] {
  const out: string[] = [];
  let d = 0, s = sp.start;
  for (let k = sp.start; k < sp.end; k++) {
    const c = m[k];
    if (c === "-" && m[k + 1] === ">") { k++; continue; }
    if (c === "(" || c === "[" || c === "{" || c === "<") d++;
    else if (c === ")" || c === "]" || c === "}" || c === ">") d--;
    else if (c === "," && d === 0) { out.push(m.slice(s, k)); s = k + 1; }
  }
  out.push(m.slice(s, sp.end));
  return out.filter((x) => x.trim() !== "");
}

/** index of the first `:` at depth 0 that is not part of `::`. */
function topColon(p: string): number {
  let d = 0;
  for (let k = 0; k < p.length; k++) {
    const c = p[k];
    if (c === "(" || c === "[" || c === "<") d++;
    else if (c === ")" || c === "]" || c === ">") d--;
    else if (c === ":" && d === 0) { if (p[k + 1] === ":") { k++; continue; } return k; }
  }
  return -1;
}

function combine(parts: WrapFact[], rate: boolean): WrapFact {
  const r = rate || parts.some((p) => p.rate);
  for (const k of ["admin", "api_key", "session", "maybe"] as const) if (parts.some((p) => p.kind === k)) return { kind: k, rate: r };
  return { kind: "clear", rate: r };
}
