/**
 * Go language pack for the XWatch mapper: net/http (incl. Go 1.22 "METHOD /path/{id}" patterns), chi, gin, echo and
 * fiber. Reads files only; runs nothing (no Go toolchain); no network.
 *
 * Output is the same as the other packs: FoundRoute (facts worked out by the Go extractor) and CoverageEntry for every
 * route candidate it could not summarise, so the mapper's invariant "every route summarised or listed as not understood"
 * holds. Schema v1 has no Go framework names, so the app facts say framework "unknown".
 *
 * Model: every router value (a constructor result, a Group / With / Route sub-router, a router-typed function parameter,
 * a router a function returns) is a node; a node's full prefixes come from its edges up to a root (memoised, cycle-safe,
 * capped). A node no edge reaches a root from (a parameter no call passes a router to, a Mount of something not read)
 * lists its routes as `mount_unresolved`, never drops them.
 */
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method } from "../../summary-v1.ts";
import { METHODS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import { lineAt, literalAt } from "../../source.ts";
import { prepareGo, goMatchClose, goSplitArgs, funcBodyOpen } from "./source.ts";
import type { GoSource } from "./source.ts";
import { readGoMod, goDepTags, goAppFacts, GO_FRAMEWORK_MODS, GO_RATE_MODS, baseModule } from "./manifest.ts";
import { goHandlerFacts, CLEAR_MW, GO_RATE_ANYWHERE } from "./facts.ts";
import type { GoSignals } from "./facts.ts";

export interface GoMapResult {
  detected: boolean;
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  app: AppFacts | null;
  depTags: string[];
}

type Kind = "nethttp" | "chi" | "gin" | "echo" | "fiber";
interface Span { start: number; end: number }
interface GoFile { path: string; dir: string; src: GoSource; alias: Map<string, string>; importPaths: string[]; funcs: FuncDecl[] }
interface FuncDecl { gf: GoFile; name: string; line: number; params: Span; body: Span; routerParams: Map<number, Kind>; handlerParam: boolean }
/** middleware text, sorted by what it can prove: `pos` = a named guard that certainly runs; `weak` = may only block a "none". */
interface Pieces { posMasked: string; posCode: string; weak: string; clear: string }
interface Use { pos: number; file: string; mw: Pieces; scoped: boolean }
interface Edge { parent: number; prefix: string | null; pos: number; file: string; mw: Pieces }
interface Node { id: number; kind: Kind; edges: Edge[]; uses: Use[]; root: boolean; returned: boolean }
interface Paths { prefix: string | null; pos: Pieces }

const MAX_MOUNTS = 8;
const MOUNT_BUDGET = 5000;
const EMPTY: Pieces = { posMasked: "", posCode: "", weak: "", clear: "" };
const join2 = (a: Pieces, b: Pieces): Pieces => ({ posMasked: a.posMasked + "\n" + b.posMasked, posCode: a.posCode + "\n" + b.posCode, weak: a.weak + "\n" + b.weak, clear: a.clear + "\n" + b.clear });
const asWeak = (a: Pieces): Pieces => ({ posMasked: "", posCode: "", weak: a.posMasked + "\n" + a.weak, clear: "" });

const CTORS: Record<Kind, RegExp> = { nethttp: /^NewServeMux$/, chi: /^(NewRouter|NewMux)$/, gin: /^(Default|New)$/, echo: /^New$/, fiber: /^New$/ };
const ROUTER_TYPE: Record<Kind, RegExp> = { nethttp: /^ServeMux$/, chi: /^(Router|Mux)$/, gin: /^(Engine|RouterGroup|IRouter|IRoutes)$/, echo: /^(Echo|Group)$/, fiber: /^(Router|App)$/ };
const HANDLER_TYPE = /^(\*?\w+\.)?(Handler|HandlerFunc)$|^func\s*\(/;
const UNSUPPORTED = new Set(["HEAD", "OPTIONS", "CONNECT", "TRACE"]);
/** verb name -> what it registers: an HTTP method, ANY (every method), METHOD (method in arg 0), MATCH (list in arg 0). */
function verbOf(kind: Kind, name: string): string | null {
  if (kind === "nethttp") return name === "Handle" || name === "HandleFunc" ? "PATTERN" : null;
  if (kind === "gin" || kind === "echo") {
    if (/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)$/.test(name)) return name;
    if (name === "Any") return "ANY";
    if (name === "Handle" || name === "Add") return "METHOD";
    if (name === "Match") return "MATCH";
    return null;
  }
  if (/^(Get|Post|Put|Patch|Delete|Head|Options|Connect|Trace)$/.test(name)) return name.toUpperCase();
  if (kind === "fiber") return name === "All" ? "ANY" : name === "Add" ? "METHOD" : null;
  if (name === "Handle" || name === "HandleFunc") return "ANY";
  if (name === "Method" || name === "MethodFunc") return "METHOD";
  return null;
}

function defaultAlias(path: string): string {
  const parts = baseModule(path).split("/");
  let last = parts[parts.length - 1];
  last = last.replace(/\.v\d+$/, "").replace(/^go-/, "").replace(/-go$/, "");
  return last.replace(/[^\w]/g, "");
}

function indexFile(f: RepoFile): GoFile {
  const src = prepareGo(f.text);
  const alias = new Map<string, string>();
  const importPaths: string[] = [];
  const addImp = (a: string | undefined, p: string) => { importPaths.push(p); if (a !== "_" && a !== ".") alias.set(a ?? defaultAlias(p), p); };
  for (const blk of src.code.matchAll(/^import\s*\(([^)]*)\)/gm)) {
    for (const l of blk[1].matchAll(/^\s*([\w.]+\s+)?"([^"\n]{1,300})"/gm)) addImp(l[1]?.trim(), l[2]);
  }
  for (const l of src.code.matchAll(/^import\s+([\w.]+\s+)?"([^"\n]{1,300})"/gm)) addImp(l[1]?.trim(), l[2]);
  const slash = f.path.lastIndexOf("/");
  const gf: GoFile = { path: f.path, dir: slash < 0 ? "" : f.path.slice(0, slash), src, alias, importPaths, funcs: [] };
  const m = src.masked;
  for (const d of m.matchAll(/^func[ \t]*(\([^()\n]*\)[ \t]*)?([A-Za-z_]\w*)[ \t]*(\[[^\]\n]*\][ \t]*)?\(/gm)) {
    const open = d.index! + d[0].length - 1;
    const close = goMatchClose(src, open);
    if (close < 0) continue;
    const bo = funcBodyOpen(src, close);
    if (bo < 0) continue;
    const bc = goMatchClose(src, bo);
    if (bc < 0) continue;
    const params = paramTypes(src, open);
    const routerParams = new Map<number, Kind>();
    let handlerParam = false;
    params.forEach((p, i) => { const k = routerKind(gf, p.type); if (k) routerParams.set(i, k); if (HANDLER_TYPE.test(p.type)) handlerParam = true; });
    gf.funcs.push({ gf, name: d[2], line: lineAt(src, d.index!), params: { start: open, end: close }, body: { start: bo, end: bc }, routerParams, handlerParam });
  }
  return gf;
}

/** parameter names and types of the list whose "(" is at `open` (Go's `a, b T` grouping resolved). */
function paramTypes(src: GoSource, open: number): { name: string; type: string }[] {
  const args = goSplitArgs(src, open) ?? [];
  const raw = args.map((a) => src.masked.slice(a.start, a.end).trim());
  const out: { name: string; type: string }[] = [];
  let pendingNames: string[] = [];
  for (const r of raw) {
    const m = /^([A-Za-z_]\w*)\s+(.+)$/s.exec(r);
    if (m) { for (const n of pendingNames) out.push({ name: n, type: m[2].trim() }); pendingNames = []; out.push({ name: m[1], type: m[2].trim() }); }
    else if (/^[A-Za-z_]\w*$/.test(r)) pendingNames.push(r);
    else out.push({ name: "", type: r });
  }
  for (const n of pendingNames) out.push({ name: "", type: n });
  return out;
}

function kindOfAlias(gf: GoFile, a: string): Kind | null {
  const p = gf.alias.get(a);
  if (!p) return null;
  if (p === "net/http") return "nethttp";
  return GO_FRAMEWORK_MODS[baseModule(p)] ?? null;
}
function routerKind(gf: GoFile, type: string): Kind | null {
  const m = /^\*?([A-Za-z_]\w*)\.([A-Za-z_]\w*)$/.exec(type.trim());
  if (!m) return null;
  const k = kindOfAlias(gf, m[1]);
  return k && ROUTER_TYPE[k].test(m[2]) ? k : null;
}

export function mapGo(files: RepoFile[]): GoMapResult {
  const mods = readGoMod(files);
  const depTags = goDepTags(mods);
  const goList = files.filter((f) => f.path.endsWith(".go"));
  const fwMod = [...mods].some((m) => GO_FRAMEWORK_MODS[m]);
  const detected = goList.length > 0 && (fwMod || goList.some((f) => /"github\.com\/(gin-gonic\/gin|go-chi\/chi|labstack\/echo|gofiber\/fiber)[/"]/.test(f.text)
    || (/"net\/http"/.test(f.text) && /\.(HandleFunc|Handle)\s*\(/.test(f.text))));
  if (!detected) return { detected, found: [], uncovered: [], app: null, depTags };
  const app = goAppFacts(files, mods);
  const gfs = goList.map(indexFile);
  const sig: GoSignals = {
    rateLimitAnywhere: [...mods].some((m) => GO_RATE_MODS.test(m)) || gfs.some((g) => GO_RATE_ANYWHERE.test(g.src.masked)),
    supabaseData: app.dataStore === "supabase",
  };
  const byName = new Map<string, FuncDecl[]>();
  for (const g of gfs) for (const fn of g.funcs) { const l = byName.get(fn.name) ?? []; l.push(fn); byName.set(fn.name, l); }

  const nodes: Node[] = [];
  const newNode = (kind: Kind, root: boolean): number => { nodes.push({ id: nodes.length, kind, edges: [], uses: [], root, returned: false }); return nodes.length - 1; };
  const paramNode = new Map<string, number>();
  const pNode = (fn: FuncDecl, i: number, k: Kind) => { const key = `${fn.gf.path}:${fn.body.start}#${i}`; let n = paramNode.get(key); if (n === undefined) { n = newNode(k, false); paramNode.set(key, n); } return n; };
  let defaultMux = -1;
  const returnedBy = new Map<string, number[]>();
  const pendingLinks: { callee: string; child: number | null; parent: number | null; prefix: string | null; pos: number; file: string; mw: Pieces }[] = [];
  const callSites: { callee: string; arg: number; node: number; pos: number; file: string }[] = [];
  interface RouteRec { node: number; gf: GoFile; pos: number; verb: string; methodArg: Span | null; path: Span | null; handlers: Span[]; mwArgs: Span[]; inline: Pieces }
  const routes: RouteRec[] = [];
  /** registrations the finders consumed (file:offset of the verb): the sweep lists every other one as not understood. */
  const consumed = new Set<string>();
  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  const cover = (file: string, line: number, reason: CoverageReason, method?: string) => uncovered.push(method ? { file, line, reason, method } : { file, line, reason });

  /* ---------------- middleware and handler resolution ---------------- */
  const funcsFor = (gf: GoFile, ref: string): FuncDecl[] => {
    const parts = ref.split(".");
    const name = parts[parts.length - 1];
    const all = byName.get(name) ?? [];
    if (parts.length === 2 && gf.alias.has(parts[0])) {
      const p = gf.alias.get(parts[0])!;
      return all.filter((f) => f.gf.dir !== "" && p.endsWith("/" + f.gf.dir.split("/").slice(-1)[0]) && f.gf.dir.split("/").slice(-1)[0] === p.split("/").pop());
    }
    const same = all.filter((f) => f.gf.dir === gf.dir);
    return same.length ? same : all;
  };
  const text = (gf: GoFile, s: Span) => ({ code: gf.src.code.slice(s.start, s.end), masked: gf.src.masked.slice(s.start, s.end) });
  const NAMED_GUARD = /\b(Require|require|Must|must|Ensure|ensure|Only|only|Verify|verify|Check|check)?\w*(Auth|auth|Admin|admin|APIKey|ApiKey|apiKey|JWT|jwt|Login|login|Session|session|Role|role|Signature|signature|BasicAuth|KeyAuth)\w*\b|\b(jwtauth|echojwt|jwtware|keyauth|basicauth)\./;
  /** sort one middleware expression: clear, a named guard (pos), or maybe (weak). */
  const classify = (gf: GoFile, s: Span): Pieces => {
    const t = text(gf, s);
    const name = (/^\s*&?([\w.]+)/.exec(t.masked)?.[1] ?? "").trim();
    if (!name) return { ...EMPTY, weak: t.masked || "?" };
    if (CLEAR_MW.test(name)) return { ...EMPTY, clear: t.masked };
    if (NAMED_GUARD.test(name)) return { ...EMPTY, posMasked: t.masked, posCode: t.code };
    const fns = funcsFor(gf, name);
    if (fns.length && fns.every((fn) => { const b = text(fn.gf, fn.body).masked; return !/\b40[13]\b|Status(Unauthorized|Forbidden)|Abort|\bErr(Unauthorized|Forbidden)\b|\w*(auth|Auth|token|Token|session|Session|jwt|JWT|user|User|role|Role|admin|Admin|key|Key|claims|Claims)\w*|\.Header\b|\.Cookie\s*\(|\.BasicAuth\s*\(/.test(b); })) return EMPTY;
    return { ...EMPTY, weak: t.masked };
  };
  const mwOf = (gf: GoFile, spans: Span[]): Pieces => spans.reduce((acc, s) => join2(acc, classify(gf, s)), EMPTY);

  /** the handler an expression names: an inline func literal, a func by name, a factory call, or wrapped by middleware calls. */
  const resolveHandler = (gf: GoFile, s: Span, depth = 0): { code: string; masked: string; bodyKnown: boolean; mw: Pieces; imports: string[] } => {
    const m = gf.src.masked;
    let a = s.start; while (a < s.end && /\s/.test(m[a])) a++;
    const expr = m.slice(a, s.end).trim();
    const none = { code: "", masked: "", bodyKnown: false, mw: EMPTY, imports: gf.importPaths };
    if (depth > 6 || !expr) return none;
    if (/^func\s*\(/.test(expr)) return { ...text(gf, { start: a, end: s.end }), bodyKnown: true, mw: EMPTY, imports: gf.importPaths };
    if (/^&?[A-Za-z_][\w.]*$/.test(expr)) {
      const fns = funcsFor(gf, expr.replace(/^&/, ""));
      if (fns.length !== 1) return none;
      const fn = fns[0];
      return { ...text(fn.gf, { start: fn.params.start, end: fn.body.end }), bodyKnown: true, mw: EMPTY, imports: fn.gf.importPaths };
    }
    const call = /^([A-Za-z_][\w.]*)\s*\(/.exec(expr);
    if (!call) return none;
    const open = a + call[0].length - 1;
    const args = goSplitArgs(gf.src, open);
    if (!args || goMatchClose(gf.src, open) !== s.end && m.slice(goMatchClose(gf.src, open), s.end).trim() !== "") return none;
    const callee = call[1];
    if (/^(\w+\.)?(HandlerFunc|Handler)$/.test(callee) && args.length === 1) return resolveHandler(gf, args[0], depth + 1);
    if (/(^|\.)TimeoutHandler$/.test(callee) && args.length >= 1) return resolveHandler(gf, args[0], depth + 1);
    const fns = funcsFor(gf, callee);
    if (fns.length === 1 && !fns[0].handlerParam) {
      // a factory: the handler is the closure its body returns
      const fn = fns[0];
      return { ...text(fn.gf, { start: fn.params.start, end: fn.body.end }), bodyKnown: true, mw: EMPTY, imports: fn.gf.importPaths };
    }
    if (args.length >= 1 && (fns.length === 0 || fns.every((f) => f.handlerParam))) {
      const inner = resolveHandler(gf, args[args.length - 1], depth + 1);
      return { ...inner, mw: join2(classify(gf, { start: a, end: open }), inner.mw) };
    }
    return none;
  };

  /* ---------------- scanning function bodies ---------------- */
  const literalOf = (gf: GoFile, s: Span): string | null => {
    const lit = literalAt(gf.src, s.start);
    if (!lit || lit.quote === "'" ) return null;
    return gf.src.masked.slice(lit.end, s.end).trim() === "" ? lit.value : null;
  };
  const lhsAt = (gf: GoFile, at: number): string | null => {
    const ls = gf.src.masked.lastIndexOf("\n", at - 1) + 1;
    const x = /(?:^|[\s;{(])(?:var\s+)?([A-Za-z_]\w*)\s*(?::=|=)\s*$/.exec(gf.src.masked.slice(ls, at));
    return x ? x[1] : null;
  };
  const CHAIN = /(?<![\w.])([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(/g;
  let budgetScan = 0;

  const scan = (gf: GoFile, body: Span, env: Map<string, number>, fnName: string): void => {
    if (++budgetScan > 20_000) return;
    const m = gf.src.masked;
    const nested: Span[] = [];
    const inNested = (i: number) => nested.some((x) => i >= x.start && i < x.end);
    CHAIN.lastIndex = body.start;
    for (let mt = CHAIN.exec(m); mt && mt.index < body.end; mt = CHAIN.exec(m)) {
      const recv = mt[1];
      let meth = mt[2];
      let open = mt.index + mt[0].length - 1;
      let metAt = mt.index + mt[0].lastIndexOf(meth);
      let cur: number | undefined;
      const kAlias = kindOfAlias(gf, recv);
      if (!env.has(recv) && kAlias) {
        if (CTORS[kAlias].test(meth)) {
          const n = newNode(kAlias, true);
          const lhs = lhsAt(gf, mt.index);
          if (lhs) env.set(lhs, n);
          const before = m.slice(Math.max(body.start, mt.index - 12), mt.index);
          if (/\breturn\s+$/.test(before)) { nodes[n].returned = true; nodes[n].root = false; (returnedBy.get(fnName) ?? returnedBy.set(fnName, []).get(fnName)!).push(n); }
          continue;
        }
        if (kAlias === "nethttp" && (meth === "Handle" || meth === "HandleFunc")) {
          if (defaultMux < 0) defaultMux = newNode("nethttp", true);
          cur = defaultMux;
        } else continue;
      } else if (env.has(recv)) cur = env.get(recv)!;
      else continue;
      const lhs = lhsAt(gf, mt.index);
      // walk the chain: r.With(a).Group(...).Get(...)
      for (let hop = 0; hop < 8 && cur !== undefined; hop++) {
        const node = nodes[cur];
        const close = goMatchClose(gf.src, open);
        if (close < 0) break;
        const args = goSplitArgs(gf.src, open) ?? [];
        CHAIN.lastIndex = Math.max(CHAIN.lastIndex, close);
        const verb = verbOf(node.kind, meth);
        let next: number | undefined;
        if (verb) {
          let methodArg: Span | null = null, pathArg: Span | null = null, rest = args;
          if (verb === "METHOD" || verb === "MATCH") { methodArg = args[0] ?? null; pathArg = args[1] ?? null; rest = args.slice(2); }
          else { pathArg = args[0] ?? null; rest = args.slice(1); }
          // which argument is the handler: gin / fiber / chi / net/http = the last; echo = the first (middleware follow it)
          let handlers: Span[] = [], mwArgs: Span[] = [];
          if (rest.length) {
            if (node.kind === "echo") { handlers = [rest[0]]; mwArgs = rest.slice(1); } else { handlers = [rest[rest.length - 1]]; mwArgs = rest.slice(0, -1); }
          }
          // net/http or chi Mount-like: a Handle whose handler is a router
          const sub = handlers.length ? routerExpr(gf, handlers[0], env) : null;
          if (sub && (node.kind === "nethttp")) {
            pendingOrLink(sub, cur, sub.strip, metAt, gf.path, EMPTY);
            consumed.add(`${gf.path}:${metAt}`);
          } else routes.push({ node: cur, gf, pos: metAt, verb, methodArg, path: pathArg, handlers, mwArgs, inline: EMPTY });
        } else if (meth === "Use" || meth === "Pre") {
          const scoped = node.kind === "fiber" && args.length > 0 && literalOf(gf, args[0]) !== null;
          node.uses.push({ pos: metAt, file: gf.path, mw: mwOf(gf, scoped ? args.slice(1) : args), scoped });
        } else if (meth === "Group" && node.kind !== "chi") {
          const p = args[0] ? literalOf(gf, args[0]) : null;
          next = newNode(node.kind, false);
          nodes[next].edges.push({ parent: cur, prefix: p, pos: metAt, file: gf.path, mw: mwOf(gf, args.slice(1)) });
        } else if (meth === "With" && node.kind === "chi") {
          next = newNode("chi", false);
          nodes[next].edges.push({ parent: cur, prefix: "", pos: metAt, file: gf.path, mw: mwOf(gf, args) });
        } else if ((meth === "Route" && (node.kind === "chi" || node.kind === "fiber")) || (meth === "Group" && node.kind === "chi")) {
          const isRoute = meth === "Route";
          const p = isRoute ? (args[0] ? literalOf(gf, args[0]) : null) : "";
          const fnArg = isRoute ? args[1] : args[0];
          const child = newNode(node.kind, false);
          nodes[child].edges.push({ parent: cur, prefix: p, pos: metAt, file: gf.path, mw: EMPTY });
          const sp = fnArg ? closure(gf, fnArg, env, child, fnName) : null;
          if (sp) nested.push(sp);
          next = child;
        } else if (meth === "Mount" && (node.kind === "chi" || node.kind === "fiber")) {
          const p = args[0] ? literalOf(gf, args[0]) : null;
          const sub = args[1] ? routerExpr(gf, args[1], env) : null;
          consumed.add(`${gf.path}:${metAt}`);
          if (sub) pendingOrLink(sub, cur, p, metAt, gf.path, sub.mw);
          else routes.push({ node: cur, gf, pos: metAt, verb: "ANY", methodArg: null, path: args[0] ?? null, handlers: args[1] ? [args[1]] : [], mwArgs: [], inline: EMPTY });
        }
        // continue the chain?
        const after = /^\s*\.\s*([A-Za-z_]\w*)\s*\(/.exec(m.slice(close, close + 200));
        if (!after || next === undefined) {
          if (next !== undefined && lhs && hop === 0) env.set(lhs, next);
          else if (next !== undefined && lhs) env.set(lhs, next);
          break;
        }
        meth = after[1];
        metAt = close + after[0].indexOf(meth);
        open = close + after[0].length - 1;
        cur = next;
      }
    }
    // return X: the router this function hands back; X passed to a call: a call site (router parameter or a wrap)
    for (const [name, n] of env) {
      const re = new RegExp(`\\breturn\\s+${name}\\s*(?:[\\n;}]|,\\s*nil\\b)`, "g");
      re.lastIndex = body.start;
      for (let r = re.exec(m); r && r.index < body.end; r = re.exec(m)) { if (inNested(r.index)) continue; nodes[n].returned = true; (returnedBy.get(fnName) ?? returnedBy.set(fnName, []).get(fnName)!).push(n); }
      const ar = new RegExp(`[(,]\\s*${name}\\s*(?=[,)])`, "g");
      ar.lastIndex = body.start;
      for (let r = ar.exec(m); r && r.index < body.end; r = ar.exec(m)) {
        if (inNested(r.index)) continue;
        // the enclosing call: the nearest unmatched "(" at or before r.index (bounded)
        let depth = 0, k = r.index;
        for (; k >= body.start && k > r.index - 2000; k--) {
          const c = m[k];
          if (c === ")" || c === "]" || c === "}") depth++;
          else if (c === "(" || c === "[" || c === "{") { if (depth === 0) break; depth--; }
        }
        if (k < body.start || m[k] !== "(") continue;
        const callee = /([A-Za-z_][\w.]*)\s*$/.exec(m.slice(Math.max(0, k - 200), k))?.[1];
        if (!callee) continue;
        const last = callee.split(".").pop()!;
        if (/^(Mount|Handle|HandleFunc|Group|Route|With|Use|StripPrefix)$/.test(last)) continue;
        const args = goSplitArgs(gf.src, k) ?? [];
        const idx = args.findIndex((x) => x.start <= r!.index + 1 && r!.index + 1 <= x.end + 1 && m.slice(x.start, x.end).trim() === name);
        if (idx < 0) continue;
        callSites.push({ callee: last, arg: idx, node: n, pos: k, file: gf.path });
        // a wrap around the whole router (ListenAndServe(addr, auth(mux))): may only block a "none"
        if (!(byName.get(last) ?? []).some((f) => f.routerParams.has(idx)) && !/^(ListenAndServe|ListenAndServeTLS|Serve|ServeTLS|Run|RunTLS|Start|StartTLS|Listen|ListenTLS|NewServer|Shutdown)$/.test(last)) {
          const w = classify(gf, { start: Math.max(0, k - callee.length), end: k });
          if (w.weak || w.posMasked) nodes[n].uses.push({ pos: Number.MAX_SAFE_INTEGER, file: gf.path, mw: asWeak(w), scoped: true });
        }
      }
    }
  };

  /** a chi Route / Group or fiber Route closure: `func(r chi.Router) { ... }` scanned with `r` bound to `child`. */
  const closure = (gf: GoFile, s: Span, env: Map<string, number>, child: number, fnName: string): Span | null => {
    const m = gf.src.masked;
    let a = s.start; while (a < s.end && /\s/.test(m[a])) a++;
    if (!/^func\s*\(/.test(m.slice(a, a + 10))) return null;
    const open = m.indexOf("(", a);
    const close = goMatchClose(gf.src, open);
    if (close < 0) return null;
    const ps = paramTypes(gf.src, open);
    const bo = funcBodyOpen(gf.src, close);
    if (bo < 0) return null;
    const bc = goMatchClose(gf.src, bo);
    if (bc < 0) return null;
    const inner = new Map(env);
    if (ps[0]?.name) inner.set(ps[0].name, child);
    const saved = CHAIN.lastIndex;
    scan(gf, { start: bo, end: bc }, inner, fnName);
    CHAIN.lastIndex = Math.max(saved, bc);
    return { start: bo, end: bc };
  };

  /** an expression that is a router: a router variable, `http.StripPrefix("/p", x)`, a wrap `auth(x)`, or a call to a
   *  function that returns one (resolved after every body is scanned). */
  const routerExpr = (gf: GoFile, s: Span, env: Map<string, number>, depth = 0): { node: number | null; callee: string | null; strip: string | null; mw: Pieces } | null => {
    const m = gf.src.masked;
    const expr = m.slice(s.start, s.end).trim();
    if (depth > 4) return null;
    if (/^[A-Za-z_]\w*$/.test(expr)) return env.has(expr) ? { node: env.get(expr)!, callee: null, strip: "", mw: EMPTY } : null;
    const call = /^([A-Za-z_][\w.]*)\s*\(/.exec(expr);
    if (!call) return null;
    const a = s.start + m.slice(s.start, s.end).indexOf(call[0]);
    const open = a + call[0].length - 1;
    const args = goSplitArgs(gf.src, open) ?? [];
    const last = call[1].split(".").pop()!;
    if (last === "StripPrefix" && args.length === 2) {
      const inner = routerExpr(gf, args[1], env, depth + 1);
      return inner ? { ...inner, strip: literalOf(gf, args[0]) } : null;
    }
    const fns = funcsFor(gf, call[1]);
    if (fns.some((f) => returnsRouter(f))) return { node: null, callee: last, strip: "", mw: EMPTY };
    if (args.length === 1) {
      const inner = routerExpr(gf, args[0], env, depth + 1);
      if (inner) return { ...inner, mw: join2(classify(gf, { start: a, end: open }), inner.mw) };
    }
    return null;
  };
  const returnsRouter = (f: FuncDecl): boolean => {
    const res = f.gf.src.masked.slice(f.params.end, f.body.start).trim().replace(/^\(|\)$/g, "").split(",")[0]?.trim() ?? "";
    return routerKind(f.gf, res) !== null;
  };
  const pendingOrLink = (sub: { node: number | null; callee: string | null }, parent: number, prefix: string | null, pos: number, file: string, mw: Pieces) => {
    if (sub.node !== null) nodes[sub.node].edges.push({ parent, prefix, pos, file, mw });
    else pendingLinks.push({ callee: sub.callee!, child: null, parent, prefix, pos, file, mw });
  };

  for (const gf of gfs) {
    for (const fn of gf.funcs) {
      const env = new Map<string, number>();
      const ps = paramTypes(gf.src, fn.params.start);
      for (const [i, k] of fn.routerParams) if (ps[i]?.name) env.set(ps[i].name, pNode(fn, i, k));
      // `r := NewRouter()` / `api := routes.Build(deps)`: the router another function returns (linked after the scan)
      for (const a of gf.src.masked.slice(fn.body.start, fn.body.end).matchAll(/(?:^|[\n;{])[ \t]*([A-Za-z_]\w*)\s*:?=\s*([A-Za-z_][\w.]*)\s*\(/g)) {
        const callee = a[2].split(".").pop()!;
        if (kindOfAlias(gf, a[2].split(".")[0]) && a[2].includes(".")) continue;
        const fns = funcsFor(gf, a[2]).filter(returnsRouter);
        if (!fns.length) continue;
        const k = routerKind(fns[0].gf, fns[0].gf.src.masked.slice(fns[0].params.end, fns[0].body.start).trim().replace(/^\(|\)$/g, "").split(",")[0].trim()) ?? "nethttp";
        const alias = newNode(k, false);
        env.set(a[1], alias);
        pendingLinks.push({ callee, child: alias, parent: null, prefix: "", pos: fn.body.start + a.index!, file: gf.path, mw: EMPTY });
      }
      scan(gf, fn.body, env, fn.name);
    }
  }
  // links: Mount(prefix, sub.Routes()) -> the returned router is a child; r := NewRouter() -> r is an alias of it
  for (const l of pendingLinks) {
    const ret = returnedBy.get(l.callee) ?? [];
    for (const r of ret) {
      if (l.child === null && l.parent !== null) nodes[r].edges.push({ parent: l.parent, prefix: l.prefix, pos: l.pos, file: l.file, mw: l.mw });
      else if (l.child !== null) nodes[l.child].edges.push({ parent: r, prefix: "", pos: -1, file: "", mw: EMPTY });
    }
  }
  // a returned router nothing mounts is the app's root (it is served as is)
  const mounted = new Set(pendingLinks.filter((l) => l.child === null).flatMap((l) => returnedBy.get(l.callee) ?? []));
  for (const n of nodes) if (n.returned && !mounted.has(n.id) && n.edges.length === 0) n.root = true;
  // router parameters: each call that passes a router there is an edge
  const sitesBy = new Map<string, typeof callSites>();
  for (const c of callSites) { const l = sitesBy.get(c.callee) ?? []; l.push(c); sitesBy.set(c.callee, l); }
  for (const g of gfs) for (const fn of g.funcs) for (const [i] of fn.routerParams) {
    const n = paramNode.get(`${fn.gf.path}:${fn.body.start}#${i}`);
    if (n === undefined) continue;
    for (const c of sitesBy.get(fn.name) ?? []) if (c.arg === i && c.node !== n && nodes[n].edges.length < 64) nodes[n].edges.push({ parent: c.node, prefix: "", pos: c.pos, file: c.file, mw: EMPTY });
  }

  // a Use() inside a helper that receives the router (middlewares.Register(r)) may guard the helper's siblings too: it
  // reaches the router it was passed as a weak use (blocks a "none", never sets a guard)
  for (const n of paramNode.values()) {
    const seen = new Set<number>([n]);
    const queue = nodes[n].edges.map((e) => e.parent);
    const carried = nodes[n].uses.map((u) => ({ pos: Number.MAX_SAFE_INTEGER, file: u.file, mw: asWeak(u.mw), scoped: true }));
    if (!carried.length) continue;
    for (let i = 0; i < queue.length && i < 256; i++) {
      const p = queue[i];
      if (seen.has(p)) continue;
      seen.add(p);
      nodes[p].uses.push(...carried);
      if (paramNode.size && [...paramNode.values()].includes(p)) queue.push(...nodes[p].edges.map((e) => e.parent));
    }
  }

  /* ---------------- prefixes ---------------- */
  const memo = new Map<number, Paths[]>();
  const busy = new Set<number>();
  let budget = MOUNT_BUDGET;
  /** uses of node `n` seen from position `pos` in `file`: before it = certain; after it, prefix-scoped or elsewhere = weak. */
  const usesAt = (n: number, pos: number, file: string): Pieces => nodes[n].uses.reduce((acc, u) => join2(acc, !u.scoped && u.file === file && u.pos < pos ? u.mw : asWeak(u.mw)), EMPTY);
  const paths = (n: number): Paths[] => {
    const hit = memo.get(n);
    if (hit) return hit;
    if (busy.has(n) || --budget < 0) return [{ prefix: null, pos: EMPTY }];
    busy.add(n);
    const node = nodes[n];
    const out: Paths[] = [];
    if (node.root && node.edges.length === 0) out.push({ prefix: "", pos: EMPTY });
    for (const e of node.edges) {
      if (out.length >= MAX_MOUNTS) break;
      for (const p of paths(e.parent)) {
        if (out.length >= MAX_MOUNTS) break;
        const prefix = p.prefix === null || e.prefix === null ? null : joinPath(p.prefix, e.prefix);
        out.push({ prefix, pos: join2(join2(p.pos, e.pos < 0 ? EMPTY : usesAt(e.parent, e.pos, e.file)), e.mw) });
      }
    }
    if (!out.length) out.push({ prefix: null, pos: EMPTY });
    busy.delete(n);
    memo.set(n, out);
    return out;
  };

  /* ---------------- routes ---------------- */
  for (const r of routes) consumed.add(`${r.gf.path}:${r.pos}`);
  // the sweep: a registration-looking call (`x.y.Get("/path", ...)`, gorilla/mux `r.HandleFunc("/x", h)`, a package-level
  // router) that no finder placed is listed as not understood, never dropped
  for (const gf of gfs) {
    const m = gf.src.masked;
    for (const s of m.matchAll(/\.\s*(Get|Post|Put|Patch|Delete|Head|Options|Connect|Trace|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE|Handle|HandleFunc|Any|All|Add|Match|Method|MethodFunc)\s*\(/g)) {
      const at = s.index! + s[0].indexOf(s[1]);
      if (consumed.has(`${gf.path}:${at}`)) continue;
      const args = goSplitArgs(gf.src, s.index! + s[0].length - 1);
      if (!args || !args.length) continue;
      const a0 = literalOf(gf, args[0]);
      const a1 = args[1] ? literalOf(gf, args[1]) : null;
      let meth: string | undefined;
      if (a0 !== null && /^\/|^[A-Z]+[ \t]+\S*\//.test(a0)) meth = /^([A-Z]+)[ \t]/.exec(a0)?.[1];
      else if (a0 !== null && /^[A-Z]{3,7}$/.test(a0) && a1 !== null && a1.startsWith("/")) meth = a0;
      else continue;
      if (!meth && /^[A-Za-z]+$/.test(s[1]) && verbOf("chi", s[1]) && /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)$/.test(s[1].toUpperCase())) meth = s[1].toUpperCase();
      cover(gf.path, lineAt(gf.src, at), "mount_unresolved", meth);
    }
  }
  for (const r of routes) {
    const line = lineAt(r.gf.src, r.pos);
    const file = r.gf.path;
    const raw = r.path ? literalOf(r.gf, r.path) : null;
    if (raw === null) { cover(file, line, "dynamic_path"); continue; }
    let methods: string[] = [];
    let path = raw;
    if (r.verb === "PATTERN") {
      const pm = /^([A-Z]+)[ \t]+(.*)$/s.exec(raw.trim());
      path = pm ? pm[2].trim() : raw.trim();
      if (!path.startsWith("/")) { const k = path.indexOf("/"); if (k < 0) { cover(file, line, "dynamic_path"); continue; } path = path.slice(k); }
      if (pm) methods = [pm[1]];
    } else if (r.verb === "METHOD") {
      const v = r.methodArg ? methodLit(r.gf, r.methodArg) : null;
      if (v === null) { cover(file, line, "dynamic_method"); continue; }
      methods = [v];
    } else if (r.verb === "MATCH") {
      const s = r.methodArg ? r.gf.src.code.slice(r.methodArg.start, r.methodArg.end) : "";
      const list = /^\s*\[\]string\s*\{([^}]*)\}\s*$/.exec(s);
      if (!list) { cover(file, line, "dynamic_method"); continue; }
      methods = [...list[1].matchAll(/"([A-Za-z]+)"|\bhttp\.Method(\w+)|\bfiber\.Method(\w+)/g)].map((x) => (x[1] ?? x[2] ?? x[3]).toUpperCase());
      if (!methods.length) { cover(file, line, "dynamic_method"); continue; }
    } else if (r.verb !== "ANY") methods = [r.verb];

    const h = r.handlers.length ? resolveHandler(r.gf, r.handlers[0]) : { code: "", masked: "", bodyKnown: false, mw: EMPTY, imports: r.gf.importPaths };
    if (!methods.length) {
      // no method in the pattern (net/http) or every method (Any / All / chi Handle): a method check in the body may say which
      const bm = h.bodyKnown ? bodyMethods(h.masked, h.code) : null;
      if (!bm || !bm.length) { cover(file, line, "any_method"); continue; }
      methods = bm;
    }
    const routeMw = join2(mwOf(r.gf, r.mwArgs), h.mw);
    for (const p of paths(r.node)) {
      for (const meth of [...new Set(methods)]) {
        if (UNSUPPORTED.has(meth)) { cover(file, line, "unsupported_method", meth); continue; }
        if (!(METHODS as readonly string[]).includes(meth)) { cover(file, line, "unsupported_method", meth.slice(0, 16)); continue; }
        if (p.prefix === null) { cover(file, line, "mount_unresolved", meth); continue; }
        const full = joinPath(p.prefix, path);
        const segments = full.split("/").filter((x) => x !== "" && x !== "{$}").map((x) => (x === "+" ? "*" : x));
        const shape = shapeOf(segments);
        const own = join2(join2(p.pos, usesAt(r.node, r.pos, file)), routeMw);
        const facts = goHandlerFacts({ method: meth as Method, shape, segments, code: h.code, masked: h.masked, wrapMasked: own.posMasked, wrapCode: own.posCode, wrapClear: own.clear, weakMasked: own.weak, imports: h.imports, bodyKnown: h.bodyKnown }, sig);
        found.push({ file, line, method: meth as Method, segments, code: h.code, masked: h.masked, wrappers: "", imports: h.imports, bodyKnown: h.bodyKnown, facts, lang: "go" });
      }
    }
  }
  return { detected, found, uncovered, app, depTags };
}

function joinPath(a: string, b: string): string {
  const j = (a + "/" + b).replace(/\/{2,}/g, "/");
  return j.length > 1 ? j.replace(/\/$/, "") : j;
}

function methodLit(gf: GoFile, s: Span): string | null {
  const t = gf.src.code.slice(s.start, s.end).trim();
  const lit = /^"([A-Za-z]{1,16})"$/.exec(t);
  if (lit) return lit[1].toUpperCase();
  const c = /^(?:http|fiber|echo)\.Method([A-Z][a-z]+)$/.exec(t);
  return c ? c[1].toUpperCase() : null;
}

/** methods a handler checks for itself: `switch r.Method { case http.MethodGet: ... }` or `if r.Method != "POST" {`. */
function bodyMethods(masked: string, code: string): string[] | null {
  const out = new Set<string>();
  const tok = (s: string) => { for (const x of s.matchAll(/\bhttp\.Method([A-Z][a-z]+)\b|"([A-Z]{3,7})"/g)) out.add((x[1] ?? x[2]).toUpperCase()); };
  for (const sw of masked.matchAll(/\bswitch\s+\w+\.Method\s*\{/g)) {
    let depth = 0, e = sw.index! + sw[0].length - 1;
    for (; e < masked.length && e < sw.index! + 20_000; e++) { const c = masked[e]; if (c === "{") depth++; else if (c === "}") { depth--; if (depth === 0) break; } }
    for (const cs of code.slice(sw.index!, e).matchAll(/^\s*case\s+([^:\n]+):/gm)) tok(cs[1]);
  }
  for (const ifm of code.matchAll(/\bif\s+\w+\.Method\s*!=\s*(http\.Method[A-Z][a-z]+|"[A-Z]{3,7}")\s*\{/g)) tok(ifm[1]);
  return out.size ? [...out] : null;
}
