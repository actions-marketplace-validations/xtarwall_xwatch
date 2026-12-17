/**
 * .NET language pack for the XWatch mapper: ASP.NET Core minimal APIs (`MapGet` / `MapPost` / … / `MapMethods`,
 * `MapGroup` prefixes, endpoint conventions such as `.RequireAuthorization()` / `.AllowAnonymous()`) and controllers
 * (`[Route]` on the class and the action with `[controller]` / `[action]` tokens, `[Http*("…")]`, `[Authorize]` /
 * `[AllowAnonymous]` at class or action level, inherited from a base controller read in the repo), plus app-wide guards
 * (a fallback policy requiring a signed-in user, a global AuthorizeFilter, `MapControllers().RequireAuthorization()`).
 * Reads files only; runs nothing; no network.
 *
 * Output is the same as the JS finders: FoundRoute (with its facts already worked out) and CoverageEntry for every route
 * candidate it could not summarise, so the mapper's invariant "every route summarised or listed as not understood"
 * holds. Schema v1 has no .NET framework names, so the app facts say framework "unknown".
 */
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method } from "../../summary-v1.ts";
import { METHODS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import { lineAt, literalAt } from "../../source.ts";
import type { Source } from "../../source.ts";
import { prepareCs, bracketTable, splitTop, skipWs, skipWsBack } from "./source.ts";
import { readCsproj, netDepTags, netDetected, netAppFacts, NET_RATE_PKGS } from "./manifest.ts";
import { netHandlerFacts, validatedTypes, NET_RATE_ANYWHERE, NET_GLOBAL_RATE } from "./facts.ts";
import type { NetSignals } from "./facts.ts";

export interface NetMapResult {
  detected: boolean;
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  app: AppFacts | null;
  /** wire dependency tags (schema-v1 DEPS members). */
  depTags: string[];
  rateLimitAnywhere: boolean;
}

interface CsFile { path: string; src: Source; pair: Int32Array; usings: string[] }
interface Wrap { code: string; masked: string }
type Mount = { ok: true; prefix: string; wrap: Wrap } | { ok: false; reason: CoverageReason };
interface ClassInfo { file: CsFile; name: string; base: string | null; attrs: Wrap; abstract: boolean; open: number; close: number; nameAt: number }

/** hops while following one receiver (each group, chain call and call site is one or two hops). */
const MAX_DEPTH = 32;
/** receiver resolutions in one map (groups of groups, extension-method call sites): past it, unresolved. */
const RESOLVE_BUDGET = 5000;
const VERBS: Record<string, Method> = { MapGet: "GET", MapPost: "POST", MapPut: "PUT", MapPatch: "PATCH", MapDelete: "DELETE" };
const HTTP_ATTR: Record<string, string> = { HttpGet: "GET", HttpPost: "POST", HttpPut: "PUT", HttpPatch: "PATCH", HttpDelete: "DELETE", HttpHead: "HEAD", HttpOptions: "OPTIONS" };
/** endpoints the framework serves itself (SignalR hubs, health checks, gRPC, Razor Pages, Identity API, OpenAPI …). */
const FRAMEWORK_OWNED = /^Map(Hub|HealthChecks|GrpcService|RazorPages|IdentityApi|OpenApi|Swagger\w*|StaticAssets|BlazorHub|RazorComponents)$/;
const MAP_CALL = /\.\s*(Map(?:Get|Post|Put|Patch|Delete|Methods|Fallback|Hub|HealthChecks|GrpcService|RazorPages|IdentityApi|OpenApi|Swagger\w*|StaticAssets|BlazorHub|RazorComponents)?)\s*(<[^<>()]{0,200}>)?\s*\(/g;
const ROOT_CALL = /^(Build|Create|CreateBuilder|CreateSlimBuilder|CreateEmptyBuilder)$/;
const CONVENTION = /^(RequireAuthorization|AllowAnonymous|RequireRateLimiting|DisableRateLimiting|AddEndpointFilter\w*|RequireHost|RequireCors|WithMetadata)$/;
/** a convention method whose name says it may check sign-in (`api.RequireApiKey()`): kept in the wrap. */
const AUTHISH_NAME = /auth|login|token|jwt|api_?key|permission|role|guard|protect|admin|secure|policy|user|claim|session|signature/i;
const ENDPOINT_TYPES = /^(IEndpointRouteBuilder|WebApplication|RouteGroupBuilder|IApplicationBuilder)$/;

const text = (f: CsFile, a: number, b: number): Wrap => ({ code: f.src.code.slice(a, b), masked: f.src.masked.slice(a, b) });
const addWrap = (a: Wrap, b: Wrap): Wrap => ({ code: a.code + "\n" + b.code, masked: a.masked + "\n" + b.masked });
const EMPTY: Wrap = { code: "", masked: "" };

function indexFile(f: RepoFile): CsFile {
  const src = prepareCs(f.text);
  const usings = [...src.masked.matchAll(/^[ \t]*(?:global\s+)?using\s+(?:static\s+)?([\w.]{1,200})\s*;/gm)].map((m) => m[1]);
  return { path: f.path, src, pair: bracketTable(src.masked), usings };
}

/** A plain string literal that is the whole argument, or null (interpolated, a constant, an expression). */
function argLiteral(f: CsFile, a: { start: number; end: number }): string | null {
  const L = literalAt(f.src, a.start);
  if (!L || L.hasExpr) return null;
  if (f.src.masked.slice(L.end, a.end).trim() !== "") return null;
  return L.value;
}

/** Endpoint-convention calls chained after the call whose ")" is at `close`: `.RequireAuthorization().WithName(...)`. */
function chainAfter(f: CsFile, close: number): { end: number; wrap: Wrap } {
  const m = f.src.masked;
  let k = close + 1;
  for (let n = 0; n < 64; n++) {
    let j = skipWs(m, k);
    if (m[j] !== ".") break;
    j = skipWs(m, j + 1);
    const id = /^\w+/.exec(m.slice(j, j + 200));
    if (!id) break;
    j = skipWs(m, j + id[0].length);
    if (m[j] === "<") { const gt = m.indexOf(">", j); if (gt < 0 || gt - j > 200) break; j = skipWs(m, gt + 1); }
    if (m[j] !== "(" || f.pair[j] < 0) break;
    k = f.pair[j] + 1;
  }
  return { end: k, wrap: text(f, close + 1, k) };
}

/** Index of the `;` ending the statement that starts at k (brackets skipped), bounded. */
function statementEnd(f: CsFile, k: number, limit = 4000): number {
  const m = f.src.masked;
  for (let e = k; e < m.length && e < k + limit; e++) {
    const c = m[e];
    if ((c === "(" || c === "[" || c === "{") && f.pair[e] > e) { e = f.pair[e]; continue; }
    if (c === ";" || c === "}") return e;
  }
  return -1;
}

/** `[...]` attribute lists and modifiers right before `idx` (a declaration keyword or name). */
function attrsBefore(f: CsFile, idx: number): { start: number; spans: [number, number][]; mods: string } {
  const m = f.src.masked;
  const spans: [number, number][] = [];
  let k = idx;
  let mods = "";
  for (let n = 0; n < 64; n++) {
    k = skipWsBack(m, k);
    if (m[k - 1] === "]") { const o = f.pair[k - 1]; if (o < 0) break; spans.unshift([o, k]); k = o; continue; }
    const w = /\b(public|internal|sealed|abstract|static|partial|private|protected|file|unsafe|new|readonly|async|virtual|override)$/.exec(m.slice(Math.max(0, k - 20), k));
    if (w) { mods += " " + w[1]; k -= w[1].length; continue; }
    break;
  }
  return { start: spans.length ? spans[0][0] : idx, spans, mods };
}

class Repo {
  files: CsFile[];
  classes = new Map<string, ClassInfo[]>();
  budget = RESOLVE_BUDGET;
  private calls: Map<string, { f: CsFile; at: number; open: number }[]> | null = null;
  private methodMemo = new Map<string, Wrap | null>();
  private convMemo = new Map<string, Wrap>();
  private sitesMemo = new Map<string, { f: CsFile; dot: number | null; arg: { start: number; end: number } | null }[] | null>();
  constructor(files: CsFile[]) {
    this.files = files;
    for (const f of files) {
      for (const c of f.src.masked.matchAll(/\b(class|record)\s+(\w+)\s*(<[^<>{]{0,200}>)?\s*(?:\([^(){]{0,2000}\))?\s*(?::\s*([^{;]{1,1000}))?\{/g)) {
        const open = c.index! + c[0].length - 1;
        if (f.pair[open] < 0) continue;
        const pre = attrsBefore(f, c.index!);
        const attrs = pre.spans.reduce((w, [a, b]) => addWrap(w, text(f, a, b)), EMPTY);
        const base = c[4] ? (/^\s*([\w.]+)/.exec(c[4])?.[1].split(".").pop() ?? null) : null;
        const info: ClassInfo = { file: f, name: c[2], base, attrs, abstract: /\babstract\b/.test(pre.mods), open, close: f.pair[open], nameAt: c.index! };
        const list = this.classes.get(c[2]) ?? [];
        list.push(info);
        this.classes.set(c[2], list);
      }
    }
  }

  /** Every `name(` / `name<T>(` in the repo, indexed once (one pass per file), so lookups never rescan the repo. */
  occurrences(name: string): { f: CsFile; at: number; open: number }[] {
    if (!this.calls) {
      this.calls = new Map();
      let total = 0;
      for (const f of this.files) {
        for (const x of f.src.masked.matchAll(/\b([A-Za-z_]\w*)\s*(<[^<>()]{0,200}>)?\s*\(/g)) {
          if (++total > 2_000_000) break;
          const list = this.calls.get(x[1]) ?? [];
          list.push({ f, at: x.index!, open: x.index! + x[0].length - 1 });
          this.calls.set(x[1], list);
        }
      }
    }
    return this.calls.get(name) ?? [];
  }

  /** The declaration of a method named `name` (attributes + signature + body), when exactly one exists. */
  findMethod(name: string): Wrap | null {
    if (this.methodMemo.has(name)) return this.methodMemo.get(name)!;
    const got = this.findMethodOnce(name);
    this.methodMemo.set(name, got);
    return got;
  }
  private findMethodOnce(name: string): Wrap | null {
    const hits: Wrap[] = [];
    {
      for (const x of this.occurrences(name)) {
        const f = x.f;
        const m = f.src.masked;
        const before = skipWsBack(m, x.at);
        if (!/[\w>\]?]/.test(m[before - 1] ?? "") || /\b(new|return|await|throw|is|as|in|nameof|typeof)$/.test(m.slice(Math.max(0, before - 8), before))) continue;
        const open = x.open;
        const close = f.pair[open];
        if (close < 0) continue;
        const after = skipWs(m, close + 1);
        let end = -1;
        if (m[after] === "{" && f.pair[after] > after) end = f.pair[after] + 1;
        else if (m.startsWith("=>", after)) { const s = statementEnd(f, after + 2); if (s > 0) end = s + 1; }
        if (end < 0) continue;
        // the declaration starts at its line (return type, modifiers) and any attribute lists above it
        const lineStart = m.lastIndexOf("\n", before - 1) + 1;
        const pre = attrsBefore(f, lineStart);
        hits.push(text(f, Math.min(pre.start, lineStart), end));
        if (hits.length > 1) return null;
      }
    }
    return hits.length === 1 ? hits[0] : null;
  }

  /** Where the receiver expression ending just before `end` (a `.` of a Map call) is mounted: prefix + conventions. */
  resolveEnd(f: CsFile, end: number, depth: number): Mount {
    if (--this.budget < 0 || depth > MAX_DEPTH) return { ok: false, reason: "mount_unresolved" };
    const m = f.src.masked;
    const e = skipWsBack(m, end);
    if (m[e - 1] === ")") {
      const open = f.pair[e - 1];
      if (open < 0) return { ok: false, reason: "mount_unresolved" };
      let nameEnd = skipWsBack(m, open);
      if (m[nameEnd - 1] === ">") { const lt = m.lastIndexOf("<", nameEnd - 1); if (lt < 0 || nameEnd - lt > 200) return { ok: false, reason: "mount_unresolved" }; nameEnd = skipWsBack(m, lt); }
      const nm = /(\w+)$/.exec(m.slice(Math.max(0, nameEnd - 200), nameEnd));
      if (!nm) return { ok: false, reason: "mount_unresolved" };
      const nameStart = nameEnd - nm[1].length;
      if (ROOT_CALL.test(nm[1])) return { ok: true, prefix: "", wrap: EMPTY };
      const dot = skipWsBack(m, nameStart);
      if (m[dot - 1] !== ".") return { ok: false, reason: "mount_unresolved" };
      const base = this.resolveEnd(f, dot - 1, depth + 1);
      if (!base.ok) return base;
      if (nm[1] === "MapGroup") {
        const args = splitTop(m, f.pair, open);
        const lit = args && args.length ? argLiteral(f, args[0]) : null;
        if (lit === null) return { ok: false, reason: "dynamic_path" };
        return { ok: true, prefix: joinPath(base.prefix, lit), wrap: base.wrap };
      }
      return { ok: true, prefix: base.prefix, wrap: addWrap(base.wrap, text(f, dot - 1, e)) };
    }
    const id = /(\w+)$/.exec(m.slice(Math.max(0, e - 200), e));
    if (!id) return { ok: false, reason: "mount_unresolved" };
    const idStart = e - id[1].length;
    const pd = skipWsBack(m, idStart);
    if (m[pd - 1] === "." && !/\bthis\s*$/.test(m.slice(Math.max(0, pd - 10), pd - 1))) return { ok: false, reason: "mount_unresolved" };
    return this.resolveIdent(f, id[1], idStart, depth + 1);
  }

  resolveIdent(f: CsFile, name: string, at: number, depth: number): Mount {
    if (--this.budget < 0 || depth > MAX_DEPTH) return { ok: false, reason: "mount_unresolved" };
    const m = f.src.masked;
    // a parameter of the enclosing method: follow its single call site
    const param = new RegExp(`\\(\\s*((?:[^()]{0,400},\\s*)?)(this\\s+)?([\\w.]+)\\s*\\??\\s+${name}\\s*[,)=]`, "g");
    for (const p of m.matchAll(param)) {
      const open = p.index!;
      const close = f.pair[open];
      if (close < 0 || open > at) continue;
      const after = skipWs(m, close + 1);
      const bodyEnd = m[after] === "{" ? f.pair[after] : m.startsWith("=>", after) ? statementEnd(f, after + 2) : -1;
      if (bodyEnd < at) continue;
      if (!ENDPOINT_TYPES.test(p[3].split(".").pop()!)) return { ok: false, reason: "mount_unresolved" };
      const mn = /(\w+)\s*(<[^<>]{0,200}>)?\s*$/.exec(m.slice(Math.max(0, open - 300), open));
      if (!mn) return { ok: false, reason: "mount_unresolved" };
      const index = p[1] ? (p[1].match(/,/g) ?? []).length : 0;
      const key = `${f.path}\0${open}\0${mn[1]}\0${p[2] ? "this" : index}`;
      let sites = this.sitesMemo.get(key);
      if (sites === undefined) {
        const found: { f: CsFile; dot: number | null; arg: { start: number; end: number } | null }[] = [];
        for (const c of this.occurrences(mn[1])) {
          const g = c.f;
          if (g === f && c.open === open) continue; // the declaration itself
          const args = splitTop(g.src.masked, g.pair, c.open);
          if (!args) continue;
          const db = skipWsBack(g.src.masked, c.at);
          const dotted = g.src.masked[db - 1] === ".";
          if (p[2]) { if (!dotted) continue; found.push({ f: g, dot: db - 1, arg: null }); }
          else { const a = args[index]; if (dotted || !a) continue; found.push({ f: g, dot: null, arg: a }); }
          if (found.length > 1) break;
        }
        sites = found.length === 1 ? found : null;
        this.sitesMemo.set(key, sites);
      }
      if (!sites) return { ok: false, reason: "mount_unresolved" };
      const s = sites[0];
      const base = s.dot !== null ? this.resolveEnd(s.f, s.dot, depth + 1) : this.resolveEnd(s.f, skipWsBack(s.f.src.masked, s.arg!.end), depth + 1);
      return base.ok ? { ...base, wrap: addWrap(base.wrap, this.conventions(f, name)) } : base;
    }
    // a local assigned before use: `var api = app.MapGroup("/api");`
    let last = -1;
    for (const a of m.matchAll(new RegExp(`\\b${name}\\s*=(?![=>])`, "g"))) if (a.index! < at) last = a.index! + a[0].length;
    if (last < 0) return { ok: false, reason: "mount_unresolved" };
    const stop = statementEnd(f, last);
    if (stop < 0) return { ok: false, reason: "mount_unresolved" };
    const base = this.resolveEnd(f, stop, depth + 1);
    return base.ok ? { ...base, wrap: addWrap(base.wrap, this.conventions(f, name)) } : base;
  }

  /** Convention statements on a group variable: `api.RequireAuthorization();` */
  conventions(f: CsFile, name: string): Wrap {
    const key = `${f.path}\0${name}`;
    const hit = this.convMemo.get(key);
    if (hit) return hit;
    let w = EMPTY;
    for (const c of f.src.masked.matchAll(new RegExp(`\\b${name}\\s*\\.\\s*(\\w+)\\s*(<[^<>()]{0,200}>)?\\s*\\(`, "g"))) {
      // pipeline setup on the app (UseAuthentication, AddX, MapX, Run) is not an endpoint convention
      if (!CONVENTION.test(c[1]) && (/^(Map|Use|Add|Run|Build)/.test(c[1]) || !AUTHISH_NAME.test(c[1]))) continue;
      const o = c.index! + c[0].length - 1;
      if (f.pair[o] > o) w = addWrap(w, text(f, c.index!, f.pair[o] + 1));
    }
    this.convMemo.set(key, w);
    return w;
  }

  /** A controller's inherited attributes (base classes read in the repo); `unknown` when a base is not found. */
  inherited(c: ClassInfo): { attrs: Wrap; bases: ClassInfo[]; framework: boolean; unknown: boolean } {
    let attrs = EMPTY;
    const bases: ClassInfo[] = [];
    let base = c.base;
    for (let n = 0; n < 6 && base; n++) {
      if (base === "Controller" || base === "ControllerBase") return { attrs, bases, framework: true, unknown: false };
      const list = this.classes.get(base);
      if (!list || list.length !== 1) return { attrs, bases, framework: false, unknown: !/^I[A-Z]/.test(base) };
      attrs = addWrap(attrs, list[0].attrs);
      bases.push(list[0]);
      base = list[0].base;
    }
    return { attrs, bases, framework: false, unknown: !!base };
  }
}

function joinPath(...p: string[]): string {
  return "/" + p.map((x) => x.replace(/^~/, "").replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");
}
function segmentsOf(path: string): string[] {
  return path.split("/").filter(Boolean).map((seg) => { const m = /\{\**([A-Za-z_]\w*)/.exec(seg); return m ? ":" + m[1] : seg; });
}
const paramNames = (segs: string[]) => segs.filter((s) => s.startsWith(":")).map((s) => s.slice(1)).filter((s) => /^\w{1,64}$/.test(s));

interface Attr { name: string; args: { start: number; end: number }[]; at: number }
function parseAttrs(f: CsFile, spans: [number, number][]): Attr[] {
  const out: Attr[] = [];
  for (const [a] of spans) {
    for (const part of splitTop(f.src.masked, f.pair, a) ?? []) {
      const s = skipWs(f.src.masked, part.start);
      const nm = /^(?:\w+\s*:\s*)?([\w.]+)/.exec(f.src.masked.slice(s, Math.min(part.end, s + 300)));
      if (!nm) continue;
      const name = nm[1].split(".").pop()!.replace(/Attribute$/, "");
      const po = skipWs(f.src.masked, s + nm[0].length);
      const args = f.src.masked[po] === "(" && po < part.end ? (splitTop(f.src.masked, f.pair, po) ?? []) : [];
      out.push({ name, args, at: s });
    }
  }
  return out;
}
const positional = (f: CsFile, args: { start: number; end: number }[]) => args.filter((x) => !/^\s*\w+\s*[=:](?!=)/.test(f.src.masked.slice(x.start, x.end)));

export function mapDotnet(files: RepoFile[]): NetMapResult {
  const man = readCsproj(files);
  const depTags = netDepTags(man.packages);
  const detected = netDetected(files, man);
  if (!detected) return { detected, found: [], uncovered: [], app: null, depTags, rateLimitAnywhere: false };
  const cs = files.filter((f) => f.path.endsWith(".cs")).map(indexFile);
  const repo = new Repo(cs);
  const allCode = cs.map((f) => f.src.code).join("\n");
  const app = netAppFacts(files, man, allCode);

  const validated = new Set<string>();
  const adminPolicies = new Set<string>();
  let weak = "";
  for (const f of cs) {
    const m = f.src.masked;
    for (const v of validatedTypes(m)) validated.add(v);
    for (const p of m.matchAll(/\bAdd(?:Policy)\s*\(/g)) {
      const o = p.index! + p[0].length - 1;
      const args = splitTop(m, f.pair, o);
      const nm = args && args.length ? argLiteral(f, args[0]) : null;
      if (nm === null) continue;
      const body = f.src.code.slice(o, f.pair[o] + 1);
      if (/\bRequireRole\s*\(|\bRequireClaim\s*\(\s*(ClaimTypes\s*\.\s*Role|"role")/.test(body) || /admin|owner|superuser|staff/i.test(nm)) adminPolicies.add(nm);
    }
    // middleware and global filters MAY guard every route: they only block a "none"
    for (const u of m.matchAll(/\.\s*(Use|UseWhen|UseMiddleware|Add)\s*(<\s*(\w+)\s*>)?\s*\(/g)) {
      if (u[1] === "Add" && !/\bFilters\s*$/.test(m.slice(Math.max(0, u.index! - 20), u.index!))) continue;
      const o = u.index! + u[0].length - 1;
      if (f.pair[o] < o) continue;
      const call = m.slice(o, f.pair[o] + 1);
      if (/\bAuthorizeFilter\b/.test(call) || u[3] === "AuthorizeFilter") continue;
      weak += "\n" + (u[3] ?? "") + call;
      const named = u[3] ?? /\btypeof\s*\(\s*(\w+)\s*\)|\bnew\s+(\w+)\s*\(/.exec(call)?.slice(1).find(Boolean);
      const cls = named ? repo.classes.get(named) : undefined;
      if (cls && cls.length === 1) weak += "\n" + cls[0].file.src.masked.slice(cls[0].open, cls[0].close);
    }
  }
  // any fallback policy (built in place, built earlier, roles, claims, requirements) refuses an anonymous call to an
  // endpoint with no authorization metadata; only `= null` turns it off
  const fallbackGuard = /\b(FallbackPolicy\s*=(?![=>])|SetFallbackPolicy\s*\()\s*(?!null\b)\S/.test(allCode);
  const controllersGuard = fallbackGuard || /\bMapControllers\s*\(\s*\)\s*\.\s*RequireAuthorization\s*\(|\bFilters\s*\.\s*Add\s*\(\s*new\s+AuthorizeFilter\s*\(|\bFilters\s*\.\s*Add\s*<\s*AuthorizeFilter\s*>/.test(allCode);
  const globalRate = cs.some((f) => NET_GLOBAL_RATE.test(f.src.masked));
  const rateLimitAnywhere = globalRate || [...man.packages].some((n) => NET_RATE_PKGS.test(n)) || cs.some((f) => NET_RATE_ANYWHERE.test(f.src.masked));
  const sig: NetSignals = { globalRateLimit: globalRate, rateLimitAnywhere, minimalValidation: /\bAddValidation\s*\(/.test(allCode), supabaseData: app.dataStore === "supabase" };

  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  const cover = (file: string, line: number, reason: CoverageReason, method?: string) => uncovered.push(method ? { file, line, reason, method } : { file, line, reason });
  const emit = (f: CsFile, line: number, method: Method, path: string, handler: Wrap, wrap: Wrap, bodyKnown: boolean, o: { globalGuard: boolean; baseUnknown: boolean; apiController: boolean }) => {
    const segments = segmentsOf(path);
    const shape = shapeOf(segments);
    const facts = netHandlerFacts({
      method, shape, segments, code: handler.code, masked: handler.masked, wrapCode: wrap.code, wrapMasked: wrap.masked, weakMasked: weak,
      globalGuard: o.globalGuard, baseUnknown: o.baseUnknown, apiController: o.apiController, bodyKnown, params: paramNames(segments), validated, adminPolicies,
    }, sig);
    found.push({ file: f.path, line, method, segments, code: handler.code, masked: handler.masked, wrappers: "", imports: f.usings, bodyKnown, facts, lang: "dotnet" });
  };

  /* ---------------- minimal APIs ---------------- */
  for (const f of cs) {
    const m = f.src.masked;
    for (const x of m.matchAll(MAP_CALL)) {
      const name = x[1];
      const open = x.index! + x[0].length - 1;
      const line = lineAt(f.src, x.index!);
      const args = splitTop(m, f.pair, open);
      if (name === "Map") {
        // `Map(pattern, handler)`: any method. Only with a string pattern (AutoMapper's mapper.Map<T>(x) is not a route).
        if (x[2] || !args || args.length < 2 || !literalAt(f.src, args[0].start)) continue;
        cover(f.path, line, "any_method");
        continue;
      }
      if (FRAMEWORK_OWNED.test(name)) { cover(f.path, line, "framework_owned"); continue; }
      if (name === "MapFallback") { cover(f.path, line, "any_method"); continue; }
      if (!args || args.length < 2) { cover(f.path, line, "unparsed_export"); continue; }
      let methods: string[] = [];
      if (name === "MapMethods") {
        if (args.length < 3) { cover(f.path, line, "unparsed_export"); continue; }
        const lits = f.src.literals.filter((l) => l.start >= args[1].start && l.end <= args[1].end);
        const rest = m.slice(args[1].start, args[1].end).replace(/"x*"/g, "").replace(/\bnew\b|\bstring\b|[\s[\]{},]/g, "");
        if (!lits.length || lits.some((l) => l.hasExpr) || rest !== "") { cover(f.path, line, "dynamic_method"); continue; }
        methods = [...new Set(lits.map((l) => l.value.toUpperCase()))];
      } else methods = [VERBS[name]];
      const path = argLiteral(f, args[0]);
      const mount = repo.resolveEnd(f, x.index!, 0);
      for (const meth of methods) {
        if (!(METHODS as readonly string[]).includes(meth)) { cover(f.path, line, "unsupported_method", meth); continue; }
        if (path === null) { cover(f.path, line, "dynamic_path", meth); continue; }
        if (!mount.ok) { cover(f.path, line, mount.reason, meth); continue; }
        const h = args[args.length - 1];
        let handler: Wrap | null = text(f, h.start, h.end);
        let bodyKnown = true;
        if (!/=>/.test(handler.masked)) {
          const id = /(\w+)\s*$/.exec(handler.masked);
          handler = id ? repo.findMethod(id[1]) : null;
          bodyKnown = !!handler;
          if (!handler) handler = EMPTY;
        }
        const chain = chainAfter(f, f.pair[open]);
        emit(f, line, meth as Method, joinPath(mount.prefix, path), handler, addWrap(mount.wrap, chain.wrap), bodyKnown,
          { globalGuard: fallbackGuard, baseUnknown: false, apiController: false });
      }
    }
  }

  /* ---------------- controllers ---------------- */
  for (const list of repo.classes.values()) {
    for (const c of list) {
      const f = c.file;
      const m = f.src.masked;
      if (c.abstract) continue;
      const own = parseAttrs(f, attrsBefore(f, c.nameAt).spans);
      if (own.some((a) => a.name === "NonController")) continue;
      const inh = repo.inherited(c);
      const isController = (/Controller$/.test(c.name) && (inh.framework || inh.unknown || !c.base)) || own.some((a) => a.name === "ApiController" || a.name === "Controller") || inh.framework;
      if (!isController) continue;
      const wrap = addWrap(c.attrs, inh.attrs);
      const apiController = /\bApiController\b/.test(wrap.masked);
      // class route templates: its own [Route]s, else the nearest base's
      let prefixes: (string | null)[] = own.filter((a) => a.name === "Route").map((a) => { const p = positional(f, a.args); return p.length ? argLiteral(f, p[0]) : null; });
      let prefixUnknown = false;
      for (const b of inh.bases) {
        if (prefixes.length) break;
        prefixes = parseAttrs(b.file, attrsBefore(b.file, b.nameAt).spans).filter((a) => a.name === "Route")
          .map((a) => { const p = positional(b.file, a.args); return p.length ? argLiteral(b.file, p[0]) : null; });
      }
      if (!prefixes.length && inh.unknown) prefixUnknown = true;
      const ctrl = c.name.replace(/Controller$/, "");

      // members at class-body depth: [attrs] modifiers type Name(params) { body } | => expr;
      let k = c.open + 1, start = k;
      while (k < c.close) {
        const ch = m[k];
        if ((ch === "(" || ch === "[") && f.pair[k] > k) { k = f.pair[k] + 1; continue; }
        let headEnd = -1, end = -1;
        if (ch === "{" && f.pair[k] > k) { headEnd = k; end = f.pair[k] + 1; }
        else if (ch === "=" && m[k + 1] === ">") { const s = statementEnd(f, k + 2); if (s < 0) break; headEnd = k; end = s + 1; }
        else if (ch === ";") { k++; start = k; continue; }
        if (headEnd < 0) { k++; continue; }
        const memberStart = start;
        k = end; start = end;
        const head = m.slice(memberStart, headEnd);
        if (/\b(class|record|struct|interface|enum|delegate|event|operator)\b/.test(head)) continue;
        // the top-level "(" of the parameter list (attribute brackets skipped)
        let po = -1;
        for (let q = memberStart; q < headEnd; q++) {
          if (m[q] === "[" && f.pair[q] > q) { q = f.pair[q]; continue; }
          if (m[q] === "(") { po = q; break; }
        }
        if (po < 0) continue;
        const nm = /(\w+)\s*(<[^<>]{0,200}>)?\s*$/.exec(m.slice(memberStart, po));
        if (!nm || nm[1] === c.name) continue;
        const spans: [number, number][] = [];
        for (let q = skipWs(m, memberStart); q < po && m[q] === "["; q = skipWs(m, f.pair[q] + 1)) { if (f.pair[q] < q) break; spans.push([q, f.pair[q] + 1]); }
        const declText = m.slice(spans.length ? spans[spans.length - 1][1] : memberStart, po);
        if (!/\bpublic\b/.test(declText) || /\bstatic\b/.test(declText)) continue;
        const attrs = parseAttrs(f, spans);
        if (attrs.some((a) => a.name === "NonAction")) continue;
        const handler = text(f, spans.length ? spans[0][0] : skipWs(m, memberStart), end);
        const action = nm[1].replace(/Async$/, "");
        const nameLine = lineAt(f.src, memberStart + m.slice(memberStart, po).lastIndexOf(nm[1]));
        const actionRoutes = attrs.filter((a) => a.name === "Route").map((a) => { const p = positional(f, a.args); return p.length ? argLiteral(f, p[0]) : null; });
        const verbs: { method: string; tpl: string | null | undefined; line: number }[] = [];
        for (const a of attrs) {
          const line = lineAt(f.src, a.at);
          if (HTTP_ATTR[a.name]) { const p = positional(f, a.args); verbs.push({ method: HTTP_ATTR[a.name], tpl: p.length ? argLiteral(f, p[0]) : undefined, line }); }
          else if (a.name === "AcceptVerbs") {
            const p = positional(f, a.args);
            const vals = p.map((x) => argLiteral(f, x));
            if (!vals.length || vals.some((v) => v === null)) { cover(f.path, line, "dynamic_method"); continue; }
            for (const v of vals) verbs.push({ method: v!.toUpperCase(), tpl: actionRoutes.length === 1 ? actionRoutes[0] : undefined, line });
          }
        }
        if (!verbs.length) {
          // no verb attribute: reachable with any method (attribute route) or by a conventional route
          cover(f.path, nameLine, actionRoutes.length || prefixes.length ? "any_method" : "mount_unresolved");
          continue;
        }
        for (const v of verbs) {
          let tpl = v.tpl;
          if (tpl === undefined && actionRoutes.length === 1) tpl = actionRoutes[0];
          if (tpl === null) { cover(f.path, v.line, "dynamic_path", v.method); continue; }
          if (!(METHODS as readonly string[]).includes(v.method)) { cover(f.path, v.line, "unsupported_method", v.method); continue; }
          const absolute = tpl !== undefined && /^~?\//.test(tpl);
          let paths: (string | null)[];
          if (absolute) paths = [tpl!];
          else if (prefixUnknown) { cover(f.path, v.line, "mount_unresolved", v.method); continue; }
          else if (!prefixes.length) { if (tpl === undefined) { cover(f.path, v.line, "mount_unresolved", v.method); continue; } paths = [tpl]; }
          else paths = prefixes.map((p) => (p === null ? null : joinPath(p, tpl ?? "")));
          for (const raw of paths) {
            if (raw === null) { cover(f.path, v.line, "dynamic_path", v.method); continue; }
            const path = raw.replace(/\[controller\]/gi, ctrl).replace(/\[action\]/gi, action);
            if (/\[[^\]]*\]/.test(path)) { cover(f.path, v.line, "dynamic_path", v.method); continue; }
            emit(f, v.line, v.method as Method, joinPath(path), handler, wrap, true, { globalGuard: controllersGuard, baseUnknown: inh.unknown, apiController });
          }
        }
      }
    }
  }
  return { detected, found, uncovered, app, depTags, rateLimitAnywhere };
}
