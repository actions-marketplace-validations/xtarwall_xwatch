/**
 * The Ruby language pack: Rails (config/routes.rb and the files it `draw`s, controllers and their callback chains)
 * and Sinatra (classic and `Sinatra::Base` apps, `before` filters, sinatra-contrib namespaces). Same contract as the
 * Python pack: every route candidate is a found route (facts worked out here, `lang: "ruby"`) or a coverage entry with a
 * reason; nothing read leaves the machine (paths and names stay in the local handle map).
 *
 * Guards are read from the callback chain exactly: ApplicationController → … → the controller, `before_action` /
 * `skip_before_action` with literal `only:` / `except:` lists applied in order (a re-declaration replaces, a skip
 * removes), concerns' `included do` blocks, filter methods resolved to their bodies. Anything that cannot be read (a
 * superclass or concern not in the repo, a non-literal `only:`, an `if:` / `unless:` condition, a constraints lambda)
 * blocks a "none" and never gives a guard.
 */
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method } from "../../summary-v1.ts";
import { LIMITS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import { lineAt, literalAt } from "../../source.ts";
import { closeWithin, prepareRb, splitTop, stmtEnd } from "./source.ts";
import type { RbBlock, RbLiteral, RbSource } from "./source.ts";
import { RB_RATE_GEMS, rbAppFacts, rbDepTags, rbLayout, readGems } from "./manifest.ts";
import { STRENGTH, classifyText, namedKind, rbHandlerFacts } from "./facts.ts";
import type { GuardKind, RbGuard, RbSignals } from "./facts.ts";

export interface RbMapResult {
  detected: boolean;
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  app: AppFacts | null;
  /** wire dependency tags (schema-v1 DEPS members). */
  depTags: string[];
  rateLimitAnywhere: boolean;
}

/** routes generated across the pack before the rest is listed as not understood (node.ts uses the same bound). */
const MAX_EXPANDED = LIMITS.maxRoutes * 2;
const MAX_DEPTH = 16;
const MAX_DRAW = 4;
const MAX_SEGS = 32;
const RAILS_ROOTS = new Set(["ActionController::Base", "ActionController::API", "ActionController::Metal"]);
/** framework modules that add helpers but no callback. */
const BENIGN_INCLUDE = /^(?:Pundit(?:::Authorization)?|CanCan::ControllerAdditions|Devise::Controllers::Helpers|ActionController::\w{1,60}|AbstractController::\w{1,60}|ActionView::\w{1,60}|Pagy::\w{1,40}|Rails::\w{1,60})$/;
const AUTHISH_CONST = /auth|Auth|login|Login|session|Session|token|Token|secur|Secur|guard|Guard|protect|Protect|permission|Permission|admin|Admin|jwt|JWT|ApiKey|api_key|Signed|signed/;
/** framework callbacks that never refuse an unsigned-in caller (CSRF is not sign-in). */
const CLEAR_CALLBACKS = /^(?:verify_authenticity_token|verify_same_origin_request|set_paper_trail_whodunnit)$/;
const BEFORE = new Set(["before_action", "prepend_before_action", "append_before_action", "before_filter", "prepend_before_filter", "append_before_filter", "around_action"]);
const SKIP = new Set(["skip_before_action", "skip_before_filter", "skip_action_callback", "skip_around_action"]);
const VERB: Record<string, Method> = { get: "GET", post: "POST", put: "PUT", patch: "PATCH", delete: "DELETE" };
const MAYBE: RbGuard = { kind: "maybe", weak: true };

/* ------------------------------------------------------------------ files ------------------------------------------------------------------ */

interface Def { name: string; start: number; end: number; file: RbFile }
interface Stmt { head: string; start: number; argsFrom: number; argsTo: number; block: RbBlock | null; line: number }
interface ClassInfo { key: string; file: RbFile; block: RbBlock; ns: string[]; superName: string | null; isModule: boolean; defs: Map<string, Def>; stmts: Stmt[]; included: Stmt[] | null }
interface RbFile { path: string; src: RbSource; defs: Def[]; classes: ClassInfo[] }

const HEAD_CLASS = /^(class|module)[ \t]+(:{0,2}[A-Z]\w{0,80}(?:::[A-Z]\w{0,80}){0,8})(?:[ \t]*<[ \t]*(:{0,2}[A-Z]\w{0,80}(?:::[A-Z]\w{0,80}){0,8}))?/;

function indexFile(f: RepoFile): RbFile {
  const src = prepareRb(f.text);
  const rf: RbFile = { path: f.path, src, defs: [], classes: [] };
  if (!src.blocksOk) return rf;
  const clsAt: (ClassInfo | null)[] = [];
  const owner = (p: number): ClassInfo | null => {
    // the nearest enclosing class / module (a def inside a def or a block belongs to no class body)
    for (let k = p; k >= 0; k = src.blocks[k].parent) {
      const w = src.blocks[k].word;
      if (w === "class" || w === "module") { if (clsAt[k]) return clsAt[k]; continue; }
      if (w === "def") return null;
    }
    return null;
  };
  src.blocks.forEach((b, idx) => {
    clsAt[idx] = null;
    if (b.word === "class" || b.word === "module") {
      const m = HEAD_CLASS.exec(src.masked.slice(b.start, b.start + 400));
      if (!m) return; // class << self
      const outer = owner(b.parent);
      const own = m[2].replace(/^::/, "");
      const key = outer && !m[2].startsWith("::") ? `${outer.key}::${own}` : own;
      const c: ClassInfo = { key, file: rf, block: b, ns: key.split("::").slice(0, -1), superName: m[3] ? m[3].replace(/^::/, "") : null, isModule: b.word === "module", defs: new Map(), stmts: [], included: null };
      clsAt[idx] = c;
      rf.classes.push(c);
    } else if (b.word === "def") {
      const m = /^def[ \t]+(?:self\.)?([A-Za-z_]\w{0,80}[?!=]?)/.exec(src.masked.slice(b.start, b.start + 120));
      if (!m) return;
      const d: Def = { name: m[1], start: b.start, end: b.end, file: rf };
      rf.defs.push(d);
      const c = owner(b.parent);
      if (c && !c.defs.has(d.name)) c.defs.set(d.name, d);
    }
  });
  for (const c of rf.classes) {
    c.stmts = statements(rf, stmtEnd(src.masked, c.block.start), innerEnd(rf, c.block));
    const inc = c.stmts.find((s) => s.head === "included" && s.block);
    if (inc) c.included = statements(rf, inc.block!.start + 2, innerEnd(rf, inc.block!));
  }
  return rf;
}

/** end of a block's body (before its `end`). */
function innerEnd(rf: RbFile, b: RbBlock): number {
  return rf.src.masked.slice(b.end - 3, b.end) === "end" ? b.end - 3 : b.end;
}

function firstBlockFrom(blocks: RbBlock[], from: number): number {
  let lo = 0, hi = blocks.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (blocks[mid].start < from) lo = mid + 1; else hi = mid; }
  return lo;
}

/** Statements at one level of masked[from, to): keyword blocks (if / unless / case …) are transparent; def / class /
 *  module bodies are skipped; a statement's own `do` block is attached and skipped. */
function statements(rf: RbFile, from: number, to: number): Stmt[] {
  const { masked, blocks } = rf.src;
  const out: Stmt[] = [];
  let k = from;
  let bi = firstBlockFrom(blocks, from);
  while (k < to && out.length < 20_000) {
    while (k < to && /[\s;|]/.test(masked[k])) k++;
    if (k >= to) break;
    while (bi < blocks.length && blocks[bi].start < k) bi++;
    const b0 = bi < blocks.length && blocks[bi].start === k ? blocks[bi] : null;
    if (b0 && (b0.word === "def" || b0.word === "class" || b0.word === "module")) { k = Math.max(k + 1, b0.end); continue; }
    let e = stmtEnd(masked, k);
    if (e > to) e = to;
    let blk: RbBlock | null = null;
    for (let j = bi; j < blocks.length && blocks[j].start < e; j++) if (blocks[j].word === "do") blk = blocks[j];
    const hm = /^([A-Za-z_]\w{0,63}[?!]?)/.exec(masked.slice(k, k + 66));
    const head = hm ? hm[1] : "";
    if (head === "end") { k += 3; continue; }
    out.push({ head, start: k, argsFrom: k + head.length, argsTo: blk ? blk.start : e, block: blk, line: lineAt(rf.src, k) });
    k = Math.max(k + 1, blk ? Math.max(e, blk.end) : e);
  }
  return out;
}

/* ------------------------------------------------------------------ arguments ------------------------------------------------------------------ */

type Val = { t: "sym" | "str"; v: string } | { t: "list"; v: string[] } | { t: "dyn"; raw: string } | { t: "bool"; v: boolean };
interface Arg { key: string | null; pathKey: Val | null; val: Val; start: number; end: number }

function parseVal(rf: RbFile, a: number, b: number, depth = 0): Val {
  const m = rf.src.masked;
  while (a < b && /\s/.test(m[a])) a++;
  while (b > a && /\s/.test(m[b - 1])) b--;
  if (a >= b) return { t: "dyn", raw: "" };
  const head = m.slice(a, Math.min(b, a + 120));
  if (b - a <= 80) { const s = /^:([A-Za-z_]\w*[?!]?)$/.exec(m.slice(a, b)); if (s) return { t: "sym", v: s[1] }; }
  if (m[a] === ":" && (m[a + 1] === '"' || m[a + 1] === "'")) {
    const l = literalAt(rf.src, a + 1) as RbLiteral | null;
    return l && l.end === b && !l.hasExpr ? { t: "sym", v: l.value } : { t: "dyn", raw: head };
  }
  const l = literalAt(rf.src, a) as RbLiteral | null;
  if (l && l.start === a && l.end === b) {
    if (l.hasExpr) return { t: "dyn", raw: head };
    if (l.kind === "words" || l.kind === "symbols") return { t: "list", v: l.value.split(/\s+/).filter(Boolean).slice(0, 200) };
    if (l.kind === "str") return { t: "str", v: l.value };
    return { t: "dyn", raw: head };
  }
  if (m[a] === "[" && m[b - 1] === "]" && depth < 4) {
    const items = splitTop(m, a + 1, b - 1).slice(0, 200).map((s) => parseVal(rf, s.start, s.end, depth + 1));
    const out: string[] = [];
    for (const it of items) { if (it.t === "sym" || it.t === "str") out.push(it.v); else return { t: "dyn", raw: head }; }
    return { t: "list", v: out };
  }
  if (head === "true" || head === "false") return { t: "bool", v: head === "true" };
  return { t: "dyn", raw: head };
}

function parseArgs(rf: RbFile, from: number, to: number): Arg[] {
  const m = rf.src.masked;
  let a = from;
  while (a < to && /\s/.test(m[a])) a++;
  if (m[a] === "(") { const c = closeWithin(m, a, to); if (c > 0 && m.slice(c, to).trim() === "") { a++; to = c - 1; } }
  const out: Arg[] = [];
  for (const s of splitTop(m, a, to).slice(0, 64)) {
    let p = s.start;
    while (p < s.end && /\s/.test(m[p])) p++;
    const head = m.slice(p, Math.min(s.end, p + 80));
    let km = /^([A-Za-z_]\w{0,63}[?!]?):(?!:)\s*/.exec(head) ?? /^:([A-Za-z_]\w{0,63}[?!]?)\s*=>\s*/.exec(head);
    if (km) { out.push({ key: km[1], pathKey: null, val: parseVal(rf, p + km[0].length, s.end), start: p, end: s.end }); continue; }
    let arrow = -1, depth = 0;
    for (let k = p; k < s.end - 1; k++) {
      const c = m[k];
      if (c === "(" || c === "[" || c === "{") depth++;
      else if (c === ")" || c === "]" || c === "}") depth--;
      else if (depth === 0 && c === "=" && m[k + 1] === ">") { arrow = k; break; }
    }
    if (arrow > 0) { out.push({ key: null, pathKey: parseVal(rf, p, arrow), val: parseVal(rf, arrow + 2, s.end), start: p, end: s.end }); continue; }
    out.push({ key: null, pathKey: null, val: parseVal(rf, p, s.end), start: p, end: s.end });
  }
  return out;
}

const opt = (args: Arg[], k: string): Val | undefined => args.find((a) => a.key === k)?.val;
const positional = (args: Arg[]) => args.filter((a) => a.key === null && !a.pathKey);
const str = (v: Val | undefined): string | null => (v && (v.t === "sym" || v.t === "str") ? v.v : null);
const list = (v: Val | undefined): string[] | null => (!v ? null : v.t === "list" ? v.v : v.t === "sym" || v.t === "str" ? [v.v] : null);
const constName = (v: Val): string | null => (v.t === "dyn" && /^:{0,2}[A-Z]\w{0,60}(?:::[A-Z]\w{0,60}){0,6}$/.test(v.raw) ? v.raw.replace(/^::/, "") : null);

/** "yes" / "no" / "maybe": does a callback with these options run for `action`? */
function applies(args: Arg[], action: string): "yes" | "no" | "maybe" {
  const unless = opt(args, "unless");
  const cond = !!opt(args, "if") || (!!unless && !(unless.t === "sym" && unless.v === "devise_controller?"));
  const only = opt(args, "only"), except = opt(args, "except");
  if (only && except) return "maybe";
  if (only) { const l = list(only); if (!l) return "maybe"; return l.includes(action) ? (cond ? "maybe" : "yes") : "no"; }
  if (except) { const l = list(except); if (!l) return "maybe"; return l.includes(action) ? "no" : cond ? "maybe" : "yes"; }
  return cond ? "maybe" : "yes";
}

const text = (rf: RbFile, a: number, b: number) => ({ code: rf.src.code.slice(a, b), masked: rf.src.masked.slice(a, b) });
const defText = (d: Def) => text(d.file, d.start, d.end);

/* ------------------------------------------------------------------ the pack ------------------------------------------------------------------ */

interface Ctx {
  files: Map<string, RbFile>;
  classes: Map<string, ClassInfo[]>;
  sig: RbSignals;
  globals: RbGuard[];
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  count: number;
  cut: Set<string>;
}

export function mapRuby(files: RepoFile[]): RbMapResult {
  const names = readGems(files);
  const depTags = rbDepTags(names);
  const lay = rbLayout(files, names);
  const detected = lay.rails || lay.sinatra;
  if (!detected) return { detected, found: [], uncovered: [], app: null, depTags, rateLimitAnywhere: false };
  const rfs = files.filter((f) => f.path.endsWith(".rb")).map(indexFile);
  const app = rbAppFacts(files, names);
  const rateLimitAnywhere = [...names].some((n) => RB_RATE_GEMS.test(n)) || rfs.some((f) => /\bRack::Attack\b|\bRack::Throttle\b|\bthrottle\b/.test(f.src.code));
  const ctx: Ctx = {
    files: new Map(rfs.map((f) => [f.path, f])), classes: new Map(), sig: { globalRateLimit: false, rateLimitAnywhere },
    globals: [], found: [], uncovered: [], count: 0, cut: new Set(),
  };
  for (const f of rfs) for (const c of f.classes) { const l = ctx.classes.get(c.key) ?? []; l.push(c); ctx.classes.set(c.key, l); }
  // an auth-like Rack middleware (config.middleware.use X) MAY guard every route
  for (const f of rfs) {
    for (const m of f.src.masked.matchAll(/\bmiddleware\.(?:use|insert_before|insert_after|insert)\s*\(?\s*([A-Z]\w{0,60}(?:::[A-Z]\w{0,60}){0,6})/g)) {
      if (AUTHISH_CONST.test(m[1]) && !/^(?:ActionDispatch::Session::\w+|Rack::Session::\w+|ActionDispatch::Cookies)$/.test(m[1])) ctx.globals.push(MAYBE);
    }
  }

  if (lay.rails) {
    for (const f of rfs) {
      if (!/(^|\/)config\/routes\.rb$/.test(f.path) || !/\.routes\.draw\b/.test(f.src.masked)) continue;
      const root = f.path.slice(0, f.path.length - "config/routes.rb".length);
      const appRb = ctx.files.get(`${root}config/application.rb`);
      const rc: RailsCtx = { root, apiOnly: !!appRb && /\bconfig\.api_only\s*=\s*true\b/.test(appRb.src.masked), concerns: new Map(), drawing: [f.path] };
      const scope: Scope = { path: [], ns: [], mod: [], ctrl: null, res: null, mode: "nest", guards: [], dynamic: false, shallow: false };
      walkRoutes(ctx, rc, f, 0, f.src.masked.length, scope, 0);
    }
  }
  if (lay.sinatra) for (const f of rfs) mapSinatraFile(ctx, f, rfs);
  return { detected, found: ctx.found, uncovered: ctx.uncovered, app, depTags, rateLimitAnywhere };
}

function cover(ctx: Ctx, file: string, line: number, reason: CoverageReason, method?: string): void {
  ctx.uncovered.push(method ? { file, line, reason, method } : { file, line, reason });
}

function segsOf(path: string): string[] {
  let p = path;
  for (let k = 0; k < 8 && p.includes("("); k++) p = p.replace(/\([^()]{0,200}\)/g, "");
  return p.split("/").filter((s) => s !== "").slice(0, MAX_SEGS);
}

/** push a route with its facts; past the expansion cap, list the statement as not understood instead. */
function emit(ctx: Ctx, at: { file: string; line: number }, method: Method, segs: string[], h: {
  code: string; masked: string; extraCode: string; extraMasked: string; guards: RbGuard[]; bodyKnown: boolean; rateYes: boolean; authz: boolean;
}): void {
  if (ctx.count >= MAX_EXPANDED) {
    const k = `${at.file}\0${at.line}`;
    if (!ctx.cut.has(k)) { ctx.cut.add(k); cover(ctx, at.file, at.line, "mount_unresolved", method); }
    return;
  }
  ctx.count++;
  const shape = shapeOf(segs);
  const params = segs.filter((s) => s.startsWith(":") || s.startsWith("*")).map((s) => s.slice(1)).filter((s) => /^\w{1,64}$/.test(s));
  const facts = rbHandlerFacts({ method, shape, segments: segs, params, ...h, guards: [...h.guards, ...ctx.globals] }, ctx.sig);
  ctx.found.push({ file: at.file, line: at.line, method, segments: segs, code: h.code, masked: h.masked, wrappers: "", imports: [], bodyKnown: h.bodyKnown, facts, lang: "ruby" });
}

/** guard helpers a body calls (bare `name` / `name!` / `name(...)` calls resolved through `find`); clear helpers are
 *  folded into the extra text (strong params, loaders). One level deep, capped. */
function helperCalls(masked: string, find: (n: string) => Def | null, self: string): { guards: RbGuard[]; code: string; masked: string } {
  const guards: RbGuard[] = [];
  let code = "", mk = "";
  const seen = new Set<string>();
  for (const m of masked.matchAll(/(?<![.:@$\w])([a-z_]\w{0,60}[?!]?)(?![\w:])/g)) {
    const n = m[1];
    if (n === self || seen.has(n)) continue;
    seen.add(n);
    if (seen.size > 256) break;
    const d = find(n);
    if (!d) continue;
    const t = defText(d);
    const k = strongest(classifyText(t.masked, t.code), namedKind(n));
    if (k === "clear") { code += "\n" + t.code; mk += "\n" + t.masked; } else guards.push({ kind: k, weak: k === "maybe" });
  }
  return { guards, code, masked: mk };
}

/** a body's kind beats a name only when the body proves a guard; otherwise a conventional guard name counts. */
function strongest(body: GuardKind, named: GuardKind | null): GuardKind {
  if (STRENGTH[body] >= STRENGTH.session) return body;
  return named ?? body;
}

/* ------------------------------------------------------------------ Rails: controllers ------------------------------------------------------------------ */

function resolveConst(ctx: Ctx, name: string, ns: string[], near: string): ClassInfo | null {
  for (let i = ns.length; i >= 0; i--) {
    const l = ctx.classes.get([...ns.slice(0, i), name].join("::"));
    if (l && l.length) return l.find((c) => c.file.path.startsWith(near)) ?? l[0];
  }
  return null;
}

interface Chain { guards: RbGuard[]; extraCode: string; extraMasked: string; rate: boolean; authz: boolean; find: (n: string) => Def | null }

function chainFor(ctx: Ctx, cls: ClassInfo, action: string, root: string): Chain {
  const lineage: ClassInfo[] = [];
  let unknown = false;
  const seen = new Set<string>();
  for (let c: ClassInfo | null = cls; c;) {
    if (seen.has(c.key) || lineage.length >= 16) { unknown = true; break; }
    seen.add(c.key);
    lineage.unshift(c);
    const sup = c.superName;
    if (!sup) { unknown = true; break; }
    if (RAILS_ROOTS.has(sup)) break;
    const p = resolveConst(ctx, sup, c.ns, root);
    if (!p) { unknown = true; break; }
    c = p;
  }
  const scopes: Map<string, Def>[] = [];
  const active = new Map<string, { weak: boolean; inline: { code: string; masked: string } | null; kind?: GuardKind }>();
  let rate = false, authz = false, weakInclude = false, dyn = 0;
  const run = (c: ClassInfo, stmts: Stmt[], depth: number, mods: Map<string, Def>[]) => {
    for (const s of stmts) {
      const h = s.head;
      if (h === "include" || h === "prepend") {
        for (const a of positional(parseArgs(c.file, s.argsFrom, s.argsTo))) {
          const nm = constName(a.val);
          if (!nm) continue;
          const m = resolveConst(ctx, nm, c.ns, root);
          if (m && m.isModule && depth < 4) { mods.push(m.defs); if (m.included) run(m, m.included, depth + 1, mods); }
          else if (!m && !BENIGN_INCLUDE.test(nm) && AUTHISH_CONST.test(nm)) weakInclude = true;
        }
        continue;
      }
      const isBefore = BEFORE.has(h), isSkip = SKIP.has(h);
      if (!isBefore && !isSkip && h !== "allow_unauthenticated_access" && h !== "http_basic_authenticate_with" && h !== "rate_limit"
        && h !== "load_and_authorize_resource" && h !== "authorize_resource") continue;
      const args = parseArgs(c.file, s.argsFrom, s.argsTo);
      const ap = applies(args, action);
      if (h === "rate_limit") { if (ap === "yes") rate = true; continue; }
      if (h === "load_and_authorize_resource" || h === "authorize_resource") { if (ap !== "no") authz = true; continue; }
      if (h === "http_basic_authenticate_with") { if (ap !== "no") active.set("#basic", { weak: ap === "maybe", inline: null, kind: "session" }); continue; }
      const names: string[] = [];
      const inlines: { code: string; masked: string }[] = [];
      if (h === "allow_unauthenticated_access") names.push("require_authentication");
      for (const a of positional(args)) {
        const n = str(a.val);
        if (n !== null) names.push(n);
        else if (isBefore && a.val.t === "dyn" && /^(?:->|lambda\b|proc\b|\{)/.test(a.val.raw)) inlines.push(text(c.file, a.start, a.end));
        else if (isBefore) active.set(`#dyn${dyn++}`, { weak: true, inline: null, kind: "maybe" });
      }
      if (isBefore && s.block) inlines.push(text(c.file, s.block.start, s.block.end));
      if (isSkip || h === "allow_unauthenticated_access") {
        for (const n of names) {
          if (ap === "yes") active.delete(n);
          else if (ap === "maybe") { const x = active.get(n); if (x) x.weak = true; }
        }
        continue;
      }
      for (const n of names) { if (ap === "no") active.delete(n); else active.set(n, { weak: ap === "maybe", inline: null }); }
      if (ap !== "no") for (const t of inlines) active.set(`#inline${dyn++}`, { weak: ap === "maybe", inline: t });
    }
  };
  for (const c of lineage) { const mods: Map<string, Def>[] = []; run(c, c.stmts, 0, mods); scopes.push(...mods, c.defs); }
  const find = (n: string): Def | null => { for (let i = scopes.length - 1; i >= 0; i--) { const d = scopes[i].get(n); if (d) return d; } return null; };
  const guards: RbGuard[] = [];
  let extraCode = "", extraMasked = "";
  for (const [name, a] of active) {
    let kind: GuardKind;
    if (a.kind) kind = a.kind;
    else if (a.inline) kind = classifyText(a.inline.masked, a.inline.code);
    else {
      const d = find(name);
      if (d) {
        const t = defText(d);
        kind = strongest(classifyText(t.masked, t.code), namedKind(name));
        if (kind === "clear") { extraCode += "\n" + t.code; extraMasked += "\n" + t.masked; }
      } else kind = namedKind(name) ?? (CLEAR_CALLBACKS.test(name) ? "clear" : "maybe");
    }
    if (kind !== "clear") guards.push({ kind, weak: a.weak || kind === "maybe" });
  }
  if (unknown || weakInclude) guards.push(MAYBE);
  return { guards, extraCode, extraMasked, rate, authz, find };
}

/* ------------------------------------------------------------------ Rails: routes ------------------------------------------------------------------ */

interface Res { ctrl: string; member: string[]; coll: string[] }
interface Scope { path: string[]; ns: string[]; mod: string[]; ctrl: string | null; res: Res | null; mode: "nest" | "member" | "collection"; guards: RbGuard[]; dynamic: boolean; shallow: boolean }
interface RailsCtx { root: string; apiOnly: boolean; concerns: Map<string, { rf: RbFile; from: number; to: number }>; drawing: string[] }

const camel = (s: string) => s.split("_").map((w) => (w ? w[0].toUpperCase() + w.slice(1) : "")).join("");
function singular(w: string): string {
  if (w === "people") return "person";
  if (/ies$/.test(w)) return w.slice(0, -3) + "y";
  if (/(ss|x|ch|sh|ses)es$/.test(w) || /sses$/.test(w)) return w.slice(0, -2);
  if (/s$/.test(w) && !/ss$/.test(w)) return w.slice(0, -1);
  return w;
}
function plural(w: string): string {
  if (/[^aeiou]y$/.test(w)) return w.slice(0, -1) + "ies";
  if (/(s|x|ch|sh)$/.test(w)) return w + "es";
  return w + "s";
}

function railsRoute(ctx: Ctx, rc: RailsCtx, at: { file: string; line: number }, method: Method, segs: string[], ctrl: string | null, action: string | null, sc: Scope): void {
  const guards = [...sc.guards];
  let body = { code: "", masked: "" }, extraCode = "", extraMasked = "", bodyKnown = false, rate = false, authz = false;
  const cls = ctrl ? resolveConst(ctx, ctrl.replace(/^\//, "").split("/").map(camel).join("::") + "Controller", [], rc.root) : null;
  if (!cls || !action) guards.push(MAYBE);
  else {
    const ch = chainFor(ctx, cls, action, rc.root);
    guards.push(...ch.guards);
    extraCode = ch.extraCode; extraMasked = ch.extraMasked; rate = ch.rate; authz = ch.authz;
    const d = ch.find(action);
    if (d) {
      bodyKnown = true;
      body = defText(d);
      const hc = helperCalls(body.masked, ch.find, action);
      guards.push(...hc.guards);
      extraCode += hc.code; extraMasked += hc.masked;
    }
  }
  emit(ctx, at, method, segs, { ...body, extraCode, extraMasked, guards, bodyKnown, rateYes: rate, authz });
}

function walkRoutes(ctx: Ctx, rc: RailsCtx, rf: RbFile, from: number, to: number, sc: Scope, depth: number): void {
  if (!rf.src.blocksOk || depth > MAX_DEPTH) { cover(ctx, rf.path, lineAt(rf.src, from), "mount_unresolved"); return; }
  for (const s of statements(rf, from, to)) routeStmt(ctx, rc, rf, s, sc, depth);
}

function routeStmt(ctx: Ctx, rc: RailsCtx, rf: RbFile, s: Stmt, sc: Scope, depth: number): void {
  const at = { file: rf.path, line: s.line };
  const h = s.head;
  const inner = (child: Scope) => { if (s.block) walkRoutes(ctx, rc, rf, s.block.start + 2, innerEnd(rf, s.block), child, depth + 1); };
  if (h === "" || /^(?:if|unless|else|elsif|case|when|begin|while|until|for|direct|resolve|end)$/.test(h)) { if (s.block) inner({ ...sc, dynamic: true }); return; }
  if (/^[A-Z]/.test(h)) {
    const t = rf.src.masked.slice(s.start, s.start + 160);
    if (/^[A-Z]\w{0,60}(?:::[A-Z]\w{0,60}){0,4}(?:\.[a-z_]\w{0,30}){0,3}\.routes\.draw\b/.test(t)) inner(sc);
    else if (/^[A-Z]\w{0,60}(?:::[A-Z]\w{0,60}){0,4}\.routes\b/.test(t)) cover(ctx, at.file, at.line, "framework_owned");
    else if (s.block) inner({ ...sc, dynamic: true });
    return;
  }
  const args = parseArgs(rf, s.argsFrom, s.argsTo);
  const pos = positional(args);
  switch (h) {
    case "namespace": {
      const n = pos[0] ? str(pos[0].val) : null;
      const p = opt(args, "path"), md = opt(args, "module");
      if (n === null || (p && str(p) === null) || (md && str(md) === null)) { cover(ctx, at.file, at.line, "dynamic_path"); return; }
      const ps = segsOf(str(p) ?? n);
      inner({ ...sc, path: [...sc.path, ...ps], ns: [...sc.ns, ...ps], mod: [...sc.mod, ...(str(md) ?? n).split("/")], res: null, mode: "nest", ctrl: null });
      return;
    }
    case "scope": {
      const p = pos[0] ? pos[0].val : opt(args, "path");
      const md = opt(args, "module"), c = opt(args, "controller");
      if ((p && str(p) === null) || (md && str(md) === null) || (c && str(c) === null)) { cover(ctx, at.file, at.line, "dynamic_path"); return; }
      const ps = p ? segsOf(str(p)!) : [];
      const cons = opt(args, "constraints");
      inner({ ...sc, path: [...sc.path, ...ps], ns: [...sc.ns, ...ps], mod: md ? [...sc.mod, ...str(md)!.split("/")] : sc.mod, ctrl: c ? str(c) : sc.ctrl,
        guards: cons && cons.t === "dyn" && !cons.raw.startsWith("{") ? [...sc.guards, MAYBE] : sc.guards });
      return;
    }
    case "controller": {
      const c = pos[0] ? str(pos[0].val) : null;
      if (c === null) { cover(ctx, at.file, at.line, "dynamic_path"); return; }
      inner({ ...sc, ctrl: c });
      return;
    }
    case "constraints": {
      // a hash of literal constraints (subdomain:, id: /\d+/) only narrows matching; a lambda or class MAY guard
      inner({ ...sc, guards: pos.length ? [...sc.guards, MAYBE] : sc.guards });
      return;
    }
    case "defaults": case "unauthenticated": case "with_options": case "format": inner(sc); return;
    case "authenticate": case "authenticated": {
      const scopeName = pos[0] ? str(pos[0].val) : "user";
      const lam = pos.find((a) => a.val.t === "dyn");
      let kind: GuardKind = scopeName !== null && /admin/.test(scopeName) ? "admin" : "session";
      if (lam) { const t = text(rf, lam.start, lam.end); if (/\badmin\?|\bis_admin\b|\bsuperuser\?|\bstaff\?/.test(t.masked)) kind = "admin"; }
      inner({ ...sc, guards: [...sc.guards, { kind, weak: false }] });
      return;
    }
    case "concern": { const n = pos[0] ? str(pos[0].val) : null; if (n !== null && s.block) rc.concerns.set(n, { rf, from: s.block.start + 2, to: innerEnd(rf, s.block) }); return; }
    case "concerns": { for (const n of list(pos[0]?.val) ?? []) useConcern(ctx, rc, n, sc, depth, at); return; }
    case "draw": {
      const n = pos[0] ? str(pos[0].val) : null;
      const target = n === null ? null : ctx.files.get(`${rc.root}config/routes/${n}.rb`);
      if (!target || rc.drawing.length > MAX_DRAW || rc.drawing.includes(target.path)) { cover(ctx, at.file, at.line, "mount_unresolved"); return; }
      rc.drawing.push(target.path);
      walkRoutes(ctx, rc, target, 0, target.src.masked.length, sc, depth + 1);
      rc.drawing.pop();
      return;
    }
    case "devise_for": case "devise_scope": case "use_doorkeeper": case "mount_devise_token_auth_for": case "passwordless_for":
      cover(ctx, at.file, at.line, "framework_owned"); return;
    case "mount": cover(ctx, at.file, at.line, "mount_unresolved"); return;
    case "member": case "collection": {
      if (!sc.res) { inner({ ...sc, dynamic: true }); return; }
      inner({ ...sc, path: h === "member" ? sc.res.member : sc.res.coll, mode: h });
      return;
    }
    case "resources": case "resource": resources(ctx, rc, rf, s, sc, depth, args, h === "resources"); return;
    case "root": {
      if (sc.dynamic) { cover(ctx, at.file, at.line, "dynamic_path", "GET"); return; }
      const to = str(pos[0]?.val) ?? str(opt(args, "to"));
      const [c, a] = to && to.includes("#") ? to.split("#", 2) : [str(opt(args, "controller")), str(opt(args, "action")) ?? "index"];
      railsRoute(ctx, rc, at, "GET", sc.path, c ? [...sc.mod, c].join("/") : null, a, sc);
      return;
    }
    case "get": case "post": case "put": case "patch": case "delete": case "match": case "head": case "options":
      verbRoute(ctx, rc, s, at, h, args, sc); return;
    default:
      if (s.block) inner({ ...sc, dynamic: true }); // a loop or helper call that generates routes: each one is listed
  }
}

function useConcern(ctx: Ctx, rc: RailsCtx, name: string, sc: Scope, depth: number, at: { file: string; line: number }): void {
  const c = rc.concerns.get(name);
  if (!c || depth > MAX_DEPTH) { cover(ctx, at.file, at.line, "mount_unresolved"); return; }
  walkRoutes(ctx, rc, c.rf, c.from, c.to, sc, depth + 1);
}

function resources(ctx: Ctx, rc: RailsCtx, rf: RbFile, s: Stmt, sc: Scope, depth: number, args: Arg[], many: boolean): void {
  const at = { file: rf.path, line: s.line };
  const pos = positional(args);
  const names = pos.map((a) => str(a.val));
  const only = opt(args, "only"), except = opt(args, "except");
  if (sc.dynamic || !names.length || names.some((n) => n === null) || (only && !list(only)) || (except && !list(except))
    || ["path", "controller", "module", "param"].some((k) => { const v = opt(args, k); return v !== undefined && str(v) === null; })) {
    cover(ctx, at.file, at.line, "dynamic_path");
    return;
  }
  for (const name of names as string[]) {
    const ps = segsOf(str(opt(args, "path")) ?? name);
    const ctrlName = str(opt(args, "controller")) ?? (many ? name : plural(name));
    const md = str(opt(args, "module"));
    const ctrl = [...sc.mod, ...(md ? md.split("/") : []), ctrlName].join("/");
    const param = str(opt(args, "param")) ?? "id";
    let actions = many ? ["index", "create", "new", "edit", "show", "update", "destroy"] : ["create", "new", "edit", "show", "update", "destroy"];
    if (rc.apiOnly) actions = actions.filter((a) => a !== "new" && a !== "edit");
    const ol = list(only), el = list(except);
    if (ol) actions = actions.filter((a) => ol.includes(a));
    if (el) actions = actions.filter((a) => !el.includes(a));
    const shallowOpt = opt(args, "shallow");
    const shallow = sc.shallow || (shallowOpt?.t === "bool" && shallowOpt.v);
    const base = [...sc.path, ...ps];
    const member = many ? (shallow && sc.res ? [...sc.ns, ...ps, `:${param}`] : [...base, `:${param}`]) : base;
    const R: Record<string, [Method[], string[]]> = {
      index: [["GET"], base], create: [["POST"], base], new: [["GET"], [...base, "new"]], edit: [["GET"], [...member, "edit"]],
      show: [["GET"], member], update: [["PATCH", "PUT"], member], destroy: [["DELETE"], member],
    };
    for (const a of actions) for (const m of R[a][0]) railsRoute(ctx, rc, at, m, R[a][1], ctrl, a, sc);
    const child: Scope = { ...sc, path: many ? [...base, `:${singular(name)}_id`] : base, res: { ctrl, member, coll: base }, mode: "nest", ctrl: null, shallow: !!shallow };
    for (const c of list(opt(args, "concerns")) ?? []) useConcern(ctx, rc, c, child, depth, at);
    if (s.block) walkRoutes(ctx, rc, rf, s.block.start + 2, innerEnd(rf, s.block), child, depth + 1);
  }
}

function verbRoute(ctx: Ctx, rc: RailsCtx, s: Stmt, at: { file: string; line: number }, h: string, args: Arg[], sc: Scope): void {
  let methods: Method[] = [];
  const bad: string[] = [];
  if (h === "match") {
    const via = opt(args, "via");
    const l = list(via);
    if (!via || !l) { cover(ctx, at.file, at.line, via ? "dynamic_method" : "any_method"); return; }
    if (l.includes("all")) { cover(ctx, at.file, at.line, "any_method"); return; }
    for (const v of l) { const m = VERB[v.toLowerCase()]; if (m) methods.push(m); else bad.push(v.toUpperCase()); }
  } else if (h === "head" || h === "options") bad.push(h.toUpperCase());
  else methods = [VERB[h]];
  for (const b of bad) cover(ctx, at.file, at.line, "unsupported_method", b.slice(0, 16));
  if (!methods.length) return;
  const pair = args.find((a) => a.pathKey);
  const first = positional(args)[0];
  let path: string | null = null, symName: string | null = null, to = str(opt(args, "to"));
  if (pair) { path = str(pair.pathKey!); if (pair.val.t === "str") to = pair.val.v; else if (pair.val.t !== "sym") to = null; }
  else if (first) { if (first.val.t === "str") path = first.val.v; else if (first.val.t === "sym") { path = first.val.v; symName = first.val.v; } }
  const toVal = pair ? pair.val : opt(args, "to");
  const dynamicPath = sc.dynamic || path === null || (first && first.val.t === "dyn") || (pair && pair.pathKey!.t === "dyn");
  if (dynamicPath) { for (const m of methods) cover(ctx, at.file, at.line, "dynamic_path", m); return; }
  if (toVal && toVal.t === "dyn") { for (const m of methods) cover(ctx, at.file, at.line, /^redirect\b/.test(toVal.raw) ? "framework_owned" : "mount_unresolved", m); return; }
  const on = str(opt(args, "on"));
  const mode = on === "member" || on === "collection" ? on : sc.mode;
  const prefix = sc.res ? (mode === "member" ? sc.res.member : mode === "collection" ? sc.res.coll : sc.path) : sc.path;
  const segs = [...prefix, ...segsOf(path!)].slice(0, MAX_SEGS);
  const lits = segsOf(path!).filter((x) => !/^[:*]/.test(x));
  let ctrl: string | null = null, action: string | null = str(opt(args, "action"));
  if (to && to.includes("#")) { const [c, a] = to.split("#", 2); ctrl = c.startsWith("/") ? c.slice(1) : [...sc.mod, c].join("/"); action = a || action; }
  else if (str(opt(args, "controller"))) ctrl = [...sc.mod, str(opt(args, "controller"))!].join("/");
  else if (sc.res) ctrl = sc.res.ctrl;
  else if (sc.ctrl) ctrl = [...sc.mod, sc.ctrl].join("/");
  else if (lits.length >= 2) { ctrl = [...sc.mod, lits[lits.length - 2]].join("/"); action = action ?? lits[lits.length - 1]; }
  if (!action) action = symName ?? (to && !to.includes("#") ? to : lits[lits.length - 1] ?? null);
  if (action) action = action.replace(/-/g, "_");
  for (const m of methods) railsRoute(ctx, rc, at, m, segs, ctrl, action, sc);
}

/* ------------------------------------------------------------------ Sinatra ------------------------------------------------------------------ */

const SINATRA_FILE = /^[ \t]*require[ \t(]+["']sinatra(?:\/base)?["']|<[ \t]*(?:::)?Sinatra::(?:Base|Application)\b|\bSinatra\.new\b/m;
const SINATRA_VERBS = new Set(["get", "post", "put", "patch", "delete", "head", "options", "link", "unlink"]);
interface SFilter { pattern: string[] | null | "dyn"; body: { code: string; masked: string } }

function mapSinatraFile(ctx: Ctx, rf: RbFile, all: RbFile[]): void {
  if (!rf.src.blocksOk || !SINATRA_FILE.test(rf.src.code)) return;
  const helpers = new Map<string, Def>();
  for (const f of all) if (SINATRA_FILE.test(f.src.code) || f === rf) for (const d of f.defs) if (!helpers.has(d.name)) helpers.set(d.name, d);
  const find = (n: string) => helpers.get(n) ?? null;
  const ranges: [number, number][] = [[0, rf.src.masked.length]];
  for (const c of rf.classes) if (c.superName && /^Sinatra::(?:Base|Application)$/.test(c.superName)) ranges.push([stmtEnd(rf.src.masked, c.block.start), innerEnd(rf, c.block)]);
  for (const [a, b] of ranges) {
    const globals: RbGuard[] = [];
    for (const s of statements(rf, a, b)) {
      if (s.head !== "use") continue;
      const v = positional(parseArgs(rf, s.argsFrom, s.argsTo))[0];
      const nm = v ? constName(v.val) : null;
      if (!nm) continue;
      if (/^Rack::Auth::(?:Basic|Digest::MD5)$/.test(nm)) globals.push({ kind: "session", weak: false });
      else if (AUTHISH_CONST.test(nm) && !/^Rack::Session::\w+$/.test(nm)) globals.push(MAYBE);
    }
    walkSinatra(ctx, rf, a, b, [], [], globals, find, 0);
  }
}

/** a Sinatra (Mustermann) filter pattern against a route template: "*" at the end matches the rest, ":x" one segment. */
export function sinatraMatch(pat: string[], route: string[]): "full" | "none" | "partial" {
  let i = 0;
  for (; i < pat.length; i++) {
    const p = pat[i];
    if (p === "*") { if (i !== pat.length - 1) return "partial"; return i < route.length ? "full" : "none"; }
    if (!/^:\w{1,64}$/.test(p) && /[*?()+{}|\\.]/.test(p)) return "partial";
    if (i >= route.length) return "none";
    const r = route[i];
    if (p.startsWith(":")) continue;
    if (r.startsWith(":") || r.startsWith("*")) return "partial";
    if (p !== r) return "none";
  }
  return i === route.length ? "full" : "none";
}

function walkSinatra(ctx: Ctx, rf: RbFile, from: number, to: number, prefix: string[], inherited: SFilter[], globals: RbGuard[], find: (n: string) => Def | null, depth: number): void {
  if (depth > MAX_DEPTH) { cover(ctx, rf.path, lineAt(rf.src, from), "mount_unresolved"); return; }
  const stmts = statements(rf, from, to);
  const filters = [...inherited];
  // filters apply wherever they are written in the scope, so collect them first
  for (const s of stmts) {
    if (s.head !== "before" || !s.block) continue;
    const p = positional(parseArgs(rf, s.argsFrom, s.argsTo))[0];
    const v = p ? str(p.val) : null;
    filters.push({ pattern: !p ? null : v === null || p.val.t !== "str" ? "dyn" : [...prefix, ...segsOf(v)], body: text(rf, s.block.start + 2, innerEnd(rf, s.block)) });
  }
  for (const s of stmts) {
    const at = { file: rf.path, line: s.line };
    if (s.head === "namespace" && s.block) {
      const p = positional(parseArgs(rf, s.argsFrom, s.argsTo))[0];
      const v = p && p.val.t === "str" ? p.val.v : null;
      if (v === null) { cover(ctx, at.file, at.line, "dynamic_path"); continue; }
      walkSinatra(ctx, rf, s.block.start + 2, innerEnd(rf, s.block), [...prefix, ...segsOf(v)], filters, globals, find, depth + 1);
      continue;
    }
    if (!SINATRA_VERBS.has(s.head) || !s.block) continue;
    const method = VERB[s.head];
    if (!method) { cover(ctx, at.file, at.line, "unsupported_method", s.head.toUpperCase()); continue; }
    const p = positional(parseArgs(rf, s.argsFrom, s.argsTo))[0];
    if (!p || p.val.t !== "str") { cover(ctx, at.file, at.line, "dynamic_path", method); continue; }
    const segs = [...prefix, ...segsOf(p.val.v)].slice(0, MAX_SEGS);
    const body = text(rf, s.block.start + 2, innerEnd(rf, s.block));
    const guards: RbGuard[] = [...globals];
    for (const f of filters) {
      const m = f.pattern === null ? "full" : f.pattern === "dyn" ? "partial" : sinatraMatch(f.pattern, segs);
      if (m === "none") continue;
      const hc = helperCalls(f.body.masked, find, "");
      let kind = classifyText(f.body.masked, f.body.code);
      for (const g of hc.guards) if (STRENGTH[g.kind] > STRENGTH[kind]) kind = g.kind;
      if (kind !== "clear") guards.push({ kind, weak: m === "partial" || kind === "maybe" });
    }
    const hc = helperCalls(body.masked, find, "");
    guards.push(...hc.guards);
    emit(ctx, at, method, segs, { ...body, extraCode: hc.code, extraMasked: hc.masked, guards, bodyKnown: true, rateYes: false, authz: false });
  }
}
