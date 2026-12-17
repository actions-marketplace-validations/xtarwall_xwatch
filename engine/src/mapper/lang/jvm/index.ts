/**
 * JVM language pack for the XWatch mapper: Spring MVC / WebFlux annotated controllers (Java and Kotlin, with Spring
 * Security's `authorizeHttpRequests` URL rules and method annotations) and Ktor routing (`routing { }`, `route()`,
 * `authenticate { }`, `fun Route.x()` extensions). Reads source text only; compiles nothing, runs nothing, no network.
 *
 * Output is the same as the other finders: FoundRoute (facts already worked out) and CoverageEntry for every route
 * candidate it could not summarise, so the mapper's invariant "every route summarised or listed as not understood"
 * holds. Schema v1 has no JVM framework names, so the app facts say framework "unknown".
 */
import type { RepoFile } from "../../files.ts";
import type { CoverageEntry, CoverageReason, FoundRoute } from "../../types.ts";
import type { AppFacts, Method } from "../../summary-v1.ts";
import { METHODS } from "../../summary-v1.ts";
import { shapeOf } from "../../facts.ts";
import { literalAt, lineAt } from "../../source.ts";
import { prepareJvm, jvmClose, jvmArgs } from "./source.ts";
import type { JvmSource } from "./source.ts";
import { readJvmManifests, jvmDepTags, jvmLayout, jvmAppFacts, JVM_RATE_PKGS } from "./manifest.ts";
import { jvmHandlerFacts, JVM_RATE } from "./facts.ts";
import type { Decision, JvmSignals } from "./facts.ts";

export interface JvmMapResult {
  detected: boolean;
  found: FoundRoute[];
  uncovered: CoverageEntry[];
  app: AppFacts | null;
  /** wire dependency tags (DEPS members). */
  depTags: string[];
}

const JVM_SRC = /\.(java|kt)$/;
/** Ktor extension functions walked in one map (each call re-walks a body): past it, the rest read as unresolved. */
const WALK_BUDGET = 5000;

interface Span { start: number; end: number }
interface JFile { path: string; src: JvmSource; kotlin: boolean; imports: string[] }
interface Anno { name: string; at: number; end: number; args: Span | null }
interface Decl { annos: Anno[]; start: number; kind: "class" | "fun" | "other"; header: Span; params: Span | null; body: Span | null; end: number }

const isWord = (c: string | undefined) => !!c && /[\w$]/.test(c);
const skipWs = (m: string, k: number, end: number) => { while (k < end && /\s/.test(m[k])) k++; return k; };

function indexFile(f: RepoFile): JFile {
  const kotlin = f.path.endsWith(".kt");
  const src = prepareJvm(f.text, kotlin);
  const imports = [...src.masked.matchAll(/^[ \t]*import[ \t]+(?:static[ \t]+)?([\w.]+)/gm)].map((m) => m[1]);
  return { path: f.path, src, kotlin, imports };
}

/* ------------------------------------------------------------------ declarations ------------------------------------------------------------------ */

/** Annotated declarations directly inside [start, end) (nested bodies are jumped through the bracket table). */
function scanDecls(jf: JFile, start: number, end: number): Decl[] {
  const m = jf.src.masked;
  const out: Decl[] = [];
  for (let i = start; i < end;) {
    const c = m[i];
    if (c === "(" || c === "[" || c === "{") { const e = jvmClose(jf.src, i); if (e < 0 || e > end) return out; i = e; continue; }
    if (c === "@" && /[A-Za-z_]/.test(m[i + 1] ?? "") && !isWord(m[i - 1])) {
      const annos: Anno[] = [];
      let k = i;
      for (let n = 0; n < 50; n++) {
        k = skipWs(m, k, end);
        if (m[k] !== "@" || !/[A-Za-z_]/.test(m[k + 1] ?? "")) break;
        const nm = /^@(?:(?:field|get|set|param|file|property):)?([A-Za-z_][\w.]{0,200})/.exec(m.slice(k, k + 220));
        if (!nm) break;
        let e = k + nm[0].length;
        let args: Span | null = null;
        let j = e;
        while (j < end && (m[j] === " " || m[j] === "\t")) j++;
        if (m[j] === "(") { const ce = jvmClose(jf.src, j); if (ce < 0 || ce > end) break; args = { start: j, end: ce }; e = ce; }
        annos.push({ name: nm[1].split(".").pop()!, at: k, end: e, args });
        k = e;
      }
      if (!annos.length) { i++; continue; }
      const d = parseDecl(jf, k, end);
      out.push({ annos, start: annos[0].at, ...d });
      i = Math.max(d.end, k + 1);
      continue;
    }
    i++;
  }
  return out;
}

const MEMBER_START = /^(@|fun\b|val\b|var\b|class\b|object\b|interface\b|private\b|public\b|protected\b|internal\b|override\b|suspend\b|open\b|data\b|enum\b|\}|$)/;

/** The declaration starting at `k`: kind, parameter list, body ({...} or a Kotlin `= expr`). */
function parseDecl(jf: JFile, k: number, end: number): Omit<Decl, "annos" | "start"> {
  const m = jf.src.masked;
  let params: Span | null = null;
  let kind: Decl["kind"] = "other";
  for (let j = k; j < end && j < k + 4000; j++) {
    const c = m[j];
    if (c === "(" || c === "[") {
      const e = jvmClose(jf.src, j);
      if (e < 0 || e > end) break;
      if (c === "(" && !params) {
        const before = m.slice(k, j);
        if (/\b(class|interface|enum|record|object)\s+\w+/.test(before)) kind = "class";
        else if (/\bfun\s/.test(before) || (!jf.kotlin && /\w\s*$/.test(before) && !/=/.test(before))) kind = "fun";
        params = { start: j, end: e };
      }
      j = e - 1; continue;
    }
    if (c === "{") {
      if (kind === "other" && /\b(class|interface|enum|record|object)\s+\w+/.test(m.slice(k, j))) kind = "class";
      const e = jvmClose(jf.src, j);
      if (e < 0 || e > end) break;
      return { kind, header: { start: k, end: j }, params, body: { start: j, end: e }, end: e };
    }
    if (c === ";") return { kind, header: { start: k, end: j }, params, body: null, end: j + 1 };
    if (c === "=" && m[j + 1] !== "=" && m[j - 1] !== "=" && m[j - 1] !== "!" && m[j - 1] !== "<" && m[j - 1] !== ">") {
      if (kind !== "fun") return { kind, header: { start: k, end: j }, params, body: null, end: j + 1 };
      // Kotlin expression body: to the next line that starts a new member
      let e = j + 1;
      for (; e < end; e++) {
        const ce = m[e];
        if (ce === "(" || ce === "[" || ce === "{") { const x = jvmClose(jf.src, e); if (x < 0 || x > end) { e = end; break; } e = x - 1; continue; }
        if (ce === "\n" && MEMBER_START.test(m.slice(skipWs(m, e, end), skipWs(m, e, end) + 12))) break;
      }
      return { kind, header: { start: k, end: j }, params, body: { start: j, end: e }, end: e };
    }
    if (c === "\n" && params && MEMBER_START.test(m.slice(skipWs(m, j, end), skipWs(m, j, end) + 12))) {
      return { kind, header: { start: k, end: j }, params, body: null, end: j };
    }
    if (c === "@" && j > k && /\n\s*$/.test(m.slice(Math.max(k, j - 200), j))) return { kind, header: { start: k, end: j }, params, body: null, end: j };
  }
  return { kind, header: { start: k, end: Math.min(end, k + 1) }, params, body: null, end: Math.min(end, k + 1) };
}

/* ------------------------------------------------------------------ paths ------------------------------------------------------------------ */

/** "/orders/{id}" / "{id:\\d+}" / Ktor "{id?}" "{...}" -> segments with every parameter as ":name". */
function segmentsOf(path: string): string[] {
  return path.split("/").filter((s) => s !== "").map((s) => {
    const m = /^\{\*?(\w+)\??(?::[^}]*)?\}$/.exec(s);
    if (m) return `:${m[1]}`;
    if (/[{}]/.test(s) || s === "*" || s === "**") return ":param";
    return s;
  });
}
const paramNames = (segs: string[]) => segs.filter((s) => s.startsWith(":")).map((s) => s.slice(1)).filter((s) => /^\w{1,64}$/.test(s) && s !== "param");
const joinPath = (...p: string[]) => "/" + p.map((x) => x.replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");

/** String values of an annotation value / argument: a literal, `{ "a", "b" }`, `["a"]` or `arrayOf("a")`; null when
 *  any element is not a plain literal (a constant, a property placeholder, a template). */
function literalValues(jf: JFile, s: Span): string[] | null {
  const m = jf.src.masked;
  let a = skipWs(m, s.start, s.end);
  let b = s.end;
  while (b > a && /\s/.test(m[b - 1])) b--;
  const arr = /^(arrayOf\s*\(|\{|\[)/.exec(m.slice(a, a + 10));
  if (arr) {
    const open = a + arr[0].length - 1;
    const parts = jvmArgs(jf.src, open);
    if (!parts) return null;
    const vals: string[] = [];
    for (const p of parts) { const v = literalValues(jf, p); if (!v) return null; vals.push(...v); }
    return vals;
  }
  const lit = literalAt(jf.src, a);
  if (!lit || lit.end !== b || lit.hasExpr || /\$\{|#\{/.test(lit.value)) return null;
  return [lit.value];
}

/* ------------------------------------------------------------------ Spring Security URL rules ------------------------------------------------------------------ */

interface UrlRule { methods: Method[] | null; patterns: string[] | null; decision: Decision | "deny" }

type Match = "full" | "partial" | "none";
/** An Ant / PathPattern (`/**`, `*`, `{x}`, `{*x}`) against a route template (`:x` segments). "partial" = the pattern
 *  matches some values of a path parameter only. */
export function matchPattern(pattern: string, route: string[]): Match {
  const P = pattern.split("/").filter((s) => s !== "");
  const memo = new Map<number, Match>();
  const go = (pi: number, ri: number): Match => {
    const key = pi * 1000 + ri;
    const hit = memo.get(key);
    if (hit) return hit;
    let res: Match = "none";
    if (pi === P.length) res = ri === route.length ? "full" : "none";
    else {
      const p = P[pi];
      if (p === "**" || /^\{\*\w*\}$/.test(p)) {
        const a = go(pi + 1, ri);
        const b = ri < route.length ? go(pi, ri + 1) : "none";
        res = a === "full" || b === "full" ? "full" : a === "partial" || b === "partial" ? "partial" : "none";
      } else if (ri < route.length) {
        const r = route[ri];
        const isParam = r.startsWith(":");
        if (p === "*" || /^\{\w+(:[^}]*)?\}$/.test(p)) res = go(pi + 1, ri + 1);
        else if (/[*?{]/.test(p)) {
          if (isParam) { const x = go(pi + 1, ri + 1); res = x === "none" ? "none" : "partial"; }
          else {
            const re = new RegExp("^" + p.replace(/\{\w+(:[^}]*)?\}/g, "\u0000").replace(/[.+^$()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]").replace(/\u0000/g, "[^/]+") + "$");
            res = re.test(r) ? go(pi + 1, ri + 1) : "none";
          }
        } else if (isParam) { const x = go(pi + 1, ri + 1); res = x === "none" ? "none" : "partial"; }
        else res = p === r ? go(pi + 1, ri + 1) : "none";
      }
    }
    memo.set(key, res);
    return res;
  };
  if (P.length > 40 || route.length > 40) return "partial";
  return go(0, 0);
}

const AUTHZ_CALL = /\.\s*(authorizeHttpRequests|authorizeRequests|authorizeExchange)\s*\(/g;
const MATCHER = /\b(requestMatchers|antMatchers|mvcMatchers|regexMatchers|pathMatchers|anyRequest|anyExchange)\s*\(/g;
const DECIDER = /^\s*\.\s*(permitAll|authenticated|fullyAuthenticated|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|denyAll|anonymous|access|rememberMe|not|hasIpAddress)\s*\(/;

/** The app's URL rules: null = no Spring Security in the app; "unknown" = present but not read (several chains, a
 *  `securityMatcher`, the Kotlin `http { }` DSL, or no readable rules). */
function springRules(files: JFile[], springSecurity: boolean): UrlRule[] | null | "unknown" {
  if (!springSecurity) return null;
  const sites: { jf: JFile; at: number }[] = [];
  let ambiguous = false;
  for (const jf of files) {
    const m = jf.src.masked;
    for (const c of m.matchAll(AUTHZ_CALL)) sites.push({ jf, at: c.index! + c[0].length - 1 });
    if (/\bsecurityMatchers?\s*[({]|\.requestMatchers\s*\(\s*\)\s*\.|(?<![\w.])authorize\s*\(|\bSecurityWebFilterChain\b[^\n]*\bsecurityMatcher/.test(m)) ambiguous = true;
    if (/\.\s*(authorizeHttpRequests|authorizeRequests)\s*\{/.test(m)) ambiguous = true;
  }
  if (ambiguous || sites.length !== 1) return "unknown";
  const { jf, at } = sites[0];
  const m = jf.src.masked;
  // the rule chain: the lambda inside authorizeHttpRequests(...), or (old style, no lambda) the rest of the statement
  const close = jvmClose(jf.src, at);
  if (close < 0) return "unknown";
  let region: Span = { start: at, end: close };
  if (/^\(\s*\)/.test(m.slice(at, at + 20))) {
    let e = close;
    for (; e < m.length && e < close + 20000; e++) {
      if (m[e] === "(" || m[e] === "{" || m[e] === "[") { const x = jvmClose(jf.src, e); if (x < 0) break; e = x - 1; continue; }
      if (m[e] === ";" || m[e] === "}") break;
    }
    region = { start: close, end: e };
  }
  const rules: UrlRule[] = [];
  for (const mm of m.slice(region.start, region.end).matchAll(MATCHER)) {
    const open = region.start + mm.index! + mm[0].length - 1;
    const mclose = jvmClose(jf.src, open);
    if (mclose < 0) return "unknown";
    const dm = DECIDER.exec(m.slice(mclose, mclose + 200));
    if (!dm) continue; // a matcher with no decision after it (inside another call): not a rule
    const dopen = mclose + dm[0].length - 1;
    const dclose = jvmClose(jf.src, dopen);
    const dargs = dclose > 0 ? jf.src.code.slice(dopen, dclose) : "";
    let decision: UrlRule["decision"];
    switch (dm[1]) {
      case "permitAll": case "anonymous": decision = "none"; break;
      case "authenticated": case "fullyAuthenticated": case "rememberMe": decision = "session"; break;
      case "hasRole": case "hasAnyRole": case "hasAuthority": case "hasAnyAuthority":
        decision = /\b(ROLE_)?(ADMIN|SUPERADMIN|SUPER_ADMIN|OWNER)\b/.test(dargs) ? "admin" : /["']\w/.test(dargs) ? "session" : "unknown"; break;
      case "denyAll": decision = "deny"; break;
      default: decision = "unknown";
    }
    if (mm[1] === "anyRequest" || mm[1] === "anyExchange") { rules.push({ methods: null, patterns: ["/**"], decision }); continue; }
    const args = jvmArgs(jf.src, open) ?? [];
    let methods: Method[] | null = null;
    const pats: string[] = [];
    let dynamic = args.length === 0;
    for (const a of args) {
      const t = m.slice(a.start, a.end).trim();
      const hm = /^HttpMethod\.(\w+)$/.exec(t);
      if (hm) { const up = hm[1].toUpperCase(); methods = (METHODS as readonly string[]).includes(up) ? [up as Method] : []; continue; }
      const v = literalValues(jf, a);
      if (!v || mm[1] === "regexMatchers") { dynamic = true; break; }
      pats.push(...v);
    }
    rules.push({ methods, patterns: dynamic ? null : pats, decision });
  }
  return rules.length ? rules : "unknown";
}

/** First-match evaluation (Spring's order). A dynamic or partly matching rule before the match makes the answer
 *  "unknown" unless it decides the same way. */
function decide(rules: UrlRule[] | null | "unknown", method: Method, segments: string[]): Decision {
  if (rules === null) return "absent";
  if (rules === "unknown") return "unknown";
  const pending = new Set<string>();
  for (const r of rules) {
    if (r.methods && !r.methods.includes(method)) continue;
    if (!r.patterns) { pending.add(r.decision); continue; }
    let best: Match = "none";
    for (const p of r.patterns) { const x = matchPattern(p, segments); if (x === "full") { best = "full"; break; } if (x === "partial") best = "partial"; }
    if (best === "partial") { pending.add(r.decision); continue; }
    if (best === "full") {
      if ([...pending].some((d) => d !== r.decision)) return "unknown";
      return r.decision === "deny" ? "unknown" : r.decision;
    }
  }
  return "unknown";
}

/* ------------------------------------------------------------------ the pack ------------------------------------------------------------------ */

interface Wrap { code: string; masked: string; weak: string; ktorAuth: boolean }
const EMPTY: Wrap = { code: "", masked: "", weak: "", ktorAuth: false };
const slice = (jf: JFile, s: Span) => ({ code: jf.src.code.slice(s.start, s.end), masked: jf.src.masked.slice(s.start, s.end) });

export function mapJvm(files: RepoFile[]): JvmMapResult {
  const names = readJvmManifests(files);
  const list = files.filter((f) => JVM_SRC.test(f.path)).map(indexFile);
  const lay = jvmLayout(names, list.flatMap((f) => f.imports));
  const detected = lay.spring || lay.ktor;
  if (!detected) return { detected, found: [], uncovered: [], app: null, depTags: [] };
  const depTags = jvmDepTags(names);
  const app = jvmAppFacts(files, names, lay);
  const all = list.map((f) => f.src.masked).join("\n");

  const rules = lay.spring ? springRules(list, lay.springSecurity) : null;
  const FILTER = /\b(class|object)\s+\w+[^{]{0,400}\b(OncePerRequestFilter|GenericFilterBean|HandlerInterceptor|WebFilter|Filter|HandlerInterceptorAdapter)\b/;
  const authyFilter = list.some((f) => FILTER.test(f.src.masked) && /auth|Auth|token|Token|jwt|Jwt|JWT|session|Session|40[13]|UNAUTHORIZED|FORBIDDEN/.test(f.src.masked));
  const ktorWeak = /\bintercept\s*\(\s*ApplicationCallPipeline\b|\bcreate(Application|RouteScoped)Plugin\s*\(/.test(all)
    && /\b(Unauthorized|Forbidden|principal|authenticate)\b/.test(all);
  const ktorRateGlobal = /\binstall\s*\(\s*RateLimit\s*\)\s*\{[\s\S]{0,2000}?\bglobal\s*\{/.test(all);
  const sig: JvmSignals = {
    globalWeak: rules === "unknown" || (rules === null && authyFilter) || ktorWeak,
    methodSecurity: /@Enable(Global|Reactive)?MethodSecurity\b/.test(all),
    globalRateLimit: ktorRateGlobal,
    rateLimitAnywhere: ktorRateGlobal || [...names].some((n) => JVM_RATE_PKGS.test(n)) || JVM_RATE.test(all),
    supabaseData: app.dataStore === "supabase",
    validationPlugin: /\binstall\s*\(\s*RequestValidation\s*\)/.test(all),
  };

  const found: FoundRoute[] = [];
  const uncovered: CoverageEntry[] = [];
  const cover = (file: string, line: number, reason: CoverageReason, method?: string) => uncovered.push(method ? { file, line, reason, method } : { file, line, reason });
  const emit = (jf: JFile, line: number, method: Method, path: string, handler: Span, sigSpan: Span | null, bodyKnown: boolean, wrap: Wrap) => {
    const segments = segmentsOf(path);
    const shape = shapeOf(segments);
    const h = slice(jf, handler);
    const s = sigSpan ? slice(jf, sigSpan) : { code: "", masked: "" };
    const facts = jvmHandlerFacts({
      method, shape, segments, code: h.code, masked: h.masked, sigCode: s.code, sigMasked: s.masked,
      wrapCode: wrap.code, wrapMasked: wrap.masked, weakMasked: wrap.weak, rule: decide(rules, method, segments),
      ktorAuth: wrap.ktorAuth, bodyKnown, params: paramNames(segments),
    }, sig);
    found.push({ file: jf.path, line, method, segments, code: h.code, masked: h.masked, wrappers: "", imports: jf.imports, bodyKnown, facts, lang: "jvm" });
  };

  if (lay.spring) for (const jf of list) mapSpringFile(jf, cover, emit);
  if (lay.ktor) mapKtor(list.filter((f) => f.kotlin), cover, emit);
  return { detected, found, uncovered, app, depTags };
}

type Cover = (file: string, line: number, reason: CoverageReason, method?: string) => void;
type Emit = (jf: JFile, line: number, method: Method, path: string, handler: Span, sigSpan: Span | null, bodyKnown: boolean, wrap: Wrap) => void;

/* ------------------------------------------------------------------ Spring ------------------------------------------------------------------ */

const MAPPINGS: Record<string, Method | null> = { GetMapping: "GET", PostMapping: "POST", PutMapping: "PUT", PatchMapping: "PATCH", DeleteMapping: "DELETE", RequestMapping: null };
const CLIENT_ANNOS = /^(FeignClient|HttpExchange|RegisterRestClient|RestClient)$/;

/** Paths of a mapping annotation: `("/x")`, `(value = ...)`, `(path = ...)`, none = [""]; null = not a literal. */
function mappingPaths(jf: JFile, a: Anno): string[] | null {
  if (!a.args) return [""];
  const args = jvmArgs(jf.src, a.args.start) ?? [];
  let pathArg: Span | null = null;
  for (const x of args) {
    const t = jf.src.masked.slice(x.start, x.end);
    const kv = /^\s*(\w+)\s*=(?!=)/.exec(t);
    if (!kv) { if (!pathArg) pathArg = x; continue; }
    if (kv[1] === "value" || kv[1] === "path") pathArg = { start: x.start + kv[0].length, end: x.end };
  }
  if (!pathArg) return [""];
  const v = literalValues(jf, pathArg);
  return v && v.length ? v : v ? [""] : null;
}

/** Methods of a mapping: the shortcut's own, or `method = RequestMethod.X` / `{...}` / `[...]`; null = none named. */
function mappingMethods(jf: JFile, a: Anno): string[] | null {
  const fixed = MAPPINGS[a.name];
  if (fixed) return [fixed];
  if (!a.args) return null;
  for (const x of jvmArgs(jf.src, a.args.start) ?? []) {
    const t = jf.src.masked.slice(x.start, x.end);
    if (!/^\s*method\s*=(?!=)/.test(t)) continue;
    const ms = [...t.matchAll(/\bRequestMethod\.(\w+)/g)].map((y) => y[1].toUpperCase());
    return ms.length ? ms : ["?"];
  }
  return null;
}

function mapSpringFile(jf: JFile, cover: Cover, emit: Emit): void {
  const line = (at: number) => lineAt(jf.src, at);
  for (const cls of scanDecls(jf, 0, jf.src.masked.length)) {
    if (cls.kind !== "class" || !cls.body) continue;
    const names = cls.annos.map((a) => a.name);
    if (names.some((n) => CLIENT_ANNOS.test(n))) continue;
    const controller = names.some((n) => n === "RestController" || n === "Controller");
    const classMap = cls.annos.find((a) => a.name === "RequestMapping");
    const prefixes = classMap ? mappingPaths(jf, classMap) : [""];
    const wrapSpan: Span = { start: cls.start, end: cls.body.start };
    const w = slice(jf, wrapSpan);
    const wrap: Wrap = { code: w.code, masked: w.masked, weak: "", ktorAuth: false };
    for (const d of scanDecls(jf, cls.body.start + 1, cls.body.end - 1)) {
      const mapping = d.annos.find((a) => a.name in MAPPINGS);
      if (!mapping || d.kind === "class") continue;
      const at = line(mapping.at);
      const methods = mappingMethods(jf, mapping);
      const paths = mappingPaths(jf, mapping);
      if (!controller) { cover(jf.path, at, "mount_unresolved"); continue; }
      if (!methods) { cover(jf.path, at, "any_method"); continue; }
      if (prefixes === null || paths === null) { for (const mm of methods) cover(jf.path, at, "dynamic_path", mm); continue; }
      const handler: Span = { start: d.start, end: d.body ? d.body.end : d.end };
      const sigSpan: Span = { start: d.header.start, end: d.body ? d.body.start : d.end };
      for (const mm of methods) {
        if (!(METHODS as readonly string[]).includes(mm)) { cover(jf.path, at, "unsupported_method", mm === "?" ? undefined : mm); continue; }
        for (const pre of prefixes) for (const p of paths) emit(jf, at, mm as Method, joinPath(pre, p), handler, sigSpan, !!d.body, wrap);
      }
    }
  }
}

/* ------------------------------------------------------------------ Ktor ------------------------------------------------------------------ */

const KTOR_VERBS: Record<string, string> = { get: "GET", post: "POST", put: "PUT", patch: "PATCH", delete: "DELETE", head: "HEAD", options: "OPTIONS" };
const KTOR_SOCKETS = /^(webSocket|webSocketRaw|sse)$/;
const KTOR_SCOPES = /^(if|else|run|apply|also|let|with|when|try)$/;

interface Ext { jf: JFile; name: string; body: Span; callers: number; walked: boolean }

function mapKtor(files: JFile[], cover: Cover, emit: Emit): void {
  // `fun Route.name()` extensions and how many places call them
  const exts = new Map<string, Ext>();
  const dup = new Set<string>();
  const every: Ext[] = [];
  for (const jf of files) {
    for (const m of jf.src.masked.matchAll(/\bfun\s+Route\s*\.\s*(\w+)\s*\(/g)) {
      const d = parseDecl(jf, m.index!, jf.src.masked.length);
      if (!d.body || d.body.start >= d.body.end || jf.src.masked[d.body.start] !== "{") continue;
      if (exts.has(m[1])) dup.add(m[1]);
      const e: Ext = { jf, name: m[1], body: d.body, callers: 0, walked: false };
      exts.set(m[1], e);
      every.push(e);
    }
  }
  for (const jf of files) {
    for (const m of jf.src.masked.matchAll(/(?<![\w.])(\w+)\s*\(\s*\)/g)) {
      const e = exts.get(m[1]);
      if (e && !/\bfun\s+Route\s*\.\s*$/.test(jf.src.masked.slice(Math.max(0, m.index! - 40), m.index!))) e.callers++;
    }
  }
  let budget = WALK_BUDGET;

  const walk = (jf: JFile, start: number, end: number, prefix: string | null, why: CoverageReason, wrap: Wrap, depth: number) => {
    if (depth > 12 || --budget < 0) return;
    const m = jf.src.masked;
    const line = (at: number) => lineAt(jf.src, at);
    // interceptors and plugins installed in this block may refuse requests: they block a "none" for its routes
    for (const x of m.slice(start, end).matchAll(/\b(intercept|install)\s*\(/g)) {
      const o = start + x.index! + x[0].length - 1;
      const c = jvmClose(jf.src, o);
      let e = c;
      const after = c > 0 ? skipWs(m, c, end) : -1;
      if (after > 0 && m[after] === "{") e = jvmClose(jf.src, after);
      if (e > 0) wrap = { ...wrap, weak: wrap.weak + "\n" + m.slice(o, e) };
    }
    for (let i = start; i < end;) {
      const c = m[i];
      if (c === "(" || c === "[" || c === "{") { const e = jvmClose(jf.src, i); if (e < 0 || e > end) return; i = e; continue; }
      if (!/[A-Za-z_]/.test(c) || isWord(m[i - 1]) || m[i - 1] === "." || m[i - 1] === "@") { i++; continue; }
      const id = /^(\w+)\s*(<[^>\n]{0,200}>)?\s*/.exec(m.slice(i, i + 260));
      if (!id) { i++; continue; }
      const name = id[1];
      let k = i + id[0].length;
      let args: Span | null = null;
      if (m[k] === "(") { const e = jvmClose(jf.src, k); if (e < 0 || e > end) { i = k + 1; continue; } args = { start: k, end: e }; k = skipWs(m, e, end); }
      const lambda: Span | null = m[k] === "{" ? (() => { const e = jvmClose(jf.src, k); return e > 0 && e <= end ? { start: k, end: e } : null; })() : null;
      const next = lambda ? lambda.end : args ? args.end : i + name.length;
      const at = line(i);
      const positional = args ? (jvmArgs(jf.src, args.start) ?? []).filter((a) => !/^\s*\w+\s*=(?!=)/.test(m.slice(a.start, a.end))) : [];
      const pathOf = (): string | null | undefined => {
        if (!positional.length) return "";
        const v = literalValues(jf, positional[0]);
        return v && v.length === 1 ? v[0] : null;
      };
      if (name in KTOR_VERBS && lambda) {
        const verb = KTOR_VERBS[name];
        if (id[2]) { cover(jf.path, at, "dynamic_path", verb); i = next; continue; } // type-safe resources: get<Res> { }
        if (!(METHODS as readonly string[]).includes(verb)) { cover(jf.path, at, "unsupported_method", verb); i = next; continue; }
        if (positional.length > 1) { cover(jf.path, at, "dynamic_method", verb); i = next; continue; }
        const p = pathOf();
        if (prefix === null) { cover(jf.path, at, why, verb); i = next; continue; }
        if (p === null || p === undefined) { cover(jf.path, at, "dynamic_path", verb); i = next; continue; }
        emit(jf, at, verb as Method, joinPath(prefix, p), { start: i, end: lambda.end }, args, true, wrap);
        i = next; continue;
      }
      if (KTOR_SOCKETS.test(name) && lambda) { cover(jf.path, at, "unsupported_method", name === "sse" ? "SSE" : "WEBSOCKET"); i = next; continue; }
      if (name === "route" && lambda) {
        if (positional.length !== 1) { walk(jf, lambda.start + 1, lambda.end - 1, null, "dynamic_method", wrap, depth + 1); i = next; continue; }
        const p = pathOf();
        if (p === null || p === undefined) walk(jf, lambda.start + 1, lambda.end - 1, null, "dynamic_path", wrap, depth + 1);
        else walk(jf, lambda.start + 1, lambda.end - 1, prefix === null ? null : joinPath(prefix, p), why, wrap, depth + 1);
        i = next; continue;
      }
      if (name === "authenticate" && lambda) {
        const head = slice(jf, { start: i, end: lambda.start });
        const optional = /\boptional\s*=\s*true\b/.test(head.masked);
        const w: Wrap = optional ? { ...wrap, weak: wrap.weak + "\n" + head.masked } : { code: wrap.code + "\n" + head.code, masked: wrap.masked + "\n" + head.masked, weak: wrap.weak, ktorAuth: true };
        walk(jf, lambda.start + 1, lambda.end - 1, prefix, why, w, depth + 1);
        i = next; continue;
      }
      if ((name === "rateLimit" || KTOR_SCOPES.test(name)) && lambda) {
        const head = slice(jf, { start: i, end: lambda.start });
        walk(jf, lambda.start + 1, lambda.end - 1, prefix, why, { ...wrap, code: wrap.code + "\n" + head.code, masked: wrap.masked + "\n" + head.masked }, depth + 1);
        i = next; continue;
      }
      const ext = exts.get(name);
      if (ext && args && !lambda && positional.length === 0 && !dup.has(name)) {
        if (ext.callers === 1 && !ext.walked) { ext.walked = true; walk(ext.jf, ext.body.start + 1, ext.body.end - 1, prefix, why, wrap, depth + 1); }
        i = next; continue;
      }
      i = next > i ? next : i + 1;
    }
  };

  for (const jf of files) {
    for (const r of jf.src.masked.matchAll(/(?<![\w])routing\s*\{/g)) {
      const open = r.index! + r[0].length - 1;
      const close = jvmClose(jf.src, open);
      if (close > 0) walk(jf, open + 1, close - 1, "", "mount_unresolved", EMPTY, 0);
    }
  }
  // an extension nobody calls, or called from several places: its routes are listed, never dropped
  for (const e of every.sort((a, b) => (a.jf.path < b.jf.path ? -1 : a.jf.path > b.jf.path ? 1 : a.body.start - b.body.start))) {
    if (!e.walked) { e.walked = true; walk(e.jf, e.body.start + 1, e.body.end - 1, null, "mount_unresolved", EMPTY, 0); }
  }
}
