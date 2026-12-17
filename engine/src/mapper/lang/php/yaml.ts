/**
 * A tiny, bounded reader for the two YAML shapes the PHP pack needs: Symfony route files (`config/routes.yaml`,
 * `config/routes/*.yaml`) and `security.yaml` `access_control`. It understands block maps of scalars, one level of
 * nested map, inline `{ k: v }` maps and `[a, b]` lists. Anything else is left to the caller to list as not
 * understood. No YAML library; every regex is linear; line count and length are capped.
 */

export interface YamlEntry {
  key: string;
  /** 1-based line of the key. */
  line: number;
  /** scalar (or inline map / list text) per child key, with nested maps flattened one level as "parent.child". */
  props: Map<string, string>;
  /** entries nested under this key (only kept for `when@env:` blocks). */
  children: YamlEntry[];
}

const MAX_LINES = 5000;
const MAX_LINE = 2000;
/** one YAML file is read up to this many characters (route and security files are small). */
export const MAX_YAML_CHARS = 256 * 1024;

interface Line { indent: number; text: string; no: number }

function lines(text: string): Line[] {
  const out: Line[] = [];
  const raw = text.slice(0, MAX_YAML_CHARS).split("\n").slice(0, MAX_LINES);
  raw.forEach((l, i) => {
    // a line too long to read keeps its place as "?": the entry it belongs to is listed, never read with it missing
    if (l.length > MAX_LINE) { let ind = 0; while (ind < 200 && (l[ind] === " " || l[ind] === "\t")) ind++; out.push({ indent: ind, text: "?", no: i + 1 }); return; }
    const hash = l.search(/(^|\s)#/);
    const body = (hash >= 0 ? l.slice(0, hash) : l).trimEnd(); // linear (a `\s+$` regex is quadratic on inner whitespace runs)
    if (body.trim() === "" || body.trim() === "---") return;
    const indent = body.length - body.trimStart().length;
    out.push({ indent, text: body.trim(), no: i + 1 });
  });
  return out;
}

/** the reader stops before the end of this file (too many lines or characters): the caller lists the file. */
export function yamlTruncated(text: string): boolean {
  if (text.length > MAX_YAML_CHARS) return true;
  let nl = 0;
  for (let k = text.indexOf("\n"); k >= 0; k = text.indexOf("\n", k + 1)) if (++nl >= MAX_LINES) return k < text.length - 1 && text.slice(k + 1).trim() !== "";
  return false;
}

export function unquote(v: string): string {
  const t = v.trim();
  if (t.length >= 2 && (t[0] === "'" || t[0] === '"') && t[t.length - 1] === t[0]) return t.slice(1, -1);
  return t;
}

/** `{ a: x, b: y }` -> map (flat, no nesting), or null. */
export function inlineMap(v: string): Map<string, string> | null {
  const t = v.trim();
  if (!t.startsWith("{") || !t.endsWith("}")) return null;
  const out = new Map<string, string>();
  for (const part of splitTop(t.slice(1, -1))) {
    const m = /^\s*([\w@.-]{1,100})\s*:\s?(.*)$/.exec(part);
    if (!m) return null;
    out.set(m[1], m[2].trim());
  }
  return out;
}

/** `[a, b]` -> items; a scalar -> [scalar]; `a|b` is the caller's business. */
export function inlineList(v: string): string[] {
  const t = v.trim();
  if (t.startsWith("[") && t.endsWith("]")) return splitTop(t.slice(1, -1)).map(unquote).filter((s) => s !== "");
  return t === "" ? [] : [unquote(t)];
}

/** split on commas outside [] and {} (one pass). */
function splitTop(s: string): string[] {
  const out: string[] = [];
  let depth = 0, start = 0;
  for (let k = 0; k < s.length; k++) {
    const c = s[k];
    if (c === "[" || c === "{") depth++;
    else if (c === "]" || c === "}") depth--;
    else if (c === "," && depth === 0) { out.push(s.slice(start, k)); start = k + 1; }
  }
  if (s.slice(start).trim() !== "") out.push(s.slice(start));
  return out;
}

/** Top-level entries of a route file. `when@env:` blocks keep their own entries as children. */
export function readEntries(text: string): YamlEntry[] {
  return block(lines(text), 0, Number.MAX_SAFE_INTEGER, 0);
}

function block(ls: Line[], from: number, to: number, depth: number): YamlEntry[] {
  const out: YamlEntry[] = [];
  if (from >= ls.length) return out;
  const base = ls[from].indent;
  let i = from;
  while (i < ls.length && i < to) {
    const l = ls[i];
    if (l.indent < base) break;
    let j = i + 1;
    while (j < ls.length && j < to && ls[j].indent > base) j++;
    if (l.indent === base) {
      const km = /^([^\s:'"][^:]{0,200}|'[^']{1,200}'|"[^"]{1,200}"):(?:\s+(.*))?$/.exec(l.text);
      const entry: YamlEntry = { key: km ? unquote(km[1]) : "", line: l.no, props: new Map(), children: [] };
      if (km && km[2] !== undefined && km[2] !== "") {
        const im = inlineMap(km[2]);
        if (im) for (const [k, v] of im) entry.props.set(k, v);
        else entry.props.set("", km[2]);
      } else if (km && /^when@/.test(entry.key) && depth < 2) {
        entry.children = block(ls, i + 1, j, depth + 1);
      } else if (km) {
        props(ls, i + 1, j, entry.props);
      }
      out.push(entry);
    }
    i = j;
  }
  return out;
}

/** child `key: value` lines of one entry; a key with no value collects its own children as "key.child". */
function props(ls: Line[], from: number, to: number, out: Map<string, string>): void {
  if (from >= to) return;
  const ind = ls[from].indent;
  for (let k = from; k < to; k++) {
    const l = ls[k];
    if (l.indent !== ind) continue;
    const m = /^([\w@.-]{1,100}):(?:\s+(.*))?$/.exec(l.text);
    if (!m) { out.set("?", "1"); continue; }
    const v = m[2] ?? "";
    if (v !== "") {
      out.set(m[1], v);
      const im = inlineMap(v);
      if (im) for (const [a, b] of im) out.set(`${m[1]}.${a}`, b);
      continue;
    }
    out.set(m[1], "");
    for (let c = k + 1; c < to && ls[c].indent > ind; c++) {
      const cm = /^([\w@.-]{1,100}):(?:\s+(.*))?$/.exec(ls[c].text);
      if (cm) out.set(`${m[1]}.${cm[1]}`, cm[2] ?? "");
      else if (/^-\s/.test(ls[c].text)) out.set(`${m[1]}.-`, (out.get(`${m[1]}.-`) ? out.get(`${m[1]}.-`) + "," : "") + ls[c].text.slice(2));
    }
  }
}

export interface AccessRule { path: string | null; roles: string[]; methods: string[] | null; conditional: boolean; line: number }

/** `access_control:` list items (inline `- { path: ^/admin, roles: ROLE_ADMIN }` or block form). null = none found. */
export function readAccessControl(text: string): AccessRule[] | null {
  const ls = lines(text);
  const at = ls.findIndex((l) => l.text === "access_control:");
  if (at < 0) return null;
  return rulesAt(ls, at);
}

function rulesAt(ls: Line[], at: number): AccessRule[] {
  const base = ls[at].indent;
  const rules: AccessRule[] = [];
  let cur: Map<string, string> | null = null;
  let curLine = 0;
  let dash = -1;
  const flush = () => {
    if (!cur) return;
    const known = new Set(["path", "roles", "role", "methods"]);
    rules.push({
      path: cur.has("path") ? unquote(cur.get("path")!) : null,
      roles: inlineList(cur.get("roles") ?? cur.get("role") ?? ""),
      methods: cur.has("methods") ? inlineList(cur.get("methods")!).map((m) => m.toUpperCase()) : null,
      conditional: [...cur.keys()].some((k) => !known.has(k) && k !== "requires_channel"),
      line: curLine,
    });
    cur = null;
  };
  for (let k = at + 1; k < ls.length; k++) {
    const l = ls[k];
    if (l.indent <= base && !(l.indent === base && l.text.startsWith("- "))) break;
    if (l.text.startsWith("- ") && (dash < 0 || l.indent === dash)) {
      flush();
      dash = l.indent;
      curLine = l.no;
      const rest = l.text.slice(2).trim();
      cur = inlineMap(rest) ?? new Map();
      if (!rest.startsWith("{")) { const m = /^([\w-]{1,60}):\s?(.*)$/.exec(rest); if (m) cur.set(m[1], m[2]); else cur.set("?", "1"); }
      continue;
    }
    if (cur && l.indent > dash) { const m = /^([\w-]{1,60}):\s?(.*)$/.exec(l.text); if (m) cur.set(m[1], m[2]); else cur.set("?", "1"); }
  }
  flush();
  return rules;
}

export interface Firewall { pattern: string | null; off: boolean; unsure: boolean }
export interface SecurityConfig { access: AccessRule[]; firewalls: Firewall[] | null; unsure: boolean }

/**
 * `security.access_control` and `security.firewalls` at the TOP level only (a `when@test:` / `when@dev:` block never
 * applies in production). A `when@prod:` block that touches either, or a file the reader cannot finish, makes the whole
 * config "unsure" (access rules then never give a guard).
 */
export function readSecurity(text: string): SecurityConfig {
  const ls = lines(text);
  const out: SecurityConfig = { access: [], firewalls: null, unsure: yamlTruncated(text) };
  for (let i = 0; i < ls.length; i++) {
    const l = ls[i];
    if (l.indent !== 0) continue;
    let j = i + 1;
    while (j < ls.length && ls[j].indent > 0) j++;
    if (l.text === "when@prod:") { for (let k = i + 1; k < j; k++) if (/^(access_control|firewalls|security):/.test(ls[k].text)) out.unsure = true; }
    if (l.text === "security:" && j > i + 1) {
      const ind = ls[i + 1].indent;
      for (let k = i + 1; k < j; k++) {
        if (ls[k].indent !== ind) continue;
        if (ls[k].text === "access_control:") out.access = rulesAt(ls, k);
        else if (/^access_control:\s*\S/.test(ls[k].text)) out.unsure = true; // flow style: not read
        else if (ls[k].text === "firewalls:") out.firewalls = firewallsAt(ls, k, j);
        else if (/^firewalls:\s*\S/.test(ls[k].text)) out.unsure = true;
        else if (ls[k].text === "?") out.unsure = true;
      }
    }
    i = j - 1;
  }
  return out;
}

function firewallsAt(ls: Line[], at: number, to: number): Firewall[] {
  const out: Firewall[] = [];
  const base = ls[at].indent;
  let k = at + 1;
  if (k >= to || ls[k].indent <= base) return out;
  const ind = ls[k].indent;
  while (k < to && ls[k].indent > base) {
    const l = ls[k];
    let j = k + 1;
    while (j < to && ls[j].indent > ind) j++;
    if (l.indent === ind) {
      const km = /^([\w@.-]{1,100}):(?:\s+(.*))?$/.exec(l.text);
      const props = new Map<string, string>();
      let unsure = !km;
      if (km && km[2]) { const im = inlineMap(km[2]); if (im) for (const [a, b] of im) props.set(a, b); else unsure = true; }
      else if (j > k + 1) {
        const ci = ls[k + 1].indent;
        for (let c = k + 1; c < j; c++) {
          if (ls[c].indent !== ci) continue;
          const cm = /^([\w@.-]{1,100}):(?:\s+(.*))?$/.exec(ls[c].text);
          if (cm) props.set(cm[1], cm[2] ?? ""); else unsure = true;
        }
      }
      const sec = (props.get("security") ?? "").trim().toLowerCase();
      out.push({
        pattern: props.has("pattern") ? unquote(props.get("pattern")!) : null,
        off: sec === "false",
        unsure: unsure || props.has("request_matcher") || props.has("host") || props.has("methods") || (sec !== "" && sec !== "false" && sec !== "true"),
      });
    }
    k = j;
  }
  return out;
}

/**
 * The literal prefixes a firewall pattern like `^/(_(profiler|wdt)|css|images|js)/` matches: `^`, then literals and
 * `( a | b )` groups only. Anything else (`.`, `*`, `[`, `$`, …) returns null ("maybe"). Repo text is never compiled
 * into a RegExp; the expansion is capped (64 strings, 10 levels of nesting).
 */
export function regexPrefixes(pat: string): string[] | null {
  if (pat.length > 300 || pat[0] !== "^") return null;
  let i = 1;
  const seq = (depth: number): string[] | null => {
    if (depth > 10) return null;
    let acc = [""];
    while (i < pat.length) {
      const c = pat[i];
      if (c === "|" || c === ")") return acc;
      let next: string[];
      if (c === "(") {
        i++;
        if (pat.startsWith("?:", i)) i += 2;
        const alts: string[] = [];
        for (;;) {
          const a = seq(depth + 1);
          if (!a) return null;
          alts.push(...a);
          if (alts.length > 64) return null;
          if (pat[i] === "|") { i++; continue; }
          if (pat[i] === ")") { i++; break; }
          return null;
        }
        next = alts;
      } else if (c === "\\" && /[\/.\-_]/.test(pat[i + 1] ?? "")) { next = [pat[i + 1]]; i += 2; }
      else if (/[A-Za-z0-9_/\-]/.test(c)) { next = [c]; i++; }
      else return null;
      const joined: string[] = [];
      for (const a of acc) for (const b of next) { joined.push(a + b); if (joined.length > 64) return null; }
      acc = joined;
    }
    return acc;
  };
  const out = seq(0);
  return out && i === pat.length ? out : null;
}
