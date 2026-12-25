/**
 * Infrastructure as code (XW-IAC): the shared value model, the rule catalogue and the small shape tests every reader
 * uses. Local only: nothing here (or anywhere under engine/src/iac) enters the brain payload or the coded summary.
 *
 * Findings are "detected, not proven": read from files on this machine, never attacked or confirmed. Exports write them
 * at the lowest level (SARIF `note`), never warning / error (PLAN 2.4).
 *
 * Every reader is linear on hostile input: no RegExp is ever built from file text, no pattern has nested quantifiers,
 * nesting is capped, and each file spends from a fixed work budget. A file it cannot read becomes a coverage entry.
 */

/** One value read from a template, whatever the format. `unknown` = an expression, reference, tag or alias that is
 *  not evaluated; `ref` keeps a short slice of its text (local only) so references between resources can be matched. */
export type Value =
  | { k: "str"; v: string; line: number }
  | { k: "num"; v: number; line: number }
  | { k: "bool"; v: boolean; line: number }
  | { k: "null"; line: number }
  | { k: "list"; items: Value[]; line: number }
  | { k: "obj"; entries: Map<string, Value>; line: number }
  | { k: "unknown"; ref: string; line: number };

export type RuleId =
  | "XW-IAC-PUBLIC-STORAGE"
  | "XW-IAC-UNENCRYPTED-DATA"
  | "XW-IAC-OPEN-ADMIN-PORT"
  | "XW-IAC-WILDCARD-IAM"
  | "XW-IAC-PUBLIC-ENTRY-NO-WAF"
  | "XW-IAC-PLAIN-SECRET"
  | "XW-IAC-PUBLIC-IAM"
  | "XW-IAC-PLAIN-TRANSPORT"
  | "XW-K8S-PRIVILEGED"
  | "XW-K8S-HOSTPATH"
  | "XW-K8S-RUN-AS-ROOT"
  | "XW-K8S-NO-NETWORKPOLICY"
  | "XW-K8S-INGRESS-NO-TLS";

export interface RuleInfo { cwe: string; title: string; fix: string[] }

/** Our own words only (never file text), so they are safe to print anywhere, CI logs included. */
export const RULES: Record<RuleId, RuleInfo> = {
  "XW-IAC-PUBLIC-STORAGE": { cwe: "CWE-732", title: "Storage is open to the public internet.", fix: [
    "Remove the public grant (public ACL, `*` principal, allUsers / allAuthenticatedUsers, public blob access).",
    "Turn the account- or bucket-level public access block on, and share single files with short-lived signed links instead.",
  ] },
  "XW-IAC-UNENCRYPTED-DATA": { cwe: "CWE-311", title: "A database or disk is set to store data unencrypted.", fix: [
    "Turn encryption at rest on for this resource (for example storage_encrypted / StorageEncrypted / encrypted = true, or transparent data encryption).",
    "Existing unencrypted data needs a copy into a new encrypted resource; the setting alone does not encrypt old data.",
  ] },
  "XW-IAC-OPEN-ADMIN-PORT": { cwe: "CWE-284", title: "An admin or database port is open to the whole internet (0.0.0.0/0, ::/0, * or Internet).", fix: [
    "Allow only the addresses that need it (your office or VPN range, or another security group), never 0.0.0.0/0.",
    "Better still, reach admin ports through a bastion, a session manager or a private network, and keep databases on private subnets.",
  ] },
  "XW-IAC-WILDCARD-IAM": { cwe: "CWE-269", title: "A permission grants every action (`*`) on every resource (`*`).", fix: [
    "List only the actions this role needs, on only the resources it needs (named ARNs or scopes, not `*`).",
    "Start from the provider's access analyser or last-used report to see which actions are really used.",
  ] },
  "XW-IAC-PUBLIC-ENTRY-NO-WAF": { cwe: "CWE-693", title: "A public load balancer, API gateway or front door has no web application firewall attached.", fix: [
    "Attach a web application firewall policy (AWS WAF web ACL association, Azure WAF policy / Front Door security policy, Google Cloud Armor security policy).",
    "Start it in detection (count) mode, then switch to blocking once the logs look right.",
  ] },
  "XW-IAC-PLAIN-SECRET": { cwe: "CWE-798", title: "A secret-shaped value is written in plain text in an environment setting.", fix: [
    "Move the value into the provider's secret store (Secrets Manager / Parameter Store, Key Vault, Secret Manager, a Kubernetes Secret) and reference it.",
    "Treat the value as leaked: rotate it, because it is in your repository history.",
  ] },
  "XW-IAC-PUBLIC-IAM": { cwe: "CWE-732", title: "A cloud permission is granted to everyone (allUsers / allAuthenticatedUsers), or a whole-project owner / editor role to a broad group.", fix: [
    "Remove the allUsers / allAuthenticatedUsers member; grant the role to the named service accounts, users or groups that need it.",
    "Replace basic roles (roles/owner, roles/editor) with the narrow predefined or custom roles the work needs, granted to named members.",
  ] },
  "XW-IAC-PLAIN-TRANSPORT": { cwe: "CWE-319", title: "A public endpoint accepts plain HTTP or an old TLS version.", fix: [
    "Redirect HTTP to HTTPS or allow HTTPS only (CloudFront viewer_protocol_policy redirect-to-https or https-only).",
    "Set the minimum TLS version to TLS 1.2 (CloudFront minimum_protocol_version TLSv1.2_2021).",
  ] },
  "XW-K8S-PRIVILEGED": { cwe: "CWE-250", title: "A container runs privileged (full access to the node).", fix: [
    "Set securityContext.privileged: false, and add only the single capability the container needs, if any.",
  ] },
  "XW-K8S-HOSTPATH": { cwe: "CWE-668", title: "A pod mounts a path from the node's own file system (hostPath).", fix: [
    "Use a persistent volume claim, a ConfigMap / Secret volume or an emptyDir instead of hostPath.",
    "If the node path is truly needed, mount it read-only and as narrow as possible.",
  ] },
  "XW-K8S-RUN-AS-ROOT": { cwe: "CWE-250", title: "A container may run as root (runAsUser 0, or runAsNonRoot is not set).", fix: [
    "Set securityContext.runAsNonRoot: true and a non-zero runAsUser on the pod or the container.",
    "Build the image with a non-root USER so the setting holds.",
  ] },
  "XW-K8S-NO-NETWORKPOLICY": { cwe: "CWE-284", title: "Workloads in this namespace have no NetworkPolicy, so every pod can reach every other pod.", fix: [
    "Add a default-deny NetworkPolicy for the namespace, then allow only the traffic each workload needs.",
  ] },
  "XW-K8S-INGRESS-NO-TLS": { cwe: "CWE-319", title: "An Ingress serves traffic without TLS.", fix: [
    "Add a tls section with the host names and a certificate secret (for example from cert-manager), and redirect HTTP to HTTPS.",
  ] },
};

export type IacFormat = "terraform" | "cloudformation" | "cdk" | "arm" | "bicep" | "kubernetes" | "helm-values" | "pulumi";

export interface IacFinding {
  rule: RuleId;
  /** root-relative path (local only). */
  file: string;
  line: number;
  /** e.g. "aws_s3_bucket.logs" or "Deployment/web": repo text, escaped by every printer. */
  resource: string;
  /** a short extra detail in OUR words with repo names only (never a value), e.g. "port 22". */
  detail?: string;
  format: IacFormat;
}

export interface IacCoverage { file: string; line: number; reason: string }

export class BudgetExceeded extends Error {}
export class DepthExceeded extends Error {}

/** A fixed amount of work per file: every token, node and check spends from it. */
export class Budget {
  left: number;
  constructor(units: number) { this.left = units; }
  spend(n = 1): void { this.left -= n; if (this.left < 0) throw new BudgetExceeded("work budget"); }
}

export const MAX_DEPTH = 64;
/** values longer than this are never shape-tested (secret shapes are short). */
const MAX_VALUE_TEST = 4096;

// ---- value helpers ----

export function get(v: Value | undefined, ...path: string[]): Value | undefined {
  let cur = v;
  for (const p of path) {
    if (!cur || cur.k !== "obj") return undefined;
    cur = cur.entries.get(p);
  }
  return cur;
}
/** case-insensitive key lookup (ARM / CloudFormation are case-insensitive in places). */
/** null-aware lookups for the checks: an explicit null (Terraform `= null`, YAML `~` / `null`, JSON null) is UNSET, the
 *  same as an absent key, so `kms_key_id = null` never counts as a key and `origin_access_control_id = null` never as an
 *  access control. Readers (Pulumi, Kubernetes, Bicep) keep `get` / `getCI`. */
const unsetNull = (x: Value | undefined): Value | undefined => (x && x.k === "null" ? undefined : x);
export const field = (v: Value | undefined, ...path: string[]): Value | undefined => unsetNull(get(v, ...path));
export const fieldCI = (v: Value | undefined, key: string): Value | undefined => unsetNull(getCI(v, key));

export function getCI(v: Value | undefined, key: string): Value | undefined {
  if (!v || v.k !== "obj") return undefined;
  const hit = v.entries.get(key);
  if (hit) return hit;
  const low = key.toLowerCase();
  for (const [k, x] of v.entries) if (k.toLowerCase() === low) return x;
  return undefined;
}
export const str = (v: Value | undefined): string | undefined => (v && v.k === "str" ? v.v : undefined);
export const isTrue = (v: Value | undefined): boolean => !!v && ((v.k === "bool" && v.v) || (v.k === "str" && v.v.toLowerCase() === "true"));
export const isFalse = (v: Value | undefined): boolean => !!v && ((v.k === "bool" && !v.v) || (v.k === "str" && v.v.toLowerCase() === "false"));
export const items = (v: Value | undefined): Value[] => (v && v.k === "list" ? v.items : v ? [v] : []);
export const listOnly = (v: Value | undefined): Value[] => (v && v.k === "list" ? v.items : []);
export const lineOf = (v: Value | undefined, fallback: number): number => (v ? v.line : fallback);
/** every literal string in a value that is a string or a list of strings. */
export const strs = (v: Value | undefined): string[] => items(v).map(str).filter((s): s is string => s !== undefined);
export const num = (v: Value | undefined): number | undefined => {
  if (!v) return undefined;
  if (v.k === "num") return v.v;
  if (v.k === "str" && /^\d{1,6}$/.test(v.v)) return Number(v.v);
  return undefined;
};

// ---- network shapes ----

export const ANY_SOURCE = new Set(["0.0.0.0/0", "::/0", "*", "internet", "any", "0.0.0.0"]);
export const isAnySource = (s: string): boolean => ANY_SOURCE.has(s.trim().toLowerCase());

/** admin and database ports: SSH, RDP, WinRM, VNC, MySQL, Postgres, SQL Server, Oracle, MongoDB, Redis, Elasticsearch,
 *  CouchDB, Memcached, Docker API, etcd, Kibana, Cassandra, Kubernetes API, kubelet. */
export const ADMIN_PORTS = [22, 3389, 5985, 5986, 5900, 3306, 5432, 1433, 1521, 27017, 6379, 9200, 5984, 11211, 2375, 2376, 2379, 5601, 9042, 6443, 10250];

/** the first admin port in [from, to], or undefined. */
export function adminPortIn(from: number, to: number): number | undefined {
  if (!(from >= 0) || !(to >= from)) return undefined;
  for (const p of ADMIN_PORTS) if (p >= from && p <= to) return p;
  return undefined;
}

/** "22", "1000-2000", "*" (all) → a range; anything else undefined. */
export function portRange(s: string): [number, number] | undefined {
  const t = s.trim();
  if (t === "*") return [0, 65535];
  let m = /^(\d{1,5})$/.exec(t);
  if (m) return [Number(m[1]), Number(m[1])];
  m = /^(\d{1,5})\s{0,3}-\s{0,3}(\d{1,5})$/.exec(t);
  if (m) return [Number(m[1]), Number(m[2])];
  return undefined;
}

// ---- secret shapes (by SHAPE, never copied anywhere) ----

const KNOWN_SHAPES: RegExp[] = [
  /^(AKIA|ASIA)[0-9A-Z]{16}$/,
  /^gh[pousr]_[A-Za-z0-9]{36,255}$/,
  /^github_pat_[A-Za-z0-9_]{40,255}$/,
  /^glpat-[A-Za-z0-9_-]{20,64}$/,
  /^xox[abprs]-[A-Za-z0-9-]{10,255}$/,
  /^(sk|rk)_live_[A-Za-z0-9]{16,255}$/,
  /^sk-(proj-|ant-)?[A-Za-z0-9_-]{20,255}$/,
  /^AIza[0-9A-Za-z_-]{35}$/,
  /^SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}$/,
  /^https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]{20,128}$/,
  /^-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----/,
  /^[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{1,128}:[^\s@/]{6,128}@/, // a URL with a password in it
];
/** names that hold a secret. Tested on the NAME (repo text, short): bounded, no nesting. */
const SECRET_NAME = /(pass(word|wd)?|secret|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|client[_-]?secret|credential|auth[_-]?key|conn(ection)?[_-]?str(ing)?)$/i;
/** values that point at a secret store or are clearly not a secret. */
const NOT_SECRET = /^(\$\{|\{\{|@Microsoft\.KeyVault\(|arn:|projects\/|secretsmanager:|ssm:|vault:|https?:\/\/[^@]*$|true$|false$|null$|none$|\[parameters\(|\[variables\()/i;

/** true when a setting's NAME says it holds a secret (password, token, api key, connection string ...). */
export const secretName = (name: string): boolean => name.length <= 128 && SECRET_NAME.test(name);

/** true when a plain value of a setting named `name` looks like a secret. The value is never returned or logged. */
export function secretShaped(name: string, value: string): boolean {
  if (value.length < 8 || value.length > MAX_VALUE_TEST) return false;
  const v = value.trim();
  for (const re of KNOWN_SHAPES) if (re.test(v)) return true;
  if (name.length > 128 || !SECRET_NAME.test(name)) return false;
  if (NOT_SECRET.test(v) || /\s/.test(v)) return false;
  // placeholders people leave on purpose ("<your-key>", "CHANGE_ME", "xxxxxxxx") still count as plain text secrets
  // only when they could be real: at least 8 characters with two kinds of character.
  let kinds = 0;
  if (/[a-z]/.test(v)) kinds++;
  if (/[A-Z]/.test(v)) kinds++;
  if (/[0-9]/.test(v)) kinds++;
  if (/[^A-Za-z0-9]/.test(v)) kinds++;
  return kinds >= 2 && !/^<[^>]{0,64}>$/.test(v);
}

/** Check a nesting-depth limit cheaply before handing text to a recursive parser: counts open brackets (no quoting
 *  awareness, so it is conservative) and stops at the limit. Linear. */
export function bracketDepthOver(text: string, limit: number): boolean {
  let d = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 123 || c === 91) { if (++d > limit) return true; }
    else if (c === 125 || c === 93) { if (d > 0) d--; }
  }
  return false;
}

/** JSON text → Value, through JSON.parse (size capped by the caller). Never copies an error message (it can quote the
 *  file). Line numbers: JSON gives none, so every node carries `line` (the caller's best guess, 1). */
export function fromJson(x: unknown, budget: Budget, depth = 0, line = 1): Value {
  budget.spend();
  if (depth > MAX_DEPTH) throw new DepthExceeded("depth");
  if (x === null) return { k: "null", line };
  if (typeof x === "string") return { k: "str", v: x, line };
  if (typeof x === "number") return { k: "num", v: x, line };
  if (typeof x === "boolean") return { k: "bool", v: x, line };
  if (Array.isArray(x)) return { k: "list", items: x.map((e) => fromJson(e, budget, depth + 1, line)), line };
  if (typeof x === "object") {
    const m = new Map<string, Value>();
    for (const [k, v] of Object.entries(x as Record<string, unknown>)) m.set(k, fromJson(v, budget, depth + 1, line));
    return { k: "obj", entries: m, line };
  }
  return { k: "unknown", ref: "", line };
}

/** Best-effort line numbers for JSON: the line of the first `"string"` occurrence at or after `from`, else its first
 *  occurrence anywhere. Every quoted string's offset is indexed ONCE per file (one linear regex pass, no RegExp built
 *  from file text) and each lookup is a binary search, so key order (Object.entries puts integer-like keys first,
 *  ascending) can never make the lookups rescan the file (REVIEW-XWIAC H1). */
let idxText: string | null = null;
let idxAt = new Map<string, number[]>();
let nlAt: number[] = [];
const QUOTED = /"(?:[^"\\\n]|\\.)*"/g;
function indexJson(text: string): void {
  if (idxText === text) return;
  idxText = text; idxAt = new Map(); nlAt = [];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) nlAt.push(i);
  QUOTED.lastIndex = 0;
  for (let m = QUOTED.exec(text); m !== null; m = QUOTED.exec(text)) {
    if (m[0].length > 512) continue; // a long value is never a needle (ids and type names are short)
    const a = idxAt.get(m[0]);
    if (a) a.push(m.index); else idxAt.set(m[0], [m.index]);
  }
}
export function jsonLineOf(text: string, needle: string, from = 0): { line: number; at: number } {
  indexJson(text);
  const offs = idxAt.get(needle);
  if (!offs || offs.length === 0) return { line: 1, at: from };
  let lo = 0, hi = offs.length;
  while (lo < hi) { const m = (lo + hi) >> 1; if (offs[m]! < from) lo = m + 1; else hi = m; }
  const at = lo < offs.length ? offs[lo]! : offs[0]!;
  lo = 0; hi = nlAt.length;
  while (lo < hi) { const m = (lo + hi) >> 1; if (nlAt[m]! < at) lo = m + 1; else hi = m; }
  return { line: lo + 1, at };
}
