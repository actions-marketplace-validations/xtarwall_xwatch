/** Per-file check context, and the checks shared by several formats (IAM policy documents, environment maps). */
import { Budget, fieldCI, get, items, str, strs, secretShaped, type IacCoverage, type IacFinding, type IacFormat, type RuleId, type Value } from "./model.ts";

export const MAX_FINDINGS_PER_FILE = 200;
export const MAX_NOTES_PER_FILE = 50;
export const MAX_BULK_NOTES = 20;
const BULK_NOTES = new Set(["pulumi_properties_unresolved"]);
/** each has a share of its own: the no-WAF / NetworkPolicy conclusion is never withheld silently. */
const RESERVED_NOTES = new Set(["waf_not_concluded", "networkpolicy_not_concluded"]);
const CONCLUSION_NOTES = new Set([
  "pulumi_type_not_read", "pulumi_azure_native_not_read",
  "pulumi_yaml_no_resources", "pulumi_main_shared_cap", "pulumi_get_not_lookup", "bicep_existing_not_read", "tf_dir_partial", "dynamic_block_not_read",
]);

export class Ctx {
  findings: IacFinding[] = [];
  /** hits past MAX_FINDINGS_PER_FILE (listed as one coverage entry, never silently lost). */
  dropped = 0;
  coverage: IacCoverage[] = [];
  readonly file: string;
  readonly format: IacFormat;
  readonly budget: Budget;
  constructor(file: string, format: IacFormat, budget: Budget) { this.file = file; this.format = format; this.budget = budget; }
  hit(rule: RuleId, line: number, resource: string, detail?: string): void {
    this.budget.spend();
    if (this.findings.length >= MAX_FINDINGS_PER_FILE) { this.dropped++; return; }
    const resourceShort = resource.slice(0, 160);
    const key = `${rule}\0${line}\0${resourceShort}\0${detail ?? ""}`;
    if (this.findings.some((f) => `${f.rule}\0${f.line}\0${f.resource}\0${f.detail ?? ""}` === key)) return;
    this.findings.push({ rule, file: this.file, line: line > 0 ? line : 1, resource: resourceShort, ...(detail ? { detail: detail.slice(0, 160) } : {}), format: this.format });
  }
  /** notes past their share (listed as one `coverage_cap` entry with the count, never silently lost). */
  notesDropped = 0;
  private shares = new Map<string, number>();
  /** Separate shares, so one kind can never crowd out another: high-volume value notes (one per unevaluated Pulumi
   *  value) get MAX_BULK_NOTES; waf_not_concluded and networkpolicy_not_concluded each get a reserved share of their own
   *  (MAX_NOTES_PER_FILE), so unread types or modules can never push them out; the other notes that change a conclusion
   *  (unread types and modules) share MAX_NOTES_PER_FILE; everything else gets MAX_NOTES_PER_FILE. */
  note(line: number, reason: string): void {
    const share = BULK_NOTES.has(reason) ? "bulk" : RESERVED_NOTES.has(reason) ? reason : CONCLUSION_NOTES.has(reason) || reason.startsWith("module_") ? "conclusion" : "other";
    const n = this.shares.get(share) ?? 0;
    if (n >= (share === "bulk" ? MAX_BULK_NOTES : MAX_NOTES_PER_FILE)) { this.notesDropped++; return; }
    this.shares.set(share, n + 1);
    this.coverage.push({ file: this.file, line, reason });
  }
}

/** case-insensitive field of a policy statement ("Effect" / "effect"). */
const f = (s: Value, k: string) => fieldCI(s, k); // null-aware: `Condition: null` is no condition

function statements(doc: Value | undefined): Value[] {
  const st = fieldCI(doc, "Statement");
  return items(st).filter((s) => s.k === "obj");
}

const allow = (s: Value) => { const e = str(f(s, "Effect")); return e === undefined ? !f(s, "Effect") : e.toLowerCase() === "allow"; };

/** a statement that allows every action on every resource. Returns its line, or 0. */
export function wildcardStatementLine(doc: Value | undefined): number {
  for (const s of statements(doc)) {
    if (!allow(s)) continue;
    if (strs(f(s, "Action")).includes("*") && strs(f(s, "Resource")).includes("*")) return s.line;
  }
  return 0;
}

/** a statement that allows anyone (`*` principal) with no condition. Returns its line, or 0. */
export function publicPrincipalLine(doc: Value | undefined): number {
  for (const s of statements(doc)) {
    if (!allow(s) || f(s, "Condition")) continue;
    const p = f(s, "Principal");
    if (!p) continue;
    if (str(p) === "*" || strs(fieldCI(p, "AWS")).includes("*")) return s.line;
  }
  return 0;
}

/** an environment map { NAME: value } with a plain secret-shaped value: the line of the first, or 0. */
export function secretInMap(m: Value | undefined): number {
  if (!m || m.k !== "obj") return 0;
  for (const [name, v] of m.entries) if (v.k === "str" && secretShaped(name, v.v)) return v.line;
  return 0;
}

/** a list of { name, value } pairs (Kubernetes env, ECS Environment, App Service appSettings, Cloud Run env). */
export function secretInPairs(list: Value | undefined): number {
  for (const e of items(list)) {
    if (e.k !== "obj") continue;
    const name = str(fieldCI(e, "name"));
    const v = fieldCI(e, "value");
    if (name !== undefined && v && v.k === "str" && secretShaped(name, v.v)) return v.line;
  }
  return 0;
}

/** every word-like token of a reference text, for matching a reference to a resource name. */
export function refTokens(v: Value | undefined, budget: Budget, depth = 0): Set<string> {
  const out = new Set<string>();
  const walk = (x: Value | undefined, d: number) => {
    if (!x || d > 8) return;
    budget.spend();
    const text = x.k === "unknown" ? x.ref : x.k === "str" ? x.v : "";
    if (text) for (const t of text.slice(0, 400).split(/[^A-Za-z0-9_-]+/)) if (t) out.add(t);
    if (x.k === "list") for (const i of x.items) walk(i, d + 1);
    if (x.k === "obj") for (const [k, i] of x.entries) { out.add(k); walk(i, d + 1); }
  };
  walk(v, depth);
  return out;
}

export { get };
