/**
 * Microsoft Sentinel / Azure Monitor Log Analytics: a JSON array of rows for the Logs Ingestion API, every row with
 * exactly the columns of SENTINEL_COLUMNS (a stable stream declaration for the data collection rule). Unproven
 * findings are Severity "Informational" and Status "detected, not proven".
 */
import { PACKAGE_VERSION } from "../version.ts";
import { NOT_PROVEN_LABEL, type ExportFinding, type Sev } from "./model.ts";

/** The stream's columns and their DCR types, in order. Changing this changes every customer's DCR: add, never rename. */
export const SENTINEL_COLUMNS = [
  ["TimeGenerated", "datetime"],
  ["Tool", "string"],
  ["ToolVersion", "string"],
  ["RepoId", "string"],
  ["FindingId", "string"],
  ["Status", "string"],
  ["Proven", "boolean"],
  ["Severity", "string"],
  ["CheckSeverity", "string"],
  ["RuleId", "string"],
  ["Title", "string"],
  ["Fix", "string"],
  ["File", "string"],
  ["Line", "int"],
  ["Method", "string"],
  ["Route", "string"],
  ["Resource", "string"],
  ["Origin", "string"],
  ["ProofDigest", "string"],
] as const;

const SEV: Record<Sev, string> = { critical: "High", high: "High", medium: "Medium", low: "Low", info: "Informational" };

export interface SentinelOptions { repoId: string; now: Date; toolVersion?: string }

export function exportSentinel(list: readonly ExportFinding[], o: SentinelOptions): Record<string, string | number | boolean>[] {
  const ts = o.now.toISOString();
  return list.map((f) => {
    const l = f.location;
    const row: Record<string, string | number | boolean> = {
      TimeGenerated: ts,
      Tool: "XWatch",
      ToolVersion: o.toolVersion ?? PACKAGE_VERSION,
      RepoId: o.repoId,
      FindingId: f.id,
      Status: f.proven ? "proven" : NOT_PROVEN_LABEL,
      Proven: f.proven,
      Severity: f.proven ? SEV[f.level] : "Informational",
      CheckSeverity: f.checkSeverity,
      RuleId: f.ruleId,
      Title: f.title,
      Fix: f.fix.map((s, i) => `${i + 1}. ${s}`).join(" "),
      File: l.file ?? "",
      Line: l.line ?? 0,
      Method: l.method ?? "",
      Route: l.route ?? "",
      Resource: l.resource ?? "",
      Origin: String(f.origin),
      ProofDigest: f.proofDigest ?? "",
    };
    return row;
  });
}

/** The Logs Ingestion API takes at most 1 MB per call: each file stays under this, so each is one upload. */
export const SENTINEL_MAX_BYTES = 900_000;

/** Split the rows into file bodies of ≤ SENTINEL_MAX_BYTES each, measured with the serializer that writes them (a
 *  single row larger than that, which no real finding is, gets a file of its own). No rows = no files. */
export function sentinelChunks<T>(rows: readonly T[], serialize: (x: T[]) => string, max = SENTINEL_MAX_BYTES): string[] {
  // one array's size = its brackets + each row's own text + one separator per extra row; measured per row once
  // (linear), then every body is measured again as written, and halved in the (unexpected) case it is still too big
  const bytes = (x: T[]) => Buffer.byteLength(serialize(x));
  const shell = bytes([]), one = (r: T) => bytes([r]) - shell, sep = rows.length > 1 ? bytes(rows.slice(0, 2) as T[]) - shell - one(rows[0]!) - one(rows[1]!) : 0;
  const groups: T[][] = [];
  let cur: T[] = [], total = shell;
  for (const r of rows) {
    const add = one(r) + (cur.length ? sep : 0);
    if (cur.length && total + add > max) { groups.push(cur); cur = []; total = shell; }
    total += one(r) + (cur.length ? sep : 0);
    cur.push(r);
  }
  if (cur.length) groups.push(cur);
  const out: string[] = [];
  const emit = (g: T[]): void => {
    const body = serialize(g);
    if (g.length > 1 && Buffer.byteLength(body) > max) { emit(g.slice(0, g.length >> 1)); emit(g.slice(g.length >> 1)); } else out.push(body);
  };
  groups.forEach(emit);
  return out;
}

/** The DCR `streamDeclarations` columns, ready to paste. */
export function sentinelStreamColumns(): { name: string; type: string }[] {
  return SENTINEL_COLUMNS.map(([name, type]) => ({ name, type }));
}
