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

/** The DCR `streamDeclarations` columns, ready to paste. */
export function sentinelStreamColumns(): { name: string; type: string }[] {
  return SENTINEL_COLUMNS.map(([name, type]) => ({ name, type }));
}
