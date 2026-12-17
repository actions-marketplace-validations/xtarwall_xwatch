/**
 * OCSF Detection Finding events (class_uid 2004, category 2 "Findings", activity 1 "Create"), OCSF schema 1.10.0
 * without profiles (the version current on schema.ocsf.io on 17 Dec 2026). A JSON array of events, one per finding.
 * Unproven findings are severity_id 1 (Informational), is_alert false, and say "detected, not proven".
 */
import { PACKAGE_VERSION } from "../version.ts";
import { NOT_PROVEN_LABEL, describe, type ExportFinding, type Sev } from "./model.ts";

export const OCSF_VERSION = "1.10.0";
const SEV_ID: Record<Sev, number> = { info: 1, low: 2, medium: 3, high: 4, critical: 5 };
const SEV_NAME: Record<Sev, string> = { info: "Informational", low: "Low", medium: "Medium", high: "High", critical: "Critical" };

export interface OcsfOptions { repoId: string; now: Date; toolVersion?: string }

export function exportOcsf(list: readonly ExportFinding[], o: OcsfOptions): Record<string, unknown>[] {
  const time = o.now.getTime();
  return list.map((f) => {
    const sev: Sev = f.proven ? f.level : "info";
    const l = f.location;
    const resName = l.file ?? l.resource ?? "app";
    return {
      activity_id: 1,
      activity_name: "Create",
      category_uid: 2,
      category_name: "Findings",
      class_uid: 2004,
      class_name: "Detection Finding",
      type_uid: 200401,
      type_name: "Detection Finding: Create",
      time,
      severity_id: SEV_ID[sev],
      severity: SEV_NAME[sev],
      status_id: 1,
      status: "New",
      is_alert: f.proven,
      message: f.proven ? `Proven: ${f.title}` : `Detected, not proven: ${f.title}`,
      metadata: {
        version: OCSF_VERSION,
        product: { name: "XWatch", vendor_name: "Xtarwall", version: o.toolVersion ?? PACKAGE_VERSION, url_string: "https://github.com/xtarwall/xwatch" },
        uid: f.id,
        labels: [f.proven ? "proven" : NOT_PROVEN_LABEL],
      },
      finding_info: {
        uid: f.id,
        title: f.title,
        desc: describe(f),
        types: [f.proven ? "proven" : NOT_PROVEN_LABEL, f.ruleId],
        analytic: { name: f.ruleId, type_id: 1, type: "Rule", uid: `${f.proven ? "proven" : "detected"}/${f.ruleId}` },
      },
      ...(f.fix.length ? { remediation: { desc: f.fix.map((s, i) => `${i + 1}. ${s}`).join(" ") } } : {}),
      resources: [{ name: resName, uid: `${o.repoId}:${resName}`, type: l.file ? "file" : "application" }],
      // OCSF needs a vulnerability to name an advisory, a CVE or a CWE: only CWE-classed findings carry one
      ...(/^CWE-\d+$/.test(f.ruleId) ? {
        vulnerabilities: [{
          title: f.title,
          cwe: { uid: f.ruleId.slice(4), src_url: `https://cwe.mitre.org/data/definitions/${f.ruleId.slice(4)}.html` },
          ...(l.file ? { affected_code: [{ file: { name: l.file.split("/").pop() || l.file, path: l.file, type_id: 1, type: "Regular File" }, ...(l.line ? { start_line: l.line } : {}) }] } : {}),
        }],
      } : {}),
      unmapped: {
        repo: o.repoId,
        status: f.proven ? "proven" : NOT_PROVEN_LABEL,
        origin: String(f.origin),
        check_severity: f.checkSeverity,
        ...(l.method ? { method: l.method } : {}),
        ...(l.route ? { route: l.route } : {}),
        ...(f.proofDigest ? { proof_digest: f.proofDigest } : {}),
      },
    };
  });
}
