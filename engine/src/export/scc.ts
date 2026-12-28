/**
 * Google Security Command Center findings, as the request bodies of the v1 API's `findings.patch` (create-or-update:
 * the same finding id re-imported updates the finding instead of failing or duplicating). The file is a JSON array of
 * `{ findingId, name, finding }`; the README shows the short upload loop. The source (organizations/<o>/sources/<s>)
 * is never guessed: it comes from `--scc-source` or XWATCH_SCC_SOURCE.
 *
 * Severity: proven = its real level; unproven = LOW (SCC's lowest real level), findingClass OBSERVATION, and the
 * source properties say "detected, not proven".
 */
import { NOT_PROVEN_LABEL, describe, type ExportFinding, type Sev } from "./model.ts";

export interface SccOptions {
  /** organizations/<org>/sources/<source> (or folders/… / projects/…). */
  source: string;
  /** a full resource name to attach every finding to; default: a per-file name under //xwatch.xtarwall.com/. */
  resource?: string;
  repoId: string;
  now: Date;
  /** "check" or "scan" (see asff.ts). */
  run?: "check" | "scan";
}

export const SCC_SOURCE_RE = /^(organizations|folders|projects)\/[A-Za-z0-9_.:-]{1,100}\/sources\/[A-Za-z0-9_-]{1,100}$/;
const SEV: Record<Sev, string> = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", info: "LOW" };

export function exportScc(list: readonly ExportFinding[], o: SccOptions): Record<string, unknown>[] {
  const ts = o.now.toISOString();
  return list.map((f) => {
    const l = f.location;
    const name = `${o.source}/findings/${f.id}`;
    const props: Record<string, string | number> = {
      status: f.proven ? "proven" : NOT_PROVEN_LABEL,
      origin: String(f.origin),
      ruleId: f.ruleId,
      checkSeverity: f.checkSeverity,
      repo: o.repoId,
      title: f.title,
    };
    if (o.run) props.run = o.run;
    if (l.file) props.file = l.file;
    if (l.line) props.line = l.line;
    if (l.method) props.method = l.method;
    if (l.route) props.route = l.route;
    if (l.resource) props.resource = l.resource;
    if (f.fix.length) props.fix = f.fix.map((s, i) => `${i + 1}. ${s}`).join(" ");
    if (f.proofDigest) props.proofDigest = f.proofDigest;
    return {
      findingId: f.id,
      name,
      finding: {
        name,
        parent: o.source,
        resourceName: o.resource ?? `//xwatch.xtarwall.com/${encodeURIComponent(o.repoId)}/${(l.file ?? l.resource ?? "app").split("/").map(encodeURIComponent).join("/")}`,
        state: "ACTIVE",
        category: f.proven ? f.ruleId : `${f.ruleId} (${NOT_PROVEN_LABEL})`,
        eventTime: ts,
        severity: f.proven ? SEV[f.level] : "LOW",
        findingClass: f.proven ? "VULNERABILITY" : "OBSERVATION",
        description: describe(f),
        ...(f.fix.length ? { nextSteps: f.fix.map((s, i) => `${i + 1}. ${s}`).join(" ") } : {}),
        sourceProperties: props,
      },
    };
  });
}
