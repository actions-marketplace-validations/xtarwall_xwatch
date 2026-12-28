/**
 * AWS Security Hub findings (ASFF, SchemaVersion 2018-10-08) for `aws securityhub batch-import-findings`.
 *
 * Written as JSON arrays of at most 100 findings each (BatchImportFindings takes 1-100 per call), so each file is one
 * `--findings file://...` upload. The account and region are never guessed: they come from flags or env (see
 * resolveAsff in args.ts). Unproven findings are Severity.Label INFORMATIONAL and say "detected, not proven".
 * `Id` is the stable finding id: a re-import with the same ProductArn + Id updates the finding instead of adding one.
 */
import { NOT_PROVEN_LABEL, describe, where, type ExportFinding, type Sev } from "./model.ts";
import { PACKAGE_VERSION } from "../version.ts";

export interface AsffOptions {
  account: string;
  region: string;
  /** "aws" (default), "aws-cn" or "aws-us-gov". */
  partition: string;
  /** default arn:<partition>:securityhub:<region>:<account>:product/<account>/default (your own account's product). */
  productArn?: string;
  repoId: string;
  now: Date;
  toolVersion?: string;
  /** "check" or "scan": which kind of run wrote it, so `--upload` closes only findings of the same kind. */
  run?: "check" | "scan";
}

export const ASFF_BATCH = 100;
const LABEL: Record<Sev, string> = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", info: "INFORMATIONAL" };
/** Cut to at most n characters by CODE POINT (never half of a surrogate pair, which is not valid UTF-8 text and can
 *  make BatchImportFindings refuse the finding). */
export const cut = (s: string, n: number): string => {
  const cps = [...s];
  return cps.length <= n ? s : cps.slice(0, n - 1).join("") + "…";
};

export function asffProductArn(o: Pick<AsffOptions, "partition" | "region" | "account" | "productArn">): string {
  return o.productArn ?? `arn:${o.partition}:securityhub:${o.region}:${o.account}:product/${o.account}/default`;
}

export function exportAsff(list: readonly ExportFinding[], o: AsffOptions): Record<string, unknown>[] {
  const ts = o.now.toISOString();
  const productArn = asffProductArn(o);
  return list.map((f) => {
    const l = f.location;
    const other: Record<string, string> = { repo: cut(o.repoId, 1024), status: f.proven ? "proven" : NOT_PROVEN_LABEL };
    if (l.file) other.file = cut(l.file, 1024);
    if (l.line) other.line = String(l.line);
    if (l.method) other.method = cut(l.method, 1024);
    if (l.route) other.route = cut(l.route, 1024);
    if (l.resource) other.resource = cut(l.resource, 1024);
    return {
      SchemaVersion: "2018-10-08",
      Id: `xwatch/${f.id}`,
      ProductArn: productArn,
      ProductName: "XWatch",
      CompanyName: "Xtarwall",
      GeneratorId: cut(`xwatch/${f.proven ? "proven" : "detected"}/${f.ruleId}`, 512),
      AwsAccountId: o.account,
      Types: ["Software and Configuration Checks/Vulnerabilities"],
      CreatedAt: ts,
      UpdatedAt: ts,
      Severity: { Label: f.level === "info" || !f.proven ? "INFORMATIONAL" : LABEL[f.level], Original: f.proven ? f.level : `${f.checkSeverity} (${NOT_PROVEN_LABEL})` },
      Title: cut(f.proven ? `Proven: ${f.title}` : `Detected, not proven: ${f.title}`, 256),
      Description: cut(`${describe(f)}${where(f) ? ` At: ${where(f)}.` : ""}`, 1024),
      ...(f.fix.length ? { Remediation: { Recommendation: { Text: cut(f.fix.map((s, i) => `${i + 1}. ${s}`).join(" "), 512) } } } : {}),
      ProductFields: {
        "xwatch/status": f.proven ? "proven" : NOT_PROVEN_LABEL,
        "xwatch/origin": String(f.origin),
        "xwatch/checkSeverity": f.checkSeverity,
        "xwatch/ruleId": cut(f.ruleId, 1024),
        "xwatch/version": o.toolVersion ?? PACKAGE_VERSION,
        "xwatch/repo": cut(o.repoId, 1024),
        ...(o.run ? { "xwatch/run": o.run } : {}),
        ...(f.proofDigest ? { "xwatch/proofDigest": f.proofDigest } : {}),
      },
      Resources: [{
        Type: "Other",
        Id: cut(`xwatch:${o.repoId}:${l.file ?? l.resource ?? "app"}`, 512),
        Partition: o.partition,
        Region: o.region,
        Details: { Other: other },
      }],
      RecordState: "ACTIVE",
    };
  });
}

/** Split into BatchImportFindings-sized arrays (1-100 each); no findings = no arrays (an empty call is refused). */
export function asffBatches<T>(findings: readonly T[]): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < findings.length; i += ASFF_BATCH) out.push(findings.slice(i, i + ASFF_BATCH));
  return out;
}
