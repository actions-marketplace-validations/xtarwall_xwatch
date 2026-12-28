/**
 * The export flags shared by `xwatch scan` and `xwatch check`, checked before anything is mapped, scanned or sent:
 *
 *   --format <sarif|asff|ocsf|scc|sentinel>[,…]  --out <dir>  [--only-proven]  [--repo-id <id>]
 *   ASFF:  --asff-account <12 digits> --asff-region <region> [--asff-partition aws|aws-cn|aws-us-gov|aws-eusc] [--asff-product-arn <arn>]
 *          (the partition defaults to the one the region belongs to, and a mismatch is refused)
 *          (or XWATCH_ASFF_ACCOUNT, XWATCH_ASFF_REGION / AWS_REGION / AWS_DEFAULT_REGION, XWATCH_ASFF_PARTITION)
 *   UPLOAD (opt-in, your own cloud login): --upload securityhub|scc[,…]  (needs --format asff / scc respectively)
 *          [--close-fixed]  (check only: close fixed findings on a run the CI does not name as the default branch)
 *   SCC:   --scc-source organizations/<o>/sources/<s> [--scc-resource <full resource name>]  (or XWATCH_SCC_SOURCE)
 *
 * Nothing about the cloud is guessed: a format whose account, region or source is missing is refused (exit 2).
 */
import { resolve } from "node:path";
import { SCC_SOURCE_RE } from "./scc.ts";

export const FORMATS = ["sarif", "asff", "ocsf", "scc", "sentinel"] as const;
export type Format = (typeof FORMATS)[number];

export const EXPORT_VALUE_FLAGS = ["--format", "--out", "--repo-id", "--asff-account", "--asff-region", "--asff-partition", "--asff-product-arn", "--scc-source", "--scc-resource", "--upload"] as const;
export const EXPORT_BOOL_FLAGS = ["--only-proven", "--close-fixed"] as const;

export const EXPORT_USAGE =
  "[--format sarif|asff|ocsf|scc|sentinel[,…] --out <dir> [--only-proven] [--repo-id id] [--asff-account n --asff-region r] [--scc-source organizations/o/sources/s] [--upload securityhub,scc [--close-fixed]]]";

export class ExportArgsError extends Error {}

export interface ExportArgs {
  formats: Format[];
  out: string;
  onlyProven: boolean;
  repoId?: string;
  asff?: { account: string; region: string; partition: string; productArn?: string };
  scc?: { source: string; resource?: string };
  /** opt-in direct upload with the customer's own cloud login (export/upload.ts); absent = no cloud call at all. */
  upload?: ("securityhub" | "scc")[];
  /** `--close-fixed`: this run is the default branch's full check, so it may close fixed findings (close-scope.ts). */
  closeFixed?: boolean;
}

const PARTITIONS = new Set(["aws", "aws-cn", "aws-us-gov", "aws-eusc"]);
const REGION_RE = /^(?:[a-z]{2}(?:-gov|-iso[a-z]?)?|eusc-[a-z]{2})-[a-z]+-\d{1,2}$/;
const ARN_RE = /^arn:(aws(?:-cn|-us-gov|-eusc)?):securityhub:([a-z0-9-]+):\d{12}:product\/[A-Za-z0-9_./-]{1,200}$/;

/** The partition a region belongs to; undefined for partitions XWatch does not write for (the ISO ones). */
export function partitionOf(region: string): string | undefined {
  if (/-iso[a-z]?-/.test(region)) return undefined;
  if (region.startsWith("cn-")) return "aws-cn";
  if (region.startsWith("us-gov-")) return "aws-us-gov";
  if (region.startsWith("eusc-")) return "aws-eusc";
  return "aws";
}
const REPO_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:@/+-]{0,199}$/;

type Seen = ReadonlyMap<string, string | true>;
type Env = { [k: string]: string | undefined };

/** Build the export args from the parsed flags; undefined when no export was asked for. */
export function exportArgsFrom(seen: Seen, cwd: string, env: Env): ExportArgs | undefined {
  const v = (k: string) => seen.get(k) as string | undefined;
  const any = [...EXPORT_VALUE_FLAGS, ...EXPORT_BOOL_FLAGS].some((k) => seen.has(k));
  if (!any) return undefined;
  const fmt = v("--format"), out = v("--out");
  if (!fmt) throw new ExportArgsError("--format is needed with the export flags");
  if (!out) throw new ExportArgsError("--format needs --out <dir> (a directory outside the scanned repo)");
  const formats: Format[] = [];
  for (const part of fmt.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)) {
    if (!(FORMATS as readonly string[]).includes(part)) throw new ExportArgsError(`--format: unknown format ${part.slice(0, 20).replace(/[^\x20-\x7e]/g, "?")} (one of ${FORMATS.join(", ")})`);
    if (!formats.includes(part as Format)) formats.push(part as Format);
  }
  if (!formats.length) throw new ExportArgsError("--format needs at least one format");
  const repoId = v("--repo-id") ?? env.XWATCH_REPO_ID;
  if (repoId !== undefined && !REPO_ID_RE.test(repoId)) throw new ExportArgsError("--repo-id: letters, digits and _ . : @ / + - only (up to 200)");
  const r: ExportArgs = { formats, out: resolve(cwd, out), onlyProven: seen.has("--only-proven"), ...(repoId ? { repoId } : {}) };

  if (formats.includes("asff")) {
    const account = v("--asff-account") ?? env.XWATCH_ASFF_ACCOUNT;
    const region = v("--asff-region") ?? env.XWATCH_ASFF_REGION ?? env.AWS_REGION ?? env.AWS_DEFAULT_REGION;
    const productArn = v("--asff-product-arn") ?? env.XWATCH_ASFF_PRODUCT_ARN;
    if (!account || !/^\d{12}$/.test(account)) throw new ExportArgsError("asff needs your 12-digit AWS account id: --asff-account or XWATCH_ASFF_ACCOUNT (never guessed)");
    if (!region || !REGION_RE.test(region)) throw new ExportArgsError("asff needs the Security Hub region: --asff-region, XWATCH_ASFF_REGION or AWS_REGION (never guessed)");
    const regionPartition = partitionOf(region);
    if (!regionPartition) throw new ExportArgsError("asff: the AWS ISO partitions are not supported");
    const partition = v("--asff-partition") ?? env.XWATCH_ASFF_PARTITION ?? regionPartition;
    if (!PARTITIONS.has(partition)) throw new ExportArgsError("--asff-partition must be aws, aws-cn, aws-us-gov or aws-eusc");
    if (partition !== regionPartition) throw new ExportArgsError(`--asff-partition ${partition} does not match region ${region} (it is in ${regionPartition})`);
    if (productArn !== undefined) {
      const m = ARN_RE.exec(productArn);
      if (!m) throw new ExportArgsError("--asff-product-arn is not a Security Hub product ARN");
      if (m[1] !== partition || m[2] !== region) throw new ExportArgsError(`--asff-product-arn must be in partition ${partition} and region ${region} (Security Hub imports into that region only)`);
    }
    r.asff = { account, region, partition, ...(productArn ? { productArn } : {}) };
  } else if (seen.has("--asff-account") || seen.has("--asff-region") || seen.has("--asff-partition") || seen.has("--asff-product-arn")) {
    throw new ExportArgsError("the --asff-* flags need --format asff");
  }

  if (formats.includes("scc")) {
    const source = v("--scc-source") ?? env.XWATCH_SCC_SOURCE;
    const resource = v("--scc-resource") ?? env.XWATCH_SCC_RESOURCE;
    if (!source || !SCC_SOURCE_RE.test(source)) throw new ExportArgsError("scc needs your Security Command Center source: --scc-source organizations/<org>/sources/<id> or XWATCH_SCC_SOURCE (never guessed)");
    if (resource !== undefined && !/^\/\/[A-Za-z0-9.-]+\/[\x21-\x7e]{1,900}$/.test(resource)) throw new ExportArgsError("--scc-resource must be a full resource name (//service.googleapis.com/…)");
    r.scc = { source, ...(resource ? { resource } : {}) };
  } else if (seen.has("--scc-source") || seen.has("--scc-resource")) {
    throw new ExportArgsError("the --scc-* flags need --format scc");
  }

  const up = v("--upload");
  if (up !== undefined) {
    const targets: ("securityhub" | "scc")[] = [];
    for (const part of up.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)) {
      if (part !== "securityhub" && part !== "scc") throw new ExportArgsError(`--upload: unknown target ${part.slice(0, 20).replace(/[^\x20-\x7e]/g, "?")} (securityhub or scc)`);
      if (!targets.includes(part)) targets.push(part);
    }
    if (!targets.length) throw new ExportArgsError("--upload needs securityhub and/or scc");
    if (targets.includes("securityhub")) {
      if (!r.asff) throw new ExportArgsError("--upload securityhub needs --format asff (the upload sends exactly those findings)");
      if (r.asff.partition === "aws-eusc") throw new ExportArgsError("--upload securityhub: the aws-eusc partition is not supported for upload yet (upload the files with your CLI)");
    }
    if (targets.includes("scc") && !r.scc) throw new ExportArgsError("--upload scc needs --format scc (the upload sends exactly those findings)");
    r.upload = targets;
  }
  if (seen.has("--close-fixed")) {
    if (!r.upload) throw new ExportArgsError("--close-fixed needs --upload (it only decides whether the upload closes fixed findings)");
    r.closeFixed = true;
  }
  return r;
}
