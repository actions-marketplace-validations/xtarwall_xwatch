/**
 * One internal result list for every export format (SARIF, ASFF, OCSF, Google SCC, Sentinel).
 *
 * XWatch only WRITES FILES: no cloud SDK, no cloud credentials, no network (unless the run asks for the opt-in
 * `--upload`, export/upload.ts, which sends these same records with the customer's own cloud login). Each writer reads this list and nothing
 * else, so the rules below hold in every format by construction:
 *
 * - Severity (plan 2.4). Proven (an executed, digest-verified XGuard proof) keeps its real severity. Everything else
 *   (detected on this machine by a local check, an infra-as-code check, the offline public checks, or suspected by
 *   the free brain) is exported at the LOWEST level of each format and labelled "detected, not proven". The mapping is
 *   done here, once (`level`), so no writer can lift an unproven finding above informational.
 * - Parity with the terminal (his 17 Dec 2026 pick): an export carries exactly what the free terminal shows for that
 *   run, every finding and its fix steps, nothing hidden and nothing more. There is NO field on this type for a proof of
 *   concept, captured evidence, file contents, code snippets or secrets, so none can reach an export. Every text
 *   field goes through the terminal's own `plainSafe`.
 * - Stable ids. `id` (32 hex) depends on the repo identity, the kind of check, the rule and WHERE (file, route,
 *   resource), never on line numbers (an edit above the finding would otherwise duplicate it on re-import), wording
 *   (brain text may change), time or run. Re-importing a run updates the same records instead of duplicating them.
 */
import { createHash } from "node:crypto";
import type { Confirmed, Finding } from "../findings/state.ts";
import { isAlertable } from "../findings/state.ts";
import { plainSafe, type ReportFinding } from "../app/check-app.ts";
import { stableFingerprint, securitySeverity } from "../report/sarif.ts";

export type Sev = "critical" | "high" | "medium" | "low" | "info";

/** The label every unproven finding carries, in every format. */
export const NOT_PROVEN_LABEL = "detected, not proven";
export const PROVEN_LABEL = "proven";

/** Where a finding came from. "xguard" is the only proven origin. Other values (e.g. "iac") come from local checks. */
export type Origin = "xguard" | "local" | "baseline" | "brain" | "iac" | (string & {});

export interface ExportLocation {
  /** repo-relative file path, as the terminal prints it. */
  file?: string;
  line?: number;
  method?: string;
  /** the route path, as the terminal prints it. */
  route?: string;
  /** a non-file place: an infra resource address, an application id. */
  resource?: string;
}

export interface ExportFinding {
  /** stable 32-hex id (fits Google SCC's 32-character finding id). */
  id: string;
  /** stable 64-hex fingerprint (SARIF partialFingerprints). Proven: the same value `scan --sarif` has always used. */
  fingerprint: string;
  proven: boolean;
  /** "proven" or "detected, not proven". */
  status: string;
  origin: Origin;
  /** CWE id ("CWE-89") or a business-logic class. */
  ruleId: string;
  title: string;
  fix: string[];
  /** the level every format uses: real severity when proven, "info" otherwise. Never above "info" unless proven. */
  level: Sev;
  /** the severity the check itself printed in the terminal (shown as text only; never a format's severity field). */
  checkSeverity: Sev;
  /** proven only: the 0-10 score GitHub reads (as `scan --sarif` writes it). */
  securitySeverity?: string;
  /** proven only: the money/data impact line and the proof digest (sha256), as the SARIF export has always carried. */
  impact?: string;
  proofDigest?: string;
  location: ExportLocation;
}

/** A generic local finding (local code checks, infra-as-code checks, any future on-machine check). Never proven. */
export interface LocalFinding {
  origin: Origin;
  ruleId: string;
  title: string;
  fix: readonly string[];
  severity: Sev;
  file?: string;
  line?: number;
  method?: string;
  route?: string;
  resource?: string;
}

export interface ExportContext {
  /** a stable identity of the scanned repository (e.g. "org/repo" or its root commit); keeps two repos' ids apart. */
  repoId: string;
}

const SEVS: readonly Sev[] = ["critical", "high", "medium", "low", "info"];
const t = (s: string | undefined): string => plainSafe(s ?? "");
const hex = (s: string) => createHash("sha256").update(s).digest("hex");

/** The 0-10 score in a severity text, if any. A CVSS vector ("CVSS:3.1/AV:N/…") is removed first, so its version
 *  number is never read as the score. */
export function severityScore(text: string | undefined): number | undefined {
  const s = String(text ?? "").replace(/CVSS:\d+(?:\.\d+)?(?:\/[A-Za-z]+:[A-Za-z]+)*/gi, " ");
  for (const m of s.matchAll(/(?<![\w.])(\d{1,2}(?:\.\d+)?)(?![\w.])/g)) {
    const n = Number(m[1]);
    if (Number.isFinite(n) && n >= 0 && n <= 10) return n;
  }
  return undefined;
}

const SEV_WORDS: readonly [RegExp, Sev][] = [
  [/\bcritical\b/, "critical"], [/\bhigh\b/, "high"], [/\b(medium|moderate)\b/, "medium"], [/\blow\b/, "low"],
  [/\b(info|informational|none)\b/, "info"],
];
const bucket = (n: number): Sev => (n >= 9 ? "critical" : n >= 7 ? "high" : n >= 4 ? "medium" : n > 0 ? "low" : "info");
const BUCKET_SCORE: Record<Sev, string> = { critical: "9.5", high: "8.0", medium: "5.5", low: "2.0", info: "0.0" };

/** Map a confirmed finding's severity text to a bucket: a severity word first (Informational, None, Moderate
 *  included), else a 0-10 score anywhere in the text, else high (as the SARIF export: 8.0). */
export function provenSeverity(f: Pick<Confirmed, "severity">): Sev {
  const s = (f.severity ?? "").toLowerCase();
  for (const [re, w] of SEV_WORDS) if (re.test(s)) return w;
  const n = severityScore(f.severity);
  return n === undefined ? "high" : bucket(n);
}

/** The GitHub `security-severity` score, always in step with provenSeverity: the text's own score when it has one
 *  that falls in the same bucket, else the bucket's score. "8.0" for no usable text, as `scan --sarif` writes. */
export function provenScore(f: Pick<Confirmed, "severity">): string {
  const sev = provenSeverity(f);
  const n = severityScore(f.severity);
  if (n === undefined || bucket(n) !== sev) return BUCKET_SCORE[sev];
  const legacy = securitySeverity(f as Confirmed); // the text `scan --sarif` writes, kept when it is the same number
  return Number(legacy) === n ? legacy : n.toFixed(1);
}

function cleanLoc(l: ExportLocation): ExportLocation {
  const o: ExportLocation = {};
  if (l.file) o.file = t(l.file);
  if (typeof l.line === "number" && Number.isInteger(l.line) && l.line > 0) o.line = l.line;
  if (l.method) o.method = t(l.method);
  if (l.route) o.route = t(l.route);
  if (l.resource) o.resource = t(l.resource);
  return o;
}

/** Scan results: ONLY Confirmed findings are exported. The scan's terminal output and PR comment show Suspected
 *  findings as a count only, so an export shows no more (parity). `locate` gives a file/line when one is known. */
export function fromScan(findings: readonly Finding[], ctx: ExportContext, locate?: (f: Confirmed) => ExportLocation | undefined): ExportFinding[] {
  const out: ExportFinding[] = [];
  for (const f of findings.filter(isAlertable) as Confirmed[]) {
    const sev = provenSeverity(f);
    const fp = stableFingerprint(f);
    const loc = cleanLoc({ resource: f.applicationId, ...(locate?.(f) ?? {}) });
    out.push({
      id: hex(`xwatch.export.v1\nproven\n${ctx.repoId}\n${fp}`).slice(0, 32),
      fingerprint: fp,
      proven: true,
      status: PROVEN_LABEL,
      origin: "xguard",
      ruleId: t(f.class ?? "DH-UNCLASSIFIED"),
      title: t(f.hypothesis),
      fix: f.suggestedPatch ? [t(f.suggestedPatch)] : [],
      level: sev,
      checkSeverity: sev,
      securitySeverity: provenScore(f),
      ...(f.moneyDataImpact ? { impact: t(f.moneyDataImpact) } : {}),
      proofDigest: t(f.proof.digest),
      location: loc,
    });
  }
  return dedupeIds(out);
}

/** `xwatch check` results (every finding the terminal printed, with its fix steps), plus any extra local findings. */
export function fromCheck(findings: readonly ReportFinding[], ctx: ExportContext, origin: (f: ReportFinding) => Origin = (f) => f.origin ?? "brain"): ExportFinding[] {
  return fromLocal(findings.map((f) => ({
    origin: origin(f), ruleId: f.cwe, title: f.title, fix: f.fix, severity: f.sev as Sev,
    file: f.file, line: f.line, method: f.method, route: f.path,
  })), ctx);
}

/** Any on-machine or brain finding. Never proven: exported at the lowest level, labelled "detected, not proven". */
export function fromLocal(findings: readonly LocalFinding[], ctx: ExportContext): ExportFinding[] {
  const out: ExportFinding[] = findings.map((f) => {
    const loc = cleanLoc({ file: f.file, line: f.line, method: f.method, route: f.route, resource: f.resource });
    const basis = ["xwatch.export.v1", "detected", ctx.repoId, t(String(f.origin)), t(f.ruleId), loc.file ?? "", loc.method ?? "", loc.route ?? "", loc.resource ?? ""].join("\n");
    const fp = hex(basis);
    return {
      id: fp.slice(0, 32),
      fingerprint: fp,
      proven: false,
      status: NOT_PROVEN_LABEL,
      origin: f.origin,
      ruleId: t(f.ruleId),
      title: t(f.title),
      fix: f.fix.map(t),
      level: "info",
      checkSeverity: SEVS.includes(f.severity) ? f.severity : "info",
      location: loc,
    };
  });
  return dedupeIds(out);
}

/** Two findings at the same place with the same rule (e.g. two lines of one handler) get an ordinal, in line order,
 *  so they stay two records. Deterministic for the same input set regardless of input order. Known trade-off (review
 *  XW-OUT #13, FOLLOW-UP): a new twin added ABOVE the others shifts the ordinals, so record #0 takes the old #1's
 *  content. No stable, wording-free discriminator exists without line numbers, which would duplicate on every edit. */
function dedupeIds(list: ExportFinding[]): ExportFinding[] {
  const sorted = [...list].sort((a, b) => a.id.localeCompare(b.id) || (a.location.line ?? 0) - (b.location.line ?? 0) || a.title.localeCompare(b.title));
  const seen = new Map<string, number>();
  for (const f of sorted) {
    const n = seen.get(f.id) ?? 0;
    seen.set(f.id, n + 1);
    if (n > 0) {
      f.fingerprint = hex(`${f.fingerprint}\n#${n}`);
      f.id = f.proven ? hex(`${f.id}\n#${n}`).slice(0, 32) : f.fingerprint.slice(0, 32);
    }
  }
  return sorted;
}

/** Keep only proven findings (`--only-proven`, the strict "no exploit, no alert" mode). */
export function onlyProven(list: readonly ExportFinding[]): ExportFinding[] {
  return list.filter((f) => f.proven);
}

/** One-line description used by formats that want a single text block: status, title, check severity, fix steps. */
export function describe(f: ExportFinding): string {
  const head = f.proven ? `Proven by executed proof (XGuard).` : `${cap(NOT_PROVEN_LABEL)}: the check rated it ${f.checkSeverity}; nothing was attacked or proven.`;
  const fix = f.fix.length ? ` Fix: ${f.fix.map((s, i) => `${i + 1}. ${s}`).join(" ")}` : "";
  const impact = f.impact ? ` Impact: ${f.impact}.` : "";
  return `${f.title} (${f.ruleId}). ${head}${impact}${fix}`;
}

export function where(f: ExportFinding): string {
  const l = f.location;
  const route = [l.method, l.route].filter(Boolean).join(" ");
  const file = l.file ? `${l.file}${l.line ? `:${l.line}` : ""}` : "";
  return [route, file, file || route ? "" : l.resource ?? ""].filter(Boolean).join(" ");
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
