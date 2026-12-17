/**
 * XW-IAC: read infrastructure as code on this machine and report what looks exposed, "detected, not proven".
 *
 *   Terraform (.tf) · CloudFormation (YAML / JSON) and SAM · CDK output (cdk.out/*.template.json) · ARM JSON · Bicep ·
 *   Kubernetes manifests · Helm values.yaml (templates/ are not rendered: listed) · Pulumi.yaml (program code: noted).
 *
 * Local only: this module is never imported by the payload builder or the mapper, so nothing about infrastructure
 * enters the coded summary sent to the brain (schema v1 untouched; engine/test/iac.test.ts proves the payload is byte
 * for byte the same with and without IaC files). Files are listed by hardened git and read through the same
 * containment as the mapper (no symlinks, realpath inside the repo, O_NOFOLLOW, size caps). A file that cannot be read
 * is a coverage entry, never a throw.
 */
import { constants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { git, within, MAX_PATH_LEN, type ResolvedRepo } from "../mcp/repo.ts";
import { Ctx } from "./ctx.ts";
import { checkCfn, looksLikeCfn } from "./cfn.ts";
import { armNormalize, armResources, checkArm, looksLikeArm } from "./arm.ts";
import { parseBicep } from "./bicep.ts";
import { parseHcl } from "./hcl.ts";
import { checkTfDir, collectTf, type TfDir } from "./terraform.ts";
import { checkHelmValues, checkK8sDoc, looksLikeK8s, newNamespaces } from "./k8s.ts";
import { loadYamlLib, readYaml, YamlUnreadable } from "./yaml.ts";
export { loadYamlLib } from "./yaml.ts";
import { Budget, BudgetExceeded, DepthExceeded, MAX_DEPTH, RULES, bracketDepthOver, fromJson, type IacCoverage, type IacFinding, type IacFormat } from "./model.ts";

export { RULES } from "./model.ts";
export type { IacFinding, IacCoverage, RuleId } from "./model.ts";

export const MAX_IAC_LISTED = 20_000;
export const MAX_IAC_FILES = 2_000;
export const MAX_IAC_FILE_BYTES = 512 * 1024;
export const MAX_IAC_TOTAL_BYTES = 32 * 1024 * 1024;
export const MAX_IAC_FINDINGS = 2_000;
const budgetFor = (len: number) => new Budget(50_000 + len * 24);

export interface IacReport {
  filesRead: number;
  formats: Partial<Record<IacFormat, number>>;
  findings: IacFinding[];
  notUnderstood: IacCoverage[];
  /** the repo-root path relative to the git top ("" or "sub/dir/"), for SARIF URIs. */
  rootRel: string;
}

/** What each coverage reason means, in plain words (ours, safe to print). */
export const IAC_REASONS: Record<string, string> = {
  file_too_large: "the file is too large to read", file_cap: "past the file-count cap", symlink: "a linked file (never followed)",
  unreadable: "the file could not be read", total_cap: "past the total-size cap",
  yaml_unparsed: "the YAML could not be parsed", json_unparsed: "the JSON could not be parsed", hcl_unparsed: "the Terraform could not be parsed",
  bicep_unparsed: "the Bicep could not be parsed", too_deep: "nested deeper than the reader goes", too_many_documents: "too many YAML documents in one file",
  too_complex: "too large or complex to read within the work budget",
  yaml_reader_unavailable: "the YAML reader is not installed here (run XWatch from npm or after npm ci to read YAML)",
  helm_template_not_rendered: "Helm templates are not rendered (values.yaml is read)",
  pulumi_program_not_read: "Pulumi resources are built by program code; that code is read by the language packs, not as infrastructure",
  terraform_json_not_read: "Terraform JSON syntax (.tf.json) is not read yet",
  module_not_followed: "a module call: the module's resources are not followed",
  waf_not_concluded: "a firewall may be attached from somewhere not read here (module, other stack or unresolved reference), so no-WAF is not concluded",
  networkpolicy_not_concluded: "not every manifest could be read (or Helm templates hold some), so a missing NetworkPolicy is not concluded",
};

/** which listed paths are IaC candidates (cheap, by name). */
const DENY = /(^|\/)(node_modules|\.git|\.terraform|\.terragrunt-cache|vendor|\.venv|venv|dist|build|coverage|test|tests|testdata|fixtures|__fixtures__|\.github)\//;
const CANDIDATE = /\.(tf|bicep|ya?ml|json)$/;

export function isIacCandidate(p: string): boolean {
  return CANDIDATE.test(p) && !DENY.test(p) && !p.endsWith("package.json") && !p.endsWith("package-lock.json") && !/(^|\/)tsconfig[^/]*\.json$/.test(p);
}

/** Read the repo's IaC files and check them. Never throws for file content; repo refusals come from the caller. */
export async function scanIac(repo: ResolvedRepo): Promise<IacReport> {
  await loadYamlLib();
  const out = await git(repo.top, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
  const listed = out.split("\0").filter((s) => s !== "").slice(0, MAX_IAC_LISTED);
  const rootRel = repo.root === repo.top ? "" : repo.root.slice(repo.top.length + 1) + "/";
  const wanted = [...new Set(listed)]
    .filter((p) => p.length <= MAX_PATH_LEN && !/[\u0000-\u001f\u007f]/.test(p) && p.startsWith(rootRel))
    .map((p) => p.slice(rootRel.length))
    .filter(isIacCandidate)
    .sort();
  const files: { path: string; text: string }[] = [];
  const skipped: IacCoverage[] = [];
  let total = 0;
  for (const [i, p] of wanted.entries()) {
    if (i >= MAX_IAC_FILES) { skipped.push({ file: p, line: 0, reason: "file_cap" }); continue; }
    const abs = join(repo.root, p);
    try {
      const st = await lstat(abs);
      if (st.isSymbolicLink()) { skipped.push({ file: p, line: 0, reason: "symlink" }); continue; }
      if (!st.isFile()) continue;
      const real = await realpath(abs);
      if (real !== abs || !within(repo.root, real)) { skipped.push({ file: p, line: 0, reason: "symlink" }); continue; }
      const fh = await open(real, constants.O_RDONLY | constants.O_NOFOLLOW);
      try {
        const s2 = await fh.stat();
        if (!s2.isFile()) continue;
        if (s2.size > MAX_IAC_FILE_BYTES) { skipped.push({ file: p, line: 0, reason: "file_too_large" }); continue; }
        if (total + s2.size > MAX_IAC_TOTAL_BYTES) { skipped.push({ file: p, line: 0, reason: "total_cap" }); continue; }
        total += s2.size;
        files.push({ path: p, text: await fh.readFile("utf8") });
      } finally { await fh.close(); }
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") continue;
      skipped.push({ file: p, line: 0, reason: "unreadable" });
    }
  }
  return { ...scanIacFiles(files, skipped), rootRel };
}

/** a short sniff of what a YAML / JSON file is, before any parse. */
function sniff(path: string, text: string, chartDirs: Set<string>): IacFormat | "helm-template" | null {
  const base = basename(path);
  if (/^Pulumi(\.[^/]+)?\.ya?ml$/.test(base)) return "pulumi";
  for (const c of chartDirs) if (path.startsWith(c === "." ? "templates/" : `${c}/templates/`)) return "helm-template";
  if (path.endsWith(".json")) {
    if (/(^|\/)cdk\.out\/[^/]+\.template\.json$/.test(path)) return "cdk";
    const head = text.slice(0, 4096);
    if (head.includes("deploymentTemplate.json")) return "arm";
    if (text.includes("AWSTemplateFormatVersion") || text.includes('"AWS::')) return "cloudformation";
    return null;
  }
  if (/^values[^/]*\.ya?ml$/.test(base) && chartDirs.has(dirname(path))) return "helm-values";
  if (base === "values.yaml" || base === "values.yml") return "helm-values";
  if (text.includes("AWSTemplateFormatVersion") || /Type:\s{0,4}["']?AWS::/.test(text.slice(0, 65536))) return "cloudformation";
  if (/^apiVersion:/m.test(text) && /^kind:/m.test(text)) return "kubernetes";
  return null;
}

/** Pure core: check already-read files (tests call this directly, after `await loadYamlLib()`). */
export function scanIacFiles(files: { path: string; text: string }[], skipped: IacCoverage[] = []): IacReport {
  const findings: IacFinding[] = [];
  const notUnderstood: IacCoverage[] = [...skipped];
  const formats: Partial<Record<IacFormat, number>> = {};
  const count = (f: IacFormat) => { formats[f] = (formats[f] ?? 0) + 1; };
  const chartDirs = new Set(files.filter((f) => basename(f.path) === "Chart.yaml").map((f) => dirname(f.path)));
  for (const c of chartDirs) if (files.some((f) => f.path.startsWith(c === "." ? "templates/" : `${c}/templates/`))) notUnderstood.push({ file: c === "." ? "templates" : `${c}/templates`, line: 0, reason: "helm_template_not_rendered" });
  const fail = (file: string, e: unknown, kind: string) => {
    const reason = e instanceof BudgetExceeded ? "too_complex" : e instanceof DepthExceeded || e instanceof RangeError ? "too_deep" : e instanceof YamlUnreadable ? e.reason : kind;
    notUnderstood.push({ file, line: 0, reason });
  };
  const ctxs: Ctx[] = [];
  const tfDirs = new Map<string, TfDir>();
  const ns = newNamespaces();
  let k8sComplete = chartDirs.size === 0 && !skipped.some((s) => /\.ya?ml$/.test(s.file));
  let filesRead = 0;

  for (const f of files) {
    const p = f.path;
    if (p.endsWith(".tf.json")) { notUnderstood.push({ file: p, line: 0, reason: "terraform_json_not_read" }); continue; }
    const budget = budgetFor(f.text.length);
    if (p.endsWith(".tf")) {
      const d = dirname(p);
      const dir = tfDirs.get(d) ?? { resources: [], hasModules: false, ctxs: [] };
      tfDirs.set(d, dir);
      const ctx = new Ctx(p, "terraform", budget);
      try {
        const root = parseHcl(f.text, budget);
        if (root.k === "obj" && root.entries.has("module")) for (const m of (root.entries.get("module") as { items?: { line: number }[] }).items ?? []) ctx.note(m.line, "module_not_followed");
        collectTf(root, ctx, dir);
        dir.ctxs.push(ctx); ctxs.push(ctx); count("terraform"); filesRead++;
      } catch (e) { dir.hasModules = true; fail(p, e, "hcl_unparsed"); }
      continue;
    }
    if (p.endsWith(".bicep")) {
      const ctx = new Ctx(p, "bicep", budget);
      try {
        const { resources, modules } = parseBicep(f.text, budget);
        checkArm(resources, ctx);
        if (modules > 0) {
          ctx.findings = ctx.findings.filter((x) => { if (x.rule === "XW-IAC-PUBLIC-ENTRY-NO-WAF" && x.detail?.startsWith("Front Door with no security")) { ctx.note(x.line, "waf_not_concluded"); return false; } return true; });
          ctx.note(0, "module_not_followed");
        }
        ctxs.push(ctx); count("bicep"); filesRead++;
      } catch (e) { fail(p, e, "bicep_unparsed"); }
      continue;
    }
    const kind = sniff(p, f.text, chartDirs);
    if (kind === null || kind === "helm-template") continue;
    if (kind === "pulumi") { notUnderstood.push({ file: p, line: 0, reason: "pulumi_program_not_read" }); count("pulumi"); continue; }
    const ctx = new Ctx(p, kind, budget);
    try {
      if (p.endsWith(".json")) {
        if (bracketDepthOver(f.text, MAX_DEPTH)) throw new DepthExceeded("depth");
        let parsed: unknown;
        try { parsed = JSON.parse(f.text); } catch { throw new JsonUnreadable(); } // the message can quote the file: never kept
        const root = fromJson(parsed, budget);
        if (kind === "arm" && looksLikeArm(root)) checkArm(armResources(armNormalize(root, budget), f.text, budget), ctx);
        else if (looksLikeCfn(root)) { checkCfn(root, ctx, f.text); if (kind === "arm") ctx.findings = ctx.findings.map((x) => ({ ...x, format: "cloudformation" })); }
        else continue;
      } else {
        const docs = readYaml(f.text, budget);
        if (kind === "helm-values") { for (const d of docs) checkHelmValues(d, ctx); }
        else for (const d of docs) {
          if (looksLikeCfn(d)) checkCfn(d, ctx, null);
          else if (looksLikeK8s(d)) checkK8sDoc(d, ctx, ns);
        }
      }
      ctxs.push(ctx); count(kind); filesRead++;
    } catch (e) {
      if (kind === "kubernetes" || kind === "helm-values") k8sComplete = false;
      fail(p, e, e instanceof JsonUnreadable ? "json_unparsed" : "yaml_unparsed");
    }
  }

  for (const dir of tfDirs.values()) {
    try { checkTfDir(dir, new Budget(200_000 + dir.resources.length * 200)); }
    catch (e) { fail(dir.ctxs[0]?.file ?? "?", e, "hcl_unparsed"); }
  }

  // NetworkPolicy: per namespace, across every manifest, only when the set is complete
  if (ns.workloads.size && !ns.clusterWide) {
    for (const [namespace, w] of ns.workloads) {
      if (ns.covered.has(namespace)) continue;
      const ctx = ctxs.find((c) => c.file === w.file);
      if (!ctx) continue;
      if (k8sComplete) ctx.hit("XW-K8S-NO-NETWORKPOLICY", w.line, `namespace ${namespace}`, `first workload ${w.resource}`);
      else ctx.note(w.line, "networkpolicy_not_concluded");
    }
  }

  for (const c of ctxs) {
    for (const x of c.findings) if (findings.length < MAX_IAC_FINDINGS) findings.push(x);
    notUnderstood.push(...c.coverage);
  }
  findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.rule.localeCompare(b.rule));
  return { filesRead, formats, findings, notUnderstood, rootRel: "" };
}

class JsonUnreadable extends Error {}

/** One line per finding, OUR words plus repo names (the caller escapes repo text for its medium). */
export function findingText(f: IacFinding): string {
  return RULES[f.rule].title + (f.detail ? ` (${f.detail})` : "");
}

/** Counts per rule, for places that must not print repo text (a CI log). */
export function countsByRule(findings: readonly IacFinding[]): [string, number][] {
  const m = new Map<string, number>();
  for (const f of findings) m.set(f.rule, (m.get(f.rule) ?? 0) + 1);
  return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0]));
}

/** A local finding as a SARIF `note` (report/sarif.ts): "detected, not proven", never warning / error. */
export interface DetectedNote { ruleId: string; title: string; cwe: string; fix: string[]; uri: string; startLine: number; resource: string; detail?: string }

export function toDetectedNotes(r: IacReport): DetectedNote[] {
  return r.findings.map((f) => ({
    ruleId: f.rule, title: RULES[f.rule].title, cwe: RULES[f.rule].cwe, fix: [...RULES[f.rule].fix],
    uri: r.rootRel + f.file, startLine: f.line, resource: f.resource, ...(f.detail ? { detail: f.detail } : {}),
  }));
}
