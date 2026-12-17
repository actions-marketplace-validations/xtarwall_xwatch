/**
 * Exports (engine/src/export): SARIF 2.1.0 and OCSF 1.10.0 validated against their vendored JSON schemas
 * (engine/test/schemas/README.md), ASFF / Google SCC / Sentinel against their documented required fields; the severity
 * rule (unproven never above note / informational / lowest), stable ids, the no-leak canary, the --out refusal and the
 * export flags.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, realpathSync, mkdtempSync, mkdirSync, symlinkSync, existsSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import AjvMod from "ajv";
import type { Confirmed, Finding } from "../src/findings/state.ts";
import type { ReportFinding } from "../src/app/check-app.ts";
import { fromScan, fromCheck, fromLocal, type ExportFinding } from "../src/export/model.ts";
import { renderExports, writeExports, ASFF_FILE_RE } from "../src/export/index.ts";
import { exportArgsFrom, ExportArgsError, type ExportArgs } from "../src/export/args.ts";
import { SENTINEL_COLUMNS } from "../src/export/sentinel.ts";
import { toSarif } from "../src/report/sarif.ts";
import { parseCheckArgs, CheckUsageError } from "../src/cli/check.ts";
import { parseScanArgs, ScanUsageError } from "../src/cli/scan.ts";
import { RepoRefusal } from "../src/mcp/repo.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const schema = (n: string) => JSON.parse(readFileSync(join(HERE, "schemas", n), "utf8"));
const Ajv = ((AjvMod as unknown as { default?: unknown }).default ?? AjvMod) as new (o: object) => { compile: (s: object) => ((d: unknown) => boolean) & { errors?: unknown } };
const ajv = () => new Ajv({ strict: false, allErrors: true, validateFormats: false });

const CANARY = "XW_CANARY_7f3a9c_sk_live_DO_NOT_EXPORT";
const NOW = new Date("2026-12-17T10:00:00.000Z");

const confirmed: Confirmed = {
  state: "confirmed", orgId: "org", runId: "run-1", applicationId: "shop", hypothesis: "A coupon can be redeemed twice",
  class: "CWE-362", severity: "CVSS:3.1/AV:N 9.1", moneyDataImpact: "free credits", suggestedPatch: "Use one transaction",
  proof: { poc: `curl -H 'Authorization: ${CANARY}' …`, evidence: { body: CANARY }, digest: "ab".repeat(32), target: `https://ephemeral.${CANARY}.test`, capturedAt: "2026-12-17T09:00:00Z" },
};
const suspectedScan = { state: "suspected", orgId: "org", runId: "run-1", applicationId: "shop", hypothesis: `Maybe ${CANARY}`, class: "CWE-639", whatWouldProveIt: CANARY } as unknown as Finding;
const scanFindings: Finding[] = [confirmed, suspectedScan];

const rf = (o: Partial<ReportFinding>): ReportFinding => ({ sev: "high", cwe: "CWE-89", title: "SQL text joined from input", fix: ["Use parameters."], xguardKind: true, method: "GET", path: "/api/orders/[id]", file: "src/app/api/orders/[id]/route.ts", line: 12, ...o });
const checkFindings: ReportFinding[] = [
  { ...rf({ origin: "local" }), ...({ snippet: CANARY } as object) } as ReportFinding,
  rf({ sev: "critical", cwe: "CWE-306", title: "No sign-in check", method: "POST", path: "/api/admin", file: "src/admin.ts", line: 3, origin: "brain" }),
  rf({ sev: "medium", cwe: "CWE-285", title: "Admin route", method: "GET", path: "/admin", file: "src/a.ts", line: 9, origin: "baseline" }),
];
const iac = fromLocal([{ origin: "iac", ruleId: "XW-IAC-S3-PUBLIC", title: "Bucket is public", fix: ["Block public access."], severity: "high", file: "infra/main.tf", line: 40, resource: "aws_s3_bucket.logs" }], { repoId: "acme/shop" });

const allArgs = (over: Partial<ExportArgs> = {}): ExportArgs => ({
  formats: ["sarif", "asff", "ocsf", "scc", "sentinel"], out: "/unused", onlyProven: false,
  asff: { account: "123456789012", region: "eu-west-1", partition: "aws" }, scc: { source: "organizations/123/sources/456" }, ...over,
});
const list = (): ExportFinding[] => [...fromScan(scanFindings, { repoId: "acme/shop" }), ...fromCheck(checkFindings, { repoId: "acme/shop" }), ...iac];
const render = (l = list(), a = allArgs()) => renderExports(l, a, { repoId: "acme/shop", now: NOW, toolVersion: "0.0.0-test" });

test("scan exports only Confirmed findings (the terminal shows Suspected as a count only)", () => {
  const l = fromScan(scanFindings, { repoId: "r" });
  assert.equal(l.length, 1);
  assert.equal(l[0]!.proven, true);
  assert.equal(l[0]!.level, "critical");
  // same fingerprint as `scan --sarif` has always written, so code scanning keeps one alert
  const old = toSarif([confirmed]) as { runs: { results: { partialFingerprints: { dhStableId: string } }[] }[] };
  assert.equal(l[0]!.fingerprint, old.runs[0]!.results[0]!.partialFingerprints.dhStableId);
});

test("SARIF validates against the SARIF 2.1.0 schema", () => {
  const v = ajv().compile(schema("sarif-schema-2.1.0.json"));
  const doc = JSON.parse(render().get("xwatch.sarif")!);
  assert.ok(v(doc), JSON.stringify(v.errors));
  assert.equal(doc.runs[0].results.length, 5);
});

test("OCSF: every event validates against the Detection Finding (2004) schema, OCSF 1.10.0", () => {
  const v = ajv().compile(schema("ocsf-1.10.0-detection_finding.json"));
  const events = JSON.parse(render().get("xwatch.ocsf.json")!);
  assert.equal(events.length, 5);
  for (const e of events) {
    assert.ok(v(e), JSON.stringify(v.errors));
    assert.equal(e.class_uid, 2004); assert.equal(e.type_uid, 200401); assert.equal(e.metadata.version, "1.10.0");
  }
});

test("ASFF: documented required fields, ≤100 per file, account/region never guessed", () => {
  const f = JSON.parse(render().get("xwatch-asff-001.json")!);
  const REQUIRED = ["SchemaVersion", "Id", "ProductArn", "GeneratorId", "AwsAccountId", "Types", "CreatedAt", "UpdatedAt", "Severity", "Title", "Description", "Resources"];
  for (const x of f) {
    for (const k of REQUIRED) assert.ok(k in x, k);
    assert.equal(x.SchemaVersion, "2018-10-08");
    assert.equal(x.ProductArn, "arn:aws:securityhub:eu-west-1:123456789012:product/123456789012/default");
    assert.equal(x.AwsAccountId, "123456789012");
    assert.ok(x.Title.length <= 256 && x.Description.length <= 1024);
    assert.ok(x.Resources.length >= 1 && x.Resources[0].Type && x.Resources[0].Id);
    for (const v of Object.values(x.Resources[0].Details.Other)) assert.equal(typeof v, "string");
  }
  const many = Array.from({ length: 205 }, (_, i) => fromLocal([{ origin: "iac", ruleId: "R", title: "t", fix: [], severity: "low", file: `f${i}.tf` }], { repoId: "r" })[0]!);
  const files = renderExports(many, allArgs({ formats: ["asff"] }), { repoId: "r", now: NOW });
  assert.deepEqual([...files.keys()], ["xwatch-asff-001.json", "xwatch-asff-002.json", "xwatch-asff-003.json"]);
  assert.deepEqual([...files.values()].map((b) => JSON.parse(b).length), [100, 100, 5]);
  assert.equal(renderExports([], allArgs({ formats: ["asff"] }), { repoId: "r", now: NOW }).size, 0, "no empty BatchImportFindings file");
});

test("SCC: findings.patch bodies with ids SCC accepts (1-32 alphanumerics)", () => {
  const f = JSON.parse(render().get("xwatch.scc.json")!);
  for (const x of f) {
    assert.match(x.findingId, /^[a-z0-9]{1,32}$/);
    assert.equal(x.name, `organizations/123/sources/456/findings/${x.findingId}`);
    for (const k of ["name", "parent", "resourceName", "state", "category", "eventTime", "severity", "findingClass", "sourceProperties"]) assert.ok(k in x.finding, k);
    assert.equal(x.finding.state, "ACTIVE");
  }
});

test("Sentinel: every row has exactly the stream's columns, in order, with their types", () => {
  const rows = JSON.parse(render().get("xwatch.sentinel.json")!);
  const names = SENTINEL_COLUMNS.map(([n]) => n);
  for (const r of rows) {
    assert.deepEqual(Object.keys(r), names);
    for (const [n, ty] of SENTINEL_COLUMNS) {
      const want = ty === "int" ? "number" : ty === "boolean" ? "boolean" : "string";
      assert.equal(typeof r[n], want, n);
    }
  }
});

test("severity rule: unproven is never above note / informational / lowest, and says 'detected, not proven'", () => {
  const files = render();
  const sarif = JSON.parse(files.get("xwatch.sarif")!).runs[0];
  const rules = new Map(sarif.tool.driver.rules.map((r: { id: string }) => [r.id, r]));
  for (const r of sarif.results) {
    const rule = rules.get(r.ruleId) as { defaultConfiguration: { level: string }; properties: Record<string, unknown> };
    if (r.properties.proven) { assert.equal(r.level, "error"); continue; }
    assert.equal(r.level, "note");
    assert.equal(rule.defaultConfiguration.level, "note");
    assert.equal(rule.properties["security-severity"], undefined, "a security-severity would lift the note into a high alert");
    assert.ok(!(rule.properties.tags as string[]).includes("proven-exploit"));
    assert.match(r.message.text, /detected, not proven/i);
  }
  for (const x of JSON.parse(files.get("xwatch-asff-001.json")!)) {
    if (x.ProductFields["xwatch/status"] === "proven") assert.equal(x.Severity.Label, "CRITICAL");
    else { assert.equal(x.Severity.Label, "INFORMATIONAL"); assert.match(x.Title, /^Detected, not proven/); }
  }
  for (const e of JSON.parse(files.get("xwatch.ocsf.json")!)) {
    if (e.is_alert) assert.equal(e.severity_id, 5);
    else { assert.equal(e.severity_id, 1); assert.equal(e.unmapped.status, "detected, not proven"); }
  }
  for (const x of JSON.parse(files.get("xwatch.scc.json")!)) {
    if (x.finding.sourceProperties.status === "proven") assert.equal(x.finding.severity, "CRITICAL");
    else { assert.equal(x.finding.severity, "LOW"); assert.equal(x.finding.findingClass, "OBSERVATION"); }
  }
  for (const r of JSON.parse(files.get("xwatch.sentinel.json")!)) {
    if (r.Proven) assert.equal(r.Severity, "High");
    else { assert.equal(r.Severity, "Informational"); assert.equal(r.Status, "detected, not proven"); }
  }
  // the check's own rating is kept as text, never as a severity field
  const crit = JSON.parse(files.get("xwatch.sentinel.json")!).find((r: { RuleId: string }) => r.RuleId === "CWE-306");
  assert.equal(crit.CheckSeverity, "critical"); assert.equal(crit.Severity, "Informational");
});

test("--only-proven keeps the strict mode", () => {
  const files = render(list(), allArgs({ onlyProven: true }));
  assert.equal(JSON.parse(files.get("xwatch.sarif")!).runs[0].results.length, 1);
  assert.equal(JSON.parse(files.get("xwatch.sentinel.json")!).length, 1);
});

test("stable ids: same across runs, input order, time and line moves; differ by repo; collisions stay apart", () => {
  const ids = (l: ExportFinding[]) => l.map((f) => f.id).sort();
  const a = fromCheck(checkFindings, { repoId: "acme/shop" });
  const b = fromCheck([...checkFindings].reverse().map((f) => ({ ...f, line: f.line + 30, title: f.title + " (reworded)" })), { repoId: "acme/shop" });
  assert.deepEqual(ids(a), ids(b));
  assert.notDeepEqual(ids(a), ids(fromCheck(checkFindings, { repoId: "acme/other" })));
  assert.deepEqual(ids(fromScan(scanFindings, { repoId: "x" })), ids(fromScan([...scanFindings].reverse(), { repoId: "x" })));
  const twin = fromCheck([rf({ line: 12 }), rf({ line: 20 })], { repoId: "r" });
  assert.equal(new Set(twin.map((f) => f.id)).size, 2);
  assert.deepEqual(ids(twin), ids(fromCheck([rf({ line: 20 }), rf({ line: 12 })], { repoId: "r" })));
  // the same ids in every format, and unchanged when the time changes
  const later = renderExports(list(), allArgs(), { repoId: "acme/shop", now: new Date("2027-01-01T00:00:00Z") });
  const scc = (m: Map<string, string>) => JSON.parse(m.get("xwatch.scc.json")!).map((x: { findingId: string }) => x.findingId).sort();
  assert.deepEqual(scc(render()), scc(later));
  const asffIds = (m: Map<string, string>) => JSON.parse(m.get("xwatch-asff-001.json")!).map((x: { Id: string }) => x.Id).sort();
  assert.deepEqual(asffIds(render()), asffIds(later));
});

test("no leak: proof, evidence, target and unprinted fields never reach any export", () => {
  for (const [name, body] of render()) assert.ok(!body.includes(CANARY), `${name} leaked the canary`);
});

test("export flags: formats, never-guessed cloud ids, and refusals", () => {
  const seen = (o: Record<string, string | true>) => new Map(Object.entries(o));
  assert.equal(exportArgsFrom(seen({}), "/w", {}), undefined);
  const ok = exportArgsFrom(seen({ "--format": "sarif,ocsf,sarif", "--out": "o" }), "/w", {})!;
  assert.deepEqual(ok.formats, ["sarif", "ocsf"]); assert.equal(ok.out, "/w/o");
  assert.throws(() => exportArgsFrom(seen({ "--format": "csv", "--out": "o" }), "/w", {}), ExportArgsError);
  assert.throws(() => exportArgsFrom(seen({ "--format": "sarif" }), "/w", {}), /--out/);
  assert.throws(() => exportArgsFrom(seen({ "--format": "asff", "--out": "o" }), "/w", {}), /account/);
  assert.throws(() => exportArgsFrom(seen({ "--format": "asff", "--out": "o", "--asff-account": "123456789012" }), "/w", {}), /region/);
  const env = exportArgsFrom(seen({ "--format": "asff", "--out": "o" }), "/w", { XWATCH_ASFF_ACCOUNT: "123456789012", AWS_REGION: "us-east-1" })!;
  assert.deepEqual(env.asff, { account: "123456789012", region: "us-east-1", partition: "aws" });
  assert.throws(() => exportArgsFrom(seen({ "--format": "scc", "--out": "o" }), "/w", {}), /source/);
  assert.throws(() => exportArgsFrom(seen({ "--format": "sarif", "--out": "o", "--scc-source": "organizations/1/sources/2" }), "/w", {}), /need --format scc/);
  assert.throws(() => parseCheckArgs(["--show-payload", "--format", "sarif", "--out", "/o"], "/w"), CheckUsageError);
  assert.equal(parseCheckArgs(["--format=sarif", "--out", "/o", "--only-proven"], "/w").export?.onlyProven, true);
  assert.throws(() => parseScanArgs(["--format", "ocsf"], "/w"), ScanUsageError);
  assert.deepEqual(parseScanArgs(["--format", "ocsf", "--out", "/o"], "/w").export?.formats, ["ocsf"]);
});

test("--out inside the scanned repo is refused (also through a link); outside it writes the files", async () => {
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-export-")));
  const repo = join(tmp, "repo"); mkdirSync(repo);
  execFileSync("git", ["init", "-q", repo]);
  const a = (out: string) => allArgs({ out, formats: ["sarif", "asff", "sentinel"] });
  await assert.rejects(writeExports(list(), a(join(repo, "reports")), { repoTop: repo, repoId: "r", now: NOW }), RepoRefusal);
  assert.equal(existsSync(join(repo, "reports")), false, "nothing created inside the repo");
  symlinkSync(repo, join(tmp, "link"));
  await assert.rejects(writeExports(list(), a(join(tmp, "link", "x")), { repoTop: repo, repoId: "r", now: NOW }), RepoRefusal);
  const out = join(tmp, "out");
  mkdirSync(out);
  for (const n of ["xwatch-asff-007.json"]) execFileSync("touch", [join(out, n)]);
  const written = await writeExports(list(), a(out), { repoTop: repo, repoId: "r", now: NOW });
  assert.deepEqual(written.sort(), ["xwatch-asff-001.json", "xwatch.sarif", "xwatch.sentinel.json"]);
  assert.deepEqual(readdirSync(out).filter((n) => ASFF_FILE_RE.test(n)), ["xwatch-asff-001.json"], "a stale batch file from an earlier run is removed");
});

test("end to end: `xwatch check --format …` writes every finding the terminal printed, at the lowest level", async () => {
  const { runCheck } = await import("../src/cli/check.ts");
  const { createAppMapper } = await import("../src/mapper/adapter.ts");
  const { writeFileSync } = await import("node:fs");
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-export-e2e-")));
  const repo = join(tmp, "app"); mkdirSync(repo);
  writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "toy", dependencies: { express: "4.21.0" } }));
  writeFileSync(join(repo, "index.js"), [
    "const express=require('express');const app=express();app.use(express.json());",
    "const db={query:async()=>[]};",
    `// ${CANARY}`,
    "app.get('/api/users/:id',async(req,res)=>{res.json(await db.query('select * from users where id='+req.params.id))});",
    "app.listen(3000);",
  ].join("\n"));
  const g = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", repo, ...a]);
  g("init", "-q", "-b", "main"); g("add", "."); g("commit", "-q", "-m", "init");
  const out: string[] = [], err: string[] = [];
  const io = { stdout: (s: string) => { out.push(s); }, stderr: (s: string) => { err.push(s); }, cwd: tmp };
  const seams = { mapper: createAppMapper(), fetch: async () => { throw new Error("no network in this test"); }, now: () => NOW.getTime() };
  const env = { XWATCH_HOME: join(tmp, "home"), XWATCH_REPO_ID: "acme/toy" };
  // inside the repo: refused before anything is mapped or written
  assert.equal(await runCheck(["--repo", repo, "--format", "sarif", "--out", join(repo, "r")], env, io, seams), 2);
  assert.equal(existsSync(join(repo, "r")), false);
  const dir = join(tmp, "out");
  const code = await runCheck(["--repo", repo, "--format", "sarif,ocsf,sentinel", "--out", dir], env, io, seams);
  assert.equal(code, 0, err.join(""));
  const printed = (out.join("").match(/^\s+\[(critical|high|medium|low)\]/gm) ?? []).length;
  assert.ok(printed >= 2);
  const sarif = JSON.parse(readFileSync(join(dir, "xwatch.sarif"), "utf8"));
  assert.equal(sarif.runs[0].results.length, printed, "every finding the terminal printed, nothing more");
  assert.ok(sarif.runs[0].results.every((r: { level: string }) => r.level === "note"));
  assert.ok(ajv().compile(schema("sarif-schema-2.1.0.json"))(sarif));
  const rows = JSON.parse(readFileSync(join(dir, "xwatch.sentinel.json"), "utf8"));
  assert.ok(rows.some((r: { RuleId: string; File: string; Line: number }) => r.RuleId === "CWE-89" && r.File === "index.js" && r.Line === 4));
  for (const n of readdirSync(dir)) assert.ok(!readFileSync(join(dir, n), "utf8").includes(CANARY), `${n} leaked file contents`);
});
