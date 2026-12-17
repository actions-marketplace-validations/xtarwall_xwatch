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
  const rows = JSON.parse(render().get("xwatch-sentinel-001.json")!);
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
  for (const r of JSON.parse(files.get("xwatch-sentinel-001.json")!)) {
    if (r.Proven) assert.equal(r.Severity, "High");
    else { assert.equal(r.Severity, "Informational"); assert.equal(r.Status, "detected, not proven"); }
  }
  // the check's own rating is kept as text, never as a severity field
  const crit = JSON.parse(files.get("xwatch-sentinel-001.json")!).find((r: { RuleId: string }) => r.RuleId === "CWE-306");
  assert.equal(crit.CheckSeverity, "critical"); assert.equal(crit.Severity, "Informational");
});

test("--only-proven keeps the strict mode", () => {
  const files = render(list(), allArgs({ onlyProven: true }));
  assert.equal(JSON.parse(files.get("xwatch.sarif")!).runs[0].results.length, 1);
  assert.equal(JSON.parse(files.get("xwatch-sentinel-001.json")!).length, 1);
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
  assert.deepEqual(written.sort(), ["xwatch-asff-001.json", "xwatch-sentinel-001.json", "xwatch.sarif"]);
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
  const rows = JSON.parse(readFileSync(join(dir, "xwatch-sentinel-001.json"), "utf8"));
  assert.ok(rows.some((r: { RuleId: string; File: string; Line: number }) => r.RuleId === "CWE-89" && r.File === "index.js" && r.Line === 4));
  for (const n of readdirSync(dir)) assert.ok(!readFileSync(join(dir, n), "utf8").includes(CANARY), `${n} leaked file contents`);
  // XW-OUT #2: the export is exactly the RENDERED set (identity, not just a count): file:line, title and rule of every
  // block the terminal printed == every exported row, as multisets; and the same finding ids in every format
  const text = out.join("");
  const rendered = [...text.matchAll(/^ {3}\[(?:critical|high|medium|low)\] +\S+ \S+ +(\S+):(\d+)\n {11}(.+) \(([^()]+)\)$/gm)].map((m) => `${m[1]}:${m[2]}|${m[3]}|${m[4]}`).sort();
  assert.equal(rendered.length, printed, "every printed block was parsed");
  const exported = rows.map((r: { File: string; Line: number; Title: string; RuleId: string }) => `${r.File}:${r.Line}|${r.Title}|${r.RuleId}`).sort();
  assert.deepEqual(exported, rendered, "export == rendered findings");
  const sarifIds = sarif.runs[0].results.map((r: { properties: { findingId: string } }) => r.properties.findingId).sort();
  assert.deepEqual(sarifIds, rows.map((r: { FindingId: string }) => r.FindingId).sort());
});

test("XW-OUT #2: the terminal and the exports read ONE selector (shownFindings)", async () => {
  const src = (p: string) => readFileSync(join(HERE, "..", "src", p), "utf8");
  const report = src("app/check-app.ts").slice(src("app/check-app.ts").indexOf("export function renderReport"));
  const body = report.slice(0, report.indexOf("\n}\n"));
  assert.match(body, /shownFindings\(r\)/);
  assert.doesNotMatch(body, /r\.findings/, "renderReport must not read r.findings directly");
  assert.match(src("cli/check.ts"), /fromCheck\(shownFindings\(r\)/);
  assert.doesNotMatch(src("cli/check.ts"), /fromCheck\(r\.findings/);
});

test("XW-OUT #1: the CI repo name is used only when the scanned repo IS the CI checkout", async () => {
  const { exportRepoId } = await import("../src/export/index.ts");
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-repoid-")));
  const mk = (n: string) => {
    const d = join(tmp, n); mkdirSync(d);
    const g = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", d, ...a]);
    g("init", "-q"); execFileSync("touch", [join(d, n)]); g("add", "."); g("commit", "-q", "-m", n);
    return d;
  };
  const r1 = mk("r1"), r2 = mk("r2"), ws = join(tmp, "ws"); mkdirSync(ws);
  const args = { formats: ["sarif"], out: "/x", onlyProven: false } as ExportArgs;
  const id = (top: string, env: Record<string, string>) => exportRepoId(args, top, env, () => {});
  const gh = { GITHUB_REPOSITORY: "acme/central-security", GITHUB_WORKSPACE: ws };
  const [a, b] = [await id(r1, gh), await id(r2, gh)];
  assert.notEqual(a, b, "two checkouts scanned from one central workflow must not share ids");
  assert.match(a, /^root:/);
  assert.equal(await id(r1, { ...gh, GITHUB_WORKSPACE: r1 }), "acme/central-security");
  assert.equal(await id(r1, { ...gh, GITHUB_WORKSPACE: join(r1, ".") + "/" }), "acme/central-security");
  const l1 = fromCheck(checkFindings, { repoId: a }), l2 = fromCheck(checkFindings, { repoId: b });
  assert.equal(l1.filter((f) => l2.some((g) => g.id === f.id)).length, 0, "no finding id shared across the two repos");
  // Azure: the bare repo name is never enough; organisation + project go in
  const az = { BUILD_REPOSITORY_NAME: "api", BUILD_SOURCESDIRECTORY: r1 };
  assert.match(await id(r1, az), /^root:/);
  const p1 = await id(r1, { ...az, SYSTEM_COLLECTIONURI: "https://dev.azure.com/acme/", SYSTEM_TEAMPROJECT: "Shop" });
  const p2 = await id(r1, { ...az, SYSTEM_COLLECTIONURI: "https://dev.azure.com/acme/", SYSTEM_TEAMPROJECT: "Billing" });
  assert.equal(p1, "azure:dev.azure.com/acme/Shop/api");
  assert.notEqual(p1, p2);
  assert.match(await id(r1, { ...az, SYSTEM_COLLECTIONURI: "https://dev.azure.com/acme/", SYSTEM_TEAMPROJECT: "My Shop" }), /^ci:[0-9a-f]{40}$/);
  // CircleCI's working directory is "~/project"
  assert.equal(await id(r1, { CIRCLE_PROJECT_USERNAME: "acme", CIRCLE_PROJECT_REPONAME: "api", CIRCLE_WORKING_DIRECTORY: "~/r1", HOME: tmp }), "acme/api");
  assert.match(await id(r1, { CIRCLE_PROJECT_USERNAME: "acme", CIRCLE_PROJECT_REPONAME: "api", CIRCLE_WORKING_DIRECTORY: "~/r2", HOME: tmp }), /^root:/);
});

test("XW-OUT #7: proven severity words and scores, with level and security-severity always in step", () => {
  const rows: [string | undefined, string, string][] = [
    ["Critical", "critical", "9.5"], ["High", "high", "8.0"], ["Medium", "medium", "5.5"], ["Moderate", "medium", "5.5"],
    ["Low", "low", "2.0"], ["Informational", "info", "0.0"], ["info", "info", "0.0"], ["None", "info", "0.0"],
    ["None (0.0)", "info", "0.0"], ["0.0", "info", "0.0"], ["CVSS:3.1/AV:N 9.1", "critical", "9.1"], ["CVSS:3.1/AV:N/AC:L 7.5", "high", "7.5"],
    ["9.1 (CVSS:3.1)", "critical", "9.1"], ["4.0", "medium", "4.0"], ["", "high", "8.0"], [undefined, "high", "8.0"], ["weird", "high", "8.0"],
  ];
  const score: Record<string, [number, number]> = { critical: [9, 10], high: [7, 8.99], medium: [4, 6.99], low: [0.1, 3.99], info: [0, 0] };
  for (const [sev, level, sec] of rows) {
    const [f] = fromScan([{ ...confirmed, severity: sev } as Confirmed], { repoId: "r" });
    assert.equal(f!.level, level, `level for ${JSON.stringify(sev)}`);
    assert.equal(f!.securitySeverity, sec, `security-severity for ${JSON.stringify(sev)}`);
    const [lo, hi] = score[level]!;
    assert.ok(Number(sec) >= lo && Number(sec) <= hi, `score ${sec} in the ${level} band`);
  }
});

test("XW-OUT #4/#5/#6: code-point cut, percent-encoded SARIF uris, proven/detected rule ids never shared", () => {
  const lone = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
  const emoji = fromLocal([{ origin: "local", ruleId: "CWE-1", title: "😀".repeat(300), fix: ["😀".repeat(600)], severity: "low", file: "a.ts" }], { repoId: "r" });
  const asff = JSON.parse(render(emoji, allArgs({ formats: ["asff"] })).get("xwatch-asff-001.json")!)[0];
  for (const k of ["Title", "Description"]) { assert.ok(!lone.test(asff[k]), `${k} holds a lone surrogate`); assert.ok([...asff[k]].length <= (k === "Title" ? 256 : 1024)); }
  assert.ok(!lone.test(asff.Remediation.Recommendation.Text));
  const files = fromLocal([
    { origin: "local", ruleId: "CWE-2", title: "t", fix: [], severity: "low", file: "src/a#b 100%.ts", line: 3 },
    { origin: "local", ruleId: "CWE-3", title: "t", fix: [], severity: "low", file: "src/app/api/orders/[id]/route.ts" },
    { origin: "iac", ruleId: "CWE-4", title: "t", fix: [], severity: "low", resource: "aws_s3_bucket.a b#c" },
  ], { repoId: "r" });
  const uris = JSON.parse(render(files, allArgs({ formats: ["sarif"] })).get("xwatch.sarif")!).runs[0].results.map((r: { locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }) => r.locations[0]!.physicalLocation.artifactLocation.uri).sort();
  assert.deepEqual(uris, ["src/a%23b%20100%25.ts", "src/app/api/orders/%5Bid%5D/route.ts", "xwatch/aws_s3_bucket.a%20b%23c"]);
  // the review's collision pair: a proven class literally named "X/detected" next to an unproven "X"
  const provenOdd = fromScan([{ ...confirmed, class: "X/detected" } as Confirmed], { repoId: "r" });
  const unproven = fromLocal([{ origin: "local", ruleId: "X", title: "t", fix: [], severity: "high", file: "a.ts" }], { repoId: "r" });
  for (const order of [[...provenOdd, ...unproven], [...unproven, ...provenOdd]]) {
    const run = JSON.parse(render(order, allArgs({ formats: ["sarif"] })).get("xwatch.sarif")!).runs[0];
    const ruleOf = (proven: boolean) => run.rules ?? run.tool.driver.rules.find((x: { id: string }) => x.id === run.results.find((r: { properties: { proven: boolean } }) => r.properties.proven === proven).ruleId);
    assert.notEqual(ruleOf(true).id, ruleOf(false).id);
    assert.equal(ruleOf(false).properties["security-severity"], undefined, "the detected rule never carries a security-severity");
    assert.equal(ruleOf(false).defaultConfiguration.level, "note");
  }
  const two = [...fromScan([{ ...confirmed, class: "A/B" } as Confirmed], { repoId: "r" }), ...fromScan([{ ...confirmed, class: "A:B" } as Confirmed], { repoId: "r" })];
  const ids = JSON.parse(render(two, allArgs({ formats: ["sarif"] })).get("xwatch.sarif")!).runs[0].results.map((r: { ruleId: string }) => r.ruleId);
  assert.equal(new Set(ids).size, 2, "two classes that clean to the same text stay two rules");
  assert.ok(ids.every((i: string) => /^[A-Za-z0-9_.-]+$/.test(i)));
});

test("XW-OUT #8: Sentinel files stay under the 1 MB ingestion limit; none for no findings; stale parts removed", async () => {
  const big = fromLocal(Array.from({ length: 2500 }, (_, i) => ({ origin: "local", ruleId: "CWE-89", title: `SQL text joined from input ${"x".repeat(300)}`, fix: ["Use parameters. ".repeat(10)], severity: "high" as const, file: `src/f${i}.ts`, line: 1 })), { repoId: "r" });
  const m = render(big, allArgs({ formats: ["sentinel"] }));
  const names = [...m.keys()];
  assert.ok(names.length >= 2, `split into ${names.length} file(s)`);
  assert.deepEqual(names, names.map((_, i) => `xwatch-sentinel-${String(i + 1).padStart(3, "0")}.json`));
  let total = 0;
  for (const body of m.values()) { assert.ok(Buffer.byteLength(body) <= 1_000_000, `${Buffer.byteLength(body)} bytes`); total += JSON.parse(body).length; }
  assert.equal(total, big.length, "every row once");
  assert.equal(render([], allArgs({ formats: ["sentinel"] })).size, 0, "no findings = no Sentinel file");
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-sentinel-")));
  const repo = join(tmp, "repo"); mkdirSync(repo); execFileSync("git", ["init", "-q", repo]);
  const out = join(tmp, "out");
  await writeExports(big, allArgs({ out, formats: ["sentinel"] }), { repoTop: repo, repoId: "r", now: NOW });
  await writeExports(list(), allArgs({ out, formats: ["sentinel"] }), { repoTop: repo, repoId: "r", now: NOW });
  assert.deepEqual(readdirSync(out).sort(), ["xwatch-sentinel-001.json"], "the earlier run's -002 is not left to be uploaded again");
});

test("XW-OUT #9: an existing --out writable by group/other is refused; a new one is made 0755", async () => {
  const { chmodSync, statSync } = await import("node:fs");
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-outperm-")));
  const repo = join(tmp, "repo"); mkdirSync(repo); execFileSync("git", ["init", "-q", repo]);
  const shared = join(tmp, "shared"); mkdirSync(shared); chmodSync(shared, 0o777);
  const o = { repoTop: repo, repoId: "r", now: NOW };
  if (typeof process.getuid === "function") {
    await assert.rejects(writeExports(list(), allArgs({ out: shared, formats: ["sarif"] }), o), /writable by other users/);
    chmodSync(shared, 0o775);
    await assert.rejects(writeExports(list(), allArgs({ out: shared, formats: ["sarif"] }), o), /writable by other users/);
    const prev = process.umask(0o002);
    try { await writeExports(list(), allArgs({ out: join(tmp, "fresh"), formats: ["sarif"] }), o); } finally { process.umask(prev); }
    assert.equal(statSync(join(tmp, "fresh")).mode & 0o777, 0o755);
  }
  chmodSync(shared, 0o755);
  assert.deepEqual(await writeExports(list(), allArgs({ out: shared, formats: ["sarif"] }), o), ["xwatch.sarif"]);
});

test("XW-OUT #10/#12: partition follows the region; product ARN checked; --sarif with --format sarif refused", () => {
  const seen = (o: Record<string, string | true>) => new Map(Object.entries(o));
  const base = { "--format": "asff", "--out": "o", "--asff-account": "123456789012" };
  assert.equal(exportArgsFrom(seen({ ...base, "--asff-region": "cn-north-1" }), "/w", {})!.asff!.partition, "aws-cn");
  assert.equal(exportArgsFrom(seen({ ...base, "--asff-region": "us-gov-west-1" }), "/w", {})!.asff!.partition, "aws-us-gov");
  assert.equal(exportArgsFrom(seen({ ...base, "--asff-region": "eusc-de-east-1" }), "/w", {})!.asff!.partition, "aws-eusc");
  assert.throws(() => exportArgsFrom(seen({ ...base, "--asff-region": "us-east-1", "--asff-partition": "aws-cn" }), "/w", {}), /does not match/);
  assert.throws(() => exportArgsFrom(seen({ ...base, "--asff-region": "us-iso-east-1" }), "/w", {}), /ISO/);
  assert.throws(() => exportArgsFrom(seen({ ...base, "--asff-region": "eu-west-1", "--asff-product-arn": "arn:aws:securityhub:us-east-1:123456789012:product/123456789012/default" }), "/w", {}), /region eu-west-1/);
  assert.throws(() => exportArgsFrom(seen({ ...base, "--asff-region": "eu-west-1", "--asff-product-arn": "arn:aws-cn:securityhub:eu-west-1:123456789012:product/123456789012/default" }), "/w", {}), /partition aws/);
  assert.ok(exportArgsFrom(seen({ ...base, "--asff-region": "eu-west-1", "--asff-product-arn": "arn:aws:securityhub:eu-west-1:999999999999:product/vendor/xwatch" }), "/w", {}));
  assert.throws(() => parseScanArgs(["--sarif", "/o/a.sarif", "--format", "sarif", "--out", "/o"], "/w"), /use one/);
  assert.ok(parseScanArgs(["--sarif", "/o/a.sarif", "--format", "ocsf", "--out", "/o"], "/w").export);
});
