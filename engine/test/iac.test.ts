/**
 * XW-IAC (engine/src/iac): every finding planted in a fixture is found and its safe twin is silent (FP = 0), across
 * Terraform (AWS, Google Cloud, Azure), CloudFormation, CDK output, ARM, Bicep, Kubernetes and Helm values; secret
 * values are never echoed (canary); the brain payload is byte-identical with and without IaC files (leak test);
 * every reader stays linear on hostile input (timing) and turns an unreadable file into coverage, never a throw.
 */
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { scanIacFiles, toDetectedNotes, findingText, isIacCandidate, loadYamlLib } from "../src/iac/index.ts";
import { secretShaped } from "../src/iac/model.ts";
import { runCheck } from "../src/cli/check.ts";
import { runScan } from "../src/cli/scan.ts";
import { runAppCheck, renderReport, PLAIN } from "../src/app/check-app.ts";
import { toSarifString } from "../src/report/sarif.ts";

before(async () => { assert.equal(await loadYamlLib(), true); });

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, "fixtures", "iac");
const walk = (d: string): string[] => readdirSync(d).flatMap((n) => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });
const load = (dir: string) => walk(join(FIX, dir)).map((p) => ({ path: relative(FIX, p), text: readFileSync(p, "utf8") }));
const rules = (dir: string) => [...new Set(scanIacFiles(load(dir)).findings.map((f) => f.rule))].sort();

const EXPECT: Record<string, string[]> = {
  "tf-aws": ["XW-IAC-OPEN-ADMIN-PORT", "XW-IAC-PLAIN-SECRET", "XW-IAC-PUBLIC-ENTRY-NO-WAF", "XW-IAC-PUBLIC-STORAGE", "XW-IAC-UNENCRYPTED-DATA", "XW-IAC-WILDCARD-IAM"],
  "tf-gcp": ["XW-IAC-OPEN-ADMIN-PORT", "XW-IAC-PLAIN-SECRET", "XW-IAC-PUBLIC-ENTRY-NO-WAF", "XW-IAC-PUBLIC-STORAGE"],
  "tf-azure": ["XW-IAC-OPEN-ADMIN-PORT", "XW-IAC-PLAIN-SECRET", "XW-IAC-PUBLIC-ENTRY-NO-WAF", "XW-IAC-PUBLIC-STORAGE", "XW-IAC-UNENCRYPTED-DATA", "XW-IAC-WILDCARD-IAM"],
  cfn: ["XW-IAC-OPEN-ADMIN-PORT", "XW-IAC-PLAIN-SECRET", "XW-IAC-PUBLIC-ENTRY-NO-WAF", "XW-IAC-PUBLIC-STORAGE", "XW-IAC-UNENCRYPTED-DATA", "XW-IAC-WILDCARD-IAM"],
  cdk: ["XW-IAC-OPEN-ADMIN-PORT", "XW-IAC-PLAIN-SECRET", "XW-IAC-UNENCRYPTED-DATA", "XW-IAC-WILDCARD-IAM"],
  arm: ["XW-IAC-OPEN-ADMIN-PORT", "XW-IAC-PLAIN-SECRET", "XW-IAC-PUBLIC-ENTRY-NO-WAF", "XW-IAC-PUBLIC-STORAGE", "XW-IAC-UNENCRYPTED-DATA", "XW-IAC-WILDCARD-IAM"],
  bicep: ["XW-IAC-OPEN-ADMIN-PORT", "XW-IAC-PLAIN-SECRET", "XW-IAC-PUBLIC-ENTRY-NO-WAF", "XW-IAC-PUBLIC-STORAGE", "XW-IAC-WILDCARD-IAM"],
  k8s: ["XW-IAC-PLAIN-SECRET", "XW-K8S-HOSTPATH", "XW-K8S-INGRESS-NO-TLS", "XW-K8S-NO-NETWORKPOLICY", "XW-K8S-PRIVILEGED", "XW-K8S-RUN-AS-ROOT"],
  helm: ["XW-IAC-PLAIN-SECRET", "XW-K8S-INGRESS-NO-TLS", "XW-K8S-NO-NETWORKPOLICY", "XW-K8S-PRIVILEGED"],
};

for (const [name, want] of Object.entries(EXPECT)) {
  test(`${name}: every planted finding is found, the safe twin is silent`, () => {
    assert.deepEqual(rules(`${name}-bad`), want);
    const safe = scanIacFiles(load(`${name}-safe`));
    assert.ok(safe.filesRead >= 1, "the safe twin was read");
    assert.deepEqual(safe.findings, [], `false positives in ${name}-safe`);
  });
}

test("each finding carries file and line, and the ARM child container is typed parent/child", () => {
  const r = scanIacFiles(load("arm-bad"));
  assert.ok(r.findings.some((f) => f.resource.startsWith("microsoft.storage/storageaccounts/blobservices/containers")));
  for (const d of Object.keys(EXPECT)) for (const f of scanIacFiles(load(`${d}-bad`)).findings) { assert.ok(f.line >= 1); assert.ok(f.file.startsWith(`${d}-bad/`)); }
});

test("Helm templates are listed as not rendered; Pulumi and .tf.json are noted, not read", () => {
  const r = scanIacFiles([...load("helm-bad"), { path: "infra/Pulumi.yaml", text: "name: x\nruntime: nodejs\n" }, { path: "x/main.tf.json", text: "{}" }]);
  const reasons = r.notUnderstood.map((c) => c.reason);
  assert.ok(reasons.includes("helm_template_not_rendered"));
  assert.ok(reasons.includes("pulumi_program_not_read"));
  assert.ok(reasons.includes("terraform_json_not_read"));
});

test("cross-resource findings are not concluded when something may be elsewhere", () => {
  // a module call may attach the WAF: no finding, a coverage note instead
  const tf = load("tf-aws-bad").map((f) => f.path.endsWith("iam.tf") ? { ...f, text: f.text + '\nmodule "waf" {\n  source = "./waf"\n}\n' } : f);
  const r = scanIacFiles(tf);
  assert.ok(!r.findings.some((f) => f.rule === "XW-IAC-PUBLIC-ENTRY-NO-WAF"));
  assert.ok(r.notUnderstood.some((c) => c.reason === "waf_not_concluded"));
  // a manifest that cannot be read: no NetworkPolicy conclusion
  const k = scanIacFiles([...load("k8s-bad"), { path: "k8s-bad/broken.yaml", text: "apiVersion: v1\nkind: Service\nmetadata: [unclosed\n" }]);
  assert.ok(!k.findings.some((f) => f.rule === "XW-K8S-NO-NETWORKPOLICY"));
  assert.ok(k.notUnderstood.some((c) => c.reason === "networkpolicy_not_concluded"));
});

// ---- canary: secret values are found by shape and never copied anywhere ----
const CANARIES = ["CanaryTok3n-9f8e7d6c5b4a", "Canary-Pl41n-Pass", "Canary-Cl13nt-Secret", "Canary-C0nn-Str1ng", "Canary-S1gn1ng-Secret", "Canary-Adm1n-Pass", "Canary-Paym3nt-Key", "Canary-Jwt-S3cret", "Canary-K8s-Pa55word", "Canary-Smtp-Passw0rd"];
const RUNTIME_KEY = "AKIA" + "CANARY0123456789".toUpperCase().slice(0, 16); // built at run time: no key-shaped literal in the repo

test("secret shapes: provider formats and secret-named literals; references and placeholders-in-braces are not", () => {
  assert.equal(secretShaped("ANY_NAME", RUNTIME_KEY), true);
  assert.equal(secretShaped("DB_PASSWORD", "Canary-Pl41n-Pass"), true);
  assert.equal(secretShaped("DB_HOST", "db.internal.example"), false);
  assert.equal(secretShaped("API_TOKEN", "${var.token}"), false);
  assert.equal(secretShaped("CONN_STRING", "@Microsoft.KeyVault(SecretUri=x)"), false);
  assert.equal(secretShaped("API_KEY", "short"), false);
});

test("canary: no secret value appears in findings, the report, SARIF or JSON", () => {
  const files = Object.keys(EXPECT).flatMap((d) => load(`${d}-bad`));
  files.push({ path: "rt/main.tf", text: `resource "aws_lambda_function" "k" {\n  environment {\n    variables = {\n      ANY = "${RUNTIME_KEY}"\n    }\n  }\n}\n` });
  const r = scanIacFiles(files);
  assert.ok(r.findings.filter((f) => f.rule === "XW-IAC-PLAIN-SECRET").length >= 10);
  const text = JSON.stringify(r) + r.findings.map(findingText).join("\n") + toSarifString([], { detected: toDetectedNotes({ ...r, rootRel: "" }) });
  for (const c of [...CANARIES, RUNTIME_KEY]) assert.ok(!text.includes(c), "a secret value leaked into output");
});

// ---- end to end in a git repo: check, check --show-payload (leak test), scan ----
const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xwatch-iac-")));
after(() => rmSync(tmp, { recursive: true, force: true }));
const g = (cwd: string, ...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", cwd, ...a], { encoding: "utf8" });
function repoWithApp(name: string): string {
  const r = join(tmp, name);
  mkdirSync(join(r, "src"), { recursive: true });
  writeFileSync(join(r, "package.json"), JSON.stringify({ name: "app", dependencies: { express: "4.19.2" } }));
  writeFileSync(join(r, "src", "server.ts"), 'import express from "express";\nconst app = express();\napp.get("/api/orders/:id", (req, res) => res.json({ id: req.params.id }));\napp.post("/api/pay", (req, res) => res.json({}));\napp.listen(3000);\n');
  g(r, "init", "-q", "-b", "main"); g(r, "add", "."); g(r, "commit", "-q", "-m", "init");
  return r;
}
function addIac(r: string): void {
  for (const d of Object.keys(EXPECT)) cpSync(join(FIX, `${d}-bad`), join(r, "infra", d), { recursive: true });
  g(r, "add", "."); g(r, "commit", "-q", "-m", "iac");
}
const cap = (cwd: string) => { const out: string[] = [], err: string[] = []; return { io: { stdout: (s: string) => { out.push(s); }, stderr: (s: string) => { err.push(s); }, cwd }, out, err }; };

test("leak test: the payload is byte-identical with and without IaC files", async () => {
  const r = repoWithApp("leak");
  const home = mkdtempSync(join(tmp, "home-"));
  const a = cap(r);
  assert.equal(await runCheck(["--show-payload"], { XWATCH_HOME: home }, a.io), 0);
  addIac(r);
  const b = cap(r);
  assert.equal(await runCheck(["--show-payload"], { XWATCH_HOME: home }, b.io), 0);
  assert.ok(a.out.join("").length > 0);
  // route handles are fresh random ids on every run (by design); everything else must match byte for byte
  const norm = (x: string) => x.replace(/"h":"r[0-9]{1,8}"/g, '"h":"r#"');
  assert.equal(norm(b.out.join("")), norm(a.out.join("")), "IaC files changed the payload");
  assert.equal(norm(b.out.join("")).length, norm(a.out.join("")).length); // raw length varies with the random handle's digits
  for (const c of CANARIES) assert.ok(!b.out.join("").includes(c) && !b.err.join("").includes(c));
});

test("xwatch check: the report lists each infra finding with its fix, marked detected not proven, no secret value", async () => {
  const r = repoWithApp("check"); addIac(r);
  const home = mkdtempSync(join(tmp, "home-"));
  const c = cap(r);
  assert.equal(await runCheck([], { XWATCH_HOME: home }, c.io), 0);
  const out = c.out.join("") + c.err.join("");
  assert.match(out, /5\. Infrastructure as code: \d+ detected, not proven/);
  assert.match(out, /\[detected\]  aws_s3_bucket\.pub   infra\/tf-aws\/main\.tf:4/);
  assert.match(out, /Helm templates are not rendered/);
  for (const k of ["XW-IAC-PUBLIC-STORAGE", "XW-K8S-PRIVILEGED", "XW-IAC-PLAIN-SECRET"]) assert.ok(out.includes(k));
  for (const s of CANARIES) assert.ok(!out.includes(s), "secret echoed in the report");
  // the infra section never changes the route findings or the XGuard line
  const res = await runAppCheck(r, { env: { XWATCH_HOME: home } });
  const none = await runAppCheck(r, { env: { XWATCH_HOME: home }, iac: false });
  assert.deepEqual(res.findings, none.findings);
  assert.deepEqual(res.tips, none.tips);
  assert.ok(!renderReport(none, PLAIN).includes("Infrastructure as code"));
});

test("xwatch scan: SARIF proven-only by default; --include-detected adds notes (never warning/error), counts-only terminal, exit code unchanged, --only-proven strict", async () => {
  const r = repoWithApp("scan"); addIac(r);
  const sarif = join(tmp, "out.sarif"), sarif2 = join(tmp, "strict.sarif"), sarif0 = join(tmp, "default.sarif");
  // M6: the default SARIF keeps "no exploit, no alert": no detected notes, the plain discipline label
  const d0 = cap(r);
  assert.equal(await runScan(["--sarif", sarif0], {}, d0.io), 0);
  const log0 = JSON.parse(readFileSync(sarif0, "utf8"));
  assert.equal(log0.runs[0].results.length, 0);
  assert.equal(log0.runs[0].properties.discipline, "no-exploit-no-alert");
  assert.match(d0.out.join(""), /Infrastructure as code: \d+ detected, not proven/, "the terminal still shows them (free full value)");
  const c = cap(r);
  assert.equal(await runScan(["--sarif", sarif, "--include-detected"], {}, c.io), 0);
  const log = JSON.parse(readFileSync(sarif, "utf8"));
  assert.equal(log.runs[0].properties.discipline, "no-exploit-no-alert; detected-notes-included");
  const results = log.runs[0].results;
  assert.ok(results.length >= 40);
  for (const x of results) {
    assert.equal(x.level, "note");
    assert.match(x.message.text, /^Detected, not proven: /);
    assert.ok(x.locations[0].physicalLocation.artifactLocation.uri.startsWith("infra/"));
  }
  for (const rule of log.runs[0].tool.driver.rules) { assert.equal(rule.defaultConfiguration.level, "note"); assert.equal(rule.properties["security-severity"], undefined); }
  assert.equal(log.runs[0].properties.confirmed, 0);
  const term = c.out.join("");
  assert.match(term, /Infrastructure as code: \d+ detected, not proven/);
  assert.ok(!term.includes("infra/"), "the terminal summary prints no repo paths");
  for (const s of CANARIES) assert.ok(!readFileSync(sarif, "utf8").includes(s) && !term.includes(s));
  const j = cap(r);
  assert.equal(await runScan(["--json"], {}, j.io), 0);
  const parsed = JSON.parse(j.out.join(""));
  assert.ok(parsed.infra.findings.length >= 40);
  for (const s of CANARIES) assert.ok(!j.out.join("").includes(s));
  assert.equal(await runScan(["--sarif", sarif2, "--only-proven", "--include-detected"], {}, cap(r).io), 0);
  assert.equal(JSON.parse(readFileSync(sarif2, "utf8")).runs[0].results.length, 0);
});

test("fixtures and test folders are not read as the repo's own infrastructure", () => {
  assert.equal(isIacCandidate("engine/test/fixtures/iac/tf-aws-bad/main.tf"), false);
  assert.equal(isIacCandidate("environments/test/main.tf"), true, "a test environment is real infrastructure (M4)");
  assert.equal(isIacCandidate("infra/main.tf"), true);
  assert.equal(isIacCandidate("package.json"), false);
});

// ---- hostile input: linear, bounded, coverage not throw ----
const N = 400_000;
const HOSTILE: Record<string, string> = {
  "deep.tf": 'resource "a" "b" {\n  x = ' + "[".repeat(N) + "\n}\n",
  "blocks.tf": "a {\n".repeat(N / 4),
  "str.tf": 'x = "' + "${".repeat(N / 2),
  "heredoc.tf": "x = <<EOF\n" + "line\n".repeat(N / 5),
  "deep.bicep": "resource a 'Microsoft.X/y@1' = " + "{ a: ".repeat(N / 5),
  "str.bicep": "resource a 'Microsoft.X/y@1' = {\n name: '" + "x".repeat(N),
  "deep.yaml": "apiVersion: v1\nkind: Pod\nspec: " + "[".repeat(N),
  "alias.yaml": "apiVersion: v1\nkind: Pod\na: &a [1,2]\n" + Array.from({ length: 2000 }, (_, i) => `k${i}: *a`).join("\n") + "\n",
  "docs.yaml": "apiVersion: v1\nkind: Pod\n" + "---\napiVersion: v1\nkind: Pod\n".repeat(5000),
  "wide.yaml": "apiVersion: v1\nkind: ConfigMap\ndata:\n" + Array.from({ length: 40_000 }, (_, i) => `  k${i}: v`).join("\n") + "\n",
  "deep.template.json": '{"AWSTemplateFormatVersion":"x","Resources":' + "[".repeat(N) + "}",
  "azuredeploy.json": '{"$schema":"deploymentTemplate.json","resources":[' + '{"type":"Microsoft.X/y","resources":['.repeat(5000) + "]}",
};
for (const [name, text] of Object.entries(HOSTILE)) {
  test(`hostile input stays bounded: ${name}`, () => {
    const t0 = performance.now();
    const r = scanIacFiles([{ path: `h/${name}`, text }]);
    const ms = performance.now() - t0;
    assert.ok(ms < 3000, `${name} took ${ms.toFixed(0)} ms`);
    assert.ok(Array.isArray(r.notUnderstood));
  });
}

// ---- everyday constructs the readers do not evaluate must never stop them (run in a child: a hang fails, not freezes) ----
test("Terraform / Bicep: for expressions, parentheses and stray brackets are skipped, and parsing continues", () => {
  const HERE2 = dirname(fileURLToPath(import.meta.url));
  const code = `
    const { scanIacFiles, loadYamlLib } = await import(${JSON.stringify(join(HERE2, "..", "src", "iac", "index.ts"))});
    await loadYamlLib();
    const cases = {
      "a/for-list.tf": 'resource "aws_s3_bucket" "b" {\\n  x = [for s in var.l : s]\\n  acl = "public-read"\\n}\\n',
      "b/for-obj.tf": 'resource "aws_s3_bucket" "b" {\\n  for_each = { for k, v in var.m : k => v }\\n  acl = "public-read"\\n}\\n',
      "c/paren.tf": 'resource "aws_s3_bucket" "b" {\\n  count = (var.n)\\n  acl = "public-read"\\n}\\n',
      "d/stray.tf": ']\\n)\\nresource "aws_s3_bucket" "b" {\\n  ]\\n  )\\n  acl = "public-read"\\n}\\n',
      "e/for.bicep": "resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' = {\\n  name: 'x'\\n  properties: {\\n    ips: [for ip in ips: { value: ip }]\\n    n: (1 + 2)\\n    allowBlobPublicAccess: true\\n  }\\n}\\n",
    };
    const out = {};
    for (const [p, text] of Object.entries(cases)) out[p] = scanIacFiles([{ path: p, text }]).findings.map((f) => f.rule);
    process.stdout.write(JSON.stringify(out));
  `;
  const r = spawnSync(process.execPath, ["--experimental-strip-types", "--disable-warning=ExperimentalWarning", "--input-type=module", "-e", code], { encoding: "utf8", timeout: 20_000 });
  assert.equal(r.signal, null, "a reader hung");
  assert.equal(r.status, 0, r.stderr);
  const got = JSON.parse(r.stdout);
  for (const p of ["a/for-list.tf", "b/for-obj.tf", "c/paren.tf", "d/stray.tf", "e/for.bicep"]) assert.deepEqual(got[p], ["XW-IAC-PUBLIC-STORAGE"], p);
});

for (const [name, text] of Object.entries({
  "wide.template.json": '{"AWSTemplateFormatVersion":"x","Resources":{' + Array.from({ length: 20_000 }, (_, i) => `"R${i}":{"Type":"AWS::SNS::Topic"}`).join(",\n") + "}}",
  "wide-arm.json": '{"$schema":"deploymentTemplate.json","resources":[' + Array.from({ length: 20_000 }, () => '{"type":"Microsoft.X/y","name":"n"}').join(",\n") + "]}",
})) {
  test(`hostile input stays bounded: ${name}`, () => {
    const t0 = performance.now();
    scanIacFiles([{ path: `h/${name}`, text }]);
    assert.ok(performance.now() - t0 < 3000);
  });
}
