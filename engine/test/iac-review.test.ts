/**
 * XW-IAC review fix round (REVIEW-XWIAC, 17 Dec 2026): the reviewer's probes p1-p5 as regression tests.
 *   H1 JSON line lookups stay linear whatever the key order · H2 Terraform cross-resource matching stays linear
 *   M1 / M2 the HCL and Bicep string lexers keep their place inside `${...}` · M3 template and number object keys
 *   M4 paths, caps and the cheap sniff · M5 Kustomize · M7 the yaml reader resolves only from our own tree · LOWs.
 * Timing budgets are 1 s on the scan call only (fixture generation is outside the timer).
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { headLooksIac, loadYamlLib, scanIacFiles, selectIacPaths } from "../src/iac/index.ts";
import { findPackageRoot, resolvePinnedYaml, yamlPathAllowed } from "../src/iac/yaml.ts";

before(async () => { assert.equal(await loadYamlLib(), true); });

type F = { path: string; text: string };
const run = (files: F[]) => scanIacFiles(files);
const rules = (files: F[]) => run(files).findings.map((f) => f.rule);
const reasons = (files: F[]) => run(files).notUnderstood.map((c) => c.reason);
const timed = (files: F[]) => { const t = performance.now(); const r = scanIacFiles(files); return { r, ms: performance.now() - t }; };

const sg = (name: string) => `resource "aws_security_group" "a" {\n  name = ${name}\n  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\nresource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n`;

// ---- p1: HCL ----
test("M1: a stray } inside a nested string in ${...} no longer loses the whole file", () => {
  const r = run([{ path: "m.tf", text: sg('"${format("%s}", var.x)}"') }]);
  assert.deepEqual([...new Set(r.findings.map((f) => f.rule))].sort(), ["XW-IAC-OPEN-ADMIN-PORT", "XW-IAC-PUBLIC-STORAGE"]);
  assert.ok(!r.notUnderstood.some((c) => c.reason === "hcl_unparsed"));
});

test("M1: an unbalanced { inside a nested string no longer swallows the next line (the planted ACL is found)", () => {
  const r = run([{ path: "m.tf", text: `resource "aws_s3_bucket" "b" {\n  bucket = "\${replace(var.x, "{", "")}"\n  acl = "public-read"\n}\n` }]);
  assert.deepEqual(r.findings.map((f) => `${f.rule}:${f.line}`), ["XW-IAC-PUBLIC-STORAGE:3"]);
});

test("M1: an unterminated string is a coverage entry, never a silent skip; $${ stays literal", () => {
  assert.deepEqual(reasons([{ path: "m.tf", text: `resource "aws_s3_bucket" "b" {\n  bucket = "abc\n  acl = "public-read"\n}\n` }]), ["hcl_unparsed"]);
  assert.deepEqual(rules([{ path: "m.tf", text: `resource "aws_s3_bucket" "b" {\n  bucket = "$\${x}"\n  acl = "public-read"\n}\n` }]), ["XW-IAC-PUBLIC-STORAGE"]);
});

test("M3: template and number object keys parse (the file is not lost)", () => {
  assert.deepEqual(rules([{ path: "m.tf", text: `resource "aws_s3_bucket" "b" {\n  tags = { "\${var.p}-x" = "y" }\n  acl = "public-read"\n}\n` }]), ["XW-IAC-PUBLIC-STORAGE"]);
  assert.deepEqual(rules([{ path: "m.tf", text: `locals {\n  m = { 80 = "y" }\n}\nresource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n` }]), ["XW-IAC-PUBLIC-STORAGE"]);
});

test("L6: a dynamic ingress block is read as one instance; other dynamic blocks are listed", () => {
  assert.deepEqual(rules([{ path: "m.tf", text: `resource "aws_security_group" "a" {\n  dynamic "ingress" {\n    for_each = [1]\n    content {\n      from_port = 22\n      to_port = 22\n      protocol = "tcp"\n      cidr_blocks = ["0.0.0.0/0"]\n    }\n  }\n}\n` }]), ["XW-IAC-OPEN-ADMIN-PORT"]);
  assert.ok(reasons([{ path: "m.tf", text: `resource "aws_lb" "l" {\n  internal = true\n  dynamic "x" {\n    content {}\n  }\n}\n` }]).includes("dynamic_block_not_read"));
});

test("p1 safe patterns still read: for expressions then attributes, heredoc policy then a ternary", () => {
  assert.deepEqual(rules([{ path: "m.tf", text: `resource "aws_s3_bucket" "b" {\n  x = [for s in var.l : upper(s)]\n  y = {for k, v in var.m : k => v}\n  acl = "public-read"\n}\n` }]), ["XW-IAC-PUBLIC-STORAGE"]);
  assert.deepEqual(rules([{ path: "m.tf", text: `resource "aws_iam_policy" "p" {\n  policy = <<-EOT\n    {"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}\n  EOT\n  description = var.a ? "x" : "y"\n}\n` }]), ["XW-IAC-WILDCARD-IAM"]);
});

test("p4: hostile HCL stays linear (brace flood, many interpolated strings)", () => {
  const flood = ('a = "' + "${".repeat(60000) + '"\n').repeat(4);
  const many = 'a = "${x}"\n'.repeat(45000);
  for (const text of [flood, many]) { const { ms } = timed([{ path: "m.tf", text }]); assert.ok(ms < 1000, `${ms} ms`); }
});

// ---- p1 / p4: Bicep ----
const stor = (name: string) => `resource s 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  name: ${name}\n  properties: {\n    allowBlobPublicAccess: true\n  }\n}\n`;

test("M2: a } inside a nested Bicep string in ${...} keeps allowBlobPublicAccess: true", () => {
  const r = run([{ path: "m.bicep", text: stor(`'\${replace(p, '}', '')}'`) }]);
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0]!.line, 4);
});

test("M2: a stray ) before a resource no longer eats the rest of the file (stepped over, listed)", () => {
  const r = run([{ path: "m.bicep", text: "var x = foo())\n" + stor("'st'") }]);
  assert.equal(r.findings.length, 1);
  assert.ok(r.notUnderstood.some((c) => c.reason === "bicep_stray_bracket"));
  assert.equal(rules([{ path: "m.bicep", text: stor("'st'").replace("name: 'st'", "@sys.description('a)')\n  name: 'st'") }]).length, 1);
});

test("L1: 20,000 nested Bicep resources stop at the cap (too_deep) quickly", () => {
  const text = "resource a 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n".repeat(20000) + "}\n".repeat(20000);
  const { r, ms } = timed([{ path: "m.bicep", text }]);
  assert.deepEqual(r.notUnderstood.map((c) => c.reason), ["too_deep"]);
  assert.ok(ms < 1000, `${ms} ms`);
});

// ---- p3: JSON line lookups ----
test("H1: CloudFormation JSON with 8,000 resources in descending id order reads in < 1 s with right lines", () => {
  const N = 8000;
  const lines = ["{", '"Resources": {'];
  for (let i = N; i >= 1; i--) lines.push(`"${i}": {"Type": ${i === 5 ? '"AWS::S3::Bucket", "Properties": {"AccessControl": "PublicRead"}' : '"AWS::SNS::Topic", "Properties": {}'}}${i > 1 ? "," : ""}`);
  lines.push("}", "}");
  const text = lines.join("\n");
  const { r, ms } = timed([{ path: "t.json", text }]);
  assert.ok(ms < 1000, `${ms} ms`);
  const hit = r.findings.find((f) => f.rule === "XW-IAC-PUBLIC-STORAGE");
  assert.ok(hit, "the public bucket is found");
  assert.equal(hit!.line, 2 + (N - 5) + 1, "its line is the resource's own line");
});

// ---- p5: Terraform directory matching ----
test("H2: 10,000 load balancers + WAF associations across files check in < 1 s; attached ones are not flagged", () => {
  const files: F[] = [];
  for (let f = 0; f < 4; f++) {
    let t = "";
    for (let i = f * 2500; i < (f + 1) * 2500; i++) t += `resource "aws_lb" "x${i}" {\n  internal = false\n}\nresource "aws_wafv2_web_acl_association" "w${i}" {\n  resource_arn = aws_lb.x${i}.arn\n  web_acl_arn = "a"\n}\n`;
    files.push({ path: `infra/f${f}.tf`, text: t });
  }
  files.push({ path: "infra/z.tf", text: `resource "aws_lb" "naked" {\n  internal = false\n}\n` });
  const { r, ms } = timed(files);
  assert.ok(ms < 1000, `${ms} ms`);
  assert.deepEqual(r.findings.map((x) => x.resource), ["aws_lb.naked"]);
});

test("H2: 10,000 policies pointing at missing / present policy documents stay linear", () => {
  let t = `data "aws_iam_policy_document" "d" {\n  statement {\n    actions = ["*"]\n    resources = ["*"]\n  }\n}\n`;
  for (let i = 0; i < 10000; i++) t += `resource "aws_iam_policy" "p${i}" {\n  policy = data.aws_iam_policy_document.${i === 0 ? "d" : "missing" + i}.json\n}\n`;
  const { r, ms } = timed([{ path: "infra/p.tf", text: t }]);
  assert.ok(ms < 1000, `${ms} ms`);
  assert.ok(r.findings.some((f) => f.resource === "aws_iam_policy.p0"));
  assert.ok(!r.findings.some((f) => f.resource === "aws_iam_policy.p1"));
});

test("L5: a public ACL blocked and ignored by the bucket's public access block is noted, not flagged", () => {
  const pab = `resource "aws_s3_bucket_public_access_block" "p" {\n  bucket = aws_s3_bucket.b.id\n  block_public_acls = true\n  ignore_public_acls = true\n  block_public_policy = true\n  restrict_public_buckets = true\n}\n`;
  const r = run([{ path: "m.tf", text: `resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n` + pab }]);
  assert.equal(r.findings.length, 0);
  assert.ok(r.notUnderstood.some((c) => c.reason === "acl_blocked_by_public_access_block"));
  assert.deepEqual(rules([{ path: "m.tf", text: `resource "aws_s3_bucket" "c" {\n  acl = "public-read"\n}\n` + pab }]), ["XW-IAC-PUBLIC-STORAGE"], "a block for another bucket does not hide it");
});

// ---- p2: Kubernetes / Helm ----
const dep = (sc: string) => `apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n${sc}      containers:\n        - name: app\n          image: x\n`;
const np = (ns?: string) => `---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: deny\n${ns ? `  namespace: ${ns}\n` : ""}spec:\n  podSelector: {}\n`;

test("M5: with a Kustomization, a missing NetworkPolicy is not concluded (namespace set by Kustomize)", () => {
  const r = run([
    { path: "k/base/dep.yaml", text: dep("      securityContext:\n        runAsNonRoot: true\n") },
    { path: "k/base/np.yaml", text: np("prod") },
    { path: "k/base/kustomization.yaml", text: "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nnamespace: prod\nresources:\n- dep.yaml\n- np.yaml\n" },
  ]);
  assert.ok(!r.findings.some((f) => f.rule === "XW-K8S-NO-NETWORKPOLICY"));
  assert.ok(r.notUnderstood.some((c) => c.reason === "kustomize_overlays_not_applied"));
});

test("L3 / L4: runAsUser 1000 with runAsNonRoot false is not root; Helm hostPath \"\" is off", () => {
  assert.deepEqual(rules([{ path: "k/a.yaml", text: dep("      securityContext:\n        runAsUser: 1000\n        runAsNonRoot: false\n") + np() }]), []);
  assert.deepEqual(rules([{ path: "values.yaml", text: 'persistence:\n  hostPath: ""\n' }]), []);
  assert.deepEqual(rules([{ path: "values.yaml", text: "persistence:\n  hostPath: /var/run\n" }]), ["XW-K8S-HOSTPATH"]);
});

test("p2: a K8s secret value is never echoed; __proto__ never pollutes", () => {
  const SECRET = "sk_live_" + "Q".repeat(10) + "abcdef1234567890";
  const r = run([{ path: "k/a.yaml", text: dep("      securityContext:\n        runAsNonRoot: true\n").replace("image: x\n", `image: x\n          env:\n            - name: STRIPE_KEY\n              value: ${SECRET}\n`) + np() }]);
  assert.ok(r.findings.some((f) => f.rule === "XW-IAC-PLAIN-SECRET"));
  assert.ok(!JSON.stringify(r).includes("QQQQ"));
  run([{ path: "t.json", text: `{"__proto__":{"polluted":1},"Resources":{"B":{"Type":"AWS::S3::Bucket","Properties":{"AccessControl":"PublicRead"}}}}` }]);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

// ---- M4: paths and caps ----
test("M4: test environments are read; fixture / build folders are listed once per folder; .tf first; listing cap recorded", () => {
  const { ordered, skipped } = selectIacPaths([
    "apps/web/locales/en.json", "environments/test/main.tf", "test/fixtures/bad.tf", "test/fixtures/x.yaml", "pkg/__tests__/k.yaml",
    "dist/out.yaml", "node_modules/m/main.tf", "infra/k8s/dep.yaml", "main.bicep",
  ]);
  assert.deepEqual(ordered, ["environments/test/main.tf", "main.bicep", "infra/k8s/dep.yaml", "apps/web/locales/en.json"]);
  assert.deepEqual(skipped.map((s) => `${s.file}:${s.reason}`), ["dist:iac_skipped_path", "pkg/__tests__:iac_skipped_path", "test/fixtures:iac_skipped_path"]);
  const capped = selectIacPaths(["a.tf", "b/c.tf", "c.yaml", "d.yaml"], 2);
  assert.deepEqual(capped.ordered, ["a.tf", "b/c.tf"]);
  assert.ok(capped.skipped.some((s) => s.reason === "listing_cap"));
});

test("M4: the cheap sniff keeps locale / schema JSON out of the IaC caps", () => {
  assert.equal(headLooksIac("apps/web/locales/en.json", '{"hello": "world"}'), false);
  assert.equal(headLooksIac("cfn/t.json", '{"Resources": {"B": {"Type": "AWS::S3::Bucket"}}}'), true);
  assert.equal(headLooksIac("k/d.yaml", "apiVersion: v1\nkind: Pod\n"), true);
  assert.equal(headLooksIac("charts/x/Chart.yaml", "name: x\n"), true);
});

test("M4: a folded cap entry keeps NetworkPolicy and no-WAF unconcluded (no false alarm from a partial read)", () => {
  const r = scanIacFiles(
    [{ path: "k/a.yaml", text: dep("      securityContext:\n        runAsNonRoot: true\n") }, { path: "infra/lb.tf", text: `resource "aws_lb" "l" {\n  internal = false\n}\n` }],
    [{ file: "3 candidate file(s), first z.yaml", line: 0, reason: "file_cap" }, { file: "infra", line: 0, reason: "tf_dir_partial" }],
  );
  assert.deepEqual(r.findings.map((f) => f.rule), []);
  assert.ok(r.notUnderstood.some((c) => c.reason === "networkpolicy_not_concluded"));
  assert.ok(r.notUnderstood.some((c) => c.reason === "waf_not_concluded"));
});

test("L7: findings past the per-file cap are listed, not silently dropped", () => {
  let t = "";
  for (let i = 0; i < 230; i++) t += `resource "aws_s3_bucket" "b${i}" {\n  acl = "public-read"\n}\n`;
  const r = run([{ path: "m.tf", text: t }]);
  assert.equal(r.findings.length, 200);
  assert.ok(r.notUnderstood.some((c) => c.reason === "findings_cap" && c.line === 30));
});

// ---- M7: the yaml reader comes only from our own tree ----
test("M7: yaml resolves only inside the package's own tree; a planted parent node_modules/yaml is refused", () => {
  const root = findPackageRoot(dirname(fileURLToPath(import.meta.url)));
  assert.ok(root);
  const own = resolvePinnedYaml(root!);
  assert.ok(own && own.startsWith(realpathSync(root!)), "the pinned copy in our own node_modules is used");
  assert.equal(yamlPathAllowed("/home/runner/work/node_modules/yaml/dist/index.js", "/home/runner/work/_actions/xtarwall/xwatch/v1"), false);
  assert.equal(yamlPathAllowed("/app/node_modules/yaml/dist/index.js", "/app/node_modules/@xtarwall/xwatch"), true, "npm hoisting next to us");
  assert.equal(yamlPathAllowed("/a/xwatch/node_modules/yaml/dist/index.js", "/a/xwatch"), true);
  // real files: a package with no node_modules of its own, and a planted copy one folder up
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "xw-yaml-")));
  try {
    mkdirSync(join(tmp, "node_modules", "yaml"), { recursive: true });
    writeFileSync(join(tmp, "node_modules", "yaml", "package.json"), JSON.stringify({ name: "yaml", version: "9.9.9", main: "index.js" }));
    writeFileSync(join(tmp, "node_modules", "yaml", "index.js"), "throw new Error('planted yaml executed');\n");
    mkdirSync(join(tmp, "action"));
    writeFileSync(join(tmp, "action", "package.json"), JSON.stringify({ name: "@xtarwall/xwatch" }));
    assert.equal(findPackageRoot(join(tmp, "action")), join(tmp, "action"));
    assert.equal(resolvePinnedYaml(join(tmp, "action")), null);
  } finally { rmSync(tmp, { recursive: true, force: true }); }
});
