/**
 * REVIEW-XW-PR34 fix round: fail closed. Anything the reader does not read is a coverage line at its location and stops
 * the conclusions it could change. Each finding of the review: the reviewer's repro (by its case id) plus a quiet twin.
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { headLooksIac, loadYamlLib, scanIacFiles } from "../src/iac/index.ts";

before(async () => { assert.equal(await loadYamlLib(), true); });

type F = { path: string; text: string };
const rules = (files: F[]) => [...new Set(scanIacFiles(files).findings.map((f) => f.rule))].sort();
const reasons = (files: F[]) => scanIacFiles(files).notUnderstood.map((c) => c.reason);
const at = (files: F[]) => scanIacFiles(files).notUnderstood.map((c) => `${c.reason}@${c.line}`);
const PH = (b: string): F[] => [{ path: "infra/Pulumi.yaml", text: "name: p\nruntime: yaml\nresources:\n" + b }];
const I = (s: string) => "${" + s + "}";
const LB = `resource "aws_lb" "web" {\n  internal = false\n  load_balancer_type = "application"\n}\n`;
const NO_WAF = "XW-IAC-PUBLIC-ENTRY-NO-WAF";

// ---- 1 (HIGH): a policy JSON string with ${...} ----
const policy = (principal: string, resource: string) =>
  `  b:\n    type: aws:s3:BucketV2\n  pol:\n    type: aws:s3:BucketPolicy\n    properties:\n      bucket: ${I("b.id")}\n      policy: |\n` +
  `        {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":${principal},"Action":"s3:GetObject","Resource":"${resource}"}]}\n`;
const iam = (action: string, cond: string) =>
  `  b:\n    type: aws:s3:BucketV2\n  p:\n    type: aws:iam:Policy\n    properties:\n      policy: |\n` +
  `        {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"${action}","Resource":"*","Condition":{"StringEquals":{"aws:SourceArn":"${cond}"}}}]}\n`;

test("PR34-1 P1 / P1c: a public bucket policy and a wildcard IAM policy written as JSON strings with ${...} are found", () => {
  const p1 = scanIacFiles(PH(policy(`"*"`, I("b.arn") + "/*")));
  assert.deepEqual(p1.findings.map((f) => `${f.rule}@${f.line}`), ["XW-IAC-PUBLIC-STORAGE@10"]);
  assert.deepEqual(p1.notUnderstood, []); // every interpolation names a resource of this file
  assert.deepEqual(rules(PH(iam("*", I("b.arn")))), ["XW-IAC-WILDCARD-IAM"]);
});

test("PR34-1 quiet twin: a named principal and a narrow action stay silent; the placeholder is never a wildcard", () => {
  const named = scanIacFiles(PH(policy(`{"AWS":"arn:aws:iam::1:root"}`, I("b.arn") + "/*")));
  assert.deepEqual(named.findings, []);
  assert.deepEqual(named.notUnderstood, []);
  assert.deepEqual(rules(PH(iam("s3:GetObject", I("b.arn")))), []);
  // an action from config: not a wildcard finding, and the value is listed at the policy's line
  const cfg = scanIacFiles(PH(iam(I("action"), I("b.arn"))));
  assert.deepEqual(cfg.findings, []);
  assert.deepEqual(cfg.notUnderstood.map((c) => `${c.reason}@${c.line}`), ["pulumi_properties_unresolved@9"]);
});

test("PR34-1: an interpolation outside a JSON string, or a plain value from config, is listed at its line (never silent)", () => {
  const raw = `  p:\n    type: aws:iam:Policy\n    properties:\n      policy: |\n        {"Version":"2012-10-17","Statement":${I("stmts")}}\n`;
  const r = scanIacFiles(PH(raw));
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.notUnderstood.map((c) => `${c.reason}@${c.line}`), ["pulumi_properties_unresolved@7"]);
  assert.deepEqual(at(PH(`  b:\n    type: aws:s3:Bucket\n    properties:\n      acl: ${I("aclSetting")}\n`)), ["pulumi_properties_unresolved@7"]);
  // a stack name is plain text, and a reference to a resource of this file is matched: neither is listed
  assert.deepEqual(reasons(PH(`  b:\n    type: aws:s3:Bucket\n    properties:\n      bucket: ${I("pulumi.stack")}-logs\n  c:\n    type: aws:s3:Bucket\n    properties:\n      bucket: ${I("b.id")}-copy\n`)), []);
});

// ---- 2 (HIGH): fn:: calls and YAML aliases ----
// a fake Stripe-shaped key, built at run time so the repo never holds the literal (push protection)
const FAKE_KEY = ["sk", "live", "abcdefghijklmnopqrstuvwx"].join("_");
test("PR34-2 P2c: a literal key wrapped in fn::secret is plain text in the repo: found", () => {
  const r = scanIacFiles(PH(`  f:\n    type: aws:lambda:Function\n    properties:\n      environment:\n        variables:\n          API_KEY:\n            fn::secret: ${FAKE_KEY}\n`));
  assert.deepEqual(r.findings.map((f) => `${f.rule}@${f.line}`), ["XW-IAC-PLAIN-SECRET@10"]);
});

test("PR34-2 quiet twin: fn::secret around a plain setting is silent; fn::secret around config is listed", () => {
  const plain = scanIacFiles(PH(`  f:\n    type: aws:lambda:Function\n    properties:\n      environment:\n        variables:\n          LOG_LEVEL:\n            fn::secret: debug\n`));
  assert.deepEqual(plain.findings, []);
  assert.deepEqual(plain.notUnderstood, []);
  const cfg = scanIacFiles(PH(`  f:\n    type: aws:lambda:Function\n    properties:\n      environment:\n        variables:\n          API_KEY:\n            fn::secret: ${I("apiKey")}\n`));
  assert.deepEqual(cfg.findings, []);
  assert.deepEqual(cfg.notUnderstood.map((c) => c.reason), ["pulumi_properties_unresolved"]);
});

test("PR34-2 P3: a property-level fn:: call and a YAML alias are listed at their line", () => {
  const fn = scanIacFiles(PH(`  b:\n    type: aws:s3:Bucket\n    properties:\n      acl:\n        fn::select:\n          - 0\n          - [public-read]\n`));
  assert.deepEqual(fn.findings, []);
  assert.deepEqual(fn.notUnderstood.map((c) => `${c.reason}@${c.line}`), ["pulumi_properties_unresolved@8"]);
  const alias = scanIacFiles([{ path: "infra/Pulumi.yaml", text: "name: p\nruntime: yaml\nvariables:\n  open: &open public-read\nresources:\n  b:\n    type: aws:s3:Bucket\n    properties:\n      acl: *open\n" }]);
  assert.deepEqual(alias.notUnderstood.map((c) => `${c.reason}@${c.line}`), ["pulumi_properties_unresolved@9"]);
  // twin: the same bucket with a literal private ACL has nothing to list
  assert.deepEqual(at(PH(`  b:\n    type: aws:s3:Bucket\n    properties:\n      acl: private\n`)), []);
});

// ---- 3 (MEDIUM): Bicep children nested under an `existing` resource ----
const FD = `resource fd 'Microsoft.Cdn/profiles@2023-05-01' = {\n  name: 'fd'\n  location: 'global'\n  sku: { name: 'Premium_AzureFrontDoor' }\n}\nmodule pol './pol.bicep' = {\n  name: 'pol'\n}\n`;
const nestedChild = (child: string) => `resource fd 'Microsoft.Cdn/profiles@2023-05-01' existing = {\n  name: 'fd'\n  resource sp '${child}' = {\n    name: 'sp'\n    properties: {}\n  }\n}\n`;

test("PR34-3 B2: a security policy nested under an existing Front Door in a module stops the caller's no-WAF", () => {
  const r = scanIacFiles([{ path: "infra/main.bicep", text: FD }, { path: "infra/pol.bicep", text: nestedChild("securityPolicies") }]);
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.notUnderstood.map((c) => c.reason), ["waf_not_concluded"]);
});

test("PR34-3 quiet twin: a nested child that is not a security policy leaves the caller's no-WAF standing", () => {
  assert.deepEqual(rules([{ path: "infra/main.bicep", text: FD }, { path: "infra/pol.bicep", text: nestedChild("customDomains") }]), [NO_WAF]);
});

test("PR34-3: a public blob container nested under an existing storage account is found; a private one is silent", () => {
  const sa = (access: string) => `resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' existing = {\n  name: 'sa'\n  resource bs 'blobServices' = {\n    name: 'default'\n    resource c 'containers' = {\n      name: 'pub'\n      properties: { publicAccess: '${access}' }\n    }\n  }\n}\n`;
  const r = scanIacFiles([{ path: "infra/s.bicep", text: sa("Blob") }]);
  assert.deepEqual(r.findings.map((f) => `${f.rule}@${f.line}`), ["XW-IAC-PUBLIC-STORAGE@7"]);
  const q = scanIacFiles([{ path: "infra/s.bicep", text: sa("None") }]);
  assert.deepEqual(q.findings, []);
  assert.deepEqual(q.notUnderstood, []); // the existing account itself is never checked (it is declared elsewhere)
});

// ---- 4 (MEDIUM): a folder with an unread .tf.json is partial ----
const MOD = LB + `module "waf" {\n  source = "./waf"\n  lb_arn = aws_lb.web.arn\n}\n`;

test("PR34-4 M3: a module folder with a .tf.json is not followed as complete; the caller is not concluded", () => {
  const r = scanIacFiles([{ path: "infra/main.tf", text: MOD }, { path: "infra/waf/vars.tf", text: `variable "lb_arn" {}\n` }, { path: "infra/waf/main.tf.json", text: `{"resource":{"aws_wafv2_web_acl_association":{"a":{"resource_arn":"${I("var.lb_arn")}","web_acl_arn":"x"}}}}` }]);
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.notUnderstood.map((c) => c.reason).sort(), ["module_local_not_read", "terraform_json_not_read", "waf_not_concluded"]);
  // the same folder (pre-existing): an association in a .tf.json next to the load balancer
  const same = scanIacFiles([{ path: "infra/main.tf", text: LB }, { path: "infra/w.tf.json", text: `{"resource":{"aws_wafv2_web_acl_association":{"a":{"resource_arn":"${I("aws_lb.web.arn")}"}}}}` }]);
  assert.deepEqual(same.findings, []);
  assert.deepEqual(same.notUnderstood.map((c) => c.reason), ["terraform_json_not_read", "waf_not_concluded"]);
  // a .tf.json skipped before the read (too large) makes its folder partial too
  const big = scanIacFiles([{ path: "infra/main.tf", text: LB }], [{ file: "infra/w.tf.json", line: 0, reason: "file_too_large" }]);
  assert.deepEqual(big.findings, []);
});

test("PR34-4: the real scan reads .tf.json and Main.yaml past the content sniff (so they are listed, not dropped)", () => {
  assert.equal(headLooksIac("infra/waf/main.tf.json", `{"resource":{}}`), true);
  assert.equal(headLooksIac("infra/Main.yaml", "resources:\n"), true);
  assert.equal(headLooksIac("src/locales/en.json", `{"hello":"world"}`), false);
});

test("PR34-4 quiet twin: a module folder with only .tf files is still followed and the caller concluded", () => {
  assert.deepEqual(rules([{ path: "infra/main.tf", text: LB + `module "s" {\n  source = "./s3"\n}\n` }, { path: "infra/s3/main.tf", text: `resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n` }]), [NO_WAF]);
});

// ---- 5 (MEDIUM): the Pulumi YAML program in Main.yaml or a main: folder ----
// XW34 (0.2.9-LIST item 15) SUPERSEDES the PR34 listing: a Main.yaml beside Pulumi.yaml (or in its main: folder) is now
// READ as the program, so its findings are reported; a main: folder with no Main file read here is still listed.
test("PR34-5 P5b (XW34): resources: {} with a Main.yaml beside it reads Main.yaml; no program anywhere is listed", () => {
  const r = scanIacFiles([{ path: "infra/Pulumi.yaml", text: "name: p\nruntime: yaml\nresources: {}\n" }, { path: "infra/Main.yaml", text: "resources:\n  b:\n    type: aws:s3:Bucket\n    properties:\n      acl: public-read\n" }]);
  assert.deepEqual(r.findings.map((f) => `${f.rule}@${f.file}:${f.line}`), ["XW-IAC-PUBLIC-STORAGE@infra/Main.yaml:5"]);
  assert.deepEqual(r.notUnderstood, []);
  assert.deepEqual(reasons([{ path: "infra/Pulumi.yaml", text: "name: p\nruntime: yaml\nresources: {}\n" }]), ["pulumi_yaml_no_resources"]);
  assert.deepEqual(reasons([{ path: "infra/Pulumi.yaml", text: "name: p\nruntime: yaml\nresources: {}\n" }, { path: "infra/Main.yaml", text: "resources: {}\n" }]), ["pulumi_yaml_no_resources"]);
});

test("PR34-5 (XW34): a main: folder not read here is listed and never concluded no-WAF; a read Main.yaml joins the program", () => {
  const lb = `  lb:\n    type: aws:lb:LoadBalancer\n    properties:\n      internal: false\n`;
  const main = scanIacFiles([{ path: "infra/Pulumi.yaml", text: "name: p\nruntime: yaml\nmain: ./src\nresources:\n" + lb }]);
  assert.deepEqual(main.findings, []);
  assert.deepEqual(main.notUnderstood.map((c) => `${c.reason}@${c.line}`), ["pulumi_yaml_no_resources@3", "waf_not_concluded@6"]);
  // an empty Main.yaml read beside it: the program is complete, so the LB with no WAF is concluded
  const sibling = scanIacFiles([...PH(lb), { path: "infra/Main.yaml", text: "resources: {}\n" }]);
  assert.deepEqual(sibling.findings.map((f) => f.rule), [NO_WAF]);
  assert.deepEqual(rules(PH(lb)), [NO_WAF]);
});

// ---- 6 (LOW): a WAF association on a data lookup ----
test("PR34-6 M3c: an association on data.aws_lb (in a module or the caller's own folder) leaves no-WAF unconcluded", () => {
  const mod = scanIacFiles([{ path: "infra/main.tf", text: LB + `module "waf" {\n  source = "./waf"\n}\n` }, { path: "infra/waf/main.tf", text: `data "aws_lb" "this" {\n  name = "web"\n}\nresource "aws_wafv2_web_acl_association" "a" {\n  resource_arn = data.aws_lb.this.arn\n  web_acl_arn = "x"\n}\n` }]);
  assert.deepEqual(mod.findings, []);
  assert.deepEqual(mod.notUnderstood.map((c) => c.reason), ["waf_not_concluded"]);
  const own = scanIacFiles([{ path: "infra/main.tf", text: LB + `data "aws_lb" "other" {\n  name = "x"\n}\nresource "aws_wafv2_web_acl_association" "a" {\n  resource_arn = data.aws_lb.other.arn\n  web_acl_arn = "x"\n}\n` }]);
  assert.deepEqual(own.findings, []);
});

test("PR34-6 quiet twin: an association in a module on the module's own load balancer still lets the caller conclude", () => {
  const r = scanIacFiles([{ path: "infra/main.tf", text: LB + `module "waf" {\n  source = "./waf"\n}\n` }, { path: "infra/waf/main.tf", text: `resource "aws_lb" "this" {\n  internal = true\n}\nresource "aws_wafv2_web_acl_association" "a" {\n  resource_arn = aws_lb.this.arn\n  web_acl_arn = "x"\n}\n` }]);
  assert.deepEqual(r.findings.map((f) => `${f.rule}@${f.file}`), [`${NO_WAF}@infra/main.tf`]);
  // and an association on our own managed load balancer attaches it
  assert.deepEqual(rules(tfOne(LB + `resource "aws_wafv2_web_acl_association" "a" {\n  resource_arn = aws_lb.web.arn\n  web_acl_arn = "x"\n}\n`)), []);
});
const tfOne = (text: string): F[] => [{ path: "infra/main.tf", text }];

// ---- 7 (LOW): web_acl_id = null ----
const CF = (acl: string) => `resource "aws_cloudfront_distribution" "d" {\n  enabled = true\n  web_acl_id = ${acl}\n  default_cache_behavior {\n    viewer_protocol_policy = "redirect-to-https"\n  }\n}\n`;
test("PR34-7 CF1: web_acl_id = null (Terraform) and WebACLId: null (CloudFormation) are no WAF; a real ACL is silent", () => {
  assert.deepEqual(rules(tfOne(CF("null"))), [NO_WAF]);
  assert.deepEqual(rules(tfOne(CF(`"arn:aws:wafv2:us-east-1:1:global/webacl/w/1"`))), []);
  const cfn = (acl: string) => [{ path: "infra/t.yaml", text: `AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  D:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n        Enabled: true\n        WebACLId: ${acl}\n        DefaultCacheBehavior:\n          ViewerProtocolPolicy: https-only\n` }];
  assert.deepEqual(rules(cfn("null")), [NO_WAF]);
  assert.deepEqual(rules(cfn("arn:aws:wafv2:us-east-1:1:global/webacl/w/1")), []);
});

// ---- 10 (LOW): a Pulumi resource with get: is a lookup ----
test("PR34-10 P10: a resource with get: (and properties) is a lookup, not checked; without get: it is", () => {
  const lb = (extra: string) => `  b:\n    type: aws:lb:LoadBalancer\n${extra}    properties:\n      internal: false\n`;
  const got = scanIacFiles(PH(lb("    get:\n      id: arn\n")));
  assert.deepEqual(got.findings, []);
  assert.deepEqual(got.notUnderstood, []);
  assert.deepEqual(rules(PH(lb(""))), [NO_WAF]);
  // a WAF association on a looked-up load balancer reads like a data source: our own load balancer is not concluded
  const assoc = scanIacFiles(PH(lb("    get:\n      id: arn\n") + `  mine:\n    type: aws:lb:LoadBalancer\n    properties:\n      internal: false\n  a:\n    type: aws:wafv2:WebAclAssociation\n    properties:\n      resourceArn: ${I("b.arn")}\n      webAclArn: x\n`));
  assert.deepEqual(assoc.findings, []);
  assert.deepEqual(assoc.notUnderstood.map((c) => c.reason), ["waf_not_concluded"]);
});
