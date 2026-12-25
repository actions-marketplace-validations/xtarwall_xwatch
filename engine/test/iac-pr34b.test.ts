/**
 * PR34 second fix round (automatic reviews of bf1ee5d, 25 Dec 13:57 and 13:58): five fail-open paths. Each item: a test
 * that failed before the fix, plus a quiet twin.
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { loadYamlLib, scanIacFiles } from "../src/iac/index.ts";

before(async () => { assert.equal(await loadYamlLib(), true); });

type F = { path: string; text: string };
const scan = (files: F[]) => scanIacFiles(files);
const rules = (files: F[]) => [...new Set(scan(files).findings.map((f) => f.rule))].sort();
const reasons = (files: F[]) => scan(files).notUnderstood.map((c) => c.reason);
const PH = (b: string): F[] => [{ path: "infra/Pulumi.yaml", text: "name: p\nruntime: yaml\nresources:\n" + b }];
const I = (s: string) => "${" + s + "}";
const NO_WAF = "XW-IAC-PUBLIC-ENTRY-NO-WAF";
// fake secrets, built at run time so the repo never holds a secret-shaped literal (push protection)
const FAKE_KEY = ["sk", "live", "abcdefghijklmnopqrstuvwx"].join("_");
const PW_URL = (host: string) => ["postgres://admin", "s3cretPassw0rd9@"].join(":") + host + "/app";

// ---- 1: `get:` is a lookup only when it is an object with a non-empty id ----
const getBucket = (get: string) => `  b:\n    type: aws:s3:Bucket\n${get}    properties:\n      acl: public-read\n`;

test("PR34b-1: a malformed get: (a scalar, an empty map, an empty or missing id) is checked and listed", () => {
  const scalar = scan(PH(getBucket("    get: arn\n")));
  assert.deepEqual(scalar.findings.map((f) => `${f.rule}@${f.line}`), ["XW-IAC-PUBLIC-STORAGE@8"]);
  assert.deepEqual(scalar.notUnderstood.map((c) => `${c.reason}@${c.line}`), ["pulumi_get_not_lookup@6"]);
  for (const g of ["    get: {}\n", `    get:\n      id: ""\n`, "    get:\n      id:\n", "    get:\n      state: {}\n"]) {
    const r = scan(PH(getBucket(g)));
    assert.deepEqual(r.findings.map((f) => f.rule), ["XW-IAC-PUBLIC-STORAGE"], g);
    assert.deepEqual(r.notUnderstood.map((c) => c.reason), ["pulumi_get_not_lookup"], g);
  }
});

test("PR34b-1 quiet twin: get: with a literal or ${...} id is a lookup (not checked, nothing listed)", () => {
  for (const id of ["arn", I("other.id")]) {
    const r = scan(PH(getBucket(`    get:\n      id: ${id}\n`) + "  other:\n    type: aws:s3:Bucket\n"));
    assert.deepEqual(r.findings, [], id);
    assert.deepEqual(r.notUnderstood, [], id);
  }
});

// ---- 2: fn::secret unwrapped before the JSON-string test; mixed strings checked for secret shapes ----
const wrappedPolicy = (principal: string) =>
  `  b:\n    type: aws:s3:BucketV2\n  pol:\n    type: aws:s3:BucketPolicy\n    properties:\n      bucket: ${I("b.id")}\n      policy:\n        fn::secret: |\n` +
  `          {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":${principal},"Action":"s3:GetObject","Resource":"${I("b.arn")}/*"}]}\n`;

test("PR34b-2: a public bucket policy wrapped in fn::secret with a resolved ${...} is found; a named principal is silent", () => {
  const r = scan(PH(wrappedPolicy(`"*"`)));
  assert.deepEqual(r.findings.map((f) => f.rule), ["XW-IAC-PUBLIC-STORAGE"]);
  assert.deepEqual(r.notUnderstood, []);
  const q = scan(PH(wrappedPolicy(`{"AWS":"arn:aws:iam::1:root"}`)));
  assert.deepEqual(q.findings, []);
  assert.deepEqual(q.notUnderstood, []);
});

const wrappedDefs = (name: string, value: string) =>
  `  b:\n    type: aws:s3:Bucket\n  td:\n    type: aws:ecs:TaskDefinition\n    properties:\n      containerDefinitions:\n        fn::secret: |\n` +
  `          [{"name":"app","image":"${I("b.id")}","environment":[{"name":"${name}","value":"${value}"}]}]\n`;

test("PR34b-2: container definitions wrapped in fn::secret with a resolved ${...} are read: a literal key is found", () => {
  const r = scan(PH(wrappedDefs("API_KEY", FAKE_KEY)));
  assert.deepEqual(r.findings.map((f) => f.rule), ["XW-IAC-PLAIN-SECRET"]);
  assert.deepEqual(r.notUnderstood, []);
  const q = scan(PH(wrappedDefs("LOG_LEVEL", "debug")));
  assert.deepEqual(q.findings, []);
  assert.deepEqual(q.notUnderstood, []);
});

const DB = `  db:\n    type: aws:rds:Instance\n    properties:\n      storageEncrypted: true\n`;
const lambdaEnv = (k: string, v: string) => DB + `  f:\n    type: aws:lambda:Function\n    properties:\n      environment:\n        variables:\n          ${k}: ${v}\n`;
const webApp = (k: string, v: string) => DB + `  app:\n    type: azure:appservice:LinuxWebApp\n    properties:\n      appSettings:\n        ${k}: ${v}\n`;

test("PR34b-2 (13:58): a password-bearing URL whose host is a resolved ${db.endpoint} in an env / settings map is a plain secret", () => {
  const r = scan(PH(lambdaEnv("DATABASE_URL", PW_URL(I("db.endpoint")))));
  assert.deepEqual(r.findings.map((f) => `${f.rule}@${f.line}`), ["XW-IAC-PLAIN-SECRET@13"]);
  assert.deepEqual(r.notUnderstood, []);
  assert.deepEqual(rules(PH(webApp("DATABASE_URL", PW_URL(I("db.endpoint"))))), ["XW-IAC-PLAIN-SECRET"]);
  // wrapped in fn::secret: the same
  assert.deepEqual(rules(PH(DB + `  f:\n    type: aws:lambda:Function\n    properties:\n      environment:\n        variables:\n          DATABASE_URL:\n            fn::secret: ${PW_URL(I("db.endpoint"))}\n`)), ["XW-IAC-PLAIN-SECRET"]);
});

test("PR34b-2 quiet twins: a URL with no password is silent; a secret-named mixed value is listed, never silent", () => {
  const noPw = scan(PH(lambdaEnv("DATABASE_URL", `postgres://${I("db.endpoint")}:5432/app`)));
  assert.deepEqual(noPw.findings, []);
  assert.deepEqual(noPw.notUnderstood, []);
  // a password from config: not evaluated, listed at its line
  const cfg = scan(PH(lambdaEnv("DB_PASSWORD", `pre-${I("dbPass")}`)));
  assert.deepEqual(cfg.findings, []);
  assert.deepEqual(cfg.notUnderstood.map((c) => `${c.reason}@${c.line}`), ["pulumi_properties_unresolved@13"]);
  // resolved, but part literal under a secret name and not secret-shaped once substituted: listed (not concluded)
  const part = scan(PH(lambdaEnv("DB_PASSWORD", `Hunter2x-${I("db.port")}`)));
  assert.deepEqual(part.findings, []);
  assert.deepEqual(part.notUnderstood.map((c) => c.reason), ["pulumi_properties_unresolved"]);
  // a plain name with a resolved mixed value stays quiet
  assert.deepEqual(reasons(PH(lambdaEnv("DB_HOST", `${I("db.endpoint")}:5432`))), []);
});

// ---- 3: coverage notes past the cap are counted; unevaluated Pulumi values never crowd out conclusion notes ----
const manyTags = (n: number) => `  lb:\n    type: aws:lb:LoadBalancer\n    properties:\n      internal: false\n      tags:\n` +
  Array.from({ length: n }, (_, i) => `        t${i}: ${I("cfg" + i)}\n`).join("") + "  x:\n    type: aws:foo:Unknown\n";

test("PR34b-3: 60 unevaluated values keep waf_not_concluded and the type note, with one overflow entry counting the rest", () => {
  const r = scan(PH(manyTags(60)));
  assert.deepEqual(r.findings, []);
  const rs = r.notUnderstood.map((c) => c.reason);
  assert.ok(rs.includes("waf_not_concluded"), "waf_not_concluded must survive");
  assert.ok(rs.includes("pulumi_type_not_read"), "pulumi_type_not_read must survive");
  assert.equal(rs.filter((x) => x === "pulumi_properties_unresolved").length, 20);
  assert.deepEqual(r.notUnderstood.filter((c) => c.reason === "coverage_cap").map((c) => c.line), [40]);
});

test("PR34b-3 quiet twin: a few notes, no overflow entry", () => {
  const rs = reasons(PH(manyTags(3)));
  assert.deepEqual(rs.slice().sort(), ["pulumi_properties_unresolved", "pulumi_properties_unresolved", "pulumi_properties_unresolved", "pulumi_type_not_read", "waf_not_concluded"]);
});

// ---- 4: Bicep `existing = if (cond) {…}` walked like a normal resource; `[for …]` and other forms listed ----
const FD = `resource fd 'Microsoft.Cdn/profiles@2023-05-01' = {\n  name: 'fd'\n  location: 'global'\n  sku: { name: 'Premium_AzureFrontDoor' }\n}\nmodule pol './pol.bicep' = {\n  name: 'pol'\n}\n`;
const ifChild = (child: string) => `param on bool\nresource fd 'Microsoft.Cdn/profiles@2023-05-01' existing = if (on) {\n  name: 'fd'\n  resource sp '${child}' = {\n    name: 'sp'\n    properties: {}\n  }\n}\n`;

test("PR34b-4: a security policy under `existing = if (...)` in a module stops the caller's no-WAF", () => {
  const r = scan([{ path: "infra/main.bicep", text: FD }, { path: "infra/pol.bicep", text: ifChild("securityPolicies") }]);
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.notUnderstood.map((c) => c.reason), ["waf_not_concluded"]);
});

test("PR34b-4 quiet twin: a conditional existing body with another child leaves the caller's no-WAF standing", () => {
  assert.deepEqual(rules([{ path: "infra/main.bicep", text: FD }, { path: "infra/pol.bicep", text: ifChild("customDomains") }]), [NO_WAF]);
});

test("PR34b-4: an existing resource in a [for ...] loop is listed and stops no-WAF (its children are not read)", () => {
  const loop = `param names array\nresource fds 'Microsoft.Cdn/profiles@2023-05-01' existing = [for n in names: {\n  name: n\n}]\n`;
  const mod = scan([{ path: "infra/main.bicep", text: FD }, { path: "infra/pol.bicep", text: loop }]);
  assert.deepEqual(mod.findings, []);
  assert.deepEqual(mod.notUnderstood.map((c) => `${c.reason}@${c.file}`).sort(), ["bicep_existing_not_read@infra/pol.bicep", "waf_not_concluded@infra/main.bicep"]);
  // in the Front Door's own file
  const own = scan([{ path: "infra/main.bicep", text: FD.split("module")[0] + loop }]);
  assert.deepEqual(own.findings, []);
  assert.deepEqual(own.notUnderstood.map((c) => c.reason).sort(), ["bicep_existing_not_read", "waf_not_concluded"]);
  // twin: the Front Door alone is concluded
  assert.deepEqual(rules([{ path: "infra/main.bicep", text: FD.split("module")[0] }]), [NO_WAF]);
});

// ---- 5: an explicit null is unset, in every Terraform and CloudFormation check ----
const tf = (text: string): F[] => [{ path: "infra/main.tf", text }];
const cfOrigin = (oac: string) => `resource "aws_cloudfront_distribution" "d" {\n  enabled = true\n  web_acl_id = "arn:aws:wafv2:us-east-1:1:global/webacl/w/1"\n  origin {\n    domain_name = "b.s3.us-east-1.amazonaws.com"\n    origin_id = "s3"\n    origin_access_control_id = ${oac}\n  }\n  default_cache_behavior {\n    viewer_protocol_policy = "redirect-to-https"\n  }\n}\n`;
const rds = (attrs: string) => `resource "aws_db_instance" "d" {\n  engine = "postgres"\n${attrs}}\n`;
const gbs = (pol: string) => `resource "google_compute_backend_service" "s" {\n  load_balancing_scheme = "EXTERNAL"\n  security_policy = ${pol}\n}\n`;

test("PR34b-5 Terraform: origin_access_control_id / storage_encrypted / kms_key_id / security_policy = null are unset", () => {
  assert.deepEqual(rules(tf(cfOrigin("null"))), ["XW-IAC-PUBLIC-STORAGE"]);
  assert.deepEqual(rules(tf(rds("  storage_encrypted = null\n"))), ["XW-IAC-UNENCRYPTED-DATA"]);
  assert.deepEqual(rules(tf(rds("  kms_key_id = null\n"))), ["XW-IAC-UNENCRYPTED-DATA"]);
  assert.deepEqual(rules(tf(gbs("null"))), [NO_WAF]);
});

test("PR34b-5 Terraform quiet twins: real values stay silent", () => {
  assert.deepEqual(rules(tf(cfOrigin(`"oac-123"`))), []);
  assert.deepEqual(rules(tf(rds("  storage_encrypted = true\n"))), []);
  assert.deepEqual(rules(tf(rds(`  kms_key_id = "arn:aws:kms:us-east-1:1:key/k"\n`))), []);
  assert.deepEqual(rules(tf(gbs(`"projects/p/global/securityPolicies/x"`))), []);
});

const cfn = (props: string): F[] => [{ path: "infra/t.yaml", text: `AWSTemplateFormatVersion: "2010-09-09"\nResources:\n${props}` }];
const cfnOrigin = (oac: string) => `  D:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n        Enabled: true\n        WebACLId: arn:aws:wafv2:us-east-1:1:global/webacl/w/1\n        DefaultCacheBehavior:\n          ViewerProtocolPolicy: https-only\n        Origins:\n          - Id: s3\n            DomainName: b.s3.amazonaws.com\n            OriginAccessControlId: ${oac}\n`;
const cfnRds = (kms: string) => `  Db:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      Engine: postgres\n      KmsKeyId: ${kms}\n`;

test("PR34b-5 CloudFormation: OriginAccessControlId / KmsKeyId: null are unset; real values are silent", () => {
  assert.deepEqual(rules(cfn(cfnOrigin("null"))), ["XW-IAC-PUBLIC-STORAGE"]);
  assert.deepEqual(rules(cfn(cfnOrigin("oac-123"))), []);
  assert.deepEqual(rules(cfn(cfnRds("null"))), ["XW-IAC-UNENCRYPTED-DATA"]);
  assert.deepEqual(rules(cfn(cfnRds("arn:aws:kms:us-east-1:1:key/k"))), []);
});
