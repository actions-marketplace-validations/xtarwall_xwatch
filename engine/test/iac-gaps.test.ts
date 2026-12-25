/**
 * XW26 (roadmap p23, B-repos #21): the infrastructure reader gaps the README listed as "Not yet read".
 *   1 Google Cloud IAM: public members and basic roles on broad members · 2 CloudFront (Terraform and CloudFormation)
 *   3 Terraform and Bicep modules: local sources followed one level, remote / missing ones listed · 4 Pulumi YAML
 * Every gap: a planted positive and a quiet twin.
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { loadYamlLib, scanIacFiles } from "../src/iac/index.ts";

before(async () => { assert.equal(await loadYamlLib(), true); });

type F = { path: string; text: string };
const rules = (files: F[]) => [...new Set(scanIacFiles(files).findings.map((f) => f.rule))].sort();
const reasons = (files: F[]) => scanIacFiles(files).notUnderstood.map((c) => c.reason);
const tf = (text: string, path = "infra/main.tf"): F[] => [{ path, text }];

// ---- 1. Google Cloud IAM ----
test("GCP IAM: allUsers / allAuthenticatedUsers on a project, a secret or a dataset, and owner to a domain, are found", () => {
  const cases = [
    `resource "google_project_iam_member" "p" {\n  project = "x"\n  role    = "roles/viewer"\n  member  = "allUsers"\n}\n`,
    `resource "google_project_iam_binding" "p" {\n  project = "x"\n  role    = "roles/editor"\n  members = ["user:a@example.com", "allAuthenticatedUsers"]\n}\n`,
    `resource "google_organization_iam_member" "o" {\n  org_id = "1"\n  role   = "roles/owner"\n  member = "domain:example.com"\n}\n`,
    `resource "google_secret_manager_secret_iam_member" "s" {\n  secret_id = "s"\n  role      = "roles/secretmanager.secretAccessor"\n  member    = "allUsers"\n}\n`,
    `resource "google_bigquery_dataset_iam_binding" "d" {\n  dataset_id = "d"\n  role       = "roles/bigquery.dataViewer"\n  members    = ["allAuthenticatedUsers"]\n}\n`,
    `data "google_iam_policy" "admin" {\n  binding {\n    role    = "roles/owner"\n    members = ["allUsers"]\n  }\n}\n`,
  ];
  for (const c of cases) assert.deepEqual(rules(tf(c)), ["XW-IAC-PUBLIC-IAM"], c);
  const f = scanIacFiles(tf(cases[0]!)).findings[0]!;
  assert.equal(f.line, 4);
  assert.match(f.detail!, /roles\/viewer granted to allUsers/);
});

test("GCP IAM quiet twin: named members, owner to one user, and a public Cloud Run / Functions invoker are silent", () => {
  const safe = [
    `resource "google_project_iam_member" "p" {\n  project = "x"\n  role    = "roles/owner"\n  member  = "user:alice@example.com"\n}\n`,
    `resource "google_project_iam_binding" "p" {\n  project = "x"\n  role    = "roles/viewer"\n  members = ["group:ops@example.com", "domain:example.com"]\n}\n`,
    `resource "google_cloud_run_service_iam_member" "pub" {\n  service = "web"\n  role    = "roles/run.invoker"\n  member  = "allUsers"\n}\n`,
    `resource "google_cloudfunctions_function_iam_member" "pub" {\n  cloud_function = "f"\n  role           = "roles/cloudfunctions.invoker"\n  member         = "allUsers"\n}\n`,
    `data "google_iam_policy" "pub" {\n  binding {\n    role    = "roles/run.invoker"\n    members = ["allUsers"]\n  }\n}\n`,
  ];
  for (const c of safe) assert.deepEqual(rules(tf(c)), [], c);
});

// ---- 2. CloudFront ----
const CF_BAD = `resource "aws_cloudfront_distribution" "cdn" {
  enabled = true
  origin {
    domain_name = aws_s3_bucket.site.bucket_regional_domain_name
    origin_id   = "s3"
  }
  default_cache_behavior {
    target_origin_id       = "s3"
    viewer_protocol_policy = "allow-all"
  }
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:1:certificate/x"
    minimum_protocol_version = "TLSv1"
  }
}
`;
const CF_SAFE = `resource "aws_cloudfront_distribution" "cdn" {
  enabled    = true
  web_acl_id = aws_wafv2_web_acl.edge.arn
  origin {
    domain_name              = aws_s3_bucket.site.bucket_regional_domain_name
    origin_id                = "s3"
    origin_access_control_id = aws_cloudfront_origin_access_control.oac.id
  }
  origin {
    domain_name = "app.example.com"
    origin_id   = "app"
  }
  default_cache_behavior {
    target_origin_id       = "s3"
    viewer_protocol_policy = "redirect-to-https"
  }
  ordered_cache_behavior {
    path_pattern           = "/api/*"
    target_origin_id       = "app"
    viewer_protocol_policy = "https-only"
  }
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:1:certificate/x"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}
`;

test("CloudFront (Terraform): plain HTTP, old TLS, no WAF and an S3 origin without OAC / OAI are found", () => {
  const r = scanIacFiles(tf(CF_BAD));
  assert.deepEqual([...new Set(r.findings.map((f) => f.rule))].sort(), ["XW-IAC-PLAIN-TRANSPORT", "XW-IAC-PUBLIC-ENTRY-NO-WAF", "XW-IAC-PUBLIC-STORAGE"]);
  assert.equal(r.findings.filter((f) => f.rule === "XW-IAC-PLAIN-TRANSPORT").length, 2);
  // a legacy origin access identity left empty is still an open origin; a website endpoint is always public
  assert.deepEqual(rules(tf(CF_SAFE.replace(/origin_access_control_id = [^\n]+/, 's3_origin_config {\n      origin_access_identity = ""\n    }'))), ["XW-IAC-PUBLIC-STORAGE"]);
  assert.deepEqual(rules(tf(CF_SAFE.replace('"app.example.com"', '"site.s3-website-us-east-1.amazonaws.com"'))), ["XW-IAC-PUBLIC-STORAGE"]);
});

test("CloudFront (Terraform) quiet twin: WAF, OAC, HTTPS-only and TLS 1.2 are silent; an OAI is enough; a disabled one is skipped", () => {
  assert.deepEqual(rules(tf(CF_SAFE)), []);
  assert.deepEqual(rules(tf(CF_SAFE.replace(/origin_access_control_id = [^\n]+/, 's3_origin_config {\n      origin_access_identity = aws_cloudfront_origin_access_identity.o.cloudfront_access_identity_path\n    }'))), []);
  assert.deepEqual(rules(tf(CF_BAD.replace("enabled = true", "enabled = false"))), []);
});

const CFN_CF = (dc: string) => `AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  Cdn:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n${dc}`;
test("CloudFront (CloudFormation): plain HTTP, old TLS, no WAF and an open S3 origin are found; the safe twin is silent", () => {
  const bad = CFN_CF(`        Enabled: true\n        Origins:\n          - Id: s3\n            DomainName: !GetAtt Site.RegionalDomainName\n            S3OriginConfig:\n              OriginAccessIdentity: ""\n        DefaultCacheBehavior:\n          TargetOriginId: s3\n          ViewerProtocolPolicy: allow-all\n        ViewerCertificate:\n          AcmCertificateArn: arn:aws:acm:us-east-1:1:certificate/x\n          MinimumProtocolVersion: TLSv1.1_2016\n`);
  const safe = CFN_CF(`        Enabled: true\n        WebACLId: !GetAtt EdgeAcl.Arn\n        Origins:\n          - Id: s3\n            DomainName: !GetAtt Site.RegionalDomainName\n            OriginAccessControlId: !GetAtt Oac.Id\n            S3OriginConfig:\n              OriginAccessIdentity: ""\n        DefaultCacheBehavior:\n          TargetOriginId: s3\n          ViewerProtocolPolicy: redirect-to-https\n        ViewerCertificate:\n          AcmCertificateArn: arn:aws:acm:us-east-1:1:certificate/x\n          MinimumProtocolVersion: TLSv1.2_2021\n`);
  const r = scanIacFiles([{ path: "infra/cdn.yaml", text: bad }]);
  assert.deepEqual([...new Set(r.findings.map((f) => f.rule))].sort(), ["XW-IAC-PLAIN-TRANSPORT", "XW-IAC-PUBLIC-ENTRY-NO-WAF", "XW-IAC-PUBLIC-STORAGE"]);
  assert.ok(r.findings.every((f) => f.line > 1));
  assert.deepEqual(rules([{ path: "infra/cdn.yaml", text: safe }]), []);
});

// ---- 3. Terraform and Bicep modules ----
const LB = `resource "aws_lb" "web" {\n  internal = false\n  load_balancer_type = "application"\n}\n`;
test("Terraform modules: a local module is followed one level (its resources found in its own files, no-WAF concluded)", () => {
  const files = [
    { path: "infra/main.tf", text: `module "net" {\n  source = "./modules/net"\n}\n` + LB },
    { path: "infra/modules/net/main.tf", text: `resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n` },
  ];
  const r = scanIacFiles(files);
  assert.deepEqual([...new Set(r.findings.map((f) => f.rule))].sort(), ["XW-IAC-PUBLIC-ENTRY-NO-WAF", "XW-IAC-PUBLIC-STORAGE"]);
  assert.ok(r.findings.some((f) => f.rule === "XW-IAC-PUBLIC-STORAGE" && f.file === "infra/modules/net/main.tf"));
  assert.ok(!r.notUnderstood.some((c) => c.reason.startsWith("module_")));
});

test("Terraform modules quiet twin: a WAF association in the module fed from an input, remote and missing modules are listed, never concluded", () => {
  const viaInput = scanIacFiles([
    { path: "infra/main.tf", text: `module "waf" {\n  source = "./modules/waf"\n  lb_arn = aws_lb.web.arn\n}\n` + LB },
    { path: "infra/modules/waf/main.tf", text: `resource "aws_wafv2_web_acl_association" "a" {\n  resource_arn = var.lb_arn\n  web_acl_arn = "x"\n}\n` },
  ]);
  assert.deepEqual(viaInput.findings, []);
  assert.ok(viaInput.notUnderstood.some((c) => c.reason === "waf_not_concluded"));
  for (const [src, why] of [["terraform-aws-modules/alb/aws", "module_remote_not_read"], ["git::https://example.com/m.git", "module_remote_not_read"], ["./missing", "module_local_not_read"], ["../../../outside", "module_local_not_read"]]) {
    const r = scanIacFiles([{ path: "infra/main.tf", text: `module "m" {\n  source = "${src}"\n}\n` + LB }]);
    assert.deepEqual(r.findings, [], src);
    assert.ok(r.notUnderstood.some((c) => c.reason === why && c.line === 1), src);
    assert.ok(r.notUnderstood.some((c) => c.reason === "waf_not_concluded"), src);
  }
  // one level only: the module's own module call stops the caller's conclusion
  const nested = scanIacFiles([
    { path: "infra/main.tf", text: `module "a" {\n  source = "./a"\n}\n` + LB },
    { path: "infra/a/main.tf", text: `module "b" {\n  source = "./b"\n}\n` },
    { path: "infra/a/b/main.tf", text: `resource "aws_s3_bucket" "x" {\n  bucket = "x"\n}\n` },
  ]);
  assert.ok(!nested.findings.some((f) => f.rule === "XW-IAC-PUBLIC-ENTRY-NO-WAF"));
  assert.ok(nested.notUnderstood.some((c) => c.reason === "module_nested_not_followed"));
});

const FD = `resource fd 'Microsoft.Cdn/profiles@2023-05-01' = {\n  name: 'fd'\n  location: 'global'\n  sku: {\n    name: 'Standard_AzureFrontDoor'\n  }\n}\n`;
test("Bicep modules: a local module is followed; no Front Door policy anywhere is concluded", () => {
  const r = scanIacFiles([
    { path: "infra/main.bicep", text: `module st './storage.bicep' = {\n  name: 'st'\n}\n` + FD },
    { path: "infra/storage.bicep", text: `resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n  name: 'sa'\n  properties: {\n    allowBlobPublicAccess: true\n  }\n}\n` },
  ]);
  assert.deepEqual([...new Set(r.findings.map((f) => f.rule))].sort(), ["XW-IAC-PUBLIC-ENTRY-NO-WAF", "XW-IAC-PUBLIC-STORAGE"]);
  assert.ok(!r.notUnderstood.some((c) => c.reason.startsWith("module_")));
});

test("Bicep modules quiet twin: a policy in the module, a registry module and a missing file are listed, not concluded", () => {
  const withPolicy = scanIacFiles([
    { path: "infra/main.bicep", text: `module sec './sec.bicep' = {\n  name: 'sec'\n}\n` + FD },
    { path: "infra/sec.bicep", text: `resource sp 'Microsoft.Cdn/profiles/securityPolicies@2023-05-01' = {\n  name: 'fd/sp'\n  properties: {}\n}\n` },
  ]);
  assert.deepEqual(withPolicy.findings, []);
  assert.ok(withPolicy.notUnderstood.some((c) => c.reason === "waf_not_concluded"));
  for (const [path, why] of [["br/public:avm/res/cdn/profile:0.1.0", "module_remote_not_read"], ["br:example.azurecr.io/m:1", "module_remote_not_read"], ["./gone.bicep", "module_local_not_read"]]) {
    const r = scanIacFiles([{ path: "infra/main.bicep", text: `module m '${path}' = {\n  name: 'm'\n}\n` + FD }]);
    assert.deepEqual(r.findings, [], path);
    assert.ok(r.notUnderstood.some((c) => c.reason === why), path);
  }
});
