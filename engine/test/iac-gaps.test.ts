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
