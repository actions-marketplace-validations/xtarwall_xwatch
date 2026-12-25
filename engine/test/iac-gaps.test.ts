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

// ---- 4. Pulumi YAML (XW26B): resources: of a Pulumi.yaml with runtime yaml, through the Terraform checks ----
const pulumi = (resources: string, runtime = "yaml", path = "infra/Pulumi.yaml"): F[] => [{ path, text: `name: app\nruntime: ${runtime}\nresources:\n${resources}` }];
const res = (name: string, type: string, props?: unknown) => `  ${name}:\n    type: ${type}\n` + (props === undefined ? "" : `    properties: ${JSON.stringify(props)}\n`);
const SECRET = "Sup3r-Secret-Value-91";
const DOC = (action: string, extra: Record<string, unknown> = {}) => ({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: action, Resource: "*", ...extra }] });
const ING = (port: number, cidr: string) => ({ ingress: [{ protocol: "tcp", fromPort: port, toPort: port, cidrBlocks: [cidr] }] });
const NSR = (port: number) => ({ name: "r", priority: 100, direction: "Inbound", access: "Allow", protocol: "Tcp", sourcePortRange: "*", destinationPortRange: String(port), sourceAddressPrefix: "*", destinationAddressPrefix: "*" });
const PAB = (v: boolean) => ({ bucket: "b", blockPublicAcls: v, blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true });
const PULUMI_CASES: [string, unknown, unknown, string][] = [
  ["aws:s3:Bucket", { acl: "public-read" }, { acl: "private" }, "XW-IAC-PUBLIC-STORAGE"],
  ["aws:s3/bucketV2:BucketV2", { acl: "public-read" }, {}, "XW-IAC-PUBLIC-STORAGE"],
  ["aws:s3:BucketAcl", { bucket: "b", acl: "public-read" }, { bucket: "b", acl: "private" }, "XW-IAC-PUBLIC-STORAGE"],
  ["azure:appservice:WindowsWebApp", { appSettings: { DB_PASSWORD: SECRET } }, { appSettings: { DB_PASSWORD: "${pw}" } }, "XW-IAC-PLAIN-SECRET"],
  ["azure:appservice:LinuxFunctionApp", { appSettings: { DB_PASSWORD: SECRET } }, { appSettings: { DB_PASSWORD: "${pw}" } }, "XW-IAC-PLAIN-SECRET"],
  ["aws:s3/bucketAclV2:BucketAclV2",{ bucket: "b", acl: "public-read-write" }, { bucket: "b", acl: "private" }, "XW-IAC-PUBLIC-STORAGE"],
  ["aws:s3:BucketPublicAccessBlock", PAB(false), PAB(true), "XW-IAC-PUBLIC-STORAGE"],
  ["aws:s3:BucketPolicy", { bucket: "b", policy: { "fn::toJSON": DOC("s3:GetObject", { Principal: { AWS: "*" } }) } }, { bucket: "b", policy: { "fn::toJSON": DOC("s3:GetObject", { Principal: { AWS: "arn:aws:iam::1:root" } }) } }, "XW-IAC-PUBLIC-STORAGE"],
  ["aws:rds:Instance", { engine: "postgres", storageEncrypted: false }, { engine: "postgres", storageEncrypted: true }, "XW-IAC-UNENCRYPTED-DATA"],
  ["aws:rds:Cluster", { engine: "aurora-postgresql", storageEncrypted: false }, { engine: "aurora-postgresql", storageEncrypted: true }, "XW-IAC-UNENCRYPTED-DATA"],
  ["aws:ebs:Volume", { size: 8, encrypted: false }, { size: 8, encrypted: true }, "XW-IAC-UNENCRYPTED-DATA"],
  ["aws:efs:FileSystem", { encrypted: false }, { encrypted: true }, "XW-IAC-UNENCRYPTED-DATA"],
  ["aws:redshift:Cluster", { encrypted: false }, { encrypted: true }, "XW-IAC-UNENCRYPTED-DATA"],
  ["aws:elasticache:ReplicationGroup", { atRestEncryptionEnabled: false }, { atRestEncryptionEnabled: true }, "XW-IAC-UNENCRYPTED-DATA"],
  ["aws:ec2:SecurityGroup", ING(22, "0.0.0.0/0"), ING(22, "10.0.0.0/8"), "XW-IAC-OPEN-ADMIN-PORT"],
  ["aws:ec2/securityGroupRule:SecurityGroupRule", { type: "ingress", protocol: "tcp", fromPort: 3389, toPort: 3389, cidrBlocks: ["0.0.0.0/0"] }, { type: "ingress", protocol: "tcp", fromPort: 3389, toPort: 3389, cidrBlocks: ["10.0.0.0/8"] }, "XW-IAC-OPEN-ADMIN-PORT"],
  ["aws:vpc:SecurityGroupIngressRule", { ipProtocol: "tcp", fromPort: 5432, toPort: 5432, cidrIpv4: "0.0.0.0/0" }, { ipProtocol: "tcp", fromPort: 443, toPort: 443, cidrIpv4: "0.0.0.0/0" }, "XW-IAC-OPEN-ADMIN-PORT"],
  ["aws:iam:Policy", { policy: { "fn::toJSON": DOC("*") } }, { policy: { "fn::toJSON": DOC("s3:GetObject") } }, "XW-IAC-WILDCARD-IAM"],
  ["aws:iam:RolePolicy", { role: "r", policy: JSON.stringify(DOC("*")) }, { role: "r", policy: JSON.stringify(DOC("s3:GetObject")) }, "XW-IAC-WILDCARD-IAM"],
  ["aws:iam:Role", { assumeRolePolicy: "{}", inlinePolicies: [{ name: "p", policy: JSON.stringify(DOC("*")) }] }, { assumeRolePolicy: "{}", inlinePolicies: [{ name: "p", policy: JSON.stringify(DOC("s3:GetObject")) }] }, "XW-IAC-WILDCARD-IAM"],
  ["aws:lambda:Function", { runtime: "nodejs20.x", environment: { variables: { DB_PASSWORD: SECRET } } }, { runtime: "nodejs20.x", environment: { variables: { DB_PASSWORD: "${dbPassword}" } } }, "XW-IAC-PLAIN-SECRET"],
  ["aws:ecs:TaskDefinition", { family: "f", containerDefinitions: { "fn::toJSON": [{ name: "web", environment: [{ name: "API_TOKEN", value: SECRET }] }] } }, { family: "f", containerDefinitions: { "fn::toJSON": [{ name: "web", environment: [{ name: "API_TOKEN", value: "${token}" }] }] } }, "XW-IAC-PLAIN-SECRET"],
  ["gcp:storage:BucketIAMMember", { bucket: "b", role: "roles/storage.objectViewer", member: "allUsers" }, { bucket: "b", role: "roles/storage.objectViewer", member: "user:a@example.com" }, "XW-IAC-PUBLIC-STORAGE"],
  ["gcp:storage/bucketIAMBinding:BucketIAMBinding", { bucket: "b", role: "roles/storage.objectViewer", members: ["allAuthenticatedUsers"] }, { bucket: "b", role: "roles/storage.objectViewer", members: ["group:g@example.com"] }, "XW-IAC-PUBLIC-STORAGE"],
  ["gcp:compute:Firewall", { network: "n", sourceRanges: ["0.0.0.0/0"], allows: [{ protocol: "tcp", ports: ["22"] }] }, { network: "n", sourceRanges: ["0.0.0.0/0"], allows: [{ protocol: "tcp", ports: ["443"] }] }, "XW-IAC-OPEN-ADMIN-PORT"],
  ["gcp:sql:DatabaseInstance", { databaseVersion: "POSTGRES_15", settings: { tier: "t", ipConfiguration: { authorizedNetworks: [{ value: "0.0.0.0/0" }] } } }, { databaseVersion: "POSTGRES_15", settings: { tier: "t", ipConfiguration: { authorizedNetworks: [{ value: "10.0.0.0/8" }] } } }, "XW-IAC-OPEN-ADMIN-PORT"],
  ["gcp:compute:BackendService", { loadBalancingScheme: "EXTERNAL_MANAGED" }, { loadBalancingScheme: "EXTERNAL_MANAGED", securityPolicy: "projects/p/global/securityPolicies/armor" }, "XW-IAC-PUBLIC-ENTRY-NO-WAF"],
  ["gcp:cloudrunv2:Service", { location: "l", template: { containers: [{ image: "i", envs: [{ name: "API_KEY", value: SECRET }] }] } }, { location: "l", template: { containers: [{ image: "i", envs: [{ name: "API_KEY", value: "${apiKey}" }] }] } }, "XW-IAC-PLAIN-SECRET"],
  ["gcp:cloudfunctions:Function", { runtime: "nodejs20", environmentVariables: { DB_PASSWORD: SECRET } }, { runtime: "nodejs20", environmentVariables: { DB_PASSWORD: "${pw}" } }, "XW-IAC-PLAIN-SECRET"],
  ["gcp:projects:IAMMember", { project: "p", role: "roles/viewer", member: "allUsers" }, { project: "p", role: "roles/viewer", member: "user:a@example.com" }, "XW-IAC-PUBLIC-IAM"],
  ["gcp:projects/iAMBinding:IAMBinding", { project: "p", role: "roles/editor", members: ["allAuthenticatedUsers"] }, { project: "p", role: "roles/editor", members: ["group:g@example.com"] }, "XW-IAC-PUBLIC-IAM"],
  ["gcp:organizations:IAMMember", { orgId: "1", role: "roles/owner", member: "domain:example.com" }, { orgId: "1", role: "roles/owner", member: "user:a@example.com" }, "XW-IAC-PUBLIC-IAM"],
  ["gcp:secretmanager:SecretIamMember", { secretId: "s", role: "roles/secretmanager.secretAccessor", member: "allUsers" }, { secretId: "s", role: "roles/secretmanager.secretAccessor", member: "serviceAccount:x@p.iam.gserviceaccount.com" }, "XW-IAC-PUBLIC-IAM"],
  ["azure:storage:Account", { accountTier: "Standard", allowNestedItemsToBePublic: true }, { accountTier: "Standard", allowNestedItemsToBePublic: false }, "XW-IAC-PUBLIC-STORAGE"],
  ["azure:storage:Container", { storageAccountName: "s", containerAccessType: "blob" }, { storageAccountName: "s", containerAccessType: "private" }, "XW-IAC-PUBLIC-STORAGE"],
  ["azure:network:NetworkSecurityGroup", { securityRules: [NSR(22)] }, { securityRules: [NSR(443)] }, "XW-IAC-OPEN-ADMIN-PORT"],
  ["azure:network:NetworkSecurityRule", NSR(3389), NSR(443), "XW-IAC-OPEN-ADMIN-PORT"],
  ["azure:authorization:RoleDefinition", { scope: "/", permissions: [{ actions: ["*"] }] }, { scope: "/", permissions: [{ actions: ["Microsoft.Storage/*/read"] }] }, "XW-IAC-WILDCARD-IAM"],
  ["azure:mssql:Database", { serverId: "s", transparentDataEncryptionEnabled: false }, { serverId: "s", transparentDataEncryptionEnabled: true }, "XW-IAC-UNENCRYPTED-DATA"],
  ["azure:appservice:LinuxWebApp", { appSettings: { DB_PASSWORD: SECRET } }, { appSettings: { DB_PASSWORD: "${pw}" } }, "XW-IAC-PLAIN-SECRET"],
  ["azure:appservice:WindowsFunctionApp", { appSettings: { DB_PASSWORD: SECRET } }, { appSettings: { DB_PASSWORD: "@Microsoft.KeyVault(SecretUri=https://v.vault.azure.net/secrets/db)" } }, "XW-IAC-PLAIN-SECRET"],
];

test("Pulumi YAML: every mapped resource kind is found, and its quiet twin is silent", () => {
  for (const [type, bad, good, rule] of PULUMI_CASES) {
    assert.deepEqual(rules(pulumi(res("r", type, bad))), [rule], `${type} positive`);
    const q = scanIacFiles(pulumi(res("r", type, good)));
    assert.deepEqual(q.findings, [], `${type} twin`);
    // a twin that takes its value from config (`${pw}`) has that one value listed (REVIEW-XW-PR34: never silent)
    assert.ok(!q.notUnderstood.some((c) => c.reason.startsWith("pulumi_") && c.reason !== "pulumi_properties_unresolved"), `${type} twin read`);
    assert.equal(q.notUnderstood.length > 0, JSON.stringify(good).includes("${"), `${type} twin listed only for its \${...}`);
  }
});

test("Pulumi YAML: short and long type tokens are the same; the finding keeps Pulumi's token, the line and the format", () => {
  for (const t of ["aws:s3:Bucket", "aws:s3/bucket:Bucket"]) {
    const r = scanIacFiles(pulumi(res("site", t, { acl: "public-read" })));
    assert.equal(r.findings.length, 1, t);
    const f = r.findings[0]!;
    assert.equal(f.resource, `site (${t})`);
    assert.equal(f.line, 6);
    assert.equal(f.format, "pulumi");
    assert.equal(r.formats.pulumi, 1);
    assert.equal(r.filesRead, 1);
  }
});

test("Pulumi YAML: load balancer and API stage with no WAF are found; a WAF association by ${name.arn} attaches", () => {
  for (const [t, props] of [["aws:lb:LoadBalancer", { loadBalancerType: "application" }], ["aws:alb:LoadBalancer", {}], ["aws:apigateway:Stage", { restApi: "a", stageName: "prod", deployment: "d" }]] as const) {
    assert.deepEqual(rules(pulumi(res("front", t, props))), ["XW-IAC-PUBLIC-ENTRY-NO-WAF"], t);
    const q = scanIacFiles(pulumi(res("front", t, props) + res("assoc", "aws:wafv2:WebAclAssociation", { resourceArn: "${front.arn}", webAclArn: "${acl.arn}" }) + res("acl", "aws:wafv2:WebAcl", { scope: "REGIONAL" })));
    assert.deepEqual(q.findings, [], t);
    assert.ok(!q.notUnderstood.some((c) => c.reason === "waf_not_concluded"), t);
  }
  const internal = scanIacFiles(pulumi(res("front", "aws:lb:LoadBalancer", { internal: true })));
  assert.deepEqual(internal.findings, []);
  // a Cloud Armor policy resource in the same file is read (no check of its own) and never stops a conclusion
  const armor = scanIacFiles(pulumi(res("be", "gcp:compute:BackendService", { loadBalancingScheme: "EXTERNAL", securityPolicy: "${armor.selfLink}" }) + res("armor", "gcp:compute:SecurityPolicy", { type: "CLOUD_ARMOR" })));
  assert.deepEqual(armor.findings, []);
  assert.ok(!armor.notUnderstood.some((c) => c.reason.startsWith("pulumi_") || c.reason === "waf_not_concluded"));
});

test("Pulumi YAML: an unknown or azure-native resource is listed at its line and stops the no-WAF conclusion", () => {
  const r = scanIacFiles(pulumi(res("front", "aws:lb:LoadBalancer", {}) + res("obj", "aws:s3:BucketObject", { bucket: "b" }) + res("vm", "azure-native:compute:VirtualMachine", {})));
  assert.deepEqual(r.findings, []);
  const at = (reason: string) => r.notUnderstood.filter((c) => c.reason === reason).map((c) => c.line);
  assert.deepEqual(at("pulumi_type_not_read"), [8]);
  assert.deepEqual(at("pulumi_azure_native_not_read"), [11]);
  assert.ok(r.notUnderstood.some((c) => c.reason === "waf_not_concluded"));
  // a provider resource is settings, not a resource: never listed, never stops a conclusion
  const p = scanIacFiles(pulumi(res("front", "aws:lb:LoadBalancer", {}) + res("east", "pulumi:providers:aws", { region: "us-east-1" })));
  assert.deepEqual([...new Set(p.findings.map((f) => f.rule))], ["XW-IAC-PUBLIC-ENTRY-NO-WAF"]);
});

test("Pulumi YAML: a public access block named by ${bucket.id} blocks the bucket's public ACL (listed, not flagged)", () => {
  const r = scanIacFiles(pulumi(res("site", "aws:s3:Bucket", { acl: "public-read" }) + res("pab", "aws:s3:BucketPublicAccessBlock", { ...PAB(true), bucket: "${site.id}" })));
  assert.deepEqual(r.findings, []);
  assert.ok(r.notUnderstood.some((c) => c.reason === "acl_blocked_by_public_access_block"));
});

test("Pulumi YAML: CloudFront plain HTTP, old TLS, no WAF and an open S3 origin are found; the safe twin is silent", () => {
  const site = res("site", "aws:s3:Bucket", {});
  const bad = { enabled: true, origins: [{ domainName: "${site.bucketRegionalDomainName}", originId: "s3" }], defaultCacheBehavior: { targetOriginId: "s3", viewerProtocolPolicy: "allow-all" }, viewerCertificate: { acmCertificateArn: "arn:aws:acm:us-east-1:1:certificate/x", minimumProtocolVersion: "TLSv1" } };
  assert.deepEqual(rules(pulumi(site + res("cdn", "aws:cloudfront:Distribution", bad))), ["XW-IAC-PLAIN-TRANSPORT", "XW-IAC-PUBLIC-ENTRY-NO-WAF", "XW-IAC-PUBLIC-STORAGE"]);
  const ordered = { ...bad, webAclId: "arn:aws:wafv2:us-east-1:1:global/webacl/w/1", origins: [{ domainName: "app.example.com", originId: "app" }], defaultCacheBehavior: { targetOriginId: "app", viewerProtocolPolicy: "redirect-to-https" }, orderedCacheBehaviors: [{ pathPattern: "/old/*", targetOriginId: "app", viewerProtocolPolicy: "allow-all" }], viewerCertificate: { cloudfrontDefaultCertificate: true } };
  assert.deepEqual(rules(pulumi(res("cdn", "aws:cloudfront:Distribution", ordered))), ["XW-IAC-PLAIN-TRANSPORT"]);
  const good = { enabled: true, webAclId: "arn:aws:wafv2:us-east-1:1:global/webacl/w/1", origins: [{ domainName: "${site.bucketRegionalDomainName}", originId: "s3", originAccessControlId: "E2ABC" }], defaultCacheBehavior: { targetOriginId: "s3", viewerProtocolPolicy: "redirect-to-https" }, viewerCertificate: { acmCertificateArn: "arn:aws:acm:us-east-1:1:certificate/x", minimumProtocolVersion: "TLSv1.2_2021" } };
  assert.deepEqual(scanIacFiles(pulumi(site + res("cdn", "aws:cloudfront:Distribution", good))).findings, []);
});

test("Pulumi YAML: other runtimes, stack settings, no resources map and fn:: properties are listed, never read as clean", () => {
  const bucket = res("site", "aws:s3:Bucket", { acl: "public-read" });
  const node = scanIacFiles(pulumi(bucket, "nodejs"));
  assert.deepEqual(node.findings, []);
  assert.deepEqual(node.notUnderstood.map((c) => c.reason), ["pulumi_program_not_read"]);
  assert.deepEqual(rules(pulumi(bucket, "\n  name: yaml\n  options: {}")), ["XW-IAC-PUBLIC-STORAGE"]);
  assert.deepEqual(reasons(pulumi(bucket, "yaml", "infra/Pulumi.dev.yaml")), ["pulumi_program_not_read"]);
  assert.deepEqual(reasons([{ path: "Pulumi.yml", text: "name: app\nruntime: yaml\nmain: ./src\n" }]), ["pulumi_yaml_no_resources"]);
  const fn = scanIacFiles(pulumi(`  db:\n    type: aws:rds:Instance\n    properties:\n      fn::invoke:\n        function: x\n`));
  assert.deepEqual(fn.findings, []);
  assert.ok(fn.notUnderstood.some((c) => c.reason === "pulumi_properties_unresolved" && c.line === 5));
  const broken = scanIacFiles([{ path: "Pulumi.yaml", text: "name: app\nruntime: yaml\nresources: [\n" }]);
  assert.deepEqual(broken.notUnderstood.map((c) => c.reason), ["yaml_unparsed"]);
});

test("Pulumi YAML: camelCase keys become Terraform's snake_case", async () => {
  const { snake, normalizeToken } = await import("../src/iac/pulumi.ts");
  assert.deepEqual(["cidrIpv4", "webAclId", "ipv6CidrBlocks", "HTTPPort", "s3OriginConfig", "acl"].map(snake), ["cidr_ipv4", "web_acl_id", "ipv6_cidr_blocks", "http_port", "s3_origin_config", "acl"]);
  assert.equal(normalizeToken("aws:s3/bucket:Bucket"), "aws:s3:bucket");
  assert.equal(normalizeToken("aws:s3"), null);
});
