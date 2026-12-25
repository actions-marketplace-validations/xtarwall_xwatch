/**
 * XW34 (XWATCH-0.2.9-LIST items 12-15): generic Google Cloud IAM grants, Terraform module fan-out memory, Pulumi YAML
 * Main.yaml / config / variables, and the remaining Pulumi type rows. Each item: a test that failed before, plus a quiet twin.
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { loadYamlLib, scanIacFiles } from "../src/iac/index.ts";

before(async () => { assert.equal(await loadYamlLib(), true); });

type F = { path: string; text: string };
const scan = (files: F[]) => scanIacFiles(files);
const rules = (files: F[]) => [...new Set(scan(files).findings.map((f) => f.rule))].sort();
const reasons = (files: F[]) => scan(files).notUnderstood.map((c) => c.reason);
const tf = (text: string): F[] => [{ path: "infra/g.tf", text }];
const iam = (type: string, role: string, member: string) => `resource "${type}" "m" {\n  name = "r"\n  role = "${role}"\n  member = "${member}"\n}\n`;

// ---- 13: every google_*_iam_member / _iam_binding, invoker exception in every mode ----
test("XW34-13: an IAM grant to everyone on any Google resource type is found (Artifact Registry, Cloud Run v2, Compute)", () => {
  assert.deepEqual(rules(tf(iam("google_artifact_registry_repository_iam_member", "roles/artifactregistry.writer", "allUsers"))), ["XW-IAC-PUBLIC-IAM"]);
  assert.deepEqual(rules(tf(iam("google_cloud_run_v2_service_iam_member", "roles/run.admin", "allUsers"))), ["XW-IAC-PUBLIC-IAM"]);
  assert.deepEqual(rules(tf(iam("google_compute_instance_iam_member", "roles/compute.admin", "allAuthenticatedUsers"))), ["XW-IAC-PUBLIC-IAM"]);
  assert.deepEqual(rules(tf(`resource "google_artifact_registry_repository_iam_binding" "b" {\n  role = "roles/artifactregistry.reader"\n  members = ["user:a@example.com", "allUsers"]\n}\n`)), ["XW-IAC-PUBLIC-IAM"]);
});

test("XW34-13 quiet twins: an invoker role to everyone (any IAM type), named members, and bucket grants keep their own rule", () => {
  for (const t of [
    iam("google_cloud_run_v2_service_iam_member", "roles/run.invoker", "allUsers"),
    iam("google_cloudfunctions2_function_iam_member", "roles/cloudfunctions.invoker", "allUsers"),
    iam("google_artifact_registry_repository_iam_member", "roles/artifactregistry.writer", "serviceAccount:ci@p.iam.gserviceaccount.com"),
  ]) {
    const r = scan(tf(t));
    assert.deepEqual(r.findings, [], t);
    assert.deepEqual(r.notUnderstood, [], t);
  }
  // a bucket grant to everyone stays public storage, never doubled as public IAM
  assert.deepEqual(rules(tf(iam("google_storage_bucket_iam_member", "roles/storage.objectViewer", "allUsers"))), ["XW-IAC-PUBLIC-STORAGE"]);
});

// ---- 14: a followed module is referenced, not copied into every caller ----
test("XW34-14: 2 x 10k-resource module with 1,998 callers stays bounded in time and heap", () => {
  const files: F[] = [];
  for (let part = 0; part < 2; part++) {
    let s = "";
    for (let i = 0; i < 10_000; i++) s += `resource "aws_s3_bucket" "b${part}_${i}" {}\n`;
    files.push({ path: `infra/big/m${part}.tf`, text: s });
  }
  for (let c = 0; c < 1998; c++) files.push({ path: `infra/c${c}/main.tf`, text: `module "m" {\n  source = "../big"\n}\n` });
  const t = Date.now(), m0 = process.memoryUsage().heapUsed;
  const r = scanIacFiles(files);
  const ms = Date.now() - t, mb = (process.memoryUsage().heapUsed - m0) / 1e6;
  assert.deepEqual(r.findings, []);
  // before: ~900 ms and ~430 MB extra heap on a Mac (40M copied entries); after: ~45 ms / ~50 MB. Bounds leave CI room.
  assert.ok(mb < 200, `heap grew ${Math.round(mb)} MB`);
  assert.ok(ms < 4000, `took ${ms} ms`);
});

test("XW34-14: cross-module conclusions are unchanged (association fed from an input, Front Door policy in a module)", () => {
  const LB = `resource "aws_lb" "web" {\n  internal = false\n  load_balancer_type = "application"\n}\n`;
  // an association in the module fed from var.* may target the caller's LB: not concluded
  const viaVar = scan([
    { path: "infra/main.tf", text: LB + `module "waf" {\n  source = "./waf"\n  lb_arn = aws_lb.web.arn\n}\n` },
    { path: "infra/waf/main.tf", text: `variable "lb_arn" {}\nresource "aws_wafv2_web_acl_association" "a" {\n  resource_arn = var.lb_arn\n  web_acl_arn = "x"\n}\n` },
  ]);
  assert.deepEqual(viaVar.findings, []);
  assert.ok(viaVar.notUnderstood.some((c) => c.reason === "waf_not_concluded"));
  // a plain module (no association): the LB with no WAF is concluded
  assert.deepEqual(rules([
    { path: "infra/main.tf", text: LB + `module "s" {\n  source = "./s3"\n}\n` },
    { path: "infra/s3/main.tf", text: `resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n` },
  ]), ["XW-IAC-PUBLIC-ENTRY-NO-WAF"]);
  // a Front Door security policy in a followed module: the profile is listed, not concluded; two callers share the child
  const FD = `resource "azurerm_cdn_frontdoor_profile" "fd" {\n  name = "fd"\n  sku_name = "Premium_AzureFrontDoor"\n}\n`;
  const pol = { path: "infra/pol/main.tf", text: `resource "azurerm_cdn_frontdoor_security_policy" "p" {\n  name = "p"\n}\n` };
  const r = scan([{ path: "infra/a/main.tf", text: FD + `module "p" {\n  source = "../pol"\n}\n` }, { path: "infra/b/main.tf", text: FD + `module "p" {\n  source = "../pol"\n}\n` }, pol]);
  assert.deepEqual(r.findings, []);
  assert.equal(r.notUnderstood.filter((c) => c.reason === "waf_not_concluded").length, 2);
});

// ---- 15: Pulumi YAML Main.yaml / main: folder read as the program; literal config defaults and variables resolve ----
const res = (name: string, type: string, props?: unknown) => `  ${name}:\n    type: ${type}\n` + (props === undefined ? "" : `    properties: ${JSON.stringify(props)}\n`);
const proj = (head: string, resources = "") => `name: app\nruntime: yaml\n${head}` + (resources ? `resources:\n${resources}` : "");
const I = (s: string) => "${" + s + "}";
const at = (r: ReturnType<typeof scan>) => r.findings.map((f) => `${f.rule}@${f.file}:${f.line}`);

test("XW34-15: a main: folder's Main.yaml is the program (findings at its own lines); a resource in Pulumi.yaml resolves there", () => {
  const r = scan([{ path: "infra/Pulumi.yaml", text: proj("main: ./src\n") }, { path: "infra/src/Main.yaml", text: "resources:\n" + res("site", "aws:s3:Bucket", { acl: "public-read" }) }]);
  assert.deepEqual(at(r), ["XW-IAC-PUBLIC-STORAGE@infra/src/Main.yaml:4"]);
  assert.deepEqual(r.notUnderstood, []);
  assert.equal(r.formats.pulumi, 2);
  // one program across the two files: ${b.id} / ${b.arn} name Pulumi.yaml's bucket, the policy in Main.yaml is checked
  const pol = { bucket: I("b.id"), policy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"${I("b.arn")}/*"}]}` };
  const x = scan([{ path: "Pulumi.yaml", text: proj("", res("b", "aws:s3:BucketV2")) }, { path: "Main.yaml", text: "resources:\n" + res("pol", "aws:s3:BucketPolicy", pol) }]);
  assert.deepEqual(at(x), ["XW-IAC-PUBLIC-STORAGE@Main.yaml:4"]);
  assert.deepEqual(x.notUnderstood, []);
});

test("XW34-15 quiet twins: a main: folder outside the scan root or with no Main file is listed, never read as clean", () => {
  assert.deepEqual(reasons([{ path: "infra/Pulumi.yaml", text: proj("main: ../../elsewhere\n") }]), ["pulumi_yaml_no_resources"]);
  assert.deepEqual(reasons([{ path: "infra/Pulumi.yaml", text: proj("main: ./src\n") }, { path: "infra/Main.yaml", text: "resources:\n" + res("site", "aws:s3:Bucket", { acl: "public-read" }) }]), ["pulumi_yaml_no_resources"]);
  const broken = scan([{ path: "infra/Pulumi.yaml", text: proj("main: src\n") }, { path: "infra/src/Main.yaml", text: "resources: [\n" }]);
  assert.deepEqual(broken.findings, []);
  // XW37 (item 21): the project is listed too (its program was not read)
  assert.deepEqual(broken.notUnderstood.map((c) => `${c.reason}@${c.file}`).sort(), ["pulumi_yaml_no_resources@infra/Pulumi.yaml", "yaml_unparsed@infra/src/Main.yaml"]);
});

test("XW34-15: ${name} to a literal config default or variable is checked (kind kept, inside a longer string, inside policy JSON)", () => {
  // config default (long form) and shorthand
  assert.deepEqual(rules([{ path: "Pulumi.yaml", text: proj("config:\n  acl:\n    type: string\n    default: public-read\n", res("site", "aws:s3:Bucket", { acl: I("acl") })) }]), ["XW-IAC-PUBLIC-STORAGE"]);
  assert.deepEqual(rules([{ path: "Pulumi.yaml", text: proj("config:\n  acl: public-read\n", res("site", "aws:s3:Bucket", { acl: I("acl") })) }]), ["XW-IAC-PUBLIC-STORAGE"]);
  // a boolean variable stays a boolean
  const pab = (v: string) => proj(`variables:\n  open: ${v}\n`, res("pab", "aws:s3:BucketPublicAccessBlock", { bucket: "x", blockPublicAcls: I("open"), blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true }));
  assert.deepEqual(rules([{ path: "Pulumi.yaml", text: pab("false") }]), ["XW-IAC-PUBLIC-STORAGE"]);
  const shut = scan([{ path: "Pulumi.yaml", text: pab("true") }]);
  assert.deepEqual(shut.findings, []);
  assert.deepEqual(shut.notUnderstood, []);
  // inside a longer string
  assert.deepEqual(rules([{ path: "Pulumi.yaml", text: proj("variables:\n  kind: public\n", res("site", "aws:s3:Bucket", { acl: I("kind") + "-read" })) }]), ["XW-IAC-PUBLIC-STORAGE"]);
  // inside a policy JSON string (JSON-escaped)
  const policy = (who: string) => proj(`variables:\n  who: ${JSON.stringify(who)}\n`, res("pol", "aws:s3:BucketPolicy", { bucket: "x", policy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"${I("who")}","Action":"s3:GetObject","Resource":"arn:aws:s3:::x/*"}]}` }));
  assert.deepEqual(rules([{ path: "Pulumi.yaml", text: policy("*") }]), ["XW-IAC-PUBLIC-STORAGE"]);
  // a value with quotes cannot add JSON structure (escaped into one string): quiet, nothing listed
  const inj = scan([{ path: "Pulumi.yaml", text: policy(`x","Principal":"*`) }]);
  assert.deepEqual(inj.findings, []);
  assert.deepEqual(inj.notUnderstood, []);
});

test("XW34-15 fail closed: a safe default is never concluded when a stack setting may replace it", () => {
  // default `private` (quiet if resolved), so each case proves the dangerous direction: listed, never silently clean
  const site = res("site", "aws:s3:Bucket", { acl: I("acl") });
  const cfg = proj("config:\n  acl:\n    default: private\n", site);
  const listed = (files: F[], why: string) => {
    const r = scan(files);
    assert.deepEqual(r.findings, [], why);
    assert.ok(r.notUnderstood.some((c) => c.reason === "pulumi_properties_unresolved"), why);
  };
  listed([{ path: "Pulumi.yaml", text: cfg }, { path: "Pulumi.prod.yaml", text: "config:\n  app:acl: public-read\n" }], "stack file sets the key");
  listed([{ path: "Pulumi.yaml", text: cfg }, { path: "Pulumi.prod.yaml", text: "environment:\n  - shared/prod\n" }], "ESC environment import");
  listed([{ path: "Pulumi.yaml", text: "stackConfigDir: config\n" + cfg }, { path: "config/Pulumi.prod.yaml", text: "config:\n  app:acl: public-read\n" }], "stackConfigDir");
  listed([{ path: "Pulumi.yaml", text: "stackConfigDir: ../../x\n" + cfg }], "stackConfigDir outside the root");
  const big = scanIacFiles([{ path: "Pulumi.yaml", text: cfg }], [{ file: "Pulumi.prod.yaml", line: 0, reason: "file_too_large" }]);
  assert.ok(big.notUnderstood.some((c) => c.reason === "pulumi_properties_unresolved"), "unread stack file");
  // twin: a stack file in another folder that is not the stack folder does not stop the default
  const ok = scan([{ path: "Pulumi.yaml", text: cfg }, { path: "other/Pulumi.prod.yaml", text: "config:\n  app:acl: public-read\n" }]);
  assert.deepEqual(ok.findings, []);
  assert.ok(!ok.notUnderstood.some((c) => c.reason === "pulumi_properties_unresolved"));
});

test("XW34-15 quiet twins: a default a stack file sets, config with no default and non-literal variables stay listed", () => {
  const site = res("site", "aws:s3:Bucket", { acl: I("acl") });
  const stacked = scan([{ path: "Pulumi.yaml", text: proj("config:\n  acl:\n    default: public-read\n", site) }, { path: "Pulumi.prod.yaml", text: "config:\n  app:acl: private\n" }]);
  assert.deepEqual(stacked.findings, []);
  assert.deepEqual(stacked.notUnderstood.map((c) => c.reason).sort(), ["pulumi_program_not_read", "pulumi_properties_unresolved"]);
  // a stack file that cannot be read: no default resolves
  assert.deepEqual(scan([{ path: "Pulumi.yaml", text: proj("config:\n  acl: public-read\n", site) }, { path: "Pulumi.dev.yaml", text: "config: [\n" }]).findings, []);
  assert.ok(reasons([{ path: "Pulumi.yaml", text: proj("config:\n  acl:\n    type: string\n", site) }]).includes("pulumi_properties_unresolved"));
  assert.ok(reasons([{ path: "Pulumi.yaml", text: proj("variables:\n  acl:\n    fn::invoke:\n      function: x\n", site) }]).includes("pulumi_properties_unresolved"));
  assert.ok(reasons([{ path: "Pulumi.yaml", text: proj("variables:\n  acl: ${other}\n", site) }]).includes("pulumi_properties_unresolved"));
  // ${name.attr} on a literal is not a literal
  assert.ok(reasons([{ path: "Pulumi.yaml", text: proj("variables:\n  acl: public-read\n", res("site", "aws:s3:Bucket", { acl: I("acl.x") })) }]).includes("pulumi_properties_unresolved"));
});

// ---- 12 rest: the remaining Pulumi type rows, each with a hit and a quiet twin ----
const PW = ["Sup3r", "Secret", "Value", "91"].join("-");
const ROWS: [string, string, unknown, unknown, string][] = [
  ["S3 account PAB", "aws:s3:AccountPublicAccessBlock", { blockPublicAcls: false }, { blockPublicAcls: true, blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true }, "XW-IAC-PUBLIC-STORAGE"],
  ["Cloud Run v1", "gcp:cloudrun:Service", { location: "us", template: { spec: { containers: [{ image: "i", envs: [{ name: "DB_PASSWORD", value: PW }] }] } } }, { location: "us", template: { spec: { containers: [{ image: "i", envs: [{ name: "LOG_LEVEL", value: "debug" }] }] } } }, "XW-IAC-PLAIN-SECRET"],
  ["Functions v2", "gcp:cloudfunctionsv2:Function", { location: "us", serviceConfig: { environmentVariables: { DB_PASSWORD: PW } } }, { location: "us", serviceConfig: { environmentVariables: { LOG_LEVEL: "debug" } } }, "XW-IAC-PLAIN-SECRET"],
  ["App Gateway", "azure:network:ApplicationGateway", { sku: { name: "Standard_v2", tier: "Standard_v2" }, frontendIpConfigurations: [{ name: "f", publicIpAddressId: "/subscriptions/x/pip" }] }, { sku: { name: "WAF_v2", tier: "WAF_v2" }, frontendIpConfigurations: [{ name: "f", publicIpAddressId: "/subscriptions/x/pip" }] }, "XW-IAC-PUBLIC-ENTRY-NO-WAF"],
  ["Container App", "azure:containerapp:App", { template: { containers: [{ name: "c", image: "i", envs: [{ name: "DB_PASSWORD", value: PW }] }] } }, { template: { containers: [{ name: "c", image: "i", envs: [{ name: "LOG_LEVEL", value: "debug" }] }] } }, "XW-IAC-PLAIN-SECRET"],
  ["GCP IAM (any type)", "gcp:artifactregistry:RepositoryIamMember", { repository: "r", role: "roles/artifactregistry.writer", member: "allUsers" }, { repository: "r", role: "roles/artifactregistry.writer", member: "group:ci@example.com" }, "XW-IAC-PUBLIC-IAM"],
];
for (const [label, token, bad, good, rule] of ROWS) {
  test(`XW34-12: Pulumi ${token} (${label}) is read: hit and quiet twin`, () => {
    const hit = scan([{ path: "infra/Pulumi.yaml", text: proj("", res("x", token, bad)) }]);
    assert.deepEqual(hit.findings.map((f) => f.rule), [rule], JSON.stringify(hit.notUnderstood));
    const quiet = scan([{ path: "infra/Pulumi.yaml", text: proj("", res("x", token, good)) }]);
    assert.deepEqual(quiet.findings, []);
    assert.deepEqual(quiet.notUnderstood, []);
  });
}

test("XW34-12: Pulumi Front Door profile and security policy are rows together; invoker on Cloud Run v2 IAM is quiet", () => {
  const fd = res("fd", "azure:cdn:FrontdoorProfile", { skuName: "Premium_AzureFrontDoor" });
  assert.deepEqual(rules([{ path: "Pulumi.yaml", text: proj("", fd) }]), ["XW-IAC-PUBLIC-ENTRY-NO-WAF"]);
  const both = scan([{ path: "Pulumi.yaml", text: proj("", fd + res("sp", "azure:cdn:FrontdoorSecurityPolicy", { cdnFrontdoorProfileId: I("fd.id") })) }]);
  assert.deepEqual(both.findings, []);
  assert.deepEqual(both.notUnderstood, []);
  const inv = scan([{ path: "Pulumi.yaml", text: proj("", res("i", "gcp:cloudrunv2:ServiceIamMember", { name: "s", role: "roles/run.invoker", member: "allUsers" })) }]);
  assert.deepEqual(inv.findings, []);
  assert.deepEqual(inv.notUnderstood, []);
});

// ---- XW34B (REVIEW-AUTO-XW34 items 1-6, final round for PR #36) ----
const unresolved = (r: ReturnType<typeof scan>) => r.notUnderstood.some((c) => c.reason === "pulumi_properties_unresolved");

test("XW34B-1: an invoker role to everyone on a whole project, folder or organization is found (Terraform and Pulumi)", () => {
  for (const t of ["google_project_iam_member", "google_folder_iam_member", "google_organization_iam_member"]) {
    assert.deepEqual(rules(tf(iam(t, "roles/run.invoker", "allUsers"))), ["XW-IAC-PUBLIC-IAM"], t);
    assert.deepEqual(rules(tf(iam(t, "roles/cloudfunctions.invoker", "allAuthenticatedUsers"))), ["XW-IAC-PUBLIC-IAM"], t);
  }
  assert.deepEqual(rules([{ path: "Pulumi.yaml", text: proj("", res("o", "gcp:organizations:IAMMember", { orgId: "1", role: "roles/run.invoker", member: "allUsers" })) }]), ["XW-IAC-PUBLIC-IAM"]);
  // twin: the same role on one service, and in a policy document, stays quiet
  assert.deepEqual(scan(tf(iam("google_cloud_run_v2_service_iam_member", "roles/run.invoker", "allUsers"))).findings, []);
  assert.deepEqual(scan(tf(`data "google_iam_policy" "p" {\n  binding {\n    role    = "roles/run.invoker"\n    members = ["allUsers"]\n  }\n}\n`)).findings, []);
});

test("XW34B-2: literal expansion is bounded (a literal over 4096 characters, an output past 256 KiB: listed, not built)", () => {
  const long = "public-read" + "x".repeat(5000);
  const r = scan([{ path: "Pulumi.yaml", text: proj(`variables:\n  big: ${long}\n`, res("site", "aws:s3:Bucket", { acl: I("big") })) }]);
  assert.ok(unresolved(r), "a literal over 4096 characters stays listed");
  const many = Array.from({ length: 70 }, () => I("v")).join("");
  const text2 = proj(`variables:\n  v: ${"y".repeat(4000)}\n`, res("site", "aws:s3:Bucket", { acl: many }));
  // each character put in is charged to the file's work budget: a small file ends as too_complex (listed, not silent)
  const small = scan([{ path: "Pulumi.yaml", text: text2 }]);
  assert.deepEqual(small.findings, []);
  assert.deepEqual(small.notUnderstood.map((c) => c.reason), ["too_complex"]);
  // with budget to spare (a long comment adds no nodes), the value past 256 KiB is not built: listed at its line
  const r2 = scan([{ path: "Pulumi.yaml", text: "# " + "p".repeat(12000) + "\n" + text2 }]);
  assert.deepEqual(r2.findings, []);
  assert.ok(unresolved(r2), "an expansion past 256 KiB is listed");
  // twin: a short literal still resolves (nothing listed)
  const ok = scan([{ path: "Pulumi.yaml", text: proj("variables:\n  v: private\n", res("site", "aws:s3:Bucket", { acl: I("v") })) }]);
  assert.deepEqual(ok.notUnderstood, []);
});

test("XW34B-3: a Main.yaml shared by several projects is parsed once and reported once; past the cap it is listed", () => {
  const main = { path: "shared/Main.yaml", text: "resources:\n" + res("site", "aws:s3:Bucket", { acl: "public-read" }) };
  const p = (d: string) => ({ path: `${d}/Pulumi.yaml`, text: proj("main: ../shared\n") });
  const r = scan([p("a"), p("b"), main]);
  assert.deepEqual(at(r), ["XW-IAC-PUBLIC-STORAGE@shared/Main.yaml:4"]);
  assert.deepEqual(r.notUnderstood, []);
  assert.equal(r.formats.pulumi, 3);
  // a broken shared Main is listed once, not once per project
  const broken = scan([p("a"), p("b"), { path: "shared/Main.yaml", text: "resources: [\n" }]);
  // (XW37 item 21: each project naming it is listed at its own Pulumi.yaml)
  assert.deepEqual(broken.notUnderstood.map((c) => `${c.reason}@${c.file}`).sort(), ["pulumi_yaml_no_resources@a/Pulumi.yaml", "pulumi_yaml_no_resources@b/Pulumi.yaml", "yaml_unparsed@shared/Main.yaml"]);
  // past MAX_PROJECTS_PER_MAIN (8): the ninth project lists the cap at its main: line
  const nine = scan([...Array.from({ length: 9 }, (_, i) => p(`p${i}`)), main]);
  assert.equal(nine.findings.length, 1);
  assert.deepEqual(nine.notUnderstood.map((c) => c.reason), ["pulumi_main_shared_cap"]);
});

test("XW34B-4/5: a stackConfigDir: needs a stack file read there, and a skipped folder (build/, .github/, folded) or a symlink resolves no default", () => {
  const site = res("site", "aws:s3:Bucket", { acl: I("acl") });
  const cfg = (dir: string, def = "private") => `stackConfigDir: ${dir}\n` + proj(`config:\n  acl:\n    default: ${def}\n`, site);
  const other = "config:\n  app:other: 1\n";
  const listed = (r: ReturnType<typeof scan>, why: string) => { assert.deepEqual(r.findings, [], why); assert.ok(unresolved(r), why); };
  listed(scan([{ path: "Pulumi.yaml", text: cfg("build") }, { path: "build/Pulumi.prod.yaml", text: other }]), "build/ (SOFT_SKIP)");
  listed(scanIacFiles([{ path: "Pulumi.yaml", text: cfg("build/stacks") }], [{ file: "build", line: 2, reason: "iac_skipped_path" }]), "iac_skipped_path parent");
  listed(scan([{ path: "Pulumi.yaml", text: cfg(".github/stacks") }, { path: ".github/stacks/Pulumi.prod.yaml", text: other }]), ".github/ (DENY)");
  listed(scanIacFiles([{ path: "Pulumi.yaml", text: cfg("stacks") }], [{ file: "stacks", line: 0, reason: "symlink" }]), "symlinked folder: no stack file read");
  listed(scan([{ path: "Pulumi.yaml", text: cfg("stacks") }]), "no stack file in the stack folder");
  listed(scanIacFiles([{ path: "Pulumi.yaml", text: cfg("stacks") }, { path: "stacks/Pulumi.prod.yaml", text: other }], [{ file: "12 more folder(s)", line: 0, reason: "iac_skipped_path" }]), "folded skipped folders");
  // twin: a read stack folder that does not set the key resolves the default (found), and no stackConfigDir needs no stack file
  assert.deepEqual(rules([{ path: "Pulumi.yaml", text: cfg("stacks", "public-read") }, { path: "stacks/Pulumi.prod.yaml", text: other }]), ["XW-IAC-PUBLIC-STORAGE"]);
  assert.deepEqual(rules([{ path: "Pulumi.yaml", text: proj("config:\n  acl:\n    default: public-read\n", site) }]), ["XW-IAC-PUBLIC-STORAGE"]);
});

test("XW34B-6: a stack file whose keys cannot all be known (alias, merge key, root not a map) resolves no default", () => {
  const site = res("site", "aws:s3:Bucket", { acl: I("acl") });
  const cfg = (def: string) => proj(`config:\n  acl:\n    default: ${def}\n`, site);
  for (const [stack, why] of [
    ["base: &base\n  app:acl: public-read\nconfig: *base\n", "config is an alias"],
    ["base: &base\n  app:acl: public-read\nconfig:\n  <<: *base\n", "merge key in config"],
    ["<<: {config: {app:acl: public-read}}\n", "merge key at the root"],
    ["config:\n  ? [a, b]\n  : 1\n", "complex key in config"],
    ["- config\n", "root is a list"],
    ["config: [app:acl]\n", "config is a list"],
    ["config: {}\n---\nconfig:\n  app:acl: public-read\n", "two documents"],
  ]) {
    const r = scan([{ path: "Pulumi.yaml", text: cfg("private") }, { path: "Pulumi.prod.yaml", text: stack }]);
    assert.deepEqual(r.findings, [], why);
    assert.ok(unresolved(r), why);
  }
  // twins: an empty stack file and `config:` with nothing set it nothing (the default resolves: found)
  for (const stack of ["", "config:\n", "config: {}\n"]) {
    assert.deepEqual(rules([{ path: "Pulumi.yaml", text: cfg("public-read") }, { path: "Pulumi.prod.yaml", text: stack }]), ["XW-IAC-PUBLIC-STORAGE"], JSON.stringify(stack));
  }
});

test("XW34B-7: a shared Main's findings stay when the first project naming it fails", () => {
  // project a fails while read (a policy JSON nested past the depth cap, its brackets YAML-escaped so the file parses)
  const deep = "\\u005b".repeat(70) + '\\"' + I("x") + '\\"' + "]".repeat(70);
  const a = { path: "a/Pulumi.yaml", text: `name: a\nruntime: yaml\nmain: ../shared\nresources:\n  pol:\n    type: aws:s3:BucketPolicy\n    properties:\n      bucket: x\n      policy: "${deep}"\n` };
  const b = { path: "b/Pulumi.yaml", text: proj("main: ../shared\n") };
  const main = { path: "shared/Main.yaml", text: "resources:\n" + res("site", "aws:s3:Bucket", { acl: "public-read" }) };
  const r = scan([a, b, main]);
  assert.ok(r.notUnderstood.some((c) => c.file === "a/Pulumi.yaml" && c.reason === "too_deep"), "project a is listed");
  assert.deepEqual(at(r), ["XW-IAC-PUBLIC-STORAGE@shared/Main.yaml:4"]);
});
