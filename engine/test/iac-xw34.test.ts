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
