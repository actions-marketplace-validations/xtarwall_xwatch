/**
 * PR34 last round (automatic review of 98f13a1, 25 Dec 14:12): four fail-open paths. Each item: a test that failed
 * before the fix, plus a quiet twin.
 */
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadYamlLib, scanIacFiles } from "../src/iac/index.ts";

before(async () => { assert.equal(await loadYamlLib(), true); });

type F = { path: string; text: string };
const scan = (files: F[]) => scanIacFiles(files);
const rules = (files: F[]) => [...new Set(scan(files).findings.map((f) => f.rule))].sort();
const reasons = (files: F[]) => scan(files).notUnderstood.map((c) => c.reason);
const PH = (b: string): F[] => [{ path: "infra/Pulumi.yaml", text: "name: p\nruntime: yaml\nresources:\n" + b }];
const I = (s: string) => "${" + s + "}";
const NO_WAF = "XW-IAC-PUBLIC-ENTRY-NO-WAF";
const PLAIN = "XW-IAC-PLAIN-SECRET";
// fake passwords, built at run time so the repo never holds a secret-shaped literal (push protection)
const LIT_PW = ["s3cret", "Passw0rd9"].join("");
const url = (user: string, pw: string, host: string) => ["postgres://" + user, pw + "@"].join(":") + host + "/app";

const DB = `  db:\n    type: aws:rds:Instance\n    properties:\n      storageEncrypted: true\n`;
const lambdaEnv = (k: string, v: string) => DB + `  f:\n    type: aws:lambda:Function\n    properties:\n      environment:\n        variables:\n          ${k}: "${v}"\n`;

// ---- 1: URL password test: an interpolated user with a literal password is found; an interpolated password is not ----
test("PR34c-1: ${user}:literalpw@host is a plain secret (env map, any key name)", () => {
  assert.deepEqual(rules(PH(lambdaEnv("DATABASE_URL", url(I("db.username"), LIT_PW, I("db.endpoint"))))), [PLAIN]);
  assert.deepEqual(rules(PH(lambdaEnv("DB", url(I("db.username"), LIT_PW, "db.example.com")))), [PLAIN]);
  // part literal password around an interpolation: literal text sits in the repo
  assert.deepEqual(rules(PH(lambdaEnv("DATABASE_URL", url("admin", "pwd" + I("db.port") + "x9z", I("db.endpoint"))))), [PLAIN]);
});

test("PR34c-1 quiet twins: user:${ref}@ and ${user}:${ref}@ stay quiet (the password is not in the repo)", () => {
  for (const v of [url("admin", I("db.password"), I("db.endpoint")), url(I("db.username"), I("db.password"), I("db.endpoint")), url("admin", I("db.password") + I("db.port"), "h")]) {
    const r = scan(PH(lambdaEnv("DATABASE_URL", v)));
    assert.deepEqual(r.findings, [], v);
    assert.deepEqual(r.notUnderstood, [], v);
  }
});

// ---- 2: jsonString(): mixed literal + ${...} strings inside a parsed JSON document get the same checks ----
const defs = (name: string, value: string) =>
  `${DB}  td:\n    type: aws:ecs:TaskDefinition\n    properties:\n      containerDefinitions: |\n` +
  `        [{"name":"app","image":"${I("db.id")}","environment":[{"name":"${name}","value":"${value}"}]}]\n`;

test("PR34c-2: a password URL around a resolved ${...} inside container definitions JSON is a plain secret", () => {
  assert.deepEqual(rules(PH(defs("DATABASE_URL", url("admin", LIT_PW, I("db.endpoint"))))), [PLAIN]);
  assert.deepEqual(rules(PH(defs("DATABASE_URL", url(I("db.username"), LIT_PW, I("db.endpoint"))))), [PLAIN]);
});

test("PR34c-2: a secret-named, part-literal value inside container definitions JSON is listed, never silent", () => {
  const r = scan(PH(defs("DB_PASSWORD", "Hunter2x-" + I("db.port"))));
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.notUnderstood.map((c) => c.reason), ["pulumi_properties_unresolved"]);
});

test("PR34c-2 quiet twins: no-password URL, interpolated password, plain names inside JSON stay quiet", () => {
  for (const [n, v] of [["DATABASE_URL", `postgres://${I("db.endpoint")}:5432/app`], ["DATABASE_URL", url("admin", I("db.password"), I("db.endpoint"))], ["DB_HOST", `${I("db.endpoint")}:5432`]] as const) {
    const r = scan(PH(defs(n, v)));
    assert.deepEqual(r.findings, [], v);
    assert.deepEqual(r.notUnderstood, [], v);
  }
});

// ---- 3: waf_not_concluded / networkpolicy_not_concluded get their own share ----
const manyTypes = (n: number) => Array.from({ length: n }, (_, i) => `  x${i}:\n    type: aws:foo:Unknown${i}\n`).join("") +
  "  lb:\n    type: aws:lb:LoadBalancer\n    properties:\n      internal: false\n";

test("PR34c-3: 60 unread types never push out waf_not_concluded", () => {
  const r = scan(PH(manyTypes(60)));
  assert.deepEqual(r.findings, []);
  const rs = r.notUnderstood.map((c) => c.reason);
  assert.ok(rs.includes("waf_not_concluded"), "waf_not_concluded must survive");
  assert.equal(rs.filter((x) => x === "pulumi_type_not_read").length, 50);
  assert.deepEqual(r.notUnderstood.filter((c) => c.reason === "coverage_cap").map((c) => c.line), [10]);
});

test("PR34c-3 quiet twin: a few unread types, waf_not_concluded and no overflow entry", () => {
  assert.deepEqual(reasons(PH(manyTypes(2))).sort(), ["pulumi_type_not_read", "pulumi_type_not_read", "waf_not_concluded"]);
});

test("PR34c-3: the coverage_cap text promises only that each kind keeps its own share", () => {
  const src = readFileSync(new URL("../src/iac/index.ts", import.meta.url), "utf8");
  const line = src.split("\n").find((l) => l.trim().startsWith("coverage_cap:")) ?? "";
  assert.ok(!/always kept/.test(line), "no promise that every conclusion entry is always kept");
  assert.ok(/own share/.test(line), line);
});

// ---- 4: ARM / Bicep: an explicit null is unset ----
const arm = (res: unknown[]): F[] => [{ path: "infra/azuredeploy.json", text: JSON.stringify({ $schema: "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#", resources: res }) }];
const agw = (extra: Record<string, unknown>, pip: unknown = { id: "[resourceId('Microsoft.Network/publicIPAddresses','p')]" }) => ({
  type: "Microsoft.Network/applicationGateways", apiVersion: "2023-05-01", name: "gw",
  properties: { sku: { name: "Standard_v2", tier: "Standard_v2" }, frontendIPConfigurations: [{ name: "fe", properties: { publicIPAddress: pip } }], ...extra },
});
const afd = (link: unknown) => ({
  type: "Microsoft.Network/frontDoors", apiVersion: "2021-06-01", name: "fd",
  properties: { frontendEndpoints: [{ name: "fe", properties: { hostName: "fd.azurefd.net", webApplicationFirewallPolicyLink: link } }] },
});
const nsg = (rule: Record<string, unknown>) => ({
  type: "Microsoft.Network/networkSecurityGroups", apiVersion: "2023-05-01", name: "n",
  properties: { securityRules: [{ name: "r", properties: { direction: "Inbound", access: "Allow", protocol: "Tcp", sourceAddressPrefix: "*", destinationPortRange: "22", ...rule } }] },
});

test("PR34c-4 ARM: firewallPolicy / webApplicationFirewallConfiguration / webApplicationFirewallPolicyLink: null are no WAF", () => {
  assert.deepEqual(rules(arm([agw({ firewallPolicy: null })])), [NO_WAF]);
  assert.deepEqual(rules(arm([agw({ webApplicationFirewallConfiguration: null })])), [NO_WAF]);
  assert.deepEqual(rules(arm([afd(null)])), [NO_WAF]);
});

test("PR34c-4 ARM quiet twins: a real WAF, a null public IP, a linked policy, a null port / source stay silent", () => {
  assert.deepEqual(rules(arm([agw({ firewallPolicy: { id: "[resourceId('Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies','w')]" } })])), []);
  assert.deepEqual(rules(arm([agw({}, null)])), []);
  assert.deepEqual(rules(arm([afd({ id: "[resourceId('Microsoft.Network/FrontDoorWebApplicationFirewallPolicies','w')]" })])), []);
  assert.deepEqual(rules(arm([nsg({})])), ["XW-IAC-OPEN-ADMIN-PORT"]);
  assert.deepEqual(rules(arm([nsg({ destinationPortRange: null, destinationPortRanges: ["443"] })])), []);
});

const bicepAgw = (extra: string, pip = "{ id: pipId }") => `param pipId string\nresource gw 'Microsoft.Network/applicationGateways@2023-05-01' = {\n  name: 'gw'\n  properties: {\n    sku: { name: 'Standard_v2', tier: 'Standard_v2' }\n    frontendIPConfigurations: [\n      {\n        name: 'fe'\n        properties: { publicIPAddress: ${pip} }\n      }\n    ]\n${extra}  }\n}\n`;
const bicepAfd = (link: string) => `resource fd 'Microsoft.Network/frontDoors@2021-06-01' = {\n  name: 'fd'\n  properties: {\n    frontendEndpoints: [\n      {\n        name: 'fe'\n        properties: {\n          hostName: 'fd.azurefd.net'\n          webApplicationFirewallPolicyLink: ${link}\n        }\n      }\n    ]\n  }\n}\n`;
const B = (text: string): F[] => [{ path: "infra/main.bicep", text }];

test("PR34c-4 Bicep: firewallPolicy / webApplicationFirewallConfiguration / webApplicationFirewallPolicyLink: null are no WAF", () => {
  assert.deepEqual(rules(B(bicepAgw("    firewallPolicy: null\n"))), [NO_WAF]);
  assert.deepEqual(rules(B(bicepAgw("    webApplicationFirewallConfiguration: null\n"))), [NO_WAF]);
  assert.deepEqual(rules(B(bicepAfd("null"))), [NO_WAF]);
});

test("PR34c-4 Bicep quiet twins: a real WAF, a null public IP, a linked policy stay silent", () => {
  assert.deepEqual(rules(B(bicepAgw("    firewallPolicy: { id: pipId }\n"))), []);
  assert.deepEqual(rules(B(bicepAgw("", "null"))), []);
  assert.deepEqual(rules(B(bicepAfd("{ id: pipId }"))), []);
});
