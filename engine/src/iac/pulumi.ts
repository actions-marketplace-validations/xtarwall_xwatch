/**
 * Pulumi YAML (XW26B): the `resources:` map of a `Pulumi.yaml` whose runtime is `yaml`, read into the same TfDir shape
 * the Terraform checks use, so every check is the one already tested on Terraform.
 *
 *   - XW34: the program's Main.yaml / Main.json (beside Pulumi.yaml, or in its `main:` folder) is read with it as ONE
 *     program (index.ts readPulumiProject); `${name}` naming a literal `config:` default or a literal `variables:` entry
 *     is replaced by that literal and checked (a default some Pulumi.<stack>.yaml sets stays listed). A Google Cloud
 *     `*IamMember` / `*IamBinding` type with no row is read by the generic IAM check.
 *
 *   - Type tokens go through an explicit table (short `aws:s3:Bucket` and long `aws:s3/bucket:Bucket` forms, any case)
 *     to Terraform types checkTfDir already checks. A token with no row (azure-native included) is listed at its line,
 *     never guessed, and stops the file's cross-resource conclusions (an unread resource may attach a WAF).
 *   - Property keys: camelCase → snake_case, plus the plural keys Pulumi uses for repeated blocks (allows, securityRules,
 *     inlinePolicies, envs, origins, orderedCacheBehaviors). Keys inside free-form maps (environment variables, app
 *     settings, policy JSON, tags) are never rewritten.
 *   - `fn::toJSON` is unwrapped (its value is free-form) and so is `fn::secret` (a literal argument is plain text in the
 *     repo, so it is checked); any other `fn::` call and a YAML alias are unknown values listed at their line. A string
 *     holding `${...}` is an unknown reference, listed unless every interpolation names a resource of this file.
 *     `${name.attr}` naming a resource of this file becomes `<tf type>.<name>.<attr>`, so WAF associations, public access
 *     blocks and CloudFront S3 origins match the same way they do in Terraform. A policy / container-definitions JSON
 *     string with interpolations is parsed with an opaque placeholder for each, so its statements are still checked.
 *   - A resource with `get:` holding a non-empty `id` is a lookup: not checked, and a reference to it counts as a data
 *     source (never ours). Any other `get:` (a scalar, no id, an empty id) is checked as declared and listed.
 *   - `fn::secret` is unwrapped before the policy / container-definitions JSON test, so a wrapped JSON string is parsed.
 *     A string mixing literal text and `${...}` is checked for a secret shape with placeholders in (a password URL around
 *     a resolved host is found); under a secret name, one that is not concluded either way is listed. The password-URL
 *     test uses a placeholder with no whitespace / `:` / `/` / `@` and needs literal text in the password segment
 *     (`${user}:literalpw@` is found, `user:${ref}@` stays quiet). The strings inside a parsed policy /
 *     container-definitions document get the same checks.
 *   - The finding label keeps Pulumi's own type token: `name (aws:s3:Bucket)`.
 * Programs in other runtimes (nodejs, python, go, dotnet, java) are not read here: listed as before.
 */
import type { Ctx } from "./ctx.ts";
import type { TfDir } from "./terraform.ts";
import { SKIPPED_KEYS } from "./yaml.ts";
import { BudgetExceeded, DepthExceeded, MAX_DEPTH, fromJson, get, getCI, secretName, secretShaped, str, type Value } from "./model.ts";

/** normalized token (lowercase, `/sub` module segment dropped) → Terraform type. Only kinds with a positive test and a
 *  quiet twin in engine/test/iac-gaps.test.ts or iac-xw34.test.ts are rows; a WAF / Cloud Armor policy itself is a row with no check of its
 *  own, so it does not stop the conclusions for the resources it protects. */
const TOKENS: Record<string, string> = {
  // AWS
  "aws:s3:bucket": "aws_s3_bucket", "aws:s3:bucketv2": "aws_s3_bucket",
  "aws:s3:bucketacl": "aws_s3_bucket_acl", "aws:s3:bucketaclv2": "aws_s3_bucket_acl",
  "aws:s3:bucketpublicaccessblock": "aws_s3_bucket_public_access_block",
  "aws:s3:bucketpolicy": "aws_s3_bucket_policy",
  "aws:rds:instance": "aws_db_instance", "aws:rds:cluster": "aws_rds_cluster",
  "aws:ebs:volume": "aws_ebs_volume", "aws:efs:filesystem": "aws_efs_file_system", "aws:redshift:cluster": "aws_redshift_cluster",
  "aws:elasticache:replicationgroup": "aws_elasticache_replication_group",
  "aws:ec2:securitygroup": "aws_security_group", "aws:ec2:securitygrouprule": "aws_security_group_rule",
  "aws:vpc:securitygroupingressrule": "aws_vpc_security_group_ingress_rule",
  "aws:iam:policy": "aws_iam_policy", "aws:iam:rolepolicy": "aws_iam_role_policy", "aws:iam:role": "aws_iam_role",
  "aws:lb:loadbalancer": "aws_lb", "aws:alb:loadbalancer": "aws_lb",
  "aws:apigateway:stage": "aws_api_gateway_stage",
  "aws:wafv2:webaclassociation": "aws_wafv2_web_acl_association", "aws:wafv2:webacl": "aws_wafv2_web_acl",
  "aws:lambda:function": "aws_lambda_function", "aws:ecs:taskdefinition": "aws_ecs_task_definition",
  "aws:cloudfront:distribution": "aws_cloudfront_distribution",
  "aws:s3:accountpublicaccessblock": "aws_s3_account_public_access_block",
  // Google Cloud
  "gcp:storage:bucketiammember": "google_storage_bucket_iam_member", "gcp:storage:bucketiambinding": "google_storage_bucket_iam_binding",
  "gcp:compute:firewall": "google_compute_firewall",
  "gcp:sql:databaseinstance": "google_sql_database_instance",
  "gcp:compute:backendservice": "google_compute_backend_service", "gcp:compute:securitypolicy": "google_compute_security_policy",
  "gcp:cloudrunv2:service": "google_cloud_run_v2_service",
  "gcp:cloudfunctions:function": "google_cloudfunctions_function",
  "gcp:cloudrun:service": "google_cloud_run_service", "gcp:cloudfunctionsv2:function": "google_cloudfunctions2_function",
  "gcp:projects:iammember": "google_project_iam_member", "gcp:projects:iambinding": "google_project_iam_binding",
  "gcp:organizations:iammember": "google_organization_iam_member",
  // XW37 (0.2.9 items 20 + 25): IAM types with nothing before `Iam` (the generic gcpIamToken needs a resource word), and
  // the folder / organization grants that are not one resource: folder and organization map to the scope rule (an invoker
  // role to everyone on a whole folder or organization IS flagged)
  "gcp:cloudrun:iammember": "google_cloud_run_service_iam_member", "gcp:cloudrun:iambinding": "google_cloud_run_service_iam_binding",
  "gcp:serviceaccount:iammember": "google_service_account_iam_member", "gcp:serviceaccount:iambinding": "google_service_account_iam_binding",
  "gcp:folder:iammember": "google_folder_iam_member", "gcp:folder:iambinding": "google_folder_iam_binding",
  "gcp:organizations:iambinding": "google_organization_iam_binding",
  "gcp:secretmanager:secretiammember": "google_secret_manager_secret_iam_member",
  // Azure (the classic `azure` provider; azure-native is listed)
  "azure:storage:account": "azurerm_storage_account", "azure:storage:container": "azurerm_storage_container",
  "azure:network:networksecuritygroup": "azurerm_network_security_group", "azure:network:networksecurityrule": "azurerm_network_security_rule",
  "azure:authorization:roledefinition": "azurerm_role_definition",
  "azure:mssql:database": "azurerm_mssql_database",
  "azure:appservice:linuxwebapp": "azurerm_linux_web_app", "azure:appservice:windowswebapp": "azurerm_windows_web_app",
  "azure:appservice:linuxfunctionapp": "azurerm_linux_function_app", "azure:appservice:windowsfunctionapp": "azurerm_windows_function_app",
  "azure:network:applicationgateway": "azurerm_application_gateway",
  "azure:containerapp:app": "azurerm_container_app",
  // the profile and its security policy are rows together: a profile read without its policy row would be a false no-WAF
  "azure:cdn:frontdoorprofile": "azurerm_cdn_frontdoor_profile", "azure:cdn:frontdoorsecuritypolicy": "azurerm_cdn_frontdoor_security_policy",
};

/** plural keys whose Terraform block name differs per type (Cloud Run v2's block IS `containers`; a Container App's is
 *  `container`), so they cannot go in the shared PLURAL table. */
const TYPE_PLURAL: Record<string, Record<string, string>> = {
  azurerm_container_app: { containers: "container" },
};

const PLURAL: Record<string, string> = {
  allows: "allow", securityRules: "security_rule", inlinePolicies: "inline_policy", envs: "env", origins: "origin",
  orderedCacheBehaviors: "ordered_cache_behavior", frontendIpConfigurations: "frontend_ip_configuration",
};
/** maps whose keys are the user's own names or JSON (env vars, settings, policy documents, tags): copied verbatim. */
const FREE_FORM = new Set(["variables", "appSettings", "environmentVariables", "policy", "assumeRolePolicy", "containerDefinitions", "tags", "tagsAll", "labels"]);

/** `aws:s3/bucket:Bucket` / `aws:s3:Bucket` → `aws:s3:bucket`; null when the token has no package:module:Type shape. */
export function normalizeToken(token: string): string | null {
  if (token.length > 200) return null;
  const parts = token.split(":");
  if (parts.length !== 3 || parts.some((p) => p === "")) return null;
  const mod = parts[1]!.split("/")[0]!;
  return `${parts[0]}:${mod}:${parts[2]}`.toLowerCase();
}

/** camelCase → snake_case (a loop, no RegExp): `cidrIpv4` → `cidr_ipv4`, `webAclId` → `web_acl_id`, `ipv6CidrBlocks` →
 *  `ipv6_cidr_blocks`, `HTTPPort` → `http_port`. Long keys are left as they are. */
export function snake(k: string): string {
  if (k.length > 128) return k;
  let out = "";
  for (let i = 0; i < k.length; i++) {
    const c = k[i]!;
    const up = c >= "A" && c <= "Z";
    if (up && i > 0) {
      const p = k[i - 1]!, n = k[i + 1];
      const pLow = (p >= "a" && p <= "z") || (p >= "0" && p <= "9");
      const pUp = p >= "A" && p <= "Z";
      if (pLow || (pUp && n !== undefined && n >= "a" && n <= "z")) out += "_";
    }
    out += up ? c.toLowerCase() : c;
  }
  return out;
}

export const pulumiRuntime = (doc: Value | undefined): string | undefined => {
  const r = get(doc, "runtime");
  return (str(r) ?? str(get(r, "name")))?.trim().toLowerCase();
};

const SIMPLE_REF = /^\$\{([A-Za-z0-9_.-]{1,200})\}$/;
const NAME = /^[A-Za-z0-9_-]{1,128}$/;
/** one `${...}` interpolation (bounded, no nesting: linear). */
const INTERP = /\$\{([^}]{0,200})\}/g;
/** keys whose string value may be a JSON document (an IAM / bucket policy, ECS container definitions). */
const JSON_STRING_KEYS = new Set(["policy", "assumeRolePolicy", "containerDefinitions"]);
/** stands in for an interpolation inside a JSON string: never `*`, never secret-shaped (it holds spaces), no quotes. */
const PLACEHOLDER = "<pulumi ref>";
const MAX_JSON_STRING = 256 * 1024;
/** Pulumi's built-in names: plain text such as a stack name, never a value a check reads. */
const BUILTIN = new Set(["pulumi"]);

/** is every `${...}` in the text a reference to a resource of this file (or a built-in name)? An unclosed `${` is not. */
function allResolved(text: string, refs: Map<string, string>): boolean {
  let ok = true, n = 0;
  INTERP.lastIndex = 0;
  for (let m = INTERP.exec(text); m !== null; m = INTERP.exec(text)) {
    n++;
    const head = m[1]!.split(".")[0]!.trim();
    if (!refs.has(head) && !BUILTIN.has(head)) { ok = false; break; }
  }
  // as many `${` as matched interpolations: no unclosed or over-long one left behind
  return ok && text.split("${").length - 1 === n;
}

/** a string holding `${...}` → an unknown reference; `${name.attr}` on a resource of this file → its Terraform form.
 *  An interpolation that names nothing in this file (config, variables, an unmapped resource) is listed at its line. */
function reference(text: string, refs: Map<string, string>, line: number, ctx: Ctx, key: string | undefined): Value {
  const m = SIMPLE_REF.exec(text);
  if (m) {
    const parts = m[1]!.split(".");
    const type = refs.get(parts[0]!);
    if (type && parts.length >= 2 && parts.every((p) => p !== "")) return { k: "unknown", ref: `${type}.${parts[0]}${parts.slice(1).map((p) => "." + snake(p)).join("")}`, line };
  }
  const resolved = allResolved(text, refs);
  if (!resolved) note(ctx, line);
  // literal text around the interpolations is plain text in the repo: with a placeholder for each `${...}` it is checked
  // for a secret shape (a password URL whose host is a resolved `${db.endpoint}`), and handed on as a plain string so the
  // map checks report it. The placeholder holds a space, so only the value shapes match, never the name rule alone.
  if (text.length <= MAX_JSON_STRING) {
    INTERP.lastIndex = 0;
    const sub = text.replace(INTERP, PLACEHOLDER);
    const hit = sub.includes("${") ? undefined : mixedSecret(sub, key);
    if (hit !== undefined) return { k: "str", v: hit, line };
    // under a secret name (DB_PASSWORD, API_TOKEN ...), a value that is part literal is not concluded: listed
    if (resolved && key !== undefined && secretName(key)) note(ctx, line);
  } else if (resolved) note(ctx, line);
  return { k: "unknown", ref: text.slice(0, 200), line };
}

/** stands in for an interpolation in the URL-password test only: no whitespace, `:`, `/` or `@`, so `${user}:pw@host`
 *  keeps the URL shape. A private-use character, never written in a real value. */
const URL_PLACEHOLDER = "\uE000";
/** a URL with a user and a password segment (the same shape as model.ts's password-URL test, the password captured). */
const PASSWORD_URL = /^[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{1,128}:([^\s@/]{6,128})@/;

/** `sub` = a mixed value with PLACEHOLDER for each `${...}`. The secret-shaped string to hand on to the map checks, or
 *  undefined. A password URL counts only when its password segment holds literal text outside the placeholders
 *  (`${user}:literalpw@` hits, `user:${ref}@` stays quiet: that password is not in the repo). */
function mixedSecret(sub: string, key: string | undefined): string | undefined {
  if (secretShaped(key ?? "", sub)) return sub;
  if (sub.length > MAX_JSON_STRING) return undefined;
  const u = sub.split(PLACEHOLDER).join(URL_PLACEHOLDER);
  const m = PASSWORD_URL.exec(u.trim());
  return m && m[1]!.split(URL_PLACEHOLDER).join("") !== "" ? u : undefined;
}

/** a parsed policy / container-definitions document: every string holding a placeholder (it came from `${...}`) gets
 *  the same checks as a mixed value in the YAML (reference()): secret-shaped → handed on as a plain string; under a
 *  secret name and not concluded → listed. `key` = the setting's name (the map key, or the `name` of a { name, value }). */
function mixedInTree(v: Value, key: string | undefined, resolved: boolean, ctx: Ctx, depth: number): Value {
  ctx.budget.spend();
  if (depth > MAX_DEPTH) throw new DepthExceeded("depth");
  if (v.k === "str") {
    if (!v.v.includes(PLACEHOLDER)) return v;
    const hit = mixedSecret(v.v, key);
    if (hit !== undefined) return { k: "str", v: hit, line: v.line };
    if (resolved && key !== undefined && secretName(key)) note(ctx, v.line);
    return v;
  }
  if (v.k === "list") return { k: "list", items: v.items.map((x) => mixedInTree(x, undefined, resolved, ctx, depth + 1)), line: v.line };
  if (v.k !== "obj") return v;
  const pairName = str(getCI(v, "name"));
  const m = new Map<string, Value>();
  for (const [k, x] of v.entries) m.set(k, mixedInTree(x, k.toLowerCase() === "value" && pairName !== undefined ? pairName : k, resolved, ctx, depth + 1));
  return { k: "obj", entries: m, line: v.line };
}

/** `fn::secret` only marks its argument secret: its argument, unwrapped (bounded). */
function unwrapSecret(v: Value): Value {
  for (let i = 0; i < 8 && v.k === "obj" && v.entries.size === 1; i++) {
    const [k, x] = [...v.entries][0]!;
    if (k.toLowerCase() !== "fn::secret") break;
    v = x;
  }
  return v;
}

/** a policy / container-definitions JSON string with interpolations: each `${...}` becomes an opaque placeholder and the
 *  JSON is parsed, so a public or wildcard statement is still found (REVIEW-XW-PR34 finding 1). A string that does not
 *  parse that way (an interpolation outside a JSON string) or names something not in this file is listed. */
function jsonString(v: { v: string; line: number }, refs: Map<string, string>, ctx: Ctx): Value {
  if (v.v.length > MAX_JSON_STRING) { note(ctx, v.line); return { k: "unknown", ref: v.v.slice(0, 200), line: v.line }; }
  const resolved = allResolved(v.v, refs);
  if (!resolved) note(ctx, v.line);
  INTERP.lastIndex = 0;
  const text = v.v.replace(INTERP, PLACEHOLDER);
  if (text.includes("${")) { note(ctx, v.line); return { k: "unknown", ref: v.v.slice(0, 200), line: v.line }; }
  // the mixed strings inside get the same secret checks as a mixed value in the YAML (a password URL around a resolved
  // host in containerDefinitions' environment is found; a secret-named part-literal value is listed)
  try { return mixedInTree(fromJson(JSON.parse(text), ctx.budget, 0, v.line), undefined, resolved, ctx, 0); }
  catch (e) {
    if (e instanceof BudgetExceeded || e instanceof DepthExceeded) throw e;
    note(ctx, v.line); // the parse message can quote the file: never kept
    return { k: "unknown", ref: v.v.slice(0, 200), line: v.line };
  }
}

/** one `pulumi_properties_unresolved` line per source line (Ctx keeps at most 50 entries). */
const noted = new WeakMap<Ctx, Set<number>>();
function note(ctx: Ctx, line: number): void {
  let s = noted.get(ctx);
  if (!s) { s = new Set(); noted.set(ctx, s); }
  if (s.has(line)) return;
  s.add(line);
  ctx.note(line, "pulumi_properties_unresolved");
}

/** a literal default (config) or literal variable: what `${name}` stands for in this project (Literals). */
export type Literals = Map<string, Value>;
const WHOLE_REF = /^\$\{([^}]{1,200})\}$/;
const scalarText = (v: Value): string => (v.k === "str" || v.k === "num" || v.k === "bool" ? String(v.v) : "");

/** `${name}` naming a literal config default or variable → that literal (XW34, 0.2.9-LIST item 15): the whole string
 *  keeps the literal's kind (`publiclyAccessible: ${pub}` stays a boolean); inside a longer string the text is put in
 *  (JSON-escaped inside a policy / container-definitions JSON string, so it can never add structure). A resource name
 *  always wins over a literal of the same name. Anything else is left for reference() to resolve or list. */
function substitute(v: Value & { k: "str" }, refs: Map<string, string>, lits: Literals, json: boolean, ctx: Ctx): Value {
  if (lits.size === 0) return v;
  const known = (name: string) => { const n = name.trim(); return refs.has(n.split(".")[0]!) ? undefined : lits.get(n); };
  const whole = json ? null : WHOLE_REF.exec(v.v);
  if (whole) { const lit = known(whole[1]!); if (lit) return { ...lit, line: v.line } as Value; }
  // bounded (XW34B, REVIEW-AUTO-XW34 item 2): every literal is at most MAX_LITERAL long, each expansion is charged to the
  // file's work budget, and an output past MAX_JSON_STRING is not built: the value is listed as not evaluated
  let len = v.v.length, over = false;
  INTERP.lastIndex = 0;
  const text = v.v.replace(INTERP, (m, name: string) => {
    if (over) return m;
    const lit = known(name);
    if (!lit) return m;
    const s = scalarText(lit);
    const t = json ? JSON.stringify(s).slice(1, -1) : s;
    len += t.length - m.length;
    if (len > MAX_JSON_STRING) { over = true; return m; }
    ctx.budget.spend(1 + t.length); // every character copied is work: many long values end the file as too_complex
    return t;
  });
  if (over) { note(ctx, v.line); return { k: "unknown", ref: v.v.slice(0, 200), line: v.line }; }
  return text === v.v ? v : { k: "str", v: text, line: v.line };
}

/** `key` = the setting's name for the secret checks (the map key, or the `name` of a { name, value } pair). */
function convert(v: Value, free: boolean, refs: Map<string, string>, ctx: Ctx, depth: number, key?: string, lits: Literals = new Map(), plural?: Record<string, string>): Value {
  ctx.budget.spend();
  if (depth > MAX_DEPTH) throw new DepthExceeded("depth");
  if (v.k === "str") {
    if (!v.v.includes("${")) return v;
    const sub = substitute(v, refs, lits, false, ctx);
    return sub.k === "str" && sub.v.includes("${") ? reference(sub.v, refs, v.line, ctx, key) : sub;
  }
  if (v.k === "unknown") { note(ctx, v.line); return v; } // a YAML alias (*name) or a tag: never expanded, so listed
  if (v.k === "list") return { k: "list", items: v.items.map((x) => convert(x, free, refs, ctx, depth + 1, undefined, lits, plural)), line: v.line };
  if (v.k !== "obj") return v;
  if (v.entries.size === 1) {
    const [k, x] = [...v.entries][0]!;
    if (/^fn::/i.test(k)) {
      const fn = k.toLowerCase();
      if (fn === "fn::tojson") return convert(x, true, refs, ctx, depth + 1, undefined, lits);
      // fn::secret only marks its argument secret: a literal argument sits in plain text in the repo, so it is checked
      if (fn === "fn::secret") return convert(x, free, refs, ctx, depth + 1, key, lits, plural);
      note(ctx, v.line); // fn::invoke, fn::join, fn::select, fn::readFile ...: not evaluated, listed at its line
      return { k: "unknown", ref: k.slice(0, 32), line: v.line };
    }
  }
  const m = new Map<string, Value>();
  const pairName = str(v.entries.get("name"));
  for (const [k, x] of v.entries) {
    const name = k === "value" && pairName !== undefined ? pairName : k;
    if (free) { m.set(k, convert(x, true, refs, ctx, depth + 1, name, lits)); continue; }
    // fn::secret first: a wrapped policy / container-definitions JSON string is still parsed (never a silent unknown)
    const inner = JSON_STRING_KEYS.has(k) ? unwrapSecret(x) : x;
    const json = inner.k === "str" && JSON_STRING_KEYS.has(k) && inner.v.includes("${") && /^\s*[[{]/.test(inner.v);
    const out = plural?.[k] ?? PLURAL[k] ?? snake(k);
    if (json && inner.k === "str") { const sub = substitute(inner, refs, lits, true, ctx); m.set(out, sub.k === "str" ? jsonString(sub, refs, ctx) : sub); continue; }
    m.set(out, convert(x, FREE_FORM.has(k), refs, ctx, depth + 1, name, lits, plural));
  }
  return { k: "obj", entries: m, line: v.line };
}

/** one file of a Pulumi YAML project: Pulumi.yaml itself, and the Main.yaml / Main.json holding (part of) its program. */
export interface PulumiPart { doc: Value; ctx: Ctx }

/** the longest literal that `${name}` is replaced with (XW34B): a longer one stays listed, never expanded. */
const MAX_LITERAL = 4096;
const literal = (v: Value | undefined): Value | undefined =>
  v && ((v.k === "str" && !v.v.includes("${") && v.v.length <= MAX_LITERAL) || v.k === "num" || v.k === "bool") ? v : undefined;

/** what `${name}` stands for when it is a literal in the repo (XW34, 0.2.9-LIST item 15):
 *   - `config:` (Pulumi.yaml's project config, or the program's `config:` / legacy `configuration:`): a literal
 *     `default:` / `value:`, or the shorthand `name: literal`. A key a stack settings file sets (`overridden`, with or
 *     without the `<project>:` prefix; "all" when a stack file could not be read) is NOT resolved: the deployed value
 *     may differ, so it stays listed.
 *   - `variables:`: a literal value (no `${...}`, no fn:: call). Stack files never override variables.
 *  Anything else (a list, a map, a fn:: call, a value naming another value) is not a literal and stays listed. */
export function pulumiLiterals(parts: PulumiPart[], overridden: Set<string> | "all"): Literals {
  const lits: Literals = new Map();
  for (const { doc, ctx } of parts) {
    for (const sec of ["config", "configuration"]) {
      const c = get(doc, sec);
      if (!c || c.k !== "obj" || overridden === "all") continue;
      for (const [name, e] of c.entries) {
        ctx.budget.spend();
        if (overridden.has(name) || name.length > 200) continue;
        const lit = literal(e) ?? literal(get(e, "default")) ?? literal(get(e, "value"));
        if (lit && !lits.has(name)) lits.set(name, lit);
      }
    }
  }
  for (const { doc, ctx } of parts) {
    const vars = get(doc, "variables");
    if (!vars || vars.k !== "obj") continue;
    for (const [name, e] of vars.entries) {
      ctx.budget.spend();
      const lit = literal(e);
      if (lit && name.length <= 200) lits.set(name, lit); // a variable is the program's own value: it wins over config
    }
  }
  return lits;
}

/** the config keys a stack settings file (Pulumi.<stack>.yaml) sets, with the `<project>:` prefix also stripped.
 *  false = the keys cannot all be known (fail closed, XW34B, REVIEW-AUTO-XW34 item 6): the root is not a map, `config`
 *  is neither a map nor empty (an alias, a list, a tag), or the root or `config` dropped a merge key (`<<`) or a complex
 *  key while reading. An empty file sets nothing (true). */
export function stackConfigKeys(doc: Value | undefined, project: string | undefined, into: Set<string>): boolean {
  if (doc === undefined || doc.k === "null") return true;
  if (doc.k !== "obj" || SKIPPED_KEYS.has(doc)) return false;
  const c = doc.entries.get("config");
  if (c === undefined || c.k === "null") return true;
  if (c.k !== "obj" || SKIPPED_KEYS.has(c)) return false;
  for (const k of c.entries.keys()) {
    into.add(k);
    if (project !== undefined && k.startsWith(project + ":")) into.add(k.slice(project.length + 1));
  }
  return true;
}

/** a Pulumi type with no TOKENS row that is a Google Cloud IAM member / binding (`gcp:artifactregistry:RepositoryIamMember`)
 *  → a `google_<module>_<resource>_iam_<kind>` name, which checkTfDir's generic IAM check reads in data mode (XW34). */
function gcpIamToken(norm: string): string | undefined {
  const m = /^gcp:([a-z0-9]{1,40}):([a-z0-9]{1,60})iam(member|binding)$/.exec(norm);
  if (!m || m[1] === "storage" || m[1] === "projects" || m[1] === "organizations" || m[1] === "folder") return undefined;
  return `google_${m[1]}_${m[2]}_iam_${m[3]}`;
}

/** Read a Pulumi YAML project's `resources:` maps (Pulumi.yaml plus its Main.yaml, XW34) into `dir`; false when no part
 *  declares any resource. Every resource that is not read is a coverage note at its line, and sets `dir.hasModules` (no
 *  cross-resource conclusions for the project). A `${name}` naming another file's resource resolves (one program). */
export function collectPulumi(parts: PulumiPart[], dir: TfDir, lits: Literals = new Map()): boolean {
  const refs = new Map<string, string>();
  const todo: { name: string; token: string; type: string; r: Value; ctx: Ctx }[] = [];
  let any = false;
  for (const { doc, ctx } of parts) {
    const res = get(doc, "resources");
    // an empty map (or none) is no program in this part: another part may hold it; listed by the caller when none does
    if (!res || res.k !== "obj" || res.entries.size === 0) continue;
    any = true;
    const miss = (line: number, reason: string) => { ctx.note(line, reason); dir.hasModules = true; };
    for (const [name, r] of res.entries) {
      ctx.budget.spend();
      const token = str(get(r, "type"))?.trim();
      if (r.k !== "obj" || token === undefined) { miss(r.line, "pulumi_type_not_read"); continue; }
      if (/^pulumi:providers:/i.test(token)) continue; // provider settings, not resources (Terraform provider blocks are not read either)
      if (/^azure-native:/i.test(token)) { miss(r.line, "pulumi_azure_native_not_read"); continue; }
      const norm = normalizeToken(token);
      const type = norm === null ? undefined : TOKENS[norm] ?? gcpIamToken(norm);
      if (type === undefined) { miss(r.line, "pulumi_type_not_read"); continue; }
      // a lookup of an existing resource (`get:`; its properties are state filters): declared elsewhere, never checked
      // here, and a reference to it reads like a Terraform data source (not one of ours, so it never settles a WAF)
      // only an object with a non-empty literal or `${...}` id is a lookup; any other `get:` is checked as declared, listed
      const g = get(r, "get"), gid = get(g, "id");
      const lookup = g !== undefined && g.k === "obj" && gid !== undefined && gid.k === "str" && gid.v.trim() !== "";
      if (g !== undefined && !lookup) miss(g.line, "pulumi_get_not_lookup");
      if (NAME.test(name)) refs.set(name, lookup ? `data.${type}` : type);
      if (lookup) continue;
      todo.push({ name, token, type, r, ctx });
    }
  }
  for (const { name, token, type, r, ctx } of todo) {
    const props = get(r, "properties");
    if (!props) {
      dir.resources.push({ kind: "resource", type, name, body: { k: "obj", entries: new Map(), line: r.line }, line: r.line, ctx, label: `${name} (${token})` });
      continue;
    }
    const body = convert(props, false, refs, ctx, 0, undefined, lits, TYPE_PLURAL[type]);
    if (body.k !== "obj") { ctx.note(r.line, "pulumi_properties_unresolved"); dir.hasModules = true; continue; }
    dir.resources.push({ kind: "resource", type, name, body, line: r.line, ctx, label: `${name} (${token})` });
  }
  return any;
}
