/**
 * Terraform (.tf): AWS, Google Cloud and Azure resources. Read per module directory (every .tf file in it), so a
 * resource and the resource that attaches a WAF to it may sit in different files. Cross-resource findings (no WAF,
 * Front Door with no security policy) are concluded only when the directory has no `module` call and every
 * association points at a resource we can name; otherwise the coverage list says "not concluded".
 */
import { Ctx, publicPrincipalLine, secretInMap, secretInPairs, wildcardStatementLine } from "./ctx.ts";
import { Budget, adminPortIn, field, fromJson, isAnySource, isFalse, isTrue, items, lineOf, num, portRange, str, strs, type Value } from "./model.ts";

/** `label` = the name findings show when it is not `type.name` (Pulumi YAML keeps its own type token there). */
export interface TfResource { kind: "resource" | "data"; type: string; name: string; body: Value; line: number; ctx: Ctx; label?: string }
/** a `module` call: its literal source, or undefined when the source is an expression. */
export interface TfModuleCall { source: string | undefined; line: number; ctx: Ctx }
/** One Terraform folder. `hasModules` means "do not draw cross-file conclusions here" (a partial folder, a file that
 *  could not be parsed, or a module call that was not followed); module calls themselves are in `calls` and are
 *  resolved by index.ts before the checks run. `linked` = the local module folders followed one level, used only for
 *  cross-resource matching (their own findings are reported in their own files); each child is summarised once
 *  (linkSummary), never copied into its callers (XW34: 1,998 callers of a 20k-resource module copied 40M entries). `wafElsewhere` = a caller of this
 *  folder (as a module) declares WAF associations or security policies that may target resources here. */
export interface TfDir { resources: TfResource[]; hasModules: boolean; ctxs: Ctx[]; calls?: TfModuleCall[]; linked?: TfDir[]; wafElsewhere?: boolean }

/** collect resource / data blocks of one parsed file into the directory. */
export function collectTf(root: Value, ctx: Ctx, dir: TfDir): void {
  if (root.k !== "obj") return;
  for (const m of items(root.entries.get("module"))) {
    ctx.budget.spend();
    (dir.calls ??= []).push({ source: str(field(m, "source")), line: m.line, ctx });
  }
  for (const kind of ["resource", "data"] as const) {
    for (const b of items(root.entries.get(kind))) {
      ctx.budget.spend();
      const labels = strs(field(b, "__labels"));
      if (labels.length < 2) continue;
      dir.resources.push({ kind, type: labels[0]!, name: labels[1]!, body: b, line: b.line, ctx });
    }
  }
}

const MAX_POLICY_JSON = 256 * 1024;

/** a policy attribute: jsonencode({...}) (an obj), a heredoc / string of JSON, or a reference to a policy document. */
function policyValue(v: Value | undefined, docs: Map<string, Value>, budget: Budget): Value | undefined {
  if (!v) return undefined;
  if (v.k === "obj") return v;
  if (v.k === "str") {
    if (v.v.length > MAX_POLICY_JSON) return undefined;
    try { return withLine(fromJson(JSON.parse(v.v), budget), v.line); } catch { return undefined; } // the message can quote the file: never kept
  }
  if (v.k === "unknown") {
    const m = /^data\.aws_iam_policy_document\.([A-Za-z0-9_-]{1,128})\.json$/.exec(v.ref.trim());
    if (m) { const d = docs.get(m[1]!); if (d) return policyDoc(d); } // a Map built once per directory (REVIEW-XWIAC H2)
  }
  return undefined;
}
const withLine = (v: Value, line: number): Value => {
  const set = (x: Value) => { x.line = line; if (x.k === "list") x.items.forEach(set); if (x.k === "obj") x.entries.forEach(set); };
  set(v); return v;
};

/** data "aws_iam_policy_document": statement blocks → the IAM JSON shape the shared checks read. */
function policyDoc(body: Value): Value {
  const st: Value[] = [];
  for (const s of items(field(body, "statement"))) {
    const m = new Map<string, Value>();
    m.set("Effect", field(s, "effect") ?? { k: "str", v: "Allow", line: s.line });
    if (field(s, "actions")) m.set("Action", field(s, "actions")!);
    if (field(s, "resources")) m.set("Resource", field(s, "resources")!);
    for (const p of items(field(s, "principals"))) {
      const type = str(field(p, "type"));
      if (type === "*" || (type === "AWS" && strs(field(p, "identifiers")).includes("*"))) m.set("Principal", { k: "str", v: "*", line: p.line });
    }
    if (field(s, "condition")) m.set("Condition", field(s, "condition")!);
    st.push({ k: "obj", entries: m, line: s.line });
  }
  return { k: "obj", entries: new Map([["Statement", { k: "list", items: st, line: body.line }]]), line: body.line };
}

const refText = (v: Value | undefined): string => (v && v.k === "unknown" ? v.ref : v && v.k === "str" ? v.v : "");
const isAssoc = (r: TfResource) => r.type === "aws_wafv2_web_acl_association" || r.type === "aws_wafregional_web_acl_association";
const refsOf = (r: TfResource) => refText(field(r.body, "resource_arn")) + " " + refText(field(r.body, "resource_id"));
// an association inside a followed module that names its own resources attaches those, never ours (same names in two
// folders are different resources); one fed from an input (var.*) may target ours: not concluded
// a managed resource only: `data.aws_lb.x` (a lookup, which may be the caller's or another stack's) and an input,
// local or module output anywhere in the reference leave the association unresolved (REVIEW-XW-PR34 finding 6)
const DIRECT = /(?<![.\w])(aws_lb|aws_alb|aws_api_gateway_stage)\./;
const INDIRECT = /(?<![.\w])(data|var|local|module)\./;
const resolvedRef = (t: string) => DIRECT.test(t) && !INDIRECT.test(t);

/** what a caller needs from a followed module folder, computed once per folder however many callers follow it. */
interface LinkSummary { assocUnresolved: boolean; frontDoorPolicy: boolean }
const summaries = new WeakMap<TfDir, LinkSummary>();
export function linkSummary(child: TfDir): LinkSummary {
  let s = summaries.get(child);
  if (!s) {
    s = { assocUnresolved: false, frontDoorPolicy: false };
    for (const r of child.resources) {
      if (isAssoc(r) && !s.assocUnresolved && !resolvedRef(refsOf(r))) s.assocUnresolved = true;
      if (r.type === "azurerm_cdn_frontdoor_security_policy") s.frontDoorPolicy = true;
    }
    summaries.set(child, s);
  }
  return s;
}

export function checkTfDir(dir: TfDir, budget: Budget): void {
  const linked = (dir.linked ?? []).map(linkSummary);
  const noConclude = dir.hasModules || !!dir.wafElsewhere;
  const assocRefs = dir.resources.filter(isAssoc).map(refsOf);
  const wafUnresolved = noConclude || assocRefs.some((t) => !resolvedRef(t)) || linked.some((l) => l.assocUnresolved);
  const linkedFrontDoorPolicy = linked.some((l) => l.frontDoorPolicy);
  // Everything the per-resource checks look up is indexed ONCE here, so the loop below stays linear in the directory
  // (REVIEW-XWIAC H2: a .some / .find per resource was quadratic across a directory's files).
  const attachedIds = new Set<string>();
  const ATTACH = /(?<![.\w])(aws_lb|aws_alb|aws_api_gateway_stage)\.([A-Za-z0-9_-]{1,128})[.[]/g;
  for (const t of assocRefs) { budget.spend(); ATTACH.lastIndex = 0; for (let m = ATTACH.exec(t); m !== null; m = ATTACH.exec(t)) { budget.spend(); attachedIds.add(`${m[1]}.${m[2]}`); } }
  const attached = (r: TfResource) => attachedIds.has(`${r.type}.${r.name}`);
  const types = new Set<string>();
  const docs = new Map<string, Value>();
  // L5: a bucket whose separate public access block blocks AND ignores public ACLs is not exposed by its ACL
  const aclBlocked = new Set<string>();
  for (const r of dir.resources) {
    budget.spend();
    types.add(r.type);
    if (r.kind === "data" && r.type === "aws_iam_policy_document" && !docs.has(r.name)) docs.set(r.name, r.body);
    if (r.kind === "resource" && r.type === "aws_s3_bucket_public_access_block" && isTrue(field(r.body, "block_public_acls")) && isTrue(field(r.body, "ignore_public_acls"))) {
      const m = /^aws_s3_bucket\.([A-Za-z0-9_-]{1,128})\.(id|bucket)$/.exec(refText(field(r.body, "bucket")).trim());
      if (m) aclBlocked.add(m[1]!);
    }
  }
  const has = (type: string) => types.has(type);
  const noWaf = (r: TfResource, detail: string) => {
    if (attached(r)) return;
    if (wafUnresolved) r.ctx.note(r.line, "waf_not_concluded");
    else r.ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", r.line, r.label ?? `${r.type}.${r.name}`, detail);
  };

  for (const r of dir.resources) {
    budget.spend();
    const b = r.body, ctx = r.ctx, id = r.label ?? `${r.type}.${r.name}`;
    const a = (k: string) => field(b, k);
    if (r.kind === "data") {
      if (r.type === "aws_iam_policy_document") { const l = wildcardStatementLine(policyDoc(b)); if (l) ctx.hit("XW-IAC-WILDCARD-IAM", l, `data.${id}`); }
      if (r.type === "google_iam_policy") {
        // the policy document may be attached to anything: owner / editor to a broad member, or any role to everyone
        // except the invoker roles people grant on purpose to publish an endpoint
        for (const bd of items(field(b, "binding"))) { const why = gcpGrant(str(field(bd, "role")), strs(field(bd, "members")), "doc"); if (why) { ctx.hit("XW-IAC-PUBLIC-IAM", lineOf(field(bd, "members"), bd.line), `data.${id}`, why); break; } }
      }
      continue;
    }
    if (a("dynamic") && r.type !== "aws_security_group") ctx.note(r.line, "dynamic_block_not_read");
    const gcpIam = gcpIamTarget(r.type);
    if (gcpIam !== undefined) {
      const why = gcpGrant(str(a("role")), [...strs(a("member")), ...strs(a("members"))], gcpIam === "project" || gcpIam === "folder" || gcpIam === "organization" ? "scope" : "data");
      if (why) ctx.hit("XW-IAC-PUBLIC-IAM", lineOf(a("member") ?? a("members"), r.line), id, why);
      continue;
    }
    switch (r.type) {
      case "aws_cloudfront_distribution": {
        if (isFalse(a("enabled"))) break;
        for (const cb of [...items(a("default_cache_behavior")), ...items(a("ordered_cache_behavior"))]) {
          const vpp = field(cb, "viewer_protocol_policy");
          if (str(vpp) === "allow-all") { ctx.hit("XW-IAC-PLAIN-TRANSPORT", vpp!.line, id, "viewer_protocol_policy allow-all"); break; }
        }
        const mpv = field(items(a("viewer_certificate"))[0], "minimum_protocol_version");
        if (OLD_CF_TLS.has(str(mpv) ?? "")) ctx.hit("XW-IAC-PLAIN-TRANSPORT", mpv!.line, id, `minimum_protocol_version ${str(mpv)}`);
        // CloudFront takes its WAF on the distribution itself (web_acl_id), never through an association resource
        const acl = a("web_acl_id");
        if (!acl || str(acl) === "") ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", r.line, id, "CloudFront distribution with no web_acl_id"); // `= null` is an explicit none
        for (const o of items(a("origin"))) {
          const s3c = items(field(o, "s3_origin_config"))[0];
          const dn = refText(field(o, "domain_name"));
          const isS3 = !!s3c || S3_DOMAIN.test(dn) || /aws_s3_bucket\.[A-Za-z0-9_-]{1,128}\.(bucket_regional_domain_name|bucket_domain_name|website_endpoint)/.test(dn);
          const oac = field(o, "origin_access_control_id"), oai = field(s3c, "origin_access_identity");
          const website = /s3-website|\.website_endpoint/.test(dn);
          if (isS3 && (website || ((!oac || str(oac) === "") && (!oai || str(oai) === "")))) {
            ctx.hit("XW-IAC-PUBLIC-STORAGE", o.line, id, website ? "CloudFront origin is an S3 website endpoint (the bucket must be public)" : "CloudFront S3 origin with no origin access control (the bucket must be public)");
            break;
          }
        }
        break;
      }
      // ---- AWS ----
      case "aws_s3_bucket": case "aws_s3_bucket_acl": {
        const acl = str(a("acl"));
        const bucketName = r.type === "aws_s3_bucket" ? r.name : (/^aws_s3_bucket\.([A-Za-z0-9_-]{1,128})\.(id|bucket)$/.exec(refText(a("bucket")).trim())?.[1] ?? "");
        if ((acl === "public-read" || acl === "public-read-write") && aclBlocked.has(bucketName)) { ctx.note(a("acl")!.line, "acl_blocked_by_public_access_block"); break; }
        if (acl === "public-read" || acl === "public-read-write") ctx.hit("XW-IAC-PUBLIC-STORAGE", a("acl")!.line, id, `acl ${acl}`);
        break;
      }
      case "aws_s3_bucket_public_access_block": case "aws_s3_account_public_access_block":
        for (const k of ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]) {
          if (isFalse(a(k))) { ctx.hit("XW-IAC-PUBLIC-STORAGE", a(k)!.line, id, "public access block turned off"); break; }
        }
        break;
      case "aws_s3_bucket_policy": {
        const l = publicPrincipalLine(policyValue(a("policy"), docs, budget));
        if (l) ctx.hit("XW-IAC-PUBLIC-STORAGE", l, id, "bucket policy allows anyone");
        break;
      }
      case "aws_db_instance": {
        const enc = a("storage_encrypted");
        const inherits = ["replicate_source_db", "snapshot_identifier", "kms_key_id"].some((k) => a(k)) || (str(a("engine")) ?? "").startsWith("aurora");
        if (isFalse(enc) || (!enc && !inherits)) ctx.hit("XW-IAC-UNENCRYPTED-DATA", enc?.line ?? r.line, id, "storage_encrypted");
        break;
      }
      case "aws_rds_cluster": {
        const enc = a("storage_encrypted");
        const inherits = ["snapshot_identifier", "replication_source_identifier", "kms_key_id"].some((k) => a(k)) || str(a("engine_mode")) === "serverless";
        if (isFalse(enc) || (!enc && !inherits)) ctx.hit("XW-IAC-UNENCRYPTED-DATA", enc?.line ?? r.line, id, "storage_encrypted");
        break;
      }
      case "aws_ebs_volume": case "aws_efs_file_system": case "aws_redshift_cluster":
        if (isFalse(a("encrypted"))) ctx.hit("XW-IAC-UNENCRYPTED-DATA", a("encrypted")!.line, id, "encrypted");
        break;
      case "aws_elasticache_replication_group":
        if (isFalse(a("at_rest_encryption_enabled"))) ctx.hit("XW-IAC-UNENCRYPTED-DATA", a("at_rest_encryption_enabled")!.line, id, "at_rest_encryption_enabled");
        break;
      case "aws_security_group":
        for (const ing of items(a("ingress"))) awsRule(ing, [...strs(field(ing, "cidr_blocks")), ...strs(field(ing, "ipv6_cidr_blocks"))], str(field(ing, "protocol")), ctx, id);
        // L6: `dynamic "ingress" { content { ... } }` is read as one instance of the block (its literal values)
        for (const dyn of items(a("dynamic"))) {
          if (strs(field(dyn, "__labels"))[0] !== "ingress") continue;
          for (const ing of items(field(dyn, "content"))) awsRule(ing, [...strs(field(ing, "cidr_blocks")), ...strs(field(ing, "ipv6_cidr_blocks"))], str(field(ing, "protocol")), ctx, id);
        }
        break;
      case "aws_security_group_rule":
        if (str(a("type")) === "ingress") awsRule(b, [...strs(a("cidr_blocks")), ...strs(a("ipv6_cidr_blocks"))], str(a("protocol")), ctx, id);
        break;
      case "aws_vpc_security_group_ingress_rule":
        awsRule(b, [...strs(a("cidr_ipv4")), ...strs(a("cidr_ipv6"))], str(a("ip_protocol")), ctx, id);
        break;
      case "aws_iam_policy": case "aws_iam_role_policy": case "aws_iam_user_policy": case "aws_iam_group_policy": {
        const l = wildcardStatementLine(policyValue(a("policy"), docs, budget));
        if (l) ctx.hit("XW-IAC-WILDCARD-IAM", l, id);
        break;
      }
      case "aws_iam_role":
        for (const ip of items(a("inline_policy"))) { const l = wildcardStatementLine(policyValue(field(ip, "policy"), docs, budget)); if (l) { ctx.hit("XW-IAC-WILDCARD-IAM", l, id); break; } }
        break;
      case "aws_lb": case "aws_alb": {
        const internal = a("internal");
        const t = a("load_balancer_type");
        if ((!internal || isFalse(internal)) && (!t || str(t) === "application")) noWaf(r, "internet-facing load balancer");
        break;
      }
      case "aws_api_gateway_stage":
        noWaf(r, "API Gateway stage");
        break;
      case "aws_lambda_function": {
        const l = secretInMap(field(items(a("environment"))[0], "variables"));
        if (l) ctx.hit("XW-IAC-PLAIN-SECRET", l, id, "in aws_lambda_function.environment.variables");
        break;
      }
      case "aws_ecs_task_definition": {
        let defs = a("container_definitions");
        if (defs && defs.k === "str") { if (defs.v.length > MAX_POLICY_JSON) break; try { defs = withLine(fromJson(JSON.parse(defs.v), budget), defs.line); } catch { break; } }
        for (const c of items(defs)) { const l = secretInPairs(field(c, "environment")); if (l) { ctx.hit("XW-IAC-PLAIN-SECRET", l, id, "in aws_ecs_task_definition.container_definitions.environment"); break; } }
        break;
      }
      // ---- Google Cloud ----
      case "google_storage_bucket_iam_member": case "google_storage_bucket_iam_binding": {
        const who = [...strs(a("member")), ...strs(a("members"))];
        if (who.some((m) => m === "allUsers" || m === "allAuthenticatedUsers")) ctx.hit("XW-IAC-PUBLIC-STORAGE", (a("member") ?? a("members"))!.line, id, "granted to allUsers / allAuthenticatedUsers");
        break;
      }
      case "google_storage_bucket_access_control": case "google_storage_default_object_access_control": case "google_storage_object_access_control": {
        const e = str(a("entity"));
        if (e === "allUsers" || e === "allAuthenticatedUsers") ctx.hit("XW-IAC-PUBLIC-STORAGE", a("entity")!.line, id, `entity ${e}`);
        break;
      }
      case "google_compute_firewall": {
        const dirn = (str(a("direction")) ?? "INGRESS").toUpperCase();
        if (dirn !== "INGRESS" || isTrue(a("disabled")) || !strs(a("source_ranges")).some(isAnySource)) break;
        for (const al of items(a("allow"))) {
          const proto = (str(field(al, "protocol")) ?? "").toLowerCase();
          if (proto !== "tcp" && proto !== "all") continue;
          const ports = strs(field(al, "ports"));
          const ranges = proto === "all" || !field(al, "ports") ? [[0, 65535] as [number, number]] : ports.map(portRange).filter((x): x is [number, number] => !!x);
          const port = ranges.map((rg) => adminPortIn(rg[0], rg[1])).find((p) => p !== undefined);
          if (port !== undefined) { ctx.hit("XW-IAC-OPEN-ADMIN-PORT", a("source_ranges")!.line, id, `port ${port}`); break; }
        }
        break;
      }
      case "google_sql_database_instance": {
        const ipc = field(items(a("settings"))[0], "ip_configuration");
        for (const n of items(field(items(ipc)[0], "authorized_networks"))) {
          const v = str(field(n, "value"));
          if (v && isAnySource(v)) {
            const ver = (str(a("database_version")) ?? "").toUpperCase();
            const port = ver.startsWith("POSTGRES") ? 5432 : ver.startsWith("SQLSERVER") ? 1433 : 3306;
            ctx.hit("XW-IAC-OPEN-ADMIN-PORT", field(n, "value")!.line, id, `port ${port} (authorised network)`);
            break;
          }
        }
        break;
      }
      case "google_compute_backend_service": {
        const scheme = (str(a("load_balancing_scheme")) ?? "EXTERNAL").toUpperCase();
        if ((scheme === "EXTERNAL" || scheme === "EXTERNAL_MANAGED") && !a("security_policy") && !a("edge_security_policy")) {
          if (noConclude) ctx.note(r.line, "waf_not_concluded");
          else ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", r.line, id, "external backend service with no Cloud Armor policy");
        }
        break;
      }
      case "google_cloud_run_v2_service": case "google_cloud_run_service": {
        const tpl = items(a("template"))[0];
        const containers = r.type === "google_cloud_run_service" ? items(field(items(field(tpl, "spec"))[0], "containers")) : items(field(tpl, "containers"));
        for (const c of containers) { const l = secretInPairs(field(c, "env")); if (l) { ctx.hit("XW-IAC-PLAIN-SECRET", l, id, `in ${r.type}.template.containers.env`); break; } }
        break;
      }
      case "google_cloudfunctions_function": {
        const l = secretInMap(a("environment_variables"));
        if (l) ctx.hit("XW-IAC-PLAIN-SECRET", l, id, "in google_cloudfunctions_function.environment_variables");
        break;
      }
      case "google_cloudfunctions2_function": {
        const l = secretInMap(field(items(a("service_config"))[0], "environment_variables"));
        if (l) ctx.hit("XW-IAC-PLAIN-SECRET", l, id, "in google_cloudfunctions2_function.service_config.environment_variables");
        break;
      }
      // ---- Azure ----
      case "azurerm_storage_account":
        for (const k of ["allow_nested_items_to_be_public", "allow_blob_public_access"]) if (isTrue(a(k))) { ctx.hit("XW-IAC-PUBLIC-STORAGE", a(k)!.line, id, k); break; }
        break;
      case "azurerm_storage_container": {
        const t = str(a("container_access_type"));
        if (t === "blob" || t === "container") ctx.hit("XW-IAC-PUBLIC-STORAGE", a("container_access_type")!.line, id, `container_access_type ${t}`);
        break;
      }
      case "azurerm_network_security_rule": azRule(b, ctx, id); break;
      case "azurerm_network_security_group": for (const sr of items(a("security_rule"))) azRule(sr, ctx, id); break;
      case "azurerm_role_definition":
        for (const p of items(a("permissions"))) if (strs(field(p, "actions")).includes("*")) { ctx.hit("XW-IAC-WILDCARD-IAM", field(p, "actions")!.line, id, "actions *"); break; }
        break;
      case "azurerm_mssql_database":
        if (isFalse(a("transparent_data_encryption_enabled"))) ctx.hit("XW-IAC-UNENCRYPTED-DATA", a("transparent_data_encryption_enabled")!.line, id, "transparent_data_encryption_enabled");
        break;
      case "azurerm_application_gateway": {
        const tier = (str(field(items(a("sku"))[0], "tier")) ?? "").toLowerCase();
        const hasWaf = tier.startsWith("waf") || !!a("waf_configuration") || !!a("firewall_policy_id");
        const isPublic = items(a("frontend_ip_configuration")).some((f) => !!field(f, "public_ip_address_id"));
        if (isPublic && !hasWaf) ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", r.line, id, "application gateway");
        break;
      }
      case "azurerm_cdn_frontdoor_profile":
        if (!has("azurerm_cdn_frontdoor_security_policy")) {
          // a security policy in a followed module may target this profile: listed, never concluded either way
          if (noConclude || linkedFrontDoorPolicy) ctx.note(r.line, "waf_not_concluded");
          else ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", r.line, id, "Front Door with no security policy");
        }
        break;
      case "azurerm_linux_function_app": case "azurerm_windows_function_app": case "azurerm_linux_web_app": case "azurerm_windows_web_app":
      case "azurerm_function_app": case "azurerm_app_service": {
        const l = secretInMap(a("app_settings"));
        if (l) ctx.hit("XW-IAC-PLAIN-SECRET", l, id, `in ${r.type}.app_settings`);
        break;
      }
      case "azurerm_container_app":
        for (const c of items(field(items(a("template"))[0], "container"))) { const l = secretInPairs(field(c, "env")); if (l) { ctx.hit("XW-IAC-PLAIN-SECRET", l, id, "in azurerm_container_app.template.container.env"); break; } }
        break;
    }
  }
}

// ---- Google Cloud IAM (Google Cloud has no `*` permission: the wide grants are public members and basic roles) ----
// every `google_<thing>_iam_member` / `_iam_binding` (XW34, REVIEW-XW-PR34 finding 8: a fixed list missed Artifact
// Registry, Cloud Run and many more); a bucket grant keeps its own public-storage check below
const GCP_IAM_ANY = /^google_([a-z0-9_]{1,80})_iam_(member|binding)$/;
const gcpIamTarget = (t: string): string | undefined => { const m = GCP_IAM_ANY.exec(t); return m && m[1] !== "storage_bucket" ? m[1] : undefined; };
const BASIC_ROLES = new Set(["roles/owner", "roles/editor"]);
/** roles people grant to everyone on purpose to publish an endpoint: not a finding on a resource or in a policy document. */
const INVOKER_ROLES = new Set(["roles/run.invoker", "roles/cloudfunctions.invoker"]);
const EVERYONE = new Set(["allUsers", "allAuthenticatedUsers"]);
/** why a grant is too wide, in our words plus the role name, or "" when it is not.
 *  scope = a project / folder / organization grant · data = a grant on a secret, dataset, topic, key or service account
 *  · doc = a google_iam_policy document (its target is not known here). */
export function gcpGrant(role: string | undefined, members: string[], mode: "scope" | "data" | "doc"): string {
  const r = role === undefined ? "an unresolved role" : `role ${role.slice(0, 80)}`;
  const everyone = members.find((m) => EVERYONE.has(m.trim()));
  const domain = members.some((m) => m.trim().startsWith("domain:"));
  const basic = role !== undefined && BASIC_ROLES.has(role);
  // the invoker exception holds for a resource grant and a policy document only (a public Cloud Run service / function
  // is granted exactly this way); on a project, folder or organization it opens every service there: flagged (XW34B)
  if (everyone && (mode === "scope" || role === undefined || !INVOKER_ROLES.has(role))) return `${r} granted to ${everyone.trim()}${mode === "scope" ? " on the whole project, folder or organization" : ""}`;
  if (basic && domain && mode !== "data") return `${r} granted to a whole domain`;
  return "";
}

const OLD_CF_TLS = new Set(["SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"]);
const S3_DOMAIN = /\.s3[.-][a-z0-9.-]{0,40}amazonaws\.com/;

function awsRule(r: Value, cidrs: string[], protocol: string | undefined, ctx: Ctx, id: string): void {
  if (!cidrs.some(isAnySource)) return;
  const p = (protocol ?? "").toLowerCase();
  let port: number | undefined;
  if (p === "-1" || p === "all") port = adminPortIn(0, 65535);
  else if (p === "tcp" || p === "6") { const a = num(field(r, "from_port")), b = num(field(r, "to_port")); if (a !== undefined && b !== undefined) port = adminPortIn(a, b); }
  if (port !== undefined) ctx.hit("XW-IAC-OPEN-ADMIN-PORT", (field(r, "cidr_blocks") ?? field(r, "cidr_ipv4") ?? field(r, "ipv6_cidr_blocks") ?? field(r, "cidr_ipv6") ?? r).line, id, `port ${port}${p === "-1" || p === "all" ? " (all ports)" : ""}`);
}

function azRule(r: Value, ctx: Ctx, id: string): void {
  if ((str(field(r, "direction")) ?? "").toLowerCase() !== "inbound" || (str(field(r, "access")) ?? "").toLowerCase() !== "allow") return;
  const src = [...strs(field(r, "source_address_prefix")), ...strs(field(r, "source_address_prefixes"))];
  if (!src.some(isAnySource)) return;
  const proto = (str(field(r, "protocol")) ?? "*").toLowerCase();
  if (proto !== "*" && proto !== "tcp") return;
  for (const s of [...strs(field(r, "destination_port_range")), ...strs(field(r, "destination_port_ranges"))]) {
    const rg = portRange(s);
    const port = rg ? adminPortIn(rg[0], rg[1]) : undefined;
    if (port !== undefined) { ctx.hit("XW-IAC-OPEN-ADMIN-PORT", (field(r, "source_address_prefix") ?? r).line, id, `port ${port}`); return; }
  }
}
