/**
 * CloudFormation (YAML / JSON), SAM, and CDK output (`cdk.out/*.template.json`). Resources are read from `Resources`;
 * intrinsics (`!Ref`, `!Sub`, `{"Ref": ...}`, `{"Fn::...": ...}`) are references, never evaluated.
 * A WAF finding is concluded per template only when every WebACLAssociation in it points at a known resource.
 */
import { Ctx, publicPrincipalLine, refTokens, secretInMap, secretInPairs, wildcardStatementLine } from "./ctx.ts";
import { adminPortIn, field, fieldCI, isAnySource, isFalse, items, jsonLineOf, num, str, type Value } from "./model.ts";

export function looksLikeCfn(v: Value): boolean {
  if (v.k !== "obj") return false;
  if (v.entries.has("AWSTemplateFormatVersion")) return true;
  const r = v.entries.get("Resources");
  if (!r || r.k !== "obj") return false;
  for (const x of r.entries.values()) { const t = str(field(x, "Type")); if (t && /^(AWS|Custom)::/.test(t)) return true; }
  return false;
}

const isIntrinsic = (v: Value | undefined) => !!v && (v.k === "unknown" || (v.k === "obj" && v.entries.size === 1 && [...v.entries.keys()].every((k) => k === "Ref" || k.startsWith("Fn::"))));
const plain = (v: Value | undefined) => (isIntrinsic(v) ? undefined : v);

export function checkCfn(root: Value, ctx: Ctx, text: string | null): void {
  const res = field(root, "Resources");
  if (!res || res.k !== "obj") return;
  let cursor = 0; // resources come in file order: search onward, so lines cost one pass per file
  const lineFor = (id: string, r: Value) => { if (text === null) return r.line; const h = jsonLineOf(text, `"${id}"`, cursor); cursor = h.at + 1; return h.line; };
  const entries: { id: string; type: string; p: Value | undefined; line: number }[] = [];
  for (const [id, r] of res.entries) {
    ctx.budget.spend();
    const type = str(field(r, "Type"));
    if (type) entries.push({ id, type, p: field(r, "Properties"), line: lineFor(id, r) });
  }
  const wafTargets: Set<string>[] = [];
  let wafUnresolved = false;
  const known = new Set(entries.map((e) => e.id));
  for (const e of entries) if (e.type === "AWS::WAFv2::WebACLAssociation" || e.type === "AWS::WAFRegional::WebACLAssociation") {
    const t = refTokens(fieldCI(e.p, "ResourceArn"), ctx.budget);
    if (![...t].some((x) => known.has(x))) wafUnresolved = true;
    wafTargets.push(t);
  }
  const attached = (id: string) => wafTargets.some((t) => t.has(id));

  for (const { id, type, p, line } of entries) {
    const name = `${type} ${id}`;
    switch (type) {
      case "AWS::S3::Bucket": {
        const acl = str(plain(fieldCI(p, "AccessControl")));
        if (acl === "PublicRead" || acl === "PublicReadWrite") ctx.hit("XW-IAC-PUBLIC-STORAGE", line, name, `AccessControl ${acl}`);
        const pab = fieldCI(p, "PublicAccessBlockConfiguration");
        for (const k of ["BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"]) {
          if (isFalse(fieldCI(pab, k))) { ctx.hit("XW-IAC-PUBLIC-STORAGE", line, name, "public access block turned off"); break; }
        }
        break;
      }
      case "AWS::S3::BucketPolicy": {
        const l = publicPrincipalLine(fieldCI(p, "PolicyDocument"));
        if (l) ctx.hit("XW-IAC-PUBLIC-STORAGE", text === null ? l : line, name, "bucket policy allows anyone");
        break;
      }
      case "AWS::RDS::DBInstance": {
        const enc = fieldCI(p, "StorageEncrypted");
        const inherits = ["DBClusterIdentifier", "SourceDBInstanceIdentifier", "DBSnapshotIdentifier", "KmsKeyId", "SourceDBInstanceAutomatedBackupsArn"].some((k) => fieldCI(p, k));
        const engine = (str(fieldCI(p, "Engine")) ?? "").toLowerCase();
        if (isFalse(enc) || (!enc && !inherits && !engine.startsWith("aurora"))) ctx.hit("XW-IAC-UNENCRYPTED-DATA", line, name, "StorageEncrypted");
        break;
      }
      case "AWS::RDS::DBCluster": {
        const enc = fieldCI(p, "StorageEncrypted");
        const inherits = ["SnapshotIdentifier", "SourceDBClusterIdentifier", "KmsKeyId"].some((k) => fieldCI(p, k)) || (str(fieldCI(p, "EngineMode")) ?? "").toLowerCase() === "serverless";
        if (isFalse(enc) || (!enc && !inherits)) ctx.hit("XW-IAC-UNENCRYPTED-DATA", line, name, "StorageEncrypted");
        break;
      }
      case "AWS::EC2::Volume": case "AWS::EFS::FileSystem":
        if (isFalse(fieldCI(p, "Encrypted"))) ctx.hit("XW-IAC-UNENCRYPTED-DATA", line, name, "Encrypted");
        break;
      case "AWS::ElastiCache::ReplicationGroup":
        if (isFalse(fieldCI(p, "AtRestEncryptionEnabled"))) ctx.hit("XW-IAC-UNENCRYPTED-DATA", line, name, "AtRestEncryptionEnabled");
        break;
      case "AWS::EC2::SecurityGroup":
        for (const r of items(fieldCI(p, "SecurityGroupIngress"))) sgRule(r, ctx, r.line || line, name);
        break;
      case "AWS::EC2::SecurityGroupIngress":
        if (p) sgRule(p, ctx, line, name);
        break;
      case "AWS::IAM::Policy": case "AWS::IAM::ManagedPolicy": {
        const l = wildcardStatementLine(fieldCI(p, "PolicyDocument"));
        if (l) ctx.hit("XW-IAC-WILDCARD-IAM", text === null ? l : line, name);
        break;
      }
      case "AWS::IAM::Role": case "AWS::IAM::User": case "AWS::IAM::Group":
        for (const pol of items(fieldCI(p, "Policies"))) {
          const l = wildcardStatementLine(fieldCI(pol, "PolicyDocument"));
          if (l) { ctx.hit("XW-IAC-WILDCARD-IAM", text === null ? l : line, name); break; }
        }
        break;
      case "AWS::ElasticLoadBalancingV2::LoadBalancer": {
        const scheme = fieldCI(p, "Scheme");
        const lbType = fieldCI(p, "Type");
        const publicLb = (!scheme || str(scheme) === "internet-facing") && (!lbType || str(lbType) === "application");
        if (publicLb && !attached(id)) {
          if (wafUnresolved) ctx.note(line, "waf_not_concluded");
          else ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", line, name, "internet-facing load balancer");
        }
        break;
      }
      case "AWS::ApiGateway::Stage":
        if (!attached(id)) {
          if (wafUnresolved) ctx.note(line, "waf_not_concluded");
          else ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", line, name, "API Gateway stage");
        }
        break;
      case "AWS::CloudFront::Distribution": {
        const dc = fieldCI(p, "DistributionConfig");
        if (isFalse(fieldCI(dc, "Enabled"))) break;
        const at = (v: Value | undefined) => (text === null && v ? v.line : line);
        for (const cb of [...items(fieldCI(dc, "DefaultCacheBehavior")), ...items(fieldCI(dc, "CacheBehaviors"))]) {
          const vpp = fieldCI(cb, "ViewerProtocolPolicy");
          if (str(vpp) === "allow-all") { ctx.hit("XW-IAC-PLAIN-TRANSPORT", at(vpp), name, "ViewerProtocolPolicy allow-all"); break; }
        }
        const mpv = fieldCI(fieldCI(dc, "ViewerCertificate"), "MinimumProtocolVersion");
        if (OLD_CF_TLS.has(str(mpv) ?? "")) ctx.hit("XW-IAC-PLAIN-TRANSPORT", at(mpv), name, `MinimumProtocolVersion ${str(mpv)}`);
        const acl = fieldCI(dc, "WebACLId");
        if (!acl || str(acl) === "") ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", line, name, "CloudFront distribution with no WebACLId");
        for (const o of items(fieldCI(dc, "Origins"))) {
          const s3c = fieldCI(o, "S3OriginConfig");
          const dn = str(fieldCI(o, "DomainName")) ?? "";
          const website = dn.includes("s3-website");
          const oac = fieldCI(o, "OriginAccessControlId"), oai = fieldCI(s3c, "OriginAccessIdentity");
          if ((s3c || website || S3_DOMAIN.test(dn)) && (website || ((!oac || str(oac) === "") && (!oai || str(oai) === "")))) {
            ctx.hit("XW-IAC-PUBLIC-STORAGE", at(o), name, website ? "CloudFront origin is an S3 website endpoint (the bucket must be public)" : "CloudFront S3 origin with no origin access control (the bucket must be public)");
            break;
          }
        }
        break;
      }
      case "AWS::Lambda::Function": case "AWS::Serverless::Function": {
        const l = secretInMap(field(fieldCI(p, "Environment"), "Variables"));
        if (l) ctx.hit("XW-IAC-PLAIN-SECRET", text === null ? l : line, name, `in ${type}.Environment.Variables`);
        break;
      }
      case "AWS::ECS::TaskDefinition":
        for (const c of items(fieldCI(p, "ContainerDefinitions"))) {
          const l = secretInPairs(fieldCI(c, "Environment"));
          if (l) { ctx.hit("XW-IAC-PLAIN-SECRET", text === null ? l : line, name, `in ${type}.ContainerDefinitions.Environment`); break; }
        }
        break;
    }
  }
}

const OLD_CF_TLS = new Set(["SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"]);
const S3_DOMAIN = /\.s3[.-][a-z0-9.-]{0,40}amazonaws\.com/;

function sgRule(r: Value, ctx: Ctx, line: number, name: string): void {
  const src = [str(plain(fieldCI(r, "CidrIp"))), str(plain(fieldCI(r, "CidrIpv6")))].filter((s): s is string => s !== undefined);
  if (!src.some(isAnySource)) return;
  const proto = (str(fieldCI(r, "IpProtocol")) ?? String(num(fieldCI(r, "IpProtocol")) ?? "")).toLowerCase();
  let port: number | undefined;
  if (proto === "-1" || proto === "all") port = adminPortIn(0, 65535);
  else if (proto === "tcp" || proto === "6") {
    const a = num(fieldCI(r, "FromPort")), b = num(fieldCI(r, "ToPort"));
    if (a !== undefined && b !== undefined) port = adminPortIn(a, b);
  }
  if (port !== undefined) ctx.hit("XW-IAC-OPEN-ADMIN-PORT", line, name, `port ${port}${proto === "-1" || proto === "all" ? " (all ports)" : ""}`);
}
