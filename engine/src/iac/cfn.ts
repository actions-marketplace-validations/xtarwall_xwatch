/**
 * CloudFormation (YAML / JSON), SAM, and CDK output (`cdk.out/*.template.json`). Resources are read from `Resources`;
 * intrinsics (`!Ref`, `!Sub`, `{"Ref": ...}`, `{"Fn::...": ...}`) are references, never evaluated.
 * A WAF finding is concluded per template only when every WebACLAssociation in it points at a known resource.
 */
import { Ctx, publicPrincipalLine, refTokens, secretInMap, secretInPairs, wildcardStatementLine } from "./ctx.ts";
import { adminPortIn, get, getCI, isAnySource, isFalse, items, jsonLineOf, num, str, type Value } from "./model.ts";

export function looksLikeCfn(v: Value): boolean {
  if (v.k !== "obj") return false;
  if (v.entries.has("AWSTemplateFormatVersion")) return true;
  const r = v.entries.get("Resources");
  if (!r || r.k !== "obj") return false;
  for (const x of r.entries.values()) { const t = str(get(x, "Type")); if (t && /^(AWS|Custom)::/.test(t)) return true; }
  return false;
}

const isIntrinsic = (v: Value | undefined) => !!v && (v.k === "unknown" || (v.k === "obj" && v.entries.size === 1 && [...v.entries.keys()].every((k) => k === "Ref" || k.startsWith("Fn::"))));
const plain = (v: Value | undefined) => (isIntrinsic(v) ? undefined : v);

export function checkCfn(root: Value, ctx: Ctx, text: string | null): void {
  const res = get(root, "Resources");
  if (!res || res.k !== "obj") return;
  let cursor = 0; // resources come in file order: search onward, so lines cost one pass per file
  const lineFor = (id: string, r: Value) => { if (text === null) return r.line; const h = jsonLineOf(text, `"${id}"`, cursor); cursor = h.at + 1; return h.line; };
  const entries: { id: string; type: string; p: Value | undefined; line: number }[] = [];
  for (const [id, r] of res.entries) {
    ctx.budget.spend();
    const type = str(get(r, "Type"));
    if (type) entries.push({ id, type, p: get(r, "Properties"), line: lineFor(id, r) });
  }
  const wafTargets: Set<string>[] = [];
  let wafUnresolved = false;
  const known = new Set(entries.map((e) => e.id));
  for (const e of entries) if (e.type === "AWS::WAFv2::WebACLAssociation" || e.type === "AWS::WAFRegional::WebACLAssociation") {
    const t = refTokens(getCI(e.p, "ResourceArn"), ctx.budget);
    if (![...t].some((x) => known.has(x))) wafUnresolved = true;
    wafTargets.push(t);
  }
  const attached = (id: string) => wafTargets.some((t) => t.has(id));

  for (const { id, type, p, line } of entries) {
    const name = `${type} ${id}`;
    switch (type) {
      case "AWS::S3::Bucket": {
        const acl = str(plain(getCI(p, "AccessControl")));
        if (acl === "PublicRead" || acl === "PublicReadWrite") ctx.hit("XW-IAC-PUBLIC-STORAGE", line, name, `AccessControl ${acl}`);
        const pab = getCI(p, "PublicAccessBlockConfiguration");
        for (const k of ["BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"]) {
          if (isFalse(getCI(pab, k))) { ctx.hit("XW-IAC-PUBLIC-STORAGE", line, name, "public access block turned off"); break; }
        }
        break;
      }
      case "AWS::S3::BucketPolicy": {
        const l = publicPrincipalLine(getCI(p, "PolicyDocument"));
        if (l) ctx.hit("XW-IAC-PUBLIC-STORAGE", text === null ? l : line, name, "bucket policy allows anyone");
        break;
      }
      case "AWS::RDS::DBInstance": {
        const enc = getCI(p, "StorageEncrypted");
        const inherits = ["DBClusterIdentifier", "SourceDBInstanceIdentifier", "DBSnapshotIdentifier", "KmsKeyId", "SourceDBInstanceAutomatedBackupsArn"].some((k) => getCI(p, k));
        const engine = (str(getCI(p, "Engine")) ?? "").toLowerCase();
        if (isFalse(enc) || (!enc && !inherits && !engine.startsWith("aurora"))) ctx.hit("XW-IAC-UNENCRYPTED-DATA", line, name, "StorageEncrypted");
        break;
      }
      case "AWS::RDS::DBCluster": {
        const enc = getCI(p, "StorageEncrypted");
        const inherits = ["SnapshotIdentifier", "SourceDBClusterIdentifier", "KmsKeyId"].some((k) => getCI(p, k)) || (str(getCI(p, "EngineMode")) ?? "").toLowerCase() === "serverless";
        if (isFalse(enc) || (!enc && !inherits)) ctx.hit("XW-IAC-UNENCRYPTED-DATA", line, name, "StorageEncrypted");
        break;
      }
      case "AWS::EC2::Volume": case "AWS::EFS::FileSystem":
        if (isFalse(getCI(p, "Encrypted"))) ctx.hit("XW-IAC-UNENCRYPTED-DATA", line, name, "Encrypted");
        break;
      case "AWS::ElastiCache::ReplicationGroup":
        if (isFalse(getCI(p, "AtRestEncryptionEnabled"))) ctx.hit("XW-IAC-UNENCRYPTED-DATA", line, name, "AtRestEncryptionEnabled");
        break;
      case "AWS::EC2::SecurityGroup":
        for (const r of items(getCI(p, "SecurityGroupIngress"))) sgRule(r, ctx, r.line || line, name);
        break;
      case "AWS::EC2::SecurityGroupIngress":
        if (p) sgRule(p, ctx, line, name);
        break;
      case "AWS::IAM::Policy": case "AWS::IAM::ManagedPolicy": {
        const l = wildcardStatementLine(getCI(p, "PolicyDocument"));
        if (l) ctx.hit("XW-IAC-WILDCARD-IAM", text === null ? l : line, name);
        break;
      }
      case "AWS::IAM::Role": case "AWS::IAM::User": case "AWS::IAM::Group":
        for (const pol of items(getCI(p, "Policies"))) {
          const l = wildcardStatementLine(getCI(pol, "PolicyDocument"));
          if (l) { ctx.hit("XW-IAC-WILDCARD-IAM", text === null ? l : line, name); break; }
        }
        break;
      case "AWS::ElasticLoadBalancingV2::LoadBalancer": {
        const scheme = getCI(p, "Scheme");
        const lbType = getCI(p, "Type");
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
        const dc = getCI(p, "DistributionConfig");
        if (isFalse(getCI(dc, "Enabled"))) break;
        const at = (v: Value | undefined) => (text === null && v ? v.line : line);
        for (const cb of [...items(getCI(dc, "DefaultCacheBehavior")), ...items(getCI(dc, "CacheBehaviors"))]) {
          const vpp = getCI(cb, "ViewerProtocolPolicy");
          if (str(vpp) === "allow-all") { ctx.hit("XW-IAC-PLAIN-TRANSPORT", at(vpp), name, "ViewerProtocolPolicy allow-all"); break; }
        }
        const mpv = getCI(getCI(dc, "ViewerCertificate"), "MinimumProtocolVersion");
        if (OLD_CF_TLS.has(str(mpv) ?? "")) ctx.hit("XW-IAC-PLAIN-TRANSPORT", at(mpv), name, `MinimumProtocolVersion ${str(mpv)}`);
        const acl = getCI(dc, "WebACLId");
        if (!acl || acl.k === "null" || str(acl) === "") ctx.hit("XW-IAC-PUBLIC-ENTRY-NO-WAF", line, name, "CloudFront distribution with no WebACLId");
        for (const o of items(getCI(dc, "Origins"))) {
          const s3c = getCI(o, "S3OriginConfig");
          const dn = str(getCI(o, "DomainName")) ?? "";
          const website = dn.includes("s3-website");
          const oac = getCI(o, "OriginAccessControlId"), oai = getCI(s3c, "OriginAccessIdentity");
          if ((s3c || website || S3_DOMAIN.test(dn)) && (website || ((!oac || str(oac) === "") && (!oai || str(oai) === "")))) {
            ctx.hit("XW-IAC-PUBLIC-STORAGE", at(o), name, website ? "CloudFront origin is an S3 website endpoint (the bucket must be public)" : "CloudFront S3 origin with no origin access control (the bucket must be public)");
            break;
          }
        }
        break;
      }
      case "AWS::Lambda::Function": case "AWS::Serverless::Function": {
        const l = secretInMap(get(getCI(p, "Environment"), "Variables"));
        if (l) ctx.hit("XW-IAC-PLAIN-SECRET", text === null ? l : line, name, `in ${type}.Environment.Variables`);
        break;
      }
      case "AWS::ECS::TaskDefinition":
        for (const c of items(getCI(p, "ContainerDefinitions"))) {
          const l = secretInPairs(getCI(c, "Environment"));
          if (l) { ctx.hit("XW-IAC-PLAIN-SECRET", text === null ? l : line, name, `in ${type}.ContainerDefinitions.Environment`); break; }
        }
        break;
    }
  }
}

const OLD_CF_TLS = new Set(["SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"]);
const S3_DOMAIN = /\.s3[.-][a-z0-9.-]{0,40}amazonaws\.com/;

function sgRule(r: Value, ctx: Ctx, line: number, name: string): void {
  const src = [str(plain(getCI(r, "CidrIp"))), str(plain(getCI(r, "CidrIpv6")))].filter((s): s is string => s !== undefined);
  if (!src.some(isAnySource)) return;
  const proto = (str(getCI(r, "IpProtocol")) ?? String(num(getCI(r, "IpProtocol")) ?? "")).toLowerCase();
  let port: number | undefined;
  if (proto === "-1" || proto === "all") port = adminPortIn(0, 65535);
  else if (proto === "tcp" || proto === "6") {
    const a = num(getCI(r, "FromPort")), b = num(getCI(r, "ToPort"));
    if (a !== undefined && b !== undefined) port = adminPortIn(a, b);
  }
  if (port !== undefined) ctx.hit("XW-IAC-OPEN-ADMIN-PORT", line, name, `port ${port}${proto === "-1" || proto === "all" ? " (all ports)" : ""}`);
}
