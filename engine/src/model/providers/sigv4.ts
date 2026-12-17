/**
 * XW-MODEL: AWS Signature Version 4 (header signing), hand-written on node:crypto so XWatch adds no AWS SDK.
 * Algorithm: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
 * Tested against AWS's published SigV4 test suite (copy in botocore: tests/unit/auth/aws4_testsuite).
 *
 * Canonical URI: every path segment is URI-encoded AGAIN (every AWS service except S3), so a model id "a:b" that is
 * sent as /model/a%3Ab/converse is signed as /model/a%253Ab/converse.
 * Only the headers passed in (plus host and x-amz-date, and x-amz-security-token for temporary credentials) are signed.
 */
import { createHash, createHmac } from "node:crypto";

export interface AwsCredentials { accessKeyId: string; secretAccessKey: string; sessionToken?: string }

export interface SignInput {
  method: string;
  url: URL;
  /** extra headers to sign (lower- or mixed-case names), e.g. content-type. */
  headers: Record<string, string>;
  body: string;
  region: string;
  service: string;
  credentials: AwsCredentials;
  /** YYYYMMDDTHHMMSSZ (tests pin it; default now). */
  amzDate?: string;
}

const sha256hex = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const hmac = (k: Buffer | string, s: string) => createHmac("sha256", k).update(s, "utf8").digest();

/** RFC 3986 encoding (encodeURIComponent leaves !'()* alone; SigV4 does not). */
export function rfc3986(s: string): string {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

export function amzDateOf(d: Date): string {
  return d.toISOString().replace(/[:-]|\.\d{3}/g, "");
}

export function canonicalUri(pathname: string): string {
  if (pathname === "" || pathname === "/") return "/";
  return pathname.split("/").map(rfc3986).join("/");
}

export function canonicalQuery(url: URL): string {
  const pairs: [string, string][] = [];
  for (const [k, v] of url.searchParams) pairs.push([rfc3986(k), rfc3986(v)]);
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

/** returns the headers to add to the request: x-amz-date, authorization and (temporary credentials) x-amz-security-token. */
export function signV4(i: SignInput): Record<string, string> {
  const amzDate = i.amzDate ?? amzDateOf(new Date());
  if (!/^\d{8}T\d{6}Z$/.test(amzDate)) throw new Error("sigv4: bad date");
  const date = amzDate.slice(0, 8);
  const h = new Map<string, string>();
  for (const [k, v] of Object.entries(i.headers)) h.set(k.toLowerCase(), v.trim().replace(/\s+/g, " "));
  h.set("host", i.url.host);
  h.set("x-amz-date", amzDate);
  if (i.credentials.sessionToken) h.set("x-amz-security-token", i.credentials.sessionToken);
  const names = [...h.keys()].sort();
  const signedHeaders = names.join(";");
  const canonicalRequest = [
    i.method.toUpperCase(),
    canonicalUri(i.url.pathname),
    canonicalQuery(i.url),
    names.map((n) => `${n}:${h.get(n)}\n`).join(""),
    signedHeaders,
    sha256hex(i.body),
  ].join("\n");
  const scope = `${date}/${i.region}/${i.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256hex(canonicalRequest)].join("\n");
  const kSigning = hmac(hmac(hmac(hmac("AWS4" + i.credentials.secretAccessKey, date), i.region), i.service), "aws4_request");
  const signature = createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");
  const out: Record<string, string> = {
    "x-amz-date": amzDate,
    authorization: `AWS4-HMAC-SHA256 Credential=${i.credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
  if (i.credentials.sessionToken) out["x-amz-security-token"] = i.credentials.sessionToken;
  return out;
}

/** a minimal INI reader for ~/.aws/credentials: [profile] then key = value lines. credential_process / SSO are NOT run. */
export function credentialsFromIni(text: string, profile: string): AwsCredentials | undefined {
  let cur: string | undefined;
  const found: Record<string, string> = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    const sec = /^\[\s*([^\]]+?)\s*\]$/.exec(line);
    if (sec) { cur = sec[1]; continue; }
    if (cur !== profile) continue;
    const kv = /^([A-Za-z0-9_]+)\s*=\s*(.*)$/.exec(line);
    if (kv) found[kv[1]!.toLowerCase()] = kv[2]!.trim();
  }
  if (!found.aws_access_key_id || !found.aws_secret_access_key) return undefined;
  return { accessKeyId: found.aws_access_key_id, secretAccessKey: found.aws_secret_access_key, ...(found.aws_session_token ? { sessionToken: found.aws_session_token } : {}) };
}
