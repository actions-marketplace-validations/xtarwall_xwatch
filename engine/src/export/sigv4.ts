/**
 * AWS Signature Version 4 for the one opt-in upload (`--upload securityhub`). node:crypto only: no AWS SDK.
 * Checked against AWS's published SigV4 test suite (get-vanilla) in engine/test/export-upload.test.ts.
 */
import { createHash, createHmac } from "node:crypto";

export interface AwsCreds { accessKeyId: string; secretAccessKey: string; sessionToken?: string }

export interface SignInput {
  method: string;
  host: string;
  /** the canonical (already URI-encoded) path, e.g. /findings/import */
  path: string;
  /** the canonical query string (sorted, encoded); "" when none */
  query?: string;
  headers?: Record<string, string>;
  body: string;
  region: string;
  service: string;
  now: Date;
  creds: AwsCreds;
}

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const hmac = (k: string | Buffer, s: string) => createHmac("sha256", k).update(s, "utf8").digest();

/** 2015-08-30T12:36:00.000Z → 20150830T123600Z */
export const amzDate = (d: Date): string => d.toISOString().replace(/\.\d{3}Z$/, "Z").replace(/[-:]/g, "");

/** The signed headers (lower-case names, `host` included) plus `authorization`. */
export function signV4(i: SignInput): Record<string, string> {
  const date = amzDate(i.now);
  const day = date.slice(0, 8);
  const h: Record<string, string> = {};
  for (const [k, v] of Object.entries(i.headers ?? {})) h[k.toLowerCase()] = String(v).trim().replace(/\s+/g, " ");
  h.host = i.host;
  h["x-amz-date"] = date;
  if (i.creds.sessionToken) h["x-amz-security-token"] = i.creds.sessionToken;
  const names = Object.keys(h).sort();
  const signed = names.join(";");
  const canonical = [i.method.toUpperCase(), i.path, i.query ?? "", names.map((n) => `${n}:${h[n]}\n`).join(""), signed, sha(i.body)].join("\n");
  const scope = `${day}/${i.region}/${i.service}/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", date, scope, sha(canonical)].join("\n");
  const key = hmac(hmac(hmac(hmac(`AWS4${i.creds.secretAccessKey}`, day), i.region), i.service), "aws4_request");
  const sig = createHmac("sha256", key).update(toSign, "utf8").digest("hex");
  return { ...h, authorization: `AWS4-HMAC-SHA256 Credential=${i.creds.accessKeyId}/${scope}, SignedHeaders=${signed}, Signature=${sig}` };
}
