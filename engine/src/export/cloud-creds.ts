/**
 * The customer's OWN cloud login for the opt-in upload (`--upload`), read only when that flag is given.
 * XWatch never stores, prints or sends these anywhere but the cloud's own endpoint.
 *
 * AWS, in order: AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY (+ AWS_SESSION_TOKEN: what
 * aws-actions/configure-aws-credentials and most CI set), then static keys for AWS_PROFILE (or "default") in the shared
 * credentials / config files. Anything else (SSO, credential_process, role_arn, web identity, instance or container
 * roles) is refused with the one line that turns it into env vars: eval "$(aws configure export-credentials --format env)".
 *
 * Google, in order: GOOGLE_OAUTH_ACCESS_TOKEN / CLOUDSDK_AUTH_ACCESS_TOKEN, then the application default credentials
 * file (GOOGLE_APPLICATION_CREDENTIALS, else gcloud's application_default_credentials.json) of type service_account
 * (signed JWT) or authorized_user (refresh token). Other types (external_account / workload identity) are refused with
 * the hint to pass a token: GOOGLE_OAUTH_ACCESS_TOKEN="$(gcloud auth print-access-token)".
 */
import { readFile as fsReadFile } from "node:fs/promises";
import { homedir as osHomedir } from "node:os";
import { join } from "node:path";
import { createSign } from "node:crypto";
import type { AwsCreds } from "./sigv4.ts";

type Env = { [k: string]: string | undefined };
export type FetchFn = (url: string, init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal }) => Promise<{ status: number; ok: boolean; text(): Promise<string>; headers: { get(n: string): string | null } }>;

export class CloudCredsError extends Error {}

export interface CredDeps {
  env: Env;
  homedir?: () => string;
  readFile?: (p: string) => Promise<string>;
  fetch?: FetchFn;
  now?: Date;
  /** tests only: the Google token endpoint (never read from env or a file, so a credentials file cannot redirect it). */
  googleTokenUrl?: string;
}

const AWS_HINT = 'set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (and AWS_SESSION_TOKEN), e.g. with aws-actions/configure-aws-credentials; for SSO, roles or instance roles run: eval "$(aws configure export-credentials --format env)"';
const read = (d: CredDeps) => d.readFile ?? ((p: string) => fsReadFile(p, "utf8"));
const home = (d: CredDeps) => (d.homedir ?? osHomedir)();

/** A tiny INI reader: { section → { key → value } }. */
export function parseIni(text: string): Map<string, Map<string, string>> {
  const out = new Map<string, Map<string, string>>();
  let cur: Map<string, string> | undefined;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const sec = /^\[\s*([^\]]+?)\s*\]$/.exec(line);
    if (sec) { cur = new Map(); out.set(sec[1]!, cur); continue; }
    const eq = line.indexOf("=");
    if (cur && eq > 0) cur.set(line.slice(0, eq).trim().toLowerCase(), line.slice(eq + 1).trim());
  }
  return out;
}

const OTHER_KINDS = ["sso_session", "sso_start_url", "credential_process", "role_arn", "web_identity_token_file", "credential_source"];

export async function awsCredentials(d: CredDeps): Promise<AwsCreds> {
  const e = d.env;
  if (e.AWS_ACCESS_KEY_ID || e.AWS_SECRET_ACCESS_KEY) {
    if (!e.AWS_ACCESS_KEY_ID || !e.AWS_SECRET_ACCESS_KEY) throw new CloudCredsError(`AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must both be set (${AWS_HINT})`);
    return { accessKeyId: e.AWS_ACCESS_KEY_ID, secretAccessKey: e.AWS_SECRET_ACCESS_KEY, ...(e.AWS_SESSION_TOKEN ? { sessionToken: e.AWS_SESSION_TOKEN } : {}) };
  }
  const profile = e.AWS_PROFILE || e.AWS_DEFAULT_PROFILE || "default";
  const files: [string, string][] = [
    [e.AWS_SHARED_CREDENTIALS_FILE || join(home(d), ".aws", "credentials"), profile],
    [e.AWS_CONFIG_FILE || join(home(d), ".aws", "config"), profile === "default" ? "default" : `profile ${profile}`],
  ];
  for (const [file, section] of files) {
    const text = await read(d)(file).catch(() => undefined);
    if (text === undefined) continue;
    const s = parseIni(text).get(section);
    if (!s) continue;
    const id = s.get("aws_access_key_id"), secret = s.get("aws_secret_access_key");
    if (id && secret) return { accessKeyId: id, secretAccessKey: secret, ...(s.get("aws_session_token") ? { sessionToken: s.get("aws_session_token")! } : {}) };
    const kind = OTHER_KINDS.find((k) => s.has(k));
    if (kind) throw new CloudCredsError(`AWS profile ${profile} uses ${kind}, which XWatch does not read itself: ${AWS_HINT}`);
  }
  throw new CloudCredsError(`no AWS credentials found: ${AWS_HINT}`);
}

const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
export const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const SCOPE = "https://www.googleapis.com/auth/cloud-platform";
const G_HINT = 'set GOOGLE_OAUTH_ACCESS_TOKEN="$(gcloud auth print-access-token)", or GOOGLE_APPLICATION_CREDENTIALS to a service-account key file';

export async function googleAccessToken(d: CredDeps): Promise<string> {
  const e = d.env;
  const direct = e.GOOGLE_OAUTH_ACCESS_TOKEN || e.CLOUDSDK_AUTH_ACCESS_TOKEN;
  if (direct) return direct.trim();
  const file = e.GOOGLE_APPLICATION_CREDENTIALS || (e.APPDATA ? join(e.APPDATA, "gcloud", "application_default_credentials.json") : join(home(d), ".config", "gcloud", "application_default_credentials.json"));
  const text = await read(d)(file).catch(() => undefined);
  if (text === undefined) throw new CloudCredsError(`no Google credentials found: ${G_HINT}`);
  let j: Record<string, string>;
  try { j = JSON.parse(text); } catch { throw new CloudCredsError("the Google credentials file is not JSON"); }
  const tokenUrl = d.googleTokenUrl ?? GOOGLE_TOKEN_URL; // never the file's token_uri: a planted file must not redirect the key
  let body: string;
  if (j.type === "service_account") {
    if (!j.client_email || !j.private_key) throw new CloudCredsError("the service-account file has no client_email or private_key");
    const iat = Math.floor((d.now ?? new Date()).getTime() / 1000);
    const unsigned = `${b64u(JSON.stringify({ alg: "RS256", typ: "JWT" }))}.${b64u(JSON.stringify({ iss: j.client_email, scope: SCOPE, aud: GOOGLE_TOKEN_URL, iat, exp: iat + 3600 }))}`;
    const sig = createSign("RSA-SHA256").update(unsigned).sign(j.private_key);
    body = new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: `${unsigned}.${b64u(sig)}` }).toString();
  } else if (j.type === "authorized_user") {
    if (!j.client_id || !j.client_secret || !j.refresh_token) throw new CloudCredsError("the authorized_user file is missing client_id, client_secret or refresh_token");
    body = new URLSearchParams({ grant_type: "refresh_token", client_id: j.client_id, client_secret: j.client_secret, refresh_token: j.refresh_token }).toString();
  } else {
    throw new CloudCredsError(`Google credentials of type ${String(j.type).slice(0, 40).replace(/[^\x20-\x7e]/g, "?")} are not read by XWatch: ${G_HINT}`);
  }
  const f = d.fetch ?? (globalThis.fetch as unknown as FetchFn);
  const res = await f(tokenUrl, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body, signal: AbortSignal.timeout(30_000) });
  const out = await res.text();
  if (!res.ok) throw new CloudCredsError(`Google token request failed (HTTP ${res.status})`);
  try {
    const t = JSON.parse(out).access_token;
    if (typeof t === "string" && t) return t;
  } catch { /* fall through */ }
  throw new CloudCredsError("Google token response had no access_token");
}
