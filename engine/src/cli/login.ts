/**
 * `xwatch login`: link this terminal's sign-in approval to the Xtarwall console account with the device flow, storing nothing on this machine (RFC 8628 style).
 *
 *   1. POST <console>/api/leads/device/start with {"product":"xwatch"} and nothing else: no email, no git config, no
 *      hostname, no user name, no MAC address, no install id. Nothing about this machine is read or sent.
 *   2. Print the sign-in page, always <console>/auth/device (the console's verification_uri is ignored), and the short
 *      code. Never a link that carries the code: a one-click link makes a phished approval easy, so the code is always
 *      typed by hand on the page.
 *   3. POST <console>/api/leads/device/poll with {"device_code": ...} every `interval` seconds (5 more after each
 *      slow_down) until the console says approved, the code expires or is unknown.
 *   4. Print the console's notice and Privacy Policy link. Nothing is written to disk: the device code lives in memory only.
 *
 * The console is https://console.xtarwall.com unless XWATCH_CONSOLE_URL says otherwise (https only; plain http just for
 * localhost, 127.0.0.1 or [::1]).
 *
 * Exit codes: 0 signed in · 1 not signed in (not open yet, expired, unknown code, too many tries) · 2 error, off-line or bad arguments.
 */

export const LOGIN_USAGE = "usage: xwatch login   (links this terminal's sign-in approval to the console account in the browser; stores nothing on this machine; sends only the product name)";
export const DEFAULT_CONSOLE_URL = "https://console.xtarwall.com";
const DEFAULT_PRIVACY = "https://xtarwall.com/privacy/";
const PRODUCT = "xwatch";
const NAME = "XWatch";
const CMD = "xwatch login";
const ENV = "XWATCH_CONSOLE_URL";
const USER_CODE_RE = /^[A-Z]{4}-[A-Z]{4}$/;
const DEVICE_CODE_RE = /^[A-Za-z0-9_-]{20,128}$/;
const REQUEST_TIMEOUT_MS = 15_000;
const MAX_BODY = 64 * 1024;
/** One fixed user-agent in every port: never the runtime or its version. */
const USER_AGENT = "xtarwall-login/1";

export interface LoginIo { stdout: (s: string) => void; stderr: (s: string) => void }
type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body: string; signal?: AbortSignal; redirect?: "error" }) => Promise<{ status: number; body: ReadableStream<Uint8Array> | null }>;
export interface LoginSeams { fetch?: FetchLike; sleep?: (ms: number) => Promise<void>; now?: () => number }

/** Strip terminal control and bidi characters a console answer could carry, and cap the length. */
export function clean(v: unknown, max = 200): string {
  return typeof v === "string" ? v.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, "").slice(0, max) : "";
}

/** The console origin from the environment: https, or plain http on loopback only; never a user name or password. */
export function consoleOrigin(env: { [k: string]: string | undefined }): string | null {
  const raw = env[ENV] ?? DEFAULT_CONSOLE_URL;
  let u: URL;
  try { u = new URL(raw); } catch { return null; }
  if (u.username || u.password) return null;
  const loop = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loop)) return null;
  return u.origin;
}

/** Read at most MAX_BODY bytes of an answer, then cancel the rest: a hostile console cannot make us read more. */
async function readCapped(body: ReadableStream<Uint8Array> | null): Promise<string> {
  if (!body) return "";
  const reader = body.getReader();
  const buf = new Uint8Array(MAX_BODY);
  let n = 0;
  try {
    while (n < MAX_BODY) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const take = Math.min(value.byteLength, MAX_BODY - n);
      buf.set(value.subarray(0, take), n);
      n += take;
    }
  } finally {
    reader.cancel().catch(() => { /* already closed */ });
  }
  return new TextDecoder().decode(buf.subarray(0, n));
}
function privacyLink(v: unknown): string {
  try { const u = new URL(String(v)); if (u.protocol === "https:" && !u.username && !u.password) return clean(u.href, 300); } catch { /* fall through */ }
  return DEFAULT_PRIVACY;
}

function noticeLine(body: Record<string, unknown>): string {
  const n = clean(body.notice, 300);
  return `${n ? `${n} ` : ""}Privacy Policy: ${privacyLink(body.privacy)}\n`;
}

type Answer = { status: number; body: Record<string, unknown> };

export async function runLogin(args: string[], env: { [k: string]: string | undefined }, io: LoginIo, seams: LoginSeams = {}): Promise<number> {
  if (args.length === 1 && (args[0] === "--help" || args[0] === "-h")) { io.stdout(LOGIN_USAGE + "\n"); return 0; }
  if (args.length) { io.stderr(`${CMD}: takes no arguments. ${LOGIN_USAGE}\n`); return 2; }
  const origin = consoleOrigin(env);
  if (!origin) { io.stderr(`${CMD}: ${ENV} must be an https:// URL (plain http only for localhost, 127.0.0.1 or [::1]) with no user name. Nothing was sent.\n`); return 2; }
  const doFetch: FetchLike = seams.fetch ?? (globalThis.fetch as unknown as FetchLike);
  const sleep = seams.sleep ?? ((ms: number) => new Promise<void>((ok) => setTimeout(ok, ms)));
  const now = seams.now ?? (() => Date.now());

  const post = async (path: string, body: unknown): Promise<Answer> => {
    const res = await doFetch(`${origin}${path}`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json", "accept-encoding": "identity", "user-agent": USER_AGENT }, body: JSON.stringify(body), signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS), redirect: "error" });
    const text = await readCapped(res.body);
    let parsed: unknown = null;
    try { parsed = JSON.parse(text); } catch { parsed = null; }
    return { status: res.status, body: parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed as Record<string, unknown> : {} };
  };
  const offline = () => { io.stderr(`${CMD}: could not reach ${origin} (off-line?). Nothing was stored. Try again when you are online.\n`); return 2; };
  const notOpen = () => { io.stderr(`${CMD}: sign-in from the terminal is not open yet on ${origin}. Nothing was stored.\n`); return 1; };

  let start: Answer;
  try { start = await post("/api/leads/device/start", { product: PRODUCT }); } catch { return offline(); }
  // 404 = DH_LEADS off; 401 / 403 / 405 = a console build without these routes (its auth answers first): not open yet either
  if (start.status === 404 || start.status === 401 || start.status === 403 || start.status === 405) return notOpen();
  if (start.status === 429) { io.stderr(`${CMD}: too many sign-in attempts from this network. Try again in an hour. Nothing was stored.\n`); return 1; }
  const deviceCode = start.body.device_code, userCode = start.body.user_code;
  if (start.status !== 200 || typeof deviceCode !== "string" || !DEVICE_CODE_RE.test(deviceCode) || typeof userCode !== "string" || !USER_CODE_RE.test(userCode)) {
    io.stderr(`${CMD}: the console gave an answer this version does not understand (HTTP ${start.status}). Nothing was stored.\n`);
    return 2;
  }
  const num = (v: unknown, lo: number, hi: number, dflt: number) => (typeof v === "number" && Number.isFinite(v) ? Math.min(hi, Math.max(lo, Math.floor(v))) : dflt);
  let interval = num(start.body.interval, 1, 60, 5);
  const ttl = num(start.body.expires_in, 1, 3600, 600);
  const deadline = now() + ttl * 1000;

  io.stdout(`Sign in ${NAME} to Xtarwall. Only the product name was sent; nothing about this machine.\n`
    + `Open this page in your browser and sign in to the console:\n  ${origin}/auth/device\n`
    + `Then type this code: ${userCode}\n`
    + `The code works for ${Math.max(1, Math.round(ttl / 60))} minute(s). Never type a code someone else sent you.\n`
    + noticeLine(start.body)
    + `Waiting for you to approve in the browser (Ctrl+C to stop)...\n`);

  let misses = 0;
  for (;;) {
    await sleep(interval * 1000);
    if (now() >= deadline) { io.stderr(`${CMD}: the code expired before it was approved. Run \`${CMD}\` again. Nothing was stored.\n`); return 1; }
    let r: Answer;
    try { r = await post("/api/leads/device/poll", { device_code: deviceCode }); } catch { if (++misses >= 3) return offline(); continue; }
    const st = r.body.status;
    if (r.status === 200 && st === "approved") {
      const who = clean(r.body.email, 254) || clean(r.body.login, 100) || "your console account";
      io.stdout(`Approved: ${who} is now linked to ${NAME} in the console. Nothing was stored on this machine.\n` + noticeLine(r.body));
      return 0;
    }
    if (r.status === 200 && st === "pending") { misses = 0; continue; }
    if (r.status === 429 || (r.status === 200 && st === "slow_down")) { misses = 0; interval = Math.min(60, interval + 5); continue; }
    if (r.status === 410) { io.stderr(`${CMD}: the code expired before it was approved. Run \`${CMD}\` again. Nothing was stored.\n`); return 1; }
    if (r.status === 404) {
      if (st === "unknown") { io.stderr(`${CMD}: this code is no longer valid (already used, expired or unknown). Run \`${CMD}\` again. Nothing was stored.\n`); return 1; }
      return notOpen();
    }
    if (r.status >= 500) { if (++misses >= 3) { io.stderr(`${CMD}: the console is not answering right now (HTTP ${r.status}). Try again later. Nothing was stored.\n`); return 2; } continue; }
    io.stderr(`${CMD}: the console gave an answer this version does not understand (HTTP ${r.status}). Nothing was stored.\n`);
    return 2;
  }
}
