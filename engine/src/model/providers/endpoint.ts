/**
 * XW-MODEL: the ONE check for a model endpoint the USER chose (openai-compatible, ollama, azure-openai).
 *   • https only, except plain http to this machine's loopback (127.0.0.1, localhost, [::1]): a local model server;
 *   • no userinfo (a key must never ride in a URL), no query, no fragment;
 *   • the result is a normalised "<origin><path>" with no trailing slash; callers append their path by concatenation.
 * Error messages name the variable, never the URL (a URL can carry a token someone pasted into it).
 */
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

export function isLoopbackUrl(u: URL): boolean {
  return LOOPBACK_HOSTS.has(u.hostname);
}

export function checkUserEndpoint(raw: string, what: string, opts: { originOnly?: boolean } = {}): { url: string; loopback: boolean } {
  if (/\/\.{1,2}(?:\/|$)/.test(raw.trim().replace(/^[a-z]+:\/\/[^/]*/i, ""))) throw new Error(`${what} has a bad path`);
  let u: URL;
  try { u = new URL(raw.trim()); } catch { throw new Error(`${what} is not a valid URL`); }
  if (u.username !== "" || u.password !== "") throw new Error(`${what} must not carry a user name or password (put the key in its own variable)`);
  if (u.search !== "" || u.hash !== "" || raw.includes("?") || raw.includes("#")) throw new Error(`${what} must not carry a query string or fragment`);
  const loopback = isLoopbackUrl(u);
  if (u.protocol === "http:") {
    if (!loopback) throw new Error(`${what} must use https (plain http is allowed only for 127.0.0.1, localhost or [::1])`);
  } else if (u.protocol !== "https:") {
    throw new Error(`${what} must use https`);
  }
  const path = u.pathname.replace(/\/+$/, "");
  if (opts.originOnly && path !== "") throw new Error(`${what} must be the resource's base URL only (no path)`);
  if (path.split("/").some((seg) => seg === "." || seg === "..") || path.includes("//")) throw new Error(`${what} has a bad path`);
  return { url: u.origin + path, loopback };
}
