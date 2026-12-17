/**
 * XW-MODEL: the ONE check for a model endpoint the USER chose (openai-compatible, ollama, azure-openai).
 *   • https only, except plain http to this machine's loopback (127.0.0.1, localhost, [::1]): a local model server;
 *   • no userinfo (a key must never ride in a URL), no query, no fragment; no "\", "@", whitespace, control chars
 *     or encoded "." "/" "\" in the raw value; the parsed host and path must equal the ones as written;
 *   • "localhost" is returned as 127.0.0.1 (never resolved through the hosts file or DNS);
 *   • the result is a normalised "<origin><path>" with no trailing slash; callers append their path by concatenation.
 * Error messages name the variable, never the URL (a URL can carry a token someone pasted into it).
 */
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

export function isLoopbackUrl(u: URL): boolean {
  return LOOPBACK_HOSTS.has(u.hostname);
}

export function checkUserEndpoint(raw: string, what: string, opts: { originOnly?: boolean } = {}): { url: string; loopback: boolean } {
  const r = raw.trim();
  // refused in the RAW value, before WHATWG parsing can reinterpret them: "\" (read as "/" for http(s), so
  // https://evil.com\@good.com/v1 really goes to evil.com), "@" anywhere, whitespace and control chars (WHATWG strips
  // tabs and newlines silently), and percent sequences that decode to "." "/" "\" "@" or NUL.
  if (/[\\@\s\x00-\x1f\x7f]/.test(r) || /%(?:2e|2f|5c|40|00)/i.test(r)) throw new Error(`${what} has characters that are not allowed in a model URL`);
  if (/\/\.{1,2}(?:\/|$)/.test(r.replace(/^[a-z]+:\/\/[^/]*/i, ""))) throw new Error(`${what} has a bad path`);
  let u: URL;
  try { u = new URL(r); } catch { throw new Error(`${what} is not a valid URL`); }
  if (u.username !== "" || u.password !== "") throw new Error(`${what} must not carry a user name or password (put the key in its own variable)`);
  if (u.search !== "" || u.hash !== "" || r.includes("?") || r.includes("#")) throw new Error(`${what} must not carry a query string or fragment`);
  // the host that is called must be the host as written (no reinterpretation). Fails closed on spellings WHATWG
  // rewrites: an explicit default port (:443), IDN (write the xn-- form), IPv4 shorthand (127.1), upper case is fine.
  const written = /^[a-z][a-z0-9+.-]*:\/\/([^/]*)(.*)$/i.exec(r);
  if (!written || written[1]!.toLowerCase() !== u.host) throw new Error(`${what}: the host must be written in its plain form (no default port, no shorthand)`);
  // the path that is called must be the path as written: no encoded or backslash dot segments resolved away.
  if ((written[2] === "" ? "/" : written[2]) !== u.pathname) throw new Error(`${what} has a bad path`);
  const loopback = isLoopbackUrl(u);
  if (u.protocol === "http:") {
    if (!loopback) throw new Error(`${what} must use https (plain http is allowed only for 127.0.0.1, localhost or [::1])`);
  } else if (u.protocol !== "https:") {
    throw new Error(`${what} must use https`);
  }
  const path = u.pathname.replace(/\/+$/, "");
  if (opts.originOnly && path !== "") throw new Error(`${what} must be the resource's base URL only (no path)`);
  if (path.split("/").some((seg) => seg === "." || seg === "..") || path.includes("//")) throw new Error(`${what} has a bad path`);
  // "localhost" is trusted by NAME only here: it is rewritten to 127.0.0.1 so it is never resolved (hosts file, DNS).
  const origin = u.hostname === "localhost" ? `${u.protocol}//127.0.0.1${u.port ? `:${u.port}` : ""}` : u.origin;
  return { url: origin + path, loopback };
}
