/**
 * composer.json -> package names (local only) -> the existing dependency TAGS, and the app-level facts. Every output is
 * an enum member or a tag from a fixed list; nothing read is copied out.
 */
import type { RepoFile } from "../../files.ts";
import type { AppFacts, AuthProvider, DataStore, DeployHint } from "../../summary-v1.ts";

export interface Composer { names: Set<string> }

export function readComposer(files: RepoFile[]): Composer {
  const names = new Set<string>();
  for (const f of files) {
    if (!/(^|\/)composer\.json$/.test(f.path)) continue;
    let j: unknown;
    try { j = JSON.parse(f.text); } catch { continue; }
    if (!j || typeof j !== "object") continue;
    for (const key of ["require", "require-dev"]) {
      const r = (j as Record<string, unknown>)[key];
      if (r && typeof r === "object" && !Array.isArray(r)) for (const n of Object.keys(r).slice(0, 2000)) if (n.length <= 214) names.add(n.toLowerCase());
    }
  }
  return { names };
}

/**
 * Composer package -> a dependency TAG. Every value is a member of the brain's wire list or of the mapper's local
 * list (a test checks it). Anything not here is never sent. Names checked on Packagist 17 Dec 2026.
 */
export const PHP_DEP_TAGS: Readonly<Record<string, string>> = {
  "stripe/stripe-php": "stripe", "laravel/cashier": "stripe",
  "laravel/cashier-paddle": "paddle", "paddlehq/paddle-php-sdk": "paddle",
  "openai-php/client": "openai", "openai-php/laravel": "openai", "openai-php/symfony": "openai",
  "anthropic-ai/sdk": "anthropic",
  "firebase/php-jwt": "jsonwebtoken", "lcobucci/jwt": "jsonwebtoken", "tymon/jwt-auth": "jsonwebtoken",
};

export function phpDepTags(names: Set<string>): string[] {
  const got = new Set<string>();
  for (const n of names) { const t = PHP_DEP_TAGS[n]; if (t) got.add(t); }
  return [...got].sort();
}

const AUTH_PKGS = /^(laravel\/(sanctum|passport|breeze|fortify|jetstream|ui|socialite)|tymon\/jwt-auth|lcobucci\/jwt|firebase\/php-jwt|symfony\/security-bundle|lexik\/jwt-authentication-bundle|league\/oauth2-server)$/;

export function phpAppFacts(files: RepoFile[], names: Set<string>, authSeen: boolean): AppFacts {
  let authProvider: AuthProvider = "unknown";
  if ([...names].some((n) => AUTH_PKGS.test(n)) || authSeen) authProvider = "custom";

  let dataStore: DataStore = "unknown";
  const dbConf = files.find((f) => /(^|\/)config\/database\.php$/.test(f.path));
  const dflt = dbConf ? /["']default["']\s{0,20}=>\s{0,20}env\(\s{0,20}["']DB_CONNECTION["']\s{0,20},\s{0,20}["'](\w{1,20})["']/.exec(dbConf.text) : null;
  if (names.has("mongodb/laravel-mongodb") || names.has("jenssegers/mongodb") || names.has("doctrine/mongodb-odm-bundle")) dataStore = "mongo";
  else if (names.has("ext-pgsql") || names.has("ext-pdo_pgsql") || dflt?.[1] === "pgsql") dataStore = "postgres";
  else if (dflt?.[1] === "sqlite") dataStore = "sqlite";

  let deployHint: DeployHint = "unknown";
  const paths = files.map((f) => f.path);
  if (paths.some((p) => /(^|\/)wrangler\.(toml|json|jsonc)$/.test(p))) deployHint = "cloudflare";
  else if (paths.some((p) => /(^|\/)vercel\.json$/.test(p))) deployHint = "vercel";
  else if (paths.some((p) => /(^|\/)Dockerfile$/.test(p))) deployHint = "docker";

  return { framework: "unknown", frameworkMajor: 0, auth: authProvider === "unknown" ? "unknown" : "session", authProvider, dataStore, deployHint };
}
