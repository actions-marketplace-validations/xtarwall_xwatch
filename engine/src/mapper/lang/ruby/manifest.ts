/**
 * Ruby manifests -> gem names (local only) -> the existing dependency TAGS, and the app-level facts.
 * Reads `Gemfile` (`gem "name"` lines) and the DEPENDENCIES section of `Gemfile.lock` (direct dependencies only: the
 * GEM `specs:` list is transitive and would tag a gem the app never chose). Every output is an enum member or a tag
 * from a fixed list; nothing read is copied out.
 */
import type { RepoFile } from "../../files.ts";
import type { AppFacts, AuthProvider, DataStore, DeployHint } from "../../summary-v1.ts";

const GEM_LINE = /^[ \t]*gem[ \t(]+["']([A-Za-z0-9][\w.-]{0,100})["']/;
const LOCK_DEP = /^  ([A-Za-z0-9][\w.-]{0,100})!?(?:[ \t]|$)/;

export function readGems(files: RepoFile[]): Set<string> {
  const out = new Set<string>();
  for (const f of files) {
    if (/(^|\/)Gemfile$/.test(f.path)) {
      for (const l of f.text.split("\n").slice(0, 5000)) { const m = GEM_LINE.exec(l); if (m) out.add(m[1].toLowerCase()); }
    } else if (/(^|\/)Gemfile\.lock$/.test(f.path)) {
      let inDeps = false;
      for (const raw of f.text.split("\n").slice(0, 20_000)) {
        const l = raw.replace(/\r$/, "");
        if (/^DEPENDENCIES\s*$/.test(l)) { inDeps = true; continue; }
        if (!inDeps) continue;
        if (!l.startsWith("  ")) { inDeps = false; continue; }
        const m = LOCK_DEP.exec(l);
        if (m) out.add(m[1].toLowerCase());
      }
    }
  }
  return out;
}

/**
 * Gem name -> a dependency TAG. Every value is a member of the brain's wire list (brain/schema-v1.ts DEPS, filtered
 * again by payload.ts) or of the mapper's local list (summary-v1.ts DEPS, filtered in map.ts); a test checks it.
 * Anything not here is never sent. (bcrypt and pg exist only in the local list: they never reach the wire.)
 */
export const RB_DEP_TAGS: Readonly<Record<string, string>> = {
  "stripe": "stripe",
  "paddle": "paddle", "paddle_billing": "paddle",
  "lemonsqueezy": "lemonsqueezy",
  "ruby-openai": "openai", "openai": "openai",
  "anthropic": "anthropic", "ruby-anthropic": "anthropic",
  "gemini-ai": "google-ai",
  "groq": "groq", "mistral-ai": "mistral",
  "langchainrb": "langchain",
  "supabase": "supabase", "supabase-rb": "supabase",
  "jwt": "jsonwebtoken",
  "resend": "resend", "twilio-ruby": "twilio",
  "bcrypt": "bcrypt",
  "pg": "pg",
};

export function rbDepTags(names: Set<string>): string[] {
  const got = new Set<string>();
  for (const n of names) { const t = RB_DEP_TAGS[n]; if (t) got.add(t); }
  return [...got].sort();
}

export interface RbLayout { rails: boolean; sinatra: boolean }

/** An app counts only on a web framework (a Gemfile alone is fastlane, CocoaPods or Jekyll in many JS / iOS repos). */
export function rbLayout(files: RepoFile[], names: Set<string>): RbLayout {
  const rb = files.filter((f) => f.path.endsWith(".rb"));
  return {
    rails: names.has("rails") || names.has("railties")
      || rb.some((f) => /(^|\/)config\/routes\.rb$/.test(f.path) && /\.routes\.draw\b/.test(f.text)),
    sinatra: names.has("sinatra") || rb.some((f) => /^[ \t]*require[ \t(]+["']sinatra(?:\/base)?["']/m.test(f.text)),
  };
}

const AUTH_GEMS = /^(devise|sorcery|clearance|rodauth|rodauth-rails|authlogic|omniauth|warden|jwt|doorkeeper|devise_token_auth|knock|bcrypt)$/;

export function rbAppFacts(files: RepoFile[], names: Set<string>): AppFacts {
  let authProvider: AuthProvider = "unknown";
  if (names.has("supabase") || names.has("supabase-rb")) authProvider = "supabase";
  else if ([...names].some((n) => AUTH_GEMS.test(n)) || files.some((f) => f.path.endsWith(".rb") && /\bhas_secure_password\b/.test(f.text))) authProvider = "custom";

  let dataStore: DataStore = "unknown";
  if (names.has("supabase") || names.has("supabase-rb")) dataStore = "supabase";
  else if (names.has("pg")) dataStore = "postgres";
  else if (names.has("mongoid") || names.has("mongo")) dataStore = "mongo";
  else if (names.has("sqlite3")) dataStore = "sqlite";

  let deployHint: DeployHint = "unknown";
  const paths = files.map((f) => f.path);
  if (paths.some((p) => /(^|\/)wrangler\.(toml|json|jsonc)$/.test(p))) deployHint = "cloudflare";
  else if (paths.some((p) => /(^|\/)vercel\.json$/.test(p))) deployHint = "vercel";
  else if (paths.some((p) => /(^|\/)Dockerfile$/.test(p))) deployHint = "docker";

  return { framework: "unknown", frameworkMajor: 0, auth: authProvider === "unknown" ? "unknown" : "session", authProvider, dataStore, deployHint };
}

/** Rate-limit gems: their presence means a route's "no limit" cannot be said for sure. */
export const RB_RATE_GEMS = /^(rack-attack|rack-throttle|ratelimit|rack-ratelimit|redis-throttle|rate_throttle_client)$/;
