/**
 * go.mod -> module paths (local only) -> the existing dependency TAGS, and the app-level facts. A small line reader for
 * `require x vN` and `require ( ... )` blocks; `// indirect` requirements are skipped (the app does not import them).
 * Every output is an enum member or a tag from a fixed list; nothing read is copied out.
 */
import type { RepoFile } from "../../files.ts";
import type { AppFacts, AuthProvider, DataStore, DeployHint } from "../../summary-v1.ts";

/** module path without a trailing major-version element (`github.com/stripe/stripe-go/v81` -> `github.com/stripe/stripe-go`). */
export function baseModule(path: string): string {
  return path.trim().replace(/\/v[0-9]+$/, "");
}

export function readGoMod(files: RepoFile[]): Set<string> {
  const out = new Set<string>();
  for (const f of files) {
    if (!/(^|\/)go\.mod$/.test(f.path)) continue;
    let inBlock = false;
    for (const raw of f.text.split("\n").slice(0, 5000)) {
      const indirect = /\/\/\s*indirect\b/.test(raw);
      const l = raw.replace(/\/\/.*$/, "").trim();
      if (!l) continue;
      if (inBlock) {
        if (l.startsWith(")")) { inBlock = false; continue; }
        const m = /^([\w.~\-/]+)\s+v\S+/.exec(l);
        if (m && !indirect) out.add(baseModule(m[1]));
        continue;
      }
      if (/^require\s*\($/.test(l)) { inBlock = true; continue; }
      const one = /^require\s+([\w.~\-/]+)\s+v\S+/.exec(l);
      if (one && !indirect) out.add(baseModule(one[1]));
    }
  }
  return out;
}

/**
 * Go module path (major version stripped) -> a dependency TAG. Every value is a member of the mapper's summary list
 * (summary-v1.ts DEPS, filtered again in map.ts and by the payload builder); a test checks it. Anything not here is never
 * sent. (bcrypt and pg exist only in the local list: they never reach the wire.)
 */
export const GO_DEP_TAGS: Readonly<Record<string, string>> = {
  "github.com/stripe/stripe-go": "stripe",
  "github.com/PaddleHQ/paddle-go-sdk": "paddle",
  "github.com/sashabaranov/go-openai": "openai", "github.com/openai/openai-go": "openai",
  "github.com/anthropics/anthropic-sdk-go": "anthropic", "github.com/liushuangls/go-anthropic": "anthropic",
  "github.com/supabase-community/supabase-go": "supabase",
  "github.com/golang-jwt/jwt": "jsonwebtoken", "github.com/dgrijalva/jwt-go": "jsonwebtoken",
  "github.com/jackc/pgx": "pg", "github.com/lib/pq": "pg",
};

export function goDepTags(mods: Set<string>): string[] {
  const got = new Set<string>();
  for (const m of mods) { const t = GO_DEP_TAGS[m]; if (t) got.add(t); }
  return [...got].sort();
}

/** Web frameworks the Go pack reads, by module path (major version stripped). */
export const GO_FRAMEWORK_MODS: Readonly<Record<string, "gin" | "chi" | "echo" | "fiber">> = {
  "github.com/gin-gonic/gin": "gin",
  "github.com/go-chi/chi": "chi",
  "github.com/labstack/echo": "echo",
  "github.com/gofiber/fiber": "fiber",
};

const AUTH_MODS = /^(github\.com\/golang-jwt\/jwt|github\.com\/dgrijalva\/jwt-go|github\.com\/go-chi\/jwtauth|github\.com\/labstack\/echo-jwt|github\.com\/gofiber\/contrib\/jwt|github\.com\/appleboy\/gin-jwt|github\.com\/auth0\/go-jwt-middleware|github\.com\/gorilla\/sessions|github\.com\/alexedwards\/scs|github\.com\/coreos\/go-oidc|golang\.org\/x\/oauth2|github\.com\/markbates\/goth|github\.com\/lestrrat-go\/jwx)$/;
/** Rate-limit modules: their presence means a route's "no limit" cannot be said for sure. */
export const GO_RATE_MODS = /^(golang\.org\/x\/time|github\.com\/go-chi\/httprate|github\.com\/ulule\/limiter|github\.com\/didip\/tollbooth|github\.com\/sethvargo\/go-limiter|github\.com\/throttled\/throttled|github\.com\/upstash\/ratelimit-go|github\.com\/go-redis\/redis_rate|github\.com\/redis\/redis_rate)$/;

export function goAppFacts(files: RepoFile[], mods: Set<string>): AppFacts {
  let authProvider: AuthProvider = "unknown";
  if (mods.has("github.com/supabase-community/supabase-go")) authProvider = "supabase";
  else if ([...mods].some((m) => AUTH_MODS.test(m))) authProvider = "custom";

  let dataStore: DataStore = "unknown";
  if (mods.has("github.com/supabase-community/supabase-go")) dataStore = "supabase";
  else if (["github.com/jackc/pgx", "github.com/lib/pq", "gorm.io/driver/postgres"].some((m) => mods.has(m))) dataStore = "postgres";
  else if (["go.mongodb.org/mongo-driver"].some((m) => mods.has(m))) dataStore = "mongo";
  else if (["github.com/mattn/go-sqlite3", "modernc.org/sqlite", "gorm.io/driver/sqlite", "github.com/glebarez/sqlite"].some((m) => mods.has(m))) dataStore = "sqlite";

  let deployHint: DeployHint = "unknown";
  const paths = files.map((f) => f.path);
  if (paths.some((p) => /(^|\/)wrangler\.(toml|json|jsonc)$/.test(p))) deployHint = "cloudflare";
  else if (paths.some((p) => /(^|\/)vercel\.json$/.test(p))) deployHint = "vercel";
  else if (paths.some((p) => /(^|\/)Dockerfile$/.test(p))) deployHint = "docker";

  return { framework: "unknown", frameworkMajor: 0, auth: authProvider === "unknown" ? "unknown" : "session", authProvider, dataStore, deployHint };
}
