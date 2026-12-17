/**
 * .NET manifests (*.csproj) -> NuGet package ids (local only) -> the existing dependency TAGS, and the app-level facts.
 * Reads `<PackageReference Include="…">` / `Update="…"`, `<FrameworkReference Include="Microsoft.AspNetCore.App">` and
 * the project SDK. No XML library: a small attribute reader that only looks for package ids. Every output is an enum
 * member or a tag from a fixed list; nothing read is copied out.
 */
import type { RepoFile } from "../../files.ts";
import type { AppFacts, AuthProvider, DataStore, DeployHint } from "../../summary-v1.ts";

export interface NetManifest {
  /** NuGet ids, lower case (NuGet ids are case-insensitive). */
  packages: Set<string>;
  /** a project uses the web SDK or references ASP.NET Core. */
  web: boolean;
}

export function readCsproj(files: RepoFile[]): NetManifest {
  const packages = new Set<string>();
  let web = false;
  for (const f of files) {
    if (!/(^|\/)[^/]+\.csproj$/.test(f.path)) continue;
    const t = f.text.slice(0, 512 * 1024);
    if (/<Project\b[^>]{0,400}\bSdk\s*=\s*"Microsoft\.NET\.Sdk\.Web"/i.test(t)) web = true;
    for (const m of t.matchAll(/<(PackageReference|FrameworkReference)\b[^>]{0,600}?\b(?:Include|Update)\s*=\s*"([A-Za-z0-9][A-Za-z0-9._-]{0,200})"/g)) {
      const id = m[2].toLowerCase();
      packages.add(id);
      if (/^microsoft\.aspnetcore\./.test(id)) web = true;
    }
  }
  return { packages, web };
}

/**
 * NuGet id (lower case) -> a dependency TAG. Every value is a member of the brain's wire list (brain/schema-v1.ts DEPS,
 * filtered again by payload.ts) or of the mapper's local summary list (summary-v1.ts DEPS, filtered in map.ts); a test
 * checks it. Anything not here is never sent. (bcrypt and pg exist only in the local list: they never reach the wire.)
 * MongoDB.Driver is deliberately absent: the `mongoose` tag names a Node library, not MongoDB.
 */
export const NET_DEP_TAGS: Readonly<Record<string, string>> = {
  "stripe.net": "stripe",
  "openai": "openai", "azure.ai.openai": "openai",
  "anthropic": "anthropic", "anthropic.sdk": "anthropic",
  "mscc.generativeai": "google-ai",
  "mistral.sdk": "mistral",
  "langchain": "langchain", "langchain.core": "langchain",
  "supabase": "supabase",
  "resend": "resend", "twilio": "twilio",
  "system.identitymodel.tokens.jwt": "jsonwebtoken", "microsoft.aspnetcore.authentication.jwtbearer": "jsonwebtoken",
  "bcrypt.net-next": "bcrypt", "bcrypt.net-core": "bcrypt",
  "npgsql": "pg", "npgsql.entityframeworkcore.postgresql": "pg",
};

export function netDepTags(ids: Set<string>): string[] {
  const got = new Set<string>();
  for (const n of ids) { const t = NET_DEP_TAGS[n]; if (t) got.add(t); }
  return [...got].sort();
}

const WEB_CODE = /\bWebApplication\s*\.\s*Create(Builder|SlimBuilder|EmptyBuilder)?\s*\(|:\s*(Controller|ControllerBase)\b|\[\s*ApiController\b|\bIEndpointRouteBuilder\b/;

/** An ASP.NET Core app: the web SDK, an ASP.NET Core reference, or web code. A bare .cs file (a console app, a Unity
 *  project) is not one. */
export function netDetected(files: RepoFile[], man: NetManifest): boolean {
  if (man.web) return true;
  return files.some((f) => f.path.endsWith(".cs") && WEB_CODE.test(f.text));
}

const AUTH_PKGS = /^(microsoft\.aspnetcore\.authentication(\.[\w.]+)?|microsoft\.aspnetcore\.identity(\.[\w.]+)?|microsoft\.identity\.web(\.[\w.]+)?|system\.identitymodel\.tokens\.jwt|duende\.[\w.]+|openiddict(\.[\w.]+)?|aspnet\.security\.oauth\.[\w.]+)$/;

export function netAppFacts(files: RepoFile[], man: NetManifest, allCode: string): AppFacts {
  const p = man.packages;
  let authProvider: AuthProvider = "unknown";
  if (p.has("supabase")) authProvider = "supabase";
  else if ([...p].some((n) => AUTH_PKGS.test(n)) || /\.\s*Add(Authentication|Identity\w*|DefaultIdentity\w*)\s*[<(]/.test(allCode)) authProvider = "custom";

  let dataStore: DataStore = "unknown";
  if (p.has("supabase")) dataStore = "supabase";
  else if ([...p].some((n) => /^npgsql(\.|$)/.test(n))) dataStore = "postgres";
  else if (p.has("mongodb.driver") || p.has("mongodb.entityframeworkcore")) dataStore = "mongo";
  else if (p.has("microsoft.entityframeworkcore.sqlite") || p.has("microsoft.data.sqlite")) dataStore = "sqlite";

  let deployHint: DeployHint = "unknown";
  const paths = files.map((f) => f.path);
  if (paths.some((x) => /(^|\/)wrangler\.(toml|json|jsonc)$/.test(x))) deployHint = "cloudflare";
  else if (paths.some((x) => /(^|\/)vercel\.json$/.test(x))) deployHint = "vercel";
  else if (paths.some((x) => /(^|\/)Dockerfile$/.test(x))) deployHint = "docker";

  return { framework: "unknown", frameworkMajor: 0, auth: authProvider === "unknown" ? "unknown" : "session", authProvider, dataStore, deployHint };
}

/** Rate-limit packages: their presence means a route's "no limit" cannot be said for sure. */
export const NET_RATE_PKGS = /^(aspnetcoreratelimit(\.[\w.]+)?|threading\.ratelimiting|microsoft\.aspnetcore\.ratelimiting)$/;
