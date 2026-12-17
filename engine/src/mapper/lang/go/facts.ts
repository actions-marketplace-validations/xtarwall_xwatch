/**
 * Per-route facts for Go handlers (net/http, chi, gin, echo, fiber): the same enums as the JS extractor (../../facts.ts),
 * with Go patterns. The default is "unknown"; "none" / "no" is said only when the pattern is unambiguous, because the
 * brain's rules are judged at 0 false positives (a guessed "none" becomes a false finding downstream).
 *
 * Lessons carried over from the Python pack's review: guard kinds are matched on MASKED text (a string or comment saying
 * "RequireAuth" is not a guard); an admin attribute counts only inside an `if` whose block denies; a client-supplied id
 * is never an owner check; middleware that may be conditional only blocks a "none". Patterns that need a string value
 * (SQL `WHERE user_id = $2`, `ON CONFLICT`, `"X-API-Key"`, `Role != "admin"`) are tested on `code` (strings kept).
 * Nothing matched is ever copied out.
 */
import type { Method, Segment, Touch, Tri, AuthKind } from "../../summary-v1.ts";
import { TOUCHES } from "../../summary-v1.ts";
import type { HandlerFacts } from "../../facts.ts";

export interface GoHandler {
  method: Method;
  shape: Segment[];
  segments: string[];
  /** handler func (signature + body) or the inline func literal: comment-free code and masked text. */
  code: string;
  masked: string;
  /** names / calls of middleware that certainly runs before this handler (route args, With(), Use() before the route). */
  wrapMasked: string;
  wrapCode: string;
  /** names of middleware that is certainly not a sign-in check but may limit the rate (httprate, Throttle). */
  wrapClear: string;
  /** masked text that may only BLOCK a "none": Use() after the route, prefix-scoped Use, global wraps, unresolved
   *  middleware and the bodies of middleware we could not clear. */
  weakMasked: string;
  /** import paths of the handler's file. */
  imports: string[];
  /** false when the handler body was not found (an external package, a factory, an ambiguous name). */
  bodyKnown: boolean;
}

export interface GoSignals {
  rateLimitAnywhere: boolean;
  supabaseData: boolean;
}

// ---- guards (masked text) ----
const SIG = /\bwebhook\.ConstructEvent\w*\s*\(|\bhmac\.Equal\s*\(|\bsvix\b|\b[vV]erify(Webhook|Signature)\w*\s*\(|\b[vV]alidate(Webhook|Signature)\w*\s*\(|\bwh\.Verify\s*\(/;
/** named admin guards: middleware or helper names. They count wherever they appear in the wrap, or as a call in the body. */
const ADMIN_NAMED = /\b(RequireAdmin|requireAdmin|AdminOnly|adminOnly|AdminRequired|adminRequired|MustBeAdmin|mustBeAdmin|RequireRole|requireRole|RequireSuperuser|requireSuperuser|OnlyAdmins?|onlyAdmins?)\b/;
const ADMIN_ATTR = /\b(IsAdmin|IsSuperuser|IsStaff|isAdmin|isSuperuser|isStaff)\b|\b[hH]asRole\s*\(/;
const ADMIN_ROLE = /\bRole\s*(==|!=)\s*"(admin|owner|superadmin)"|"(admin|owner|superadmin)"\s*(==|!=)\s*[\w.]*Role\b/;
const APIKEY_NAMED = /\b(RequireAPIKey|requireAPIKey|RequireApiKey|requireApiKey|APIKeyAuth|apiKeyAuth|ApiKeyAuth|VerifyAPIKey|verifyAPIKey|CheckAPIKey|checkAPIKey|ValidateAPIKey|validateAPIKey)\b|\bkeyauth\.New\s*\(|\bmiddleware\.KeyAuth\w*\s*\(/;
const SESSION_NAMED = /\b(RequireAuth|requireAuth|AuthRequired|authRequired|RequireUser|requireUser|RequireLogin|requireLogin|LoginRequired|loginRequired|RequireSession|requireSession|EnsureAuth\w*|ensureAuth\w*|MustAuth\w*|mustAuth\w*|Authenticated|IsAuthenticated|isAuthenticated|WithAuth|withAuth|AuthMiddleware|authMiddleware|JWTMiddleware|jwtMiddleware|VerifyToken|verifyToken|VerifyJWT|verifyJWT)\b|\bjwtauth\.(Verifier|Authenticator)\w*\s*\(?|\bechojwt\.(JWT|WithConfig)\s*\(|\bmiddleware\.JWT\w*\s*\(|\bjwtware\.New\s*\(|\bgin\.BasicAuth\w*\s*\(|\bmiddleware\.BasicAuth\w*\s*\(|\bbasicauth\.New\s*\(|\bjwt\.Parse\w*\s*\(|\.MiddlewareFunc\s*\(\s*\)/;
/** after an `if` header: the block denies (401 / 403 written, aborted, an error returned). */
const DENY = /\bStatusUnauthorized\b|\bStatusForbidden\b|\b40[13]\b|\bAbortWithStatus\w*\s*\(|\bErrUnauthorized\b|\bErrForbidden\b|\bNewHTTPError\s*\(/;
/** Anything that MAY be a sign-in check: blocks a "none". */
const AUTHISH_WRAP = /\b\w*(auth|Auth|login|Login|session|Session|token|Token|verify|Verify|permission|Permission|role|Role|guard|Guard|protect|Protect|admin|Admin|jwt|JWT|user|User|secure|Secure|key|Key|Bearer|bearer|claims|Claims|access|Access)\w*\b/;
const AUTHISH_BODY = /\b\w*(auth|Auth|login|Login|session|Session|token|Token|jwt|JWT|verify|Verify|permission|Permission|role|Role|guard|Guard|protect|Protect|admin|Admin|claims|Claims|principal|Principal|currentUser|CurrentUser|UserFrom|userFrom|FromContext)\w*\s*\(|\.Context\(\)\.Value\s*\(|\b(c|ctx)\.(Get|MustGet|Locals|GetString|Value)\s*\(|\.Header\.Get\s*\(|\.GetHeader\s*\(|\.Cookie\s*\(|\.BasicAuth\s*\(|\b40[13]\b|\bStatus(Unauthorized|Forbidden)\b/;

// ---- touches ----
const MONEY_CALL = /\bstripe\.\w+|\bpaddle\.\w+|\b(PaymentIntents|Charges|Refunds|Subscriptions|CheckoutSessions)\.(New|Create|Update|Cancel|Capture)\b/;
const CREDITS = /\b[cC]redits?\b|\bCreditBalance\b|\b[bB]alance\b|\b[qQ]uota\b|\bRemainingCredits\b|\bTokensRemaining\b/;
const AI = /\bCreateChatCompletion\w*\s*\(|\bCreateCompletion\w*\s*\(|\.Chat\.Completions\.New\w*\s*\(|\.Messages\.New\w*\s*\(|\.Responses\.New\w*\s*\(|\bGenerateContent\w*\s*\(|\bCreateMessage\w*\s*\(/;
const AI_HOST = /api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com/;
const AI_IMPORT = /^(github\.com\/sashabaranov\/go-openai|github\.com\/openai\/openai-go|github\.com\/anthropics\/anthropic-sdk-go|github\.com\/liushuangls\/go-anthropic|github\.com\/google\/generative-ai-go|google\.golang\.org\/genai|github\.com\/tmc\/langchaingo)(\/|$)/;
const PERSONAL = /\b(Email|Emails|Phone|PhoneNumber|Address|DateOfBirth|DOB|SSN|Birthday|FullName|FirstName|LastName|Profile|email|phone|address|dateOfBirth|ssn|birthday|fullName|firstName|lastName)\b/;
const PERSONAL_SQL = /\b(from|join|into|update)\s+["`]?(users?|accounts|customers?|profiles?|members|people|persons|contacts|patients|employees|clients|students)\b|\b(email|phone|date_of_birth|ssn|full_name|first_name|last_name|address)\b/i;
const PERSONAL_SEGMENT = /^(users?|accounts?|customers?|profiles?|members?|people|persons?|contacts?|patients?|employees?|clients?|students?)$/;
const PERSONAL_MODEL = /&?\b(models\.)?(User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee|Student)\s*\{|\[\](models\.)?(User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee|Student)\b/;
const CREDS = /\b(password|Password|PasswordHash|passwordHash|HashedPassword|hashedPassword|bcrypt|argon2|APIKey|ApiKey|apiKey|APIKeys|ClientSecret|clientSecret|ResetToken|resetToken|RefreshToken|refreshToken|PrivateKey|privateKey)\b/;
const UPLOAD = /\.FormFile\s*\(|\.MultipartForm\s*\(|\.ParseMultipartForm\s*\(|\.MultipartReader\s*\(|\.SaveUploadedFile\s*\(|\.SaveFile\s*\(|\bPutObject\w*\s*\(|\.Upload\s*\(/;

// ---- data access, input, rate, idempotency ----
const DB_BY_ID = /\.(QueryRow|QueryRowContext|Query|QueryContext|Exec|ExecContext|Get|Select|GetContext|SelectContext)\s*\(\s*(ctx\s*,\s*|r\.Context\(\)\s*,\s*|c\.Request\.Context\(\)\s*,\s*)?"|\.(First|Find|Take|Delete|Updates?|Save)\s*\(|\.Where\s*\(\s*"|\.(FindOne|FindOneAndUpdate|FindOneAndDelete|DeleteOne|UpdateOne|FindByID)\s*\(/;
const PARAM_READ = /\bchi\.URLParam\w*\s*\(|\b(c|ctx)\.(Param|Params|ParamsInt)\s*\(|\.PathValue\s*\(|\bmux\.Vars\s*\(/;
const VALIDATES = /\.Validate\w*\s*\(|\bvalidate\.Struct\w*\s*\(|\bvalidator\.New\s*\(|\bShouldBind\w*\s*\(|\.BindJSON\s*\(|\.BindQuery\s*\(|\bMustBind\w*\s*\(|\bvalidation\.ValidateStruct\s*\(/;
const READS_INPUT = /\bjson\.NewDecoder\s*\(\s*\w+\.Body\s*\)|\bio\.ReadAll\s*\(\s*\w+\.Body\s*\)|\.(FormValue|PostFormValue|ParseForm)\s*\(|\.BodyParser\s*\(|\b(c|ctx)\.(Bind|Query|QueryParam|FormValue|PostForm|DefaultQuery|Body|GetRawData)\s*\(|\.URL\.Query\s*\(|\bjson\.Unmarshal\s*\(/;
const RATE = /\b\w*([rR]ate[lL]imit)\w*\b|\b[lL]imiter\b|\bhttprate\.|\btollbooth\.|\brate\.NewLimiter\s*\(|\bThrottle\w*\s*\(/;
const IDEMP = /[iI]dempotency|ON CONFLICT|\bOnConflict\b|\bFirstOrCreate\s*\(|\bprocessed_?[eE]vents?\b|\b[aA]lreadyProcessed\b|\b[iI]sDuplicate\b|\b[dD]edupe\w*\b|\bINSERT\s+IGNORE\b/;

export const GO_RATE_ANYWHERE = RATE;

/** Names of middleware that cannot be a sign-in check (loggers, recovery, CORS, compression, request ids ...). */
export const CLEAR_MW = /^(middleware\.)?(Logger|Recoverer|Recovery|RequestID|RealIP|CleanPath|StripSlashes|RedirectSlashes|Compress|Gzip|GzipWithConfig|CORS|CORSWithConfig|Timeout|Heartbeat|NoCache|Throttle|ThrottleBacklog|SetHeader|AllowContentType|AllowContentEncoding|ContentCharset|GetHead|URLFormat|Profiler|BodyLimit|Decompress|Secure|SecureWithConfig|RemoveTrailingSlash|AddTrailingSlash|MethodOverride|Static|Rewrite|Proxy|LoggerWithConfig|RecoverWithConfig|RequestLogger\w*|ContextTimeout\w*)$|^(gin\.)?(Logger|Recovery|LoggerWithConfig|CustomRecovery\w*)$|^(cors|logger|recover|compress|requestid|etag|favicon|helmet|pprof|healthcheck|timeout)\.New$|^(handlers\.)?(LoggingHandler|CombinedLoggingHandler|CompressHandler|RecoveryHandler|ProxyHeaders|CORS)$|^(httprate)\.\w+$|^(cors\.Default|cors\.AllowAll|cors\.Handler)$/;

export function goHandlerFacts(h: GoHandler, sig: GoSignals): HandlerFacts {
  const masked = h.masked;
  const scanMasked = masked + "\n" + h.wrapMasked;
  const scanCode = h.code + "\n" + h.wrapCode;
  const tags = new Set(h.shape.filter((s) => s.startsWith("lit:")).map((s) => s.slice(4)));
  const weakBlocks = /\S/.test(h.weakMasked);

  const ids0 = identities(masked);
  let guard: AuthKind = "unknown";
  if (SIG.test(scanMasked)) guard = "signature";
  else if (ADMIN_NAMED.test(scanMasked) || inCheck(masked, h.code, (m, c) => ADMIN_ATTR.test(m) || ADMIN_ROLE.test(c))) guard = "admin";
  else if (APIKEY_NAMED.test(scanMasked) || inCheck(masked, h.code, (_m, c) => /"x-api-key"/i.test(c))) guard = "api_key";
  else if (SESSION_NAMED.test(scanMasked) || (ids0.length > 0 && inCheck(masked, h.code, (m) => ids0.some((id) => new RegExp(`\\b${id}\\b`).test(m))))) guard = "session";
  else if (h.bodyKnown && !weakBlocks && !AUTHISH_WRAP.test(h.wrapMasked) && !AUTHISH_BODY.test(masked) && !ADMIN_ATTR.test(masked)) guard = "none";

  const t = new Set<Touch>();
  const stripeImported = h.imports.some((p) => /^github\.com\/stripe\/stripe-go(\/|$)/.test(p));
  if (MONEY_CALL.test(masked) || (stripeImported && stripeSubCall(masked, h.imports)) || tags.has("billing")) t.add("money");
  if (CREDITS.test(masked)) t.add("credits");
  if (AI.test(masked) || AI_HOST.test(h.code) || (h.imports.some((s) => AI_IMPORT.test(s)) && /\b(openai|anthropic|genai|client|Client|llm|model)\b/.test(masked) && /\.(New|Create|Generate|Stream)\w*\s*\(/.test(masked))) t.add("ai_call");
  const dbAccess = DB_BY_ID.test(masked);
  const personalPath = h.segments.some((seg) => !/^[:{*]/.test(seg) && seg.toLowerCase().split(/[-_.~]+/).some((w) => PERSONAL_SEGMENT.test(w)));
  if (PERSONAL.test(masked) || PERSONAL_MODEL.test(masked) || sqlText(h.code, masked, PERSONAL_SQL) || (dbAccess && personalPath)) t.add("personal_data");
  if (CREDS.test(masked)) t.add("credentials");
  if (guard === "admin" || tags.has("admin")) t.add("admin");
  if (UPLOAD.test(masked) || tags.has("upload")) t.add("upload");
  if (guard === "signature" || tags.has("webhook")) t.add("webhook");
  const touches = TOUCHES.filter((x) => t.has(x));

  // owner: "yes" only when an owner key is compared to / filtered by the SIGNED-IN identity (a value taken from the
  // request context that middleware filled). A path, query or body id is the id being asked for: never "yes".
  let ownerCheck: Tri = "unknown";
  const ids = identities(masked);
  if (ids.length && ownerScoped(h.code, masked, ids)) ownerCheck = "yes";
  else if (OWNER_MENTION.test(h.code)) ownerCheck = "unknown";
  else if (h.bodyKnown && PARAM_READ.test(masked) && dbAccess && !(sig.supabaseData && /\.From\s*\(/.test(masked))
    && guard !== "signature" && guard !== "api_key" && guard !== "admin") ownerCheck = "no";

  let validatesInput: Tri = "unknown";
  if (VALIDATES.test(scanMasked) || /`[^`\n]*\b(binding|validate):"[^"]*required/.test(h.code)) validatesInput = "yes";
  else if (h.bodyKnown && READS_INPUT.test(masked)) validatesInput = "no";

  let rateLimited: Tri = "unknown";
  if (RATE.test(scanMasked) || RATE.test(h.wrapClear)) rateLimited = "yes";
  else if (!sig.rateLimitAnywhere) rateLimited = "no";

  let idempotency: Tri = "unknown";
  if (IDEMP.test(scanCode)) idempotency = "yes";
  else if (h.bodyKnown && h.method === "POST" && (t.has("money") || t.has("credits") || t.has("webhook"))) idempotency = "no";

  return { guard, ownerCheck, touches, validatesInput, rateLimited, idempotency, clientOnlyCheck: "unknown" };
}

/** a call into a stripe-go subpackage the file imports (`paymentintent.New`, `charge.New`, `session.New` from
 *  checkout/session): gated on the import, so gorilla/sessions' `session.New` is not money. */
function stripeSubCall(masked: string, imports: string[]): boolean {
  for (const p of imports) {
    const m = /^github\.com\/stripe\/stripe-go(?:\/v\d+)?\/([\w/]+)$/.exec(p);
    if (!m) continue;
    const local = m[1].split("/").pop()!;
    if (local === "client" || local === "webhook") continue;
    if (new RegExp(`\\b${local}\\.(New|Get|Update|Cancel|Capture|Confirm|Del|List)\\s*\\(`).test(masked)) return true;
  }
  return false;
}

/** a pattern inside the string literals only (SQL): code where masked differs. */
function sqlText(code: string, masked: string, re: RegExp): boolean {
  if (code === masked) return false;
  let only = "";
  for (let k = 0; k < code.length; k++) only += code[k] === masked[k] ? (code[k] === "\n" ? "\n" : " ") : code[k];
  return re.test(only);
}

const OWNER_MENTION = /\b(user_id|owner_id|created_by|author_id|account_id|tenant_id|org_id|organization_id|workspace_id|UserID|UserId|OwnerID|OwnerId|AuthorID|AccountID|TenantID|OrgID|WorkspaceID|CreatedBy)\b/;
const OWNER_SQL = /\b(user_id|owner_id|author_id|account_id|tenant_id|org_id|organization_id|workspace_id|created_by)\s*=\s*(\$\d+|\?|@\w+|:\w+)/;
const OWNER_FIELD = "(?:UserID|UserId|OwnerID|OwnerId|AuthorID|AccountID|TenantID|OrgID|WorkspaceID|CreatedBy)";

/** Variables holding the signed-in identity: assigned from the request context that middleware filled. */
function identities(masked: string): string[] {
  const out = new Set<string>();
  const SRC = /(?:\b(c|ctx)\.(MustGet|Get|GetString|GetInt|GetInt64|GetUint|Locals|Value)\s*\(|\.Context\(\)\.Value\s*\(|\bjwtauth\.FromContext\s*\(|\b\w*(UserFrom|userFrom|CurrentUser|currentUser|IdentityFrom|identityFrom|ClaimsFrom|claimsFrom|PrincipalFrom|principalFrom)\w*\s*\()/;
  for (const m of masked.matchAll(/(?:^|[\n;{])[ \t]*((?:\w+[ \t]*,[ \t]*){0,3}\w+)[ \t]*:?=[ \t]*([^\n]{0,300})/g)) {
    if (!SRC.test(m[2])) continue;
    for (const n of m[1].split(",").map((x) => x.trim())) if (n !== "_" && n !== "err" && n !== "ok") out.add(n);
  }
  return [...out].filter((x) => /^\w{1,64}$/.test(x));
}

/** An owner key compared to / filtered by a signed-in identity variable. */
function ownerScoped(code: string, masked: string, ids: string[]): boolean {
  const ID = `(?:${ids.join("|")})(?:\\.(?:ID|Id|UserID|Sub|Subject)\\b|\\.\\(\\w+\\))?`;
  // struct compare: order.UserID != uid, uid != order.OwnerID
  const cmp = new RegExp(`\\.${OWNER_FIELD}\\s*(?:==|!=)\\s*${ID}(?![\\w])|\\b${ID}\\s*(?:==|!=)\\s*[\\w.]*\\.${OWNER_FIELD}\\b`);
  if (cmp.test(masked)) return true;
  // SQL / ORM filter on an owner column, with an identity among the same call's arguments
  for (const m of code.matchAll(/\.(QueryRow|QueryRowContext|Query|QueryContext|Exec|ExecContext|Get|Select|GetContext|SelectContext|Where|Raw)\s*\(/g)) {
    const s = m.index! + m[0].length;
    let depth = 1, e = s;
    for (; e < masked.length && e < s + 2000 && depth > 0; e++) { const ch = masked[e]; if (ch === "(") depth++; else if (ch === ")") depth--; }
    if (OWNER_SQL.test(code.slice(s, e)) && new RegExp(`\\b${ID}(?![\\w])`).test(masked.slice(s, e))) return true;
  }
  // struct literal filter: Order{UserID: uid}
  return new RegExp(`\\b${OWNER_FIELD}\\s*:\\s*${ID}(?![\\w])`).test(masked);
}

/**
 * A real check in masked text: an `if` whose condition `hit`s and whose block denies (401 / 403 written, aborted, an
 * error returned). `code` is the same text with strings kept, for conditions that need a string value.
 */
export function inCheck(masked: string, code: string, hit: (condMasked: string, condCode: string) => boolean): boolean {
  for (const m of masked.matchAll(/\bif\b/g)) {
    const s = m.index! + 2;
    let e = s;
    for (let depth = 0; e < masked.length && e < s + 400; e++) {
      const c = masked[e];
      if (c === "(" || c === "[") depth++;
      else if (c === ")" || c === "]") depth--;
      else if (c === "{" && depth <= 0) break;
      else if (c === "\n" && depth <= 0) { e = -1; break; }
    }
    if (e < 0 || masked[e] !== "{") continue;
    if (!hit(masked.slice(s, e), code.slice(s, e))) continue;
    // the block: up to its close, bounded
    let depth = 0, end = e;
    for (; end < masked.length && end < e + 800; end++) { const c = masked[end]; if (c === "{") depth++; else if (c === "}") { depth--; if (depth === 0) break; } }
    if (DENY.test(masked.slice(e, end))) return true;
  }
  return false;
}
