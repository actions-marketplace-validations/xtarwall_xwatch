/**
 * Per-route facts for Java / Kotlin handlers (Spring MVC / WebFlux annotations, Ktor routing): the same enums as the JS
 * extractor (../../facts.ts), with JVM patterns. The default is "unknown"; "none" / "no" is said only when the pattern
 * is unambiguous, because the brain's rules are judged at 0 false positives.
 *
 * Inputs are comment-free code (`*Code`, strings kept) and the same text with strings blanked (`*Masked`). Role names
 * inside annotations (`@PreAuthorize("hasRole('ADMIN')")`) are read from the code text, never copied out.
 */
import type { AuthKind, Method, Segment, Touch, Tri } from "../../summary-v1.ts";
import { TOUCHES } from "../../summary-v1.ts";
import type { HandlerFacts } from "../../facts.ts";

/** What a URL rule (Spring Security `authorizeHttpRequests`) or a method annotation says about a route. "absent" = no
 *  rule applies because the app has no such layer; "unknown" = a rule may apply but could not be read. */
export type Decision = "none" | "session" | "admin" | "unknown" | "absent";

export interface JvmHandler {
  method: Method;
  shape: Segment[];
  segments: string[];
  /** the handler's own annotations + signature + body. */
  code: string;
  masked: string;
  /** the signature only (parameters, return type). */
  sigCode: string;
  sigMasked: string;
  /** class annotations, Ktor `authenticate { }` / `rateLimit { }` headers: may give a positive guard. */
  wrapCode: string;
  wrapMasked: string;
  /** masked text that may only BLOCK a "none" (optional authentication, interceptors). */
  weakMasked: string;
  /** the Spring Security URL rule for this route. */
  rule: Decision;
  /** a Ktor `authenticate { }` (not optional) encloses the route. */
  ktorAuth: boolean;
  bodyKnown: boolean;
  /** path parameter names (local only). */
  params: string[];
}

export interface JvmSignals {
  /** a filter / interceptor / plugin that may refuse requests before any route (blocks a "none", never a guard). */
  globalWeak: boolean;
  /** `@EnableMethodSecurity` (or the older forms): method annotations are enforced. */
  methodSecurity: boolean;
  globalRateLimit: boolean;
  rateLimitAnywhere: boolean;
  supabaseData: boolean;
  /** Ktor RequestValidation installed: a typed `call.receive<T>()` is validated. */
  validationPlugin: boolean;
}

// Guard patterns run on MASKED text (strings and comments blanked) unless they need a string value.
const SIG = /\bWebhook\.constructEvent\s*\(|\bMessageDigest\.isEqual\s*\(|\bverify(Signature|Webhook\w*|Header)\s*\(|\bvalidateSignature\s*\(|\bsvix\b|\bWebhooks?\s*\([^)\n]*\)\s*\.verify\s*\(|\bwebhook\w*\.verify\s*\(/;
const ADMIN_NAMED = /\b(requireAdmin|assertAdmin|ensureAdmin|checkAdmin|adminOnly|AdminOnly|RequireAdmin|RequiresAdmin)\b/;
const ADMIN_ATTR = /\b(isAdmin|isSuperuser|isSuperUser|isStaff)\b/;
const ADMIN_ROLE = /\b(hasRole|hasAuthority|isUserInRole|hasAnyRole|hasAnyAuthority)\s*\([^)\n]*["'](ROLE_)?(ADMIN|SUPERADMIN|SUPER_ADMIN|OWNER)["']|\brole\w*\b[^\n;]{0,80}?(==|!=|equals\s*\()\s*["'](admin|ADMIN|owner|OWNER|superadmin|ROLE_ADMIN)["']|["'](admin|ADMIN|ROLE_ADMIN)["']\s*(==|!=|\.equals\s*\()[^\n;]{0,60}\brole/;
const ADMIN_WORD = /\b(ROLE_)?(ADMIN|SUPERADMIN|SUPER_ADMIN|OWNER)\b/;
const APIKEY_NAMED = /\b(requireApiKey|verifyApiKey|checkApiKey|validateApiKey|ApiKeyAuth\w*|apiKeyGuard|RequireApiKey)\b/;
const SESSION_CHECK = /\b(principal|authentication|auth|currentUser|user|me)\s*==\s*null\b|\bisAuthenticated\s*\(|\bgetUserPrincipal\s*\(\s*\)\s*==\s*null/;
/** Ktor: `call.principal<T>() ?: return@x call.respond(HttpStatusCode.Unauthorized)` / `?: throw ...`. */
const PRINCIPAL_OR_DENY = /\bprincipal\s*<[^>\n]{1,200}>\s*\(\s*\)\s*\?:\s*(throw\b|return@?\w*[^\n]*(Unauthorized|Forbidden|40[13]))/;
/** the branch after an if: it refuses the request. */
const DENY = /\bthrow\b|\bHttpStatus\.(FORBIDDEN|UNAUTHORIZED)\b|\bHttpStatusCode\.(Forbidden|Unauthorized)\b|\bstatus\s*\(\s*40[13]\s*\)|\bAccessDeniedException\b|\bResponseStatusException\b|\breturn\b[^\n]*\b40[13]\b|\bsendError\s*\(|\bForbidden\b|\bUnauthorized\b/;
/** anything that MAY be a sign-in check: blocks a "none". */
const AUTHISH_WRAP = /\b\w*(auth|Auth|login|Login|session|Session|token|Token|verify|Verify|permission|Permission|role|Role|guard|Guard|protect|Protect|admin|Admin|jwt|JWT|Jwt|principal|Principal|Secured|PreAuthorize|PostAuthorize|RolesAllowed|security|Security)\w*\b/;
const AUTHISH_BODY = /\b\w*(auth|Auth|login|Login|session|Session|token|Token|verify|Verify|permission|Permission|role|Role|guard|Guard|protect|Protect|admin|Admin|jwt|JWT|Jwt|principal|Principal|currentUser|CurrentUser)\w*\s*[(<]|\bSecurityContextHolder\b|\bgetUserPrincipal\b|\bgetHeader\s*\(|@RequestHeader\b|@CookieValue\b|\bcall\.principal\b|\bcall\.request\.(headers|header|cookies)\b|@AuthenticationPrincipal\b|\bPrincipal\b|\bAuthentication\b|\bHttpServletRequest\b|\bServerWebExchange\b/;

const OWNER_MENTION = /\b(userId|ownerId|createdBy|createdById|authorId|accountId|tenantId|orgId|organizationId|workspaceId)\b|\bget(Owner|User|Author|Account|Tenant|CreatedBy)(Id)?\s*\(|@AuthenticationPrincipal\b|\bPrincipal\b|\bAuthentication\b|\bcall\.principal\b|\bSecurityContextHolder\b/;
const OWNER_ACCESSOR = /\.(get)?(Owner|User|Author|Account|Tenant|CreatedBy)(Id)?\s*\(\s*\)|\.(owner|user|author|account|tenant|createdBy)(Id)?\b/;
const OWNER_FINDER = /\.\w*By\w*(Owner|User|Account|Tenant|Author|CreatedBy|Customer)\w*\s*\(([^()\n]*(\([^()\n]*\))?[^()\n]*)\)/g;
const DB_BY_ID = /\.(findById|findByIdOrNull|getById|getReferenceById|getOne|deleteById|existsById|findOne)\s*\(|\.find(First)?By\w*\s*\(|\b(jdbcTemplate|namedParameterJdbcTemplate|jdbcClient|jdbc)\w*\.\w+\s*\(|\bentityManager\.(find|createQuery|createNativeQuery)\s*\(|\.selectAll\s*\(|\.select\s*\{|\btransaction\s*\{|\bnewSuspendedTransaction\s*\{/;

const MONEY = /\b(PaymentIntent|Charge|Refund|Subscription|Invoice|Payout|Transfer)\.(create|retrieve|update|cancel|capture|pay)\b|\b(PaymentIntent|Charge|Refund|Subscription|Payout|Transfer)CreateParams\b|\bSessionCreateParams\b|\b[sS]tripe\w*\.\w|\b[pP]addle\w*\.\w|\bpayment(Service|Gateway|Provider|Client)\w*\.\w/;
const CREDITS = /\bcredits?\b|\bcreditBalance\b|\bbalance\b|\bquota\b|\bremainingCredits\b|\b(get|set|add|deduct|consume)(Credits?|Balance|Quota)\b/i;
const AI = /\.chat\(\)\s*\.completions\(\)\s*\.create\s*\(|\.messages\(\)\s*\.create\s*\(|\.responses\(\)\s*\.create\s*\(|\b(ChatCompletionCreateParams|MessageCreateParams|ResponseCreateParams)\b|\bchatClient\w*\s*\.\s*prompt\s*\(|\bchatModel\w*\s*\.\s*(call|generate|chat|stream)\s*\(|\bChat(Language)?Model\b|\bgenerateContent\s*\(|api\.openai\.com|api\.anthropic\.com/;
const PERSONAL = /\b(email|emails|phone|phoneNumber|address|dateOfBirth|dob|ssn|birthday|fullName|firstName|lastName|profile)\b|\b(get|set)(Email|Phone|PhoneNumber|Address|DateOfBirth|Ssn|Birthday|FullName|FirstName|LastName|Profile)\s*\(/;
const PERSONAL_SEGMENT = /^(users?|accounts?|customers?|profiles?|members?|people|persons?|contacts?|patients?|employees?|clients?|students?)$/;
const PERSONAL_MODEL = /\b(user|account|customer|profile|member|person|contact|patient|employee|student)(Repository|Repo|Dao|Service)\b|\b(User|Account|Customer|Profile|Member|Person|Contact|Patient|Employee|Student)(Repository|Dao|Table)\b|\b(Users|Customers|Profiles|Accounts|Members|Patients)\.(select\w*|insert|update|deleteWhere)\b/;
const CREDS = /\b(password|passwordHash|hashedPassword|passwordEncoder|PasswordEncoder|BCrypt\w*|apiKey|apiKeys|secret|clientSecret|resetToken|refreshToken|privateKey|getPassword|setPassword)\b/;
const UPLOAD = /\bMultipartFile\b|@RequestPart\b|\breceiveMultipart\s*\(|\bPartData\.FileItem\b|\bputObject\s*\(|\bFilePart\b/;

const VALIDATES = /@Valid\b|@Validated\b|\bvalidator\w*\.validate\w*\s*\(|\bvalidate\w*\s*\(/;
const RAW_BODY = /@RequestBody\s+(?:final\s+)?(Map|HashMap|LinkedHashMap|String|JsonNode|ObjectNode|Object|byte\s*\[\s*\])\b|@RequestBody\s+\w+\s*:\s*(Map|HashMap|MutableMap|String|JsonNode|ObjectNode|Any|ByteArray)\b|@RequestParam\s+(?:final\s+)?(Map|MultiValueMap)\b|@RequestParam\s+\w+\s*:\s*(Map|MultiValueMap)\b/;
const RAW_READ = /\b(getParameter|getParameterMap|getReader|getInputStream)\s*\(|\bcall\.receive(Text|Parameters|Channel|Stream)\s*\(|\bcall\.receive\s*<\s*(Map|JsonObject|String|Any)\b|\bcall\.request\.queryParameters\b/;
const TYPED_RECEIVE = /\bcall\.receive\s*<\s*[A-Z]\w*\s*>/;
export const JVM_RATE = /@RateLimiter\b|@RateLimit\w*\b|\bBucket4j\b|\bBandwidth\b|\btryConsume\w*\s*\(|\brateLimiter\w*\b|\bRateLimiter\b|\brateLimit\s*\(|\bRateLimitName\b|\bthrottle\w*\b/;
const IDEMP = /idempotency|\bprocessedEvents?\b|\balreadyProcessed\b|\bisDuplicate\b|\bexistsBy\w*EventId\b|ON CONFLICT|\bdedupe\w*\b|\bupsert\w*\b|PESSIMISTIC_WRITE|\bputIfAbsent\s*\(|\bfindOrCreate\w*\b|\binsertIgnore\b/i;

/** Read a Spring method-security annotation (`@PreAuthorize`, `@Secured`, `@RolesAllowed`, `@PermitAll`) from code
 *  text: the handler's own annotations win over the class's (Spring's precedence). null = none present. */
export function annotationDecision(code: string): Decision | null {
  let out: Decision | null = null;
  for (const m of code.matchAll(/@(PreAuthorize|PostAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\b(\s*\(([^()]*(\([^()]*\))*[^()]*)\))?/g)) {
    const args = m[3] ?? "";
    let d: Decision;
    if (m[1] === "PermitAll") d = "none";
    else if (m[1] === "DenyAll") d = "unknown";
    else if (m[1] === "Secured" || m[1] === "RolesAllowed") d = ADMIN_WORD.test(args) ? "admin" : /["']\w/.test(args) ? "session" : "unknown";
    else if (/\b(hasRole|hasAuthority|hasAnyRole|hasAnyAuthority)\s*\(/.test(args) && ADMIN_WORD.test(args)) d = "admin";
    else if (/^\s*["']\s*permitAll\s*\(\s*\)\s*["']\s*$/.test(args)) d = "none";
    else if (/\b(isAuthenticated|isFullyAuthenticated|hasRole|hasAuthority|hasAnyRole|hasAnyAuthority)\s*\(|\bauthentication\b|\bprincipal\b/.test(args)) d = "session";
    else d = "unknown";
    out = rank(d) > rank(out) ? d : out;
  }
  return out;
}
const rank = (d: Decision | null) => d === "admin" ? 4 : d === "session" ? 3 : d === "unknown" ? 2 : d === "none" ? 1 : 0;

/** A check in masked text: an `if (...)` whose condition `hit`s and whose branch refuses, or a Kotlin `require` /
 *  `check` whose condition hits. `code` is the same text with strings kept (for `role == "admin"`). */
export function inCheck(masked: string, code: string, hit: (condMasked: string, condCode: string) => boolean): boolean {
  for (const m of masked.matchAll(/(?<![\w.])(if|require|check)\s*\(/g)) {
    const open = m.index! + m[0].length - 1;
    let depth = 0, close = -1;
    for (let k = open; k < masked.length && k < open + 600; k++) {
      const c = masked[k];
      if (c === "(") depth++;
      else if (c === ")" && --depth === 0) { close = k + 1; break; }
    }
    if (close < 0 || !hit(masked.slice(open, close), code.slice(open, close))) continue;
    if (m[1] !== "if") return true;
    if (DENY.test(masked.slice(close, Math.min(masked.length, close + 400)).split(/\n\s*\n|\belse\b/)[0])) return true;
  }
  return false;
}

/** An owner key compared to / filtered by the signed-in identity. */
export function ownerScoped(masked: string, code: string, ids: string[]): boolean {
  const ID = new RegExp(`(?<![\\w.])(${ids.join("|")})\\b|\\bSecurityContextHolder\\b|\\bcall\\.principal\\b`);
  for (const m of masked.matchAll(OWNER_FINDER)) if (ID.test(m[2])) return true;
  for (const line of masked.split("\n")) {
    if (OWNER_ACCESSOR.test(line) && ID.test(line.replace(OWNER_ACCESSOR, " ")) && /==|!=|\.equals\s*\(|\bObjects\.equals\s*\(/.test(line)) return true;
  }
  // @PreAuthorize("#id == authentication.principal.id") / @PostAuthorize("returnObject.ownerId == authentication.name")
  for (const m of code.matchAll(/@P(re|ost)Authorize\s*\(\s*"([^"\n]*)"/g)) {
    if (/(#\w+|returnObject\.\w+)/.test(m[2]) && /\b(authentication|principal)\b/.test(m[2]) && /==|equals/.test(m[2])) return true;
  }
  return false;
}

/** Signed-in identity names for this handler: `@AuthenticationPrincipal`, `Principal`, `Authentication` parameters and
 *  Ktor `val x = call.principal<T>()` locals, plus the usual names. */
export function identities(sigMasked: string, masked: string): string[] {
  const out = new Set(["principal", "authentication", "currentUser"]);
  for (const m of sigMasked.matchAll(/@AuthenticationPrincipal\b(?:\s*\([^)]*\))?\s+(?:final\s+)?(?:[\w.<>?]+\s+(\w+)|(\w+)\s*:)/g)) out.add(m[1] ?? m[2]);
  for (const m of sigMasked.matchAll(/\b(?:Principal|Authentication|\w*UserDetails|Jwt)\s+(\w+)\b|\b(\w+)\s*:\s*(?:Principal|Authentication|\w*UserDetails|Jwt)\b/g)) out.add(m[1] ?? m[2]);
  for (const m of masked.matchAll(/\b(?:val|var)\s+(\w+)\s*=\s*call\.principal\s*</g)) out.add(m[1]);
  return [...out].filter((s) => /^\w{1,64}$/.test(s));
}

export function jvmHandlerFacts(h: JvmHandler, sig: JvmSignals): HandlerFacts {
  const scanM = h.masked + "\n" + h.wrapMasked;
  const scanC = h.code + "\n" + h.wrapCode;
  const tags = new Set(h.shape.filter((s) => s.startsWith("lit:")).map((s) => s.slice(4)));
  const weakBlocks = /\S/.test(h.weakMasked) && (AUTHISH_WRAP.test(h.weakMasked) || AUTHISH_BODY.test(h.weakMasked) || DENY.test(h.weakMasked));

  // method annotations: the handler's own win over the class's; enforced only with method security on
  const annRaw = annotationDecision(h.code) ?? annotationDecision(h.wrapCode);
  const ann: Decision | null = annRaw && !sig.methodSecurity ? "unknown" : annRaw;
  const positive = (d: Decision | null) => d === "admin" ? 2 : d === "session" ? 1 : 0;
  const best = Math.max(positive(ann), positive(h.rule));

  let guard: AuthKind = "unknown";
  if (SIG.test(scanM)) guard = "signature";
  else if (best === 2 || ADMIN_NAMED.test(scanM) || inCheck(h.masked, h.code, (m, c) => ADMIN_ATTR.test(m) || ADMIN_ROLE.test(c))) guard = "admin";
  else if (APIKEY_NAMED.test(scanM) || inCheck(h.masked, h.code, (m, c) => /x-api-key/i.test(c) || /\bapi_?key\b/i.test(m))) guard = "api_key";
  else if (best === 1 || h.ktorAuth || inCheck(h.masked, h.code, (m) => SESSION_CHECK.test(m)) || PRINCIPAL_OR_DENY.test(h.masked)) guard = "session";
  else if (h.bodyKnown && !sig.globalWeak && (h.rule === "none" || h.rule === "absent") && (ann === null || ann === "none") && !weakBlocks
    && !AUTHISH_BODY.test(h.masked) && !AUTHISH_WRAP.test(h.wrapMasked) && !ADMIN_ATTR.test(h.masked)) guard = "none";

  const t = new Set<Touch>();
  if (MONEY.test(scanM) || tags.has("billing")) t.add("money");
  if (CREDITS.test(h.masked)) t.add("credits");
  if (AI.test(scanC)) t.add("ai_call");
  const dbAccess = DB_BY_ID.test(h.masked);
  const personalPath = h.segments.some((seg) => !/^[:{*]/.test(seg) && seg.toLowerCase().split(/[-_.~]+/).some((w) => PERSONAL_SEGMENT.test(w)));
  if (PERSONAL.test(h.masked) || PERSONAL_MODEL.test(h.masked) || (dbAccess && personalPath)) t.add("personal_data");
  if (CREDS.test(h.masked)) t.add("credentials");
  if (guard === "admin" || tags.has("admin")) t.add("admin");
  if (UPLOAD.test(h.masked) || tags.has("upload")) t.add("upload");
  if (guard === "signature" || tags.has("webhook")) t.add("webhook");
  const touches = TOUCHES.filter((x) => t.has(x));

  let ownerCheck: Tri = "unknown";
  const paramRead = h.params.some((p) => new RegExp(`\\b${p}\\b`).test(h.masked)) || /@PathVariable\b|\bcall\.parameters\b/.test(h.masked);
  if (ownerScoped(h.masked, h.code, identities(h.sigMasked, h.masked))) ownerCheck = "yes";
  else if (OWNER_MENTION.test(h.masked)) ownerCheck = "unknown";
  else if (h.bodyKnown && paramRead && dbAccess && !sig.supabaseData && guard !== "signature" && guard !== "api_key" && guard !== "admin") ownerCheck = "no";

  let validatesInput: Tri = "unknown";
  if (VALIDATES.test(h.masked) || /@Validated\b/.test(h.wrapMasked) || (sig.validationPlugin && TYPED_RECEIVE.test(h.masked))) validatesInput = "yes";
  else if (h.bodyKnown && (RAW_BODY.test(h.sigMasked) || RAW_READ.test(h.masked))) validatesInput = "no";

  let rateLimited: Tri = "unknown";
  if (sig.globalRateLimit || JVM_RATE.test(scanM)) rateLimited = "yes";
  else if (!sig.rateLimitAnywhere) rateLimited = "no";

  let idempotency: Tri = "unknown";
  if (IDEMP.test(scanC)) idempotency = "yes";
  else if (h.bodyKnown && h.method === "POST" && (t.has("money") || t.has("credits") || t.has("webhook"))) idempotency = "no";

  return { guard, ownerCheck, touches, validatesInput, rateLimited, idempotency, clientOnlyCheck: "unknown" };
}
