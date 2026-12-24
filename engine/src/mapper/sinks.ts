/**
 * Local code checks for injection-class weak spots in ONE handler body: command injection (CWE-78), server-side request
 * forgery (CWE-918), path traversal (CWE-22) and SQL built by joining text (CWE-89) on the language packs.
 *
 * Public, well-known sink patterns only. The taint model is deliberately small and honest: "same handler, simple flow"
 * (a request field, or a handler parameter the framework fills from the request, assigned to a variable, then passed
 * to the sink). Anything else says nothing, so these checks miss flows across functions; the report calls every hit
 * "looks like" and Suspected. Patterns run over comment-free code (`code`) and the same text with string bodies blanked
 * (`masked`, same offsets), so a word inside a string is never read as a variable. Nothing read here leaves the machine.
 */

export type SinkKind = "cmd_injection" | "ssrf" | "path_traversal" | "sql_concat";
/** weak = a guard-like check was found in the handler but could not be tied to this call: reported at lower
 *  confidence, never dropped (a security checker fails closed). */
export interface SinkHit { kind: SinkKind; weak?: true }
/** skipped = the handler was NOT read by these checks (too large, or its text could not be lined up); the report lists
 *  the route under "Not assessed" with why, so a skip is never silent. */
export interface SinkResult { hits: SinkHit[]; skipped?: "too_large" | "unreadable" }
/** handler bodies over this size are not read (generated or hostile code): the checks stay linear. */
export const MAX_HANDLER_BYTES = 256 * 1024;
export type SinkLang = "js" | "python" | "go" | "php" | "ruby" | "jvm" | "dotnet" | "rust";

interface Rules {
  /** an expression that reads the request. */
  source: RegExp;
  /** handler parameters are request input (FastAPI / Spring / ASP.NET / axum extractors). */
  paramsAreInput: boolean;
  cmd: (call: Call) => boolean;
  cmdCalls: RegExp;
  ssrfCalls: RegExp;
  pathCalls: RegExp;
  sqlCalls: RegExp;
}

interface Call { name: string; at: number; args: { code: string; masked: string }[]; all: { code: string; masked: string } }

const SHELL_LIT = /^\s*["'`](?:\/bin\/|\/usr\/bin\/)?(?:sh|bash|zsh|dash|cmd|cmd\.exe|powershell|pwsh)["'`]\s*$/;
const SHELL_FLAG = /^\s*["'`](?:-c|\/c|\/C|-Command)["'`]\s*$/;
const SQL_TEXT = /\b(select\b[\s\S]{0,400}?\bfrom|insert\s+into|update\s+[\w"`.\[\]]+\s+set|delete\s+from|where\s+[\w"`.]+\s*(=|like|in)\b)/i;
/** a collection name that reads as an allow-list (ALLOWED_HOSTS, allowedHosts, safe_hosts, TRUSTED, whitelist...).
 *  Bounded on both sides (no backtracking blow-up on one long token), and a deny-list name (DISALLOWED_HOSTS,
 *  unsafeHosts, NOT_ALLOWED, blockedSafe...) never counts: a deny list is the classic SSRF bypass. */
const ALLOW_WORD = "(?:allow|Allow|ALLOW|whitelist|Whitelist|WHITELIST|safe|Safe|SAFE|trusted|Trusted|TRUSTED|permitted|Permitted|PERMITTED)";
const ALLOWY = `(?![\\w$.:]{0,64}?(?:[dD]is|DIS|[nN]ot|NOT|[uU]n|UN|[bB]lock|BLOCK|[dD]eny|DENY|[bB]lack|BLACK|[bB]an|BAN|[fF]orbid|FORBID)_?${ALLOW_WORD})[\\w$.:]{0,64}?${ALLOW_WORD}[\\w$]{0,64}(?![\\w$])`;
/** SSRF guard words anywhere in the handler: only lowers the confidence of a hit, never suppresses it. */
const SSRF_HINT = new RegExp(`(?<![\\w$.:])${ALLOWY}`);
const MEMBER_METHOD = new RegExp(`(?<![\\w$.:])(${ALLOWY})\\s*\\.\\s*(?:includes|has|contains|Contains|include\\?|containsKey|ContainsKey|contains_key|indexOf|member\\?)\\s*\\(`, "g");
const MEMBER_INDEX = new RegExp(`(?<![\\w$.:])${ALLOWY}\\s*\\[`, "g");
const MEMBER_IN = new RegExp(`\\s(?:not\\s+)?in\\s+${ALLOWY}`, "g");
const ALLOWY_ARG = new RegExp(`^\\s*&?(?:self::|static::)?${ALLOWY}\\s*$`);
const MEMBER_FN = /\b(?:in_array|slices\.Contains|array_key_exists|Contains)\s*\(/g;
/** a call that keeps only the file name: its argument can no longer climb out of the folder. */
const PATH_CLEAN = /\b(?:basename|secure_filename|filepath\.Base|GetFileName|getFileName|file_name)\s*\(/g;
/** path guard words anywhere in the handler: only lowers the confidence of a hit, never suppresses it. */
const PATH_HINT = /\b(basename|secure_filename|filepath\.Base|filepath\.Clean|GetFileName|getFileName|GetFullPath|normalize|realpath|canonicalize|getCanonicalPath|is_relative_to|relative_to|startsWith|HasPrefix|startswith|StartsWith|starts_with|start_with\?|str_starts_with)\b/;

const firstArgShell = (c: Call) => c.args.length > 0;

const RULES: Record<SinkLang, Rules> = {
  js: {
    source: /\b(req|request|ctx\.request)\.(query|body|params|headers|cookies)\b|\bc\.req\.(query|param|json|header|parseBody|formData)\s*\(|\bsearchParams\.get\s*\(|\b(req|request)\.(json|formData|text)\s*\(|\bctx\.(query|params)\b/,
    paramsAreInput: false,
    cmdCalls: /(?<![\w$.])(exec|execSync|execAsync|execPromise|execP|execPromisified)\s*\(|\brequire\s*\([^()]{0,120}\)\s*\.\s*(?:exec|execSync)\s*\(|\b(child_process|cp|childProcess|proc)\.(exec|execSync)\s*\(|(?<![\w$.])(spawn|spawnSync|execFile|execFileSync)\s*\(|\b(child_process|cp|childProcess)\.(spawn|spawnSync|execFile|execFileSync)\s*\(/g,
    cmd: (c) => (JS_EXEC.test(c.name) && !/execFile/.test(c.name) ? true : /\bshell\s*:\s*true\b/.test(c.all.masked)),
    ssrfCalls: /(?<![\w$.])fetch\s*\(|\baxios(?:\.(?:get|post|put|delete|patch|head|request))?\s*\(|(?<![\w$.])got(?:\.(?:get|post|put|stream))?\s*\(|\bhttps?\.(?:get|request)\s*\(|\bneedle\s*\(|\bsuperagent\.(?:get|post)\s*\(|\bundici\.request\s*\(|\bky(?:\.(?:get|post))?\s*\(/g,
    pathCalls: /\b(?:fs\.|fsp\.|fs\.promises\.)?(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync)\s*\(|\bres\.(?:sendFile|download)\s*\(/g,
    sqlCalls: /$^/g, // JavaScript SQL text joining has its own, older check (facts.ts buildsSqlFromInput)
  },
  python: {
    source: /\brequest\.(args|form|values|json|data|files|GET|POST|query_params|path_params|headers|cookies|get_json|match_info|body)\b/,
    paramsAreInput: true,
    cmdCalls: /\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\(|\bcommands\.getoutput\s*\(/g,
    cmd: (c) => (/^(os\.|commands\.|subprocess\.get)/.test(c.name) ? true : /\bshell\s*=\s*True\b/.test(c.all.masked)),
    ssrfCalls: /(?<![\w.])(?:requests|httpx|session|client|http_client|http|aiohttp_session)\.(?:get|post|put|delete|patch|head|request|stream)\s*\(|\burllib\.request\.urlopen\s*\(|(?<![\w.])urlopen\s*\(/g,
    pathCalls: /(?<![\w.])open\s*\(|(?<![\w.])(?:send_file|FileResponse)\s*\(|\bos\.(?:remove|unlink)\s*\(|\bshutil\.(?:copy|copyfile|rmtree|move)\s*\(/g,
    sqlCalls: /\.(?:execute|executemany|raw|exec_driver_sql)\s*\(|(?<![\w.])text\s*\(/g,
  },
  go: {
    source: /\b\w+\.URL\.Query\(\)|\b\w+\.(FormValue|PostFormValue|PathValue)\s*\(|\b\w+\.(Form|PostForm|URL\.Path|URL\.RawQuery)\b|\b\w+\.Header\.Get\s*\(|\b(c|ctx)\.(Query|DefaultQuery|Param|Params|PostForm|DefaultPostForm|GetHeader|FormValue|QueryParam|Params\.Get)\s*\(|\bchi\.URLParam\s*\(|\bmux\.Vars\s*\(/,
    paramsAreInput: false,
    cmdCalls: /\bexec\.Command(?:Context)?\s*\(/g,
    cmd: (c) => {
      const a = c.name.endsWith("Context") ? c.args.slice(1) : c.args;
      return a.length >= 3 && SHELL_LIT.test(a[0].code) && SHELL_FLAG.test(a[1].code);
    },
    ssrfCalls: /\bhttp\.(?:Get|Post|Head|PostForm)\s*\(|\bhttp\.NewRequest(?:WithContext)?\s*\(|(?<![\w.])(?:client|httpClient|hc)\.(?:Get|Post|Head)\s*\(/g,
    pathCalls: /\bos\.(?:Open|ReadFile|WriteFile|Create|Remove|RemoveAll|OpenFile)\s*\(|\bioutil\.ReadFile\s*\(|\bhttp\.ServeFile\s*\(|\bc\.(?:File|FileAttachment)\s*\(/g,
    sqlCalls: /\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Raw|Select|Get)\s*\(/g,
  },
  php: {
    source: /\$_(GET|POST|REQUEST|COOKIE)\b|\$request->(input|get|query|post|all|route|string|integer)\s*\(|\brequest\(\)\s*->\s*(input|get|query)\s*\(|\$request->\w+\b/,
    paramsAreInput: false,
    cmdCalls: /(?<![\w>$:])(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\(/g,
    cmd: firstArgShell,
    ssrfCalls: /(?<![\w>$])curl_init\s*\(|\bHttp::(?:get|post|put|delete)\s*\(|\$(?:client|http|guzzle)->(?:get|post|request)\s*\(/g,
    pathCalls: /(?<![\w>$:])(?:file_get_contents|fopen|readfile|file|unlink|file_put_contents)\s*\(|\bresponse\(\)\s*->\s*(?:download|file)\s*\(/g,
    sqlCalls: /(?:->|::)(?:query|exec|prepare|raw|select|statement|unprepared|whereRaw|selectRaw)\s*\(|(?<![\w>$])mysqli_query\s*\(/g,
  },
  ruby: {
    source: /\bparams\b|\brequest\.(params|body|headers|query_string)\b/,
    paramsAreInput: false,
    cmdCalls: /(?<![\w.])(?:system|exec|spawn)\s*\(|\bOpen3\.(?:capture2|capture2e|capture3|popen3|popen2)\s*\(|\bIO\.popen\s*\(|(?<![\w.])%x\(/g,
    cmd: (c) => (c.args.length === 1 && !wholeArray(c.args[0].masked)) || c.name === "%x", // one whole array literal = argv, no shell
    ssrfCalls: /\bNet::HTTP\.(?:get|get_response|post_form)\s*\(|\bURI\.open\s*\(|\bHTTParty\.(?:get|post)\s*\(|\bFaraday\.(?:get|post)\s*\(|\bRestClient\.(?:get|post)\s*\(/g,
    pathCalls: /\bFile\.(?:read|open|write|delete|binread)\s*\(|(?<![\w.])send_file\s*\(|\bIO\.read\s*\(/g,
    sqlCalls: /\.(?:where|find_by_sql|execute|exec_query|select_all|order|joins|group|having)\s*\(/g,
  },
  jvm: {
    source: /\brequest\.getParameter\s*\(|\brequest\.getHeader\s*\(|\bcall\.(parameters|receive\w*|request\.queryParameters)\b/,
    paramsAreInput: true,
    cmdCalls: /\bRuntime\.getRuntime\(\)\.exec\s*\(|(?:\bnew\s+|(?<![\w.$]))ProcessBuilder\s*\(/g,
    cmd: (c) => (/ProcessBuilder/.test(c.name) ? c.args.length >= 3 && SHELL_LIT.test(c.args[0].code) && SHELL_FLAG.test(c.args[1].code) : c.args.length === 1),
    ssrfCalls: /(?:\bnew\s+|(?<![\w.$]))URL\s*\(|\bHttpRequest\.newBuilder\s*\(|\bJsoup\.connect\s*\(|\brestTemplate\.(?:getForObject|getForEntity|exchange|postForObject|postForEntity)\s*\(|\.uri\s*\(/g,
    pathCalls: /(?:\bnew\s+|(?<![\w.$]))File(?:InputStream|OutputStream|Reader)?\s*\(|\bFiles\.(?:readAllBytes|readString|readAllLines|newInputStream|write|delete|copy)\s*\(|\bPaths\.get\s*\(|\bPath\.of\s*\(/g,
    sqlCalls: /\.(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery|queryForObject|queryForList|query|update)\s*\(/g,
  },
  dotnet: {
    source: /\bRequest\.(Query|Form|Headers|RouteValues|Cookies)\b|\bcontext\.Request\.(Query|Form|Headers)\b/,
    paramsAreInput: true,
    cmdCalls: /\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\s*\(/g,
    cmd: (c) => c.args.length >= 2 && /^\s*"(?:cmd(?:\.exe)?|\/bin\/(?:ba)?sh|(?:ba)?sh|powershell(?:\.exe)?|pwsh)"\s*$/.test(c.args[0].code),
    ssrfCalls: /(?<![\w.])(?:\w*[cC]lient|http)\.(?:GetAsync|PostAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|GetFromJsonAsync|SendAsync)\s*\(|\bnew\s+HttpRequestMessage\s*\(|\bWebRequest\.Create\s*\(/g,
    pathCalls: /\b(?:System\.IO\.)?File\.(?:ReadAllText|ReadAllBytes|ReadAllLines|OpenRead|OpenWrite|WriteAllText|WriteAllBytes|Delete|Open)\s*\(|(?<![\w.])PhysicalFile\s*\(|\bnew\s+FileStream\s*\(/g,
    sqlCalls: /\.(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|ExecuteReader|ExecuteNonQuery|ExecuteScalar|Query|QueryAsync|Execute|ExecuteAsync)\s*(?:<[^>]{0,80}>)?\s*\(|\bnew\s+(?:Sql|Npgsql|MySql|Sqlite)Command\s*\(/g,
  },
  rust: {
    source: /\breq\.(match_info|query_string|uri)\s*\(/,
    paramsAreInput: true,
    cmdCalls: /\bCommand::new\s*\(/g,
    cmd: (c) => c.args.length >= 1 && SHELL_LIT.test(c.args[0].code),
    ssrfCalls: /\breqwest::(?:get|blocking::get)\s*\(|(?<![\w.])(?:client|http_client)\.(?:get|post|put|delete)\s*\(/g,
    pathCalls: /\b(?:std::)?(?:tokio::)?fs::(?:read|read_to_string|write|remove_file|File::open|File::create)\s*\(|\bFile::(?:open|create)\s*\(|\bNamedFile::open(?:_async)?\s*\(/g,
    sqlCalls: /\bsqlx::(?:query|query_as|query_scalar)\s*(?:::<[^>]{0,80}>)?\s*\(|\.(?:execute|query|query_one|query_opt|batch_execute)\s*\(/g,
  },
};

/** The argument list of the call whose `(` is at `open`: split at top-level commas (masked text keeps offsets). */
function callArgs(code: string, masked: string, open: number): Call["args"] | null {
  const args: Call["args"] = [];
  let depth = 0, start = open + 1;
  for (let i = open; i < masked.length && i < open + 4000; i++) {
    const c = masked[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") {
      depth--;
      if (depth === 0) { if (masked.slice(start, i).trim()) args.push({ code: code.slice(start, i), masked: masked.slice(start, i) }); return args; }
    } else if (c === "," && depth === 1) { args.push({ code: code.slice(start, i), masked: masked.slice(start, i) }); start = i + 1; }
  }
  return null;
}

const IDENT = /^[A-Za-z_$][\w$]*$/;
const NOT_INPUT = new Set(["self", "cls", "request", "req", "res", "response", "db", "session", "w", "r", "c", "ctx", "context", "next", "app", "this", "background_tasks", "state", "conn", "pool", "client", "_"]);

/** Handler parameters a framework fills from the request: FastAPI / Flask path params, Spring @RequestParam etc. */
function inputParams(code: string, masked: string, lang: SinkLang): string[] {
  // the signature's "(", after any leading annotations (@GetMapping("/x")) or attributes ([HttpGet("x")])
  const lead = /^(?:\s*(?:@[\w.]+(?:\s*\([^()]{0,2000}\))?|\[[^\]]{0,2000}\]))*/.exec(masked)![0].length;
  const open = masked.indexOf("(", lead);
  if (open < 0 || open > lead + 2000) return [];
  const args = callArgs(code, masked, open) ?? [];
  const out: string[] = [];
  for (const a of args) {
    const m = a.masked.trim();
    if (/\b(Depends|Security|Inject|Autowired|FromServices)\b|:\s*(Session|AsyncSession|Request|HttpRequest|WebSocket|BackgroundTasks|Response)\b/.test(m)) continue;
    let name: string | undefined;
    if (lang === "python") name = /^\*{0,2}([A-Za-z_]\w*)/.exec(m)?.[1];
    else if (lang === "rust") name = /^(?:mut\s+)?(?:Query|Path|Json|Form)\s*\(\s*(?:mut\s+)?([A-Za-z_]\w*)\s*\)/.exec(m)?.[1] ?? (/^(?:mut\s+)?([A-Za-z_]\w*)\s*:\s*(?:web::)?(?:Query|Path|Json|Form)\b/.exec(m)?.[1]);
    else if (lang === "jvm") name = /@(?:RequestParam|PathVariable|RequestBody|RequestHeader|QueryParam|PathParam|FormParam)\b[\s\S]*?\b([A-Za-z_]\w*)\s*(?::[^,]*)?$/.exec(m)?.[1] ?? (/^(?:final\s+)?String\s+([A-Za-z_]\w*)$/.exec(m)?.[1]);
    else if (lang === "dotnet") name = /^(?:\[From(?:Query|Body|Route|Form|Header)[^\]]*\]\s*)?(?:string|int|long|Guid|[A-Z]\w*Dto|[A-Z]\w*Request)\??\s+([A-Za-z_]\w*)\s*(?:=.*)?$/.exec(m)?.[1];
    if (name && !NOT_INPUT.has(name)) out.push(name);
  }
  return out;
}

const ASSIGN: Record<SinkLang, RegExp> = {
  js: /\b(?:const|let|var)\s+(\{[^}]{0,400}\}|\[[^\]]{0,200}\]|[A-Za-z_$][\w$]*)\s*=(?![=>])\s*([^;\n]+)|(?:^|[;{}])[ \t]*([A-Za-z_$][\w$]*)[ \t]*=(?![=>])[ \t]*([^;\n]+)/gm,
  python: /^[ \t]*([A-Za-z_]\w*(?:[ \t]*,[ \t]*[A-Za-z_]\w*){0,8})[ \t]*(?::[^=\n]{1,80})?=(?!=)[ \t]*([^\n]+)/gm,
  // anchored at a statement start (line, `;`, `{`, `(`, or after if / for / switch) with at most 9 names: linear
  go: /(?:^|[;{(]|\b(?:if|for|switch)\b)[ \t]*([A-Za-z_]\w*(?:[ \t]*,[ \t]*[A-Za-z_]\w*){0,8})[ \t]*:?=(?!=)[ \t]*([^\n;]+)/gm,
  php: /(\$[A-Za-z_]\w*)\s*=(?![=>])\s*([^;\n]+)/g,
  ruby: /^[ \t]*([a-z_]\w*)[ \t]*=(?![=~>])[ \t]*([^\n]+)/gm,
  jvm: /\b(?:final\s+)?(?:String|var|val|Object|URL|URI|File|Path|[A-Z]\w*)\s+([A-Za-z_]\w*)\s*=(?!=)\s*([^;\n]+)|\b(?:val|var)\s+([A-Za-z_]\w*)\s*(?::[^=\n]{1,60})?=(?!=)\s*([^;\n]+)/g,
  dotnet: /\b(?:var|string|String|Uri|object)\s+([A-Za-z_]\w*)\s*=(?!=)\s*([^;\n]+)/g,
  rust: /\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=\n]{1,60})?=(?!=)\s*([^;\n]+)/g,
};

const esc = (s: string) => s.replace(/[$]/g, "\\$");
const TOKEN = /(?<![\w$.])[A-Za-z_$][\w$]*/g;
const INTERP = /(?:\$\{|#\{|\{)\s*([A-Za-z_$][\w$]*)/g;
const PHP_VAR = /\$[A-Za-z_]\w*/g;

/** The tainted names an expression uses: one pass over its identifiers (masked: outside strings) and its
 *  interpolations (code: a template, f-string, "#{}", PHP "$x" or C# $"{x}"); Set lookups, so it stays linear. */
function usedTaint(code: string, masked: string, taint: ReadonlySet<string>, lang: SinkLang): string[] {
  const out: string[] = [];
  if (taint.size === 0) return out;
  for (const m of masked.matchAll(TOKEN)) if (taint.has(m[0])) out.push(m[0]);
  for (const m of code.matchAll(INTERP)) if (taint.has(m[1])) out.push(m[1]);
  if (lang === "php") for (const m of code.matchAll(PHP_VAR)) if (taint.has(m[0])) out.push(m[0]);
  return out;
}

/** Does this expression carry request input? (a request read, or a tainted name). */
function carries(code: string, masked: string, taint: ReadonlySet<string>, R: Rules, lang: SinkLang): boolean {
  return R.source.test(masked) || usedTaint(code, masked, taint, lang).length > 0;
}

/** One assignment `lhs = rhs` of the handler, read once (offsets into the handler text). */
interface Assign { index: number; lhs: string; rhsCode: string; rhsMasked: string }

function assignsOf(code: string, masked: string, lang: SinkLang): Assign[] {
  const out: Assign[] = [];
  for (const m of masked.matchAll(ASSIGN[lang])) {
    const rhsMasked = m[2] ?? m[4] ?? "";
    const rhsAt = m.index! + m[0].length - rhsMasked.length;
    out.push({ index: m.index!, lhs: (m[1] ?? m[3] ?? "").trim(), rhsCode: code.slice(rhsAt, rhsAt + rhsMasked.length), rhsMasked });
  }
  return out;
}

function taintedNames(code: string, masked: string, assigns: Assign[], R: Rules, lang: SinkLang): Set<string> {
  const taint = new Set<string>(R.paramsAreInput ? inputParams(code, masked, lang) : []);
  for (let pass = 0; pass < 3; pass++) {
    const before = taint.size;
    for (const a of assigns) {
      if (!a.lhs || !carries(a.rhsCode, a.rhsMasked, taint, R, lang)) continue;
      const names = a.lhs.startsWith("{") || a.lhs.startsWith("[")
        ? a.lhs.slice(1, -1).split(",").map((p) => p.split("=")[0].split(":").pop()!.replace(/\.\.\./, "").trim())
        : a.lhs.split(",").map((p) => p.trim());
      for (const n of names) if (((IDENT.test(n) || (lang === "php" && /^\$\w+$/.test(n))) && !NOT_INPUT.has(n) && n !== "err")) taint.add(n);
    }
    if (taint.size === before) break;
  }
  return taint;
}

function* calls(code: string, masked: string, re: RegExp): Generator<Call> {
  re.lastIndex = 0;
  for (const m of masked.matchAll(re)) {
    const open = m.index! + m[0].length - 1;
    if (masked[open] !== "(") continue;
    const args = callArgs(code, masked, open);
    if (!args) continue;
    yield { name: m[0].replace(/\s*\($/, "").trim(), at: m.index!, args, all: { code: args.map((a) => a.code).join(","), masked: args.map((a) => a.masked).join(",") } };
  }
}

/** SQL text joined with request input: a literal holding SQL next to a +, %, .format, Sprintf, String.format, or an
 *  interpolation of a tainted name. Parameter placeholders ($1, ?, :name, %s with a separate tuple) are never a hit. */
function joinsSql(a: { code: string; masked: string }, taint: Set<string>, R: Rules, lang: SinkLang): boolean {
  if (!SQL_TEXT.test(a.code)) return false;
  const joined = /\+|\.format\s*\(|\bSprintf\s*\(|\bString\.format\s*\(|\bformat!\s*\(|\.concat\s*\(|(?<![%\w])%\s*[(\w]/.test(a.masked)
    || /\bf["']|\$"|#\{|\$\{/.test(a.code) || (lang === "php" && /"[^"]*\$\w+/.test(a.code));
  return joined && carries(a.code, a.masked, taint, R, lang);
}

/** Blank (same length) the arguments of every file-name-only call (basename, secure_filename, filepath.Base...). */
function stripClean(a: { code: string; masked: string }): { code: string; masked: string } {
  let code = a.code, masked = a.masked;
  for (const m of a.masked.matchAll(PATH_CLEAN)) {
    const open = m.index! + m[0].length - 1;
    let depth = 0, end = -1;
    for (let i = open; i < masked.length; i++) {
      if (masked[i] === "(") depth++;
      else if (masked[i] === ")" && --depth === 0) { end = i; break; }
    }
    if (end < 0) continue;
    const blank = " ".repeat(end - open + 1);
    code = code.slice(0, open) + blank + code.slice(end + 1);
    masked = masked.slice(0, open) + blank + masked.slice(end + 1);
  }
  return { code, masked };
}

/** End (exclusive) of the bracket opened at `open`, or -1 past `limit` chars: bounded, so per-site work stays small. */
function closeAt(masked: string, open: number, limit = 4000): number {
  let depth = 0;
  for (let i = open; i < masked.length && i < open + limit; i++) {
    const c = masked[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if ((c === ")" || c === "]" || c === "}") && --depth === 0) return i + 1;
  }
  return -1;
}

/** How a check guards what follows it: "exit" (negated and its branch leaves the handler), a [from, to) range the
 *  check's positive branch encloses, or null (it guards nothing we can tie to a call: the hit stays, weak). */
type Gate = "exit" | [number, number] | null;
const EXIT = /\b(?:return|throw|raise|abort|halt|panic|exit|die)\b/;

function gateOf(masked: string, site: number, end: number, negated: boolean, lang: SinkLang): Gate {
  const ls = masked.lastIndexOf("\n", site - 1) + 1;
  const pre = masked.slice(Math.max(ls, site - 400), site).replace(/[\w$.:\\]+$/, ""); // `!strings.HasPrefix(`
  if (/&&|\band\b/.test(pre)) return null; // `a && !allowed(x)`: the exit does not always run
  const modifier = lang === "ruby" ? /^(.*)\bunless\b/.exec(pre) : null;
  const neg = negated || /!\s*\(?\s*$/.test(pre) || /\bnot\s+\(?\s*$/.test(pre) || modifier !== null;
  let le = masked.indexOf("\n", end);
  if (le < 0) le = masked.length;
  const rest = masked.slice(end, le);
  if (modifier && modifier[1].trim()) return EXIT.test(modifier[1]) ? "exit" : null; // `halt 400 unless ok?(x)`
  let to = -1;
  const brace = lang === "python" || lang === "ruby" ? -1 : rest.indexOf("{");
  if (brace >= 0) to = closeAt(masked, end + brace);
  else if ((lang === "python" && /:\s*$/.test(rest)) || (lang === "ruby" && /\b(?:if|unless|elsif)\b/.test(pre) && /^[^#]*$/.test(rest) && !/\S/.test(rest.replace(/^[^)]*\)?/, "").replace(/\bthen\b/, "")))) {
    // an indented block (Python), or up to the `end` at the same indent (Ruby)
    const indent = /^[ \t]*/.exec(masked.slice(ls))![0].length;
    let i = le + 1, last = le;
    while (i < masked.length && i - le < 4000) {
      let j = masked.indexOf("\n", i); if (j < 0) j = masked.length;
      const line = masked.slice(i, j);
      if (/\S/.test(line)) {
        const ind = /^[ \t]*/.exec(line)![0].length;
        if (ind <= indent) { if (lang === "ruby" && /^\s*end\b/.test(line)) last = j; break; }
        last = j;
      }
      i = j + 1;
    }
    to = last;
  }
  if (neg) return EXIT.test(masked.slice(end, to > end ? to : le)) ? "exit" : null;
  return to > end ? [end, to] : null; // a positive check guards only a block it opens
}

/** Everything a handler's sink checks need, worked out ONCE per handler: the assignment table, names that hold only a
 *  file name (by their last assignment), base-folder checks and allow-list checks with what they guard. Each call is
 *  then answered from these tables, so a handler with many sink calls stays linear. */
class HandlerCtx {
  readonly assigns: Assign[];
  readonly taint: Set<string>;
  readonly pathHint: boolean;
  readonly ssrfHint: boolean;
  private byName = new Map<string, Assign[]>();
  private cleanAssign = new WeakSet<Assign>();
  private prefixSites = new Map<string, { index: number; gate: Exclude<Gate, null> }[]>();
  private memberSites: { index: number; operands: string[]; gate: Exclude<Gate, null> }[] = [];
  private ssrfMemo = new Map<string, { index: number; gate: Exclude<Gate, null> }[]>();

  readonly code: string;
  readonly masked: string;
  readonly R: Rules;
  readonly lang: SinkLang;
  constructor(code: string, masked: string, R: Rules, lang: SinkLang) {
    this.code = code; this.masked = masked; this.R = R; this.lang = lang;
    this.assigns = assignsOf(code, masked, lang);
    this.taint = taintedNames(code, masked, this.assigns, R, lang);
    this.pathHint = PATH_HINT.test(masked);
    this.ssrfHint = SSRF_HINT.test(masked);
  }

  carries(a: { code: string; masked: string }): boolean { return carries(a.code, a.masked, this.taint, this.R, this.lang); }

  /** built on first use: per-name assignment lists, file-name-only assignments, base-folder checks. */
  private pathReady = false;
  private readyPath() {
    if (this.pathReady) return;
    this.pathReady = true;
    for (const a of this.assigns) {
      for (const n of a.lhs.split(",").map((x) => x.trim())) {
        if (!IDENT.test(n) && !/^\$\w+$/.test(n)) continue;
        let l = this.byName.get(n); if (!l) this.byName.set(n, (l = []));
        l.push(a);
      }
      const rest = stripClean({ code: a.rhsMasked, masked: a.rhsMasked });
      if (rest.masked !== a.rhsMasked && !carries(rest.masked, rest.masked, this.taint, this.R, this.lang)) this.cleanAssign.add(a);
    }
    // v.startsWith(base) / HasPrefix(v, base) / v.is_relative_to(base): counts only when v came from a resolving call
    // (path.resolve, realpath, filepath.Clean / Abs, GetFullPath, getCanonicalPath...), base is not a literal, and the
    // check exits when it fails (or encloses the sink)
    const SITE = /(?<![\w$.])(\$?[A-Za-z_$][\w$]*)\s*\.\s*(?:startsWith|startswith|StartsWith|starts_with|start_with\?|is_relative_to|relative_to)\s*\(|\b(?:HasPrefix|str_starts_with)\s*\(\s*(\$?[A-Za-z_$][\w$]*)\s*,/g;
    const RESOLVES = /(?:\b|\.)(?:resolve|realpath|realpathSync|Clean|Abs|EvalSymlinks|GetFullPath|getCanonicalPath|toRealPath|canonicalize|abspath|normpath|normalize)\s*\(/;
    let n = 0;
    for (const m of this.masked.matchAll(SITE)) {
      if (++n > 500) break;
      const v = m[1] ?? m[2];
      const open = m[1] ? m.index! + m[0].length - 1 : this.masked.indexOf("(", m.index!);
      const args = callArgs(this.code, this.masked, open);
      const base = args?.[m[1] ? 0 : 1];
      if (!base || /^\s*["'`]/.test(base.code) || !base.masked.trim()) continue;
      const src = this.lastAssign(v, m.index!);
      if (!src || !RESOLVES.test(src.rhsMasked)) continue;
      const end = closeAt(this.masked, open);
      if (end < 0) continue;
      const gate = gateOf(this.masked, m.index!, end, false, this.lang);
      if (!gate) continue;
      let l = this.prefixSites.get(v); if (!l) this.prefixSites.set(v, (l = []));
      if (l.length < 64) l.push({ index: m.index!, gate });
    }
  }

  private lastAssign(v: string, before: number): Assign | null {
    const l = this.byName.get(v);
    if (!l) return null;
    let lo = 0, hi = l.length - 1, best: Assign | null = null;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (l[mid].index < before) { best = l[mid]; lo = mid + 1; } else hi = mid - 1; }
    return best;
  }

  /** Path traversal for one call argument: tied to the sink, or reported. Returns null (safe), or the hit. */
  pathHit(a: { code: string; masked: string }, at: number): SinkHit | null {
    if (!this.carries(a)) return null;
    this.readyPath();
    const stripped = stripClean(a);
    const direct = this.R.source.test(stripped.masked);
    // a name whose LAST assignment before the call kept only the file name (basename(...)) no longer carries input
    const used = usedTaint(stripped.code, stripped.masked, this.taint, this.lang).filter((v) => { const s = this.lastAssign(v, at); return !(s && this.cleanAssign.has(s)); });
    if (!direct && used.length === 0) return null;
    const guarded = (v: string) => (this.prefixSites.get(v) ?? []).some((g) => g.index < at && (g.gate === "exit" || (g.gate[0] < at && at < g.gate[1])));
    if (!direct && used.length <= 16 && used.every(guarded)) return null;
    return this.pathHint ? { kind: "path_traversal", weak: true } : { kind: "path_traversal" };
  }

  /** allow-list membership checks that guard something (a negated check that exits, or a positive block), once. */
  private memberReady = false;
  private readyMember() {
    if (this.memberReady) return;
    this.memberReady = true;
    const { code, masked, lang } = this;
    const add = (index: number, operands: string[], end: number, negated: boolean) => {
      if (this.memberSites.length >= 500 || end < 0) return;
      const gate = gateOf(masked, index, end, negated, lang);
      if (gate) this.memberSites.push({ index, operands, gate });
    };
    for (const m of masked.matchAll(MEMBER_METHOD)) {
      const open = m.index! + m[0].length - 1;
      const args = callArgs(code, masked, open);
      if (args) add(m.index!, args.map((x) => x.masked), closeAt(masked, open), false);
    }
    for (const m of masked.matchAll(MEMBER_INDEX)) {
      const open = m.index! + m[0].length - 1;
      const end = closeAt(masked, open, 400);
      if (end > 0) add(m.index!, [masked.slice(open + 1, end - 1)], end, false);
    }
    for (const m of masked.matchAll(MEMBER_IN)) {
      const ls = masked.lastIndexOf("\n", m.index!) + 1;
      add(m.index!, [masked.slice(Math.max(ls, m.index! - 400), m.index!)], m.index! + m[0].length, /\bnot\b/.test(m[0]));
    }
    for (const m of masked.matchAll(MEMBER_FN)) {
      const open = m.index! + m[0].length - 1;
      const args = callArgs(code, masked, open);
      if (args && args.some((x) => ALLOWY_ARG.test(x.masked))) add(m.index!, args.map((x) => x.masked), closeAt(masked, open), false);
    }
  }

  /** SSRF for one outbound call: suppressed only by an allow-list membership check, before the call, of a value the
   *  call's URL is made from, that exits when it fails or encloses the call; otherwise reported (lower confidence when
   *  allow-list words appear anywhere in the handler). */
  ssrfHit(urlArgs: Call["args"], at: number): SinkHit | null {
    const tainted = urlArgs.filter((a) => this.carries(a));
    if (tainted.length === 0) return null;
    const urlNames = [...new Set(tainted.flatMap((a) => usedTaint(a.code, a.masked, this.taint, this.lang)))].sort();
    const direct = tainted.some((a) => this.R.source.test(a.masked));
    if (!direct && urlNames.length > 0) {
      const key = urlNames.join(",");
      let sites = this.ssrfMemo.get(key);
      if (!sites) {
        this.readyMember();
        // values made from the URL (host = new URL(url).hostname) count as the URL for the check
        const related = new Set(urlNames), names = new Set(urlNames);
        for (const a of this.assigns) {
          const lhs = a.lhs.split(",").map((x) => x.trim());
          if (usedTaint(a.rhsMasked, a.rhsMasked, related, this.lang).length) for (const n of lhs) if (IDENT.test(n) || /^\$\w+$/.test(n)) related.add(n);
          for (const n of lhs) if (names.has(n)) for (const u of usedTaint(a.rhsMasked, a.rhsMasked, this.taint, this.lang)) related.add(u);
        }
        const ties = (operand: string) => usedTaint(operand, operand, related, this.lang).length > 0;
        sites = this.memberSites.filter((s) => s.operands.some(ties)).slice(0, 64);
        this.ssrfMemo.set(key, sites);
      }
      if (sites.some((g) => g.index < at && (g.gate === "exit" || (g.gate[0] < at && at < g.gate[1])))) return null;
    }
    return this.ssrfHint ? { kind: "ssrf", weak: true } : { kind: "ssrf" };
  }
}

const JS_EXEC = /exec(?:Sync|Async|Promise|P|Promisified)?$/;
/** the text is one array literal and nothing after it (`["ping", x]`, not `["ping", x].join(" ")`). */
function wholeArray(m: string): boolean {
  const t = m.trim();
  if (/^%w[\[(]/.test(t)) return /[\])]$/.test(t);
  if (!t.startsWith("[")) return false;
  const end = closeAt(t, 0, t.length + 1);
  return end === t.length;
}
/** elements of a whole array literal argument, or null. */
function elements(a: { code: string; masked: string }): Call["args"] | null {
  if (!wholeArray(a.masked) || /^\s*%w/.test(a.masked)) return null;
  const at = a.masked.indexOf("[");
  return callArgs(a.code, a.masked, at);
}
/** An explicit shell with -c, on any pack: returns the arguments the shell runs, or null. Forms: ("sh", "-c", x),
 *  (["sh", "-c", x]) and ("sh", ["-c", x]). */
function shellForm(c: Call): Call["args"] | null {
  const a = c.args;
  if (a.length >= 3 && SHELL_LIT.test(a[0].code) && SHELL_FLAG.test(a[1].code)) return a.slice(2);
  const e0 = a[0] ? elements(a[0]) : null;
  if (e0 && e0.length >= 3 && SHELL_LIT.test(e0[0].code) && SHELL_FLAG.test(e0[1].code)) return e0.slice(2);
  const e1 = a.length >= 2 && SHELL_LIT.test(a[0].code) ? elements(a[1]) : null;
  if (e1 && e1.length >= 2 && SHELL_FLAG.test(e1[0].code)) return e1.slice(1);
  return null;
}

/**
 * The injection-class sinks one handler reaches with request input. `lang` is the language pack ("js" for JavaScript /
 * TypeScript). Returns each kind at most once; a handler it could not read comes back with `skipped`, never silent.
 */
export function handlerSinks(code: string, masked: string, lang: SinkLang): SinkResult {
  const R = RULES[lang];
  if (!code) return { hits: [] };
  if (code.length !== masked.length) return { hits: [], skipped: "unreadable" };
  if (code.length > MAX_HANDLER_BYTES) return { hits: [], skipped: "too_large" };
  const ctx = new HandlerCtx(code, masked, R, lang);
  const taint = ctx.taint;
  if (!R.source.test(masked) && taint.size === 0) return { hits: [] };
  const out = new Map<SinkKind, SinkHit>();
  const has = (a: { code: string; masked: string } | undefined) => !!a && ctx.carries(a);

  for (const c of calls(code, masked, R.cmdCalls)) {
    const sf = shellForm(c);
    if (!sf && !R.cmd(c)) continue;
    const shellArgs = sf ? sf : lang === "go" ? (c.name.endsWith("Context") ? c.args.slice(3) : c.args.slice(2))
      : lang === "jvm" && /ProcessBuilder/.test(c.name) ? c.args.slice(2)
      : lang === "dotnet" || lang === "rust" ? c.args.slice(1)
      : lang === "js" && !JS_EXEC.test(c.name) ? c.args
      : c.args.slice(0, 1);
    if (shellArgs.some(has)) { out.set("cmd_injection", { kind: "cmd_injection" }); break; }
  }
  // Rust: Command::new("sh").arg("-c").arg(<input>)
  if (lang === "rust" && !out.has("cmd_injection")) {
    for (const m of masked.matchAll(/\bCommand::new\s*\(/g)) {
      const end = masked.indexOf(";", m.index!);
      const chainCode = code.slice(m.index!, end < 0 ? m.index! + 600 : end);
      const chainMasked = masked.slice(m.index!, end < 0 ? m.index! + 600 : end);
      if (/Command::new\s*\(\s*"(?:\/bin\/)?(?:sh|bash)"\s*\)\s*\.arg\s*\(\s*"-c"\s*\)/.test(chainCode) && carries(chainCode, chainMasked, taint, R, lang)) { out.set("cmd_injection", { kind: "cmd_injection" }); break; }
    }
  }
  const jvmOpens = lang === "jvm" && /\.\s*(?:openStream|openConnection|getContent|readText|readBytes)\s*\(/.test(masked);
  // weak / strong depends only on hint words anywhere in the handler, so the first hit of a kind is final: stop there
  for (const c of calls(code, masked, R.ssrfCalls)) {
    // Java: `new URL(x)` alone sends nothing; `new URL(x).openStream()` / `.openConnection()` does
    // (Kotlin: `URL(x).readText()`); a two-statement form counts while the handler opens any URL at all (FIX-LIST 10)
    if (lang === "jvm" && /^(?:new\s+)?URL$/.test(c.name) && !jvmOpens && !/^\s*\([^;{}]{0,2000}?\)\s*\.\s*(?:openStream|openConnection|getContent|readText|readBytes)\s*\(/.test(masked.slice(c.at + c.name.length, c.at + c.name.length + 2100))) continue;
    const urlArgs = /NewRequest|\.request$|HttpRequestMessage/.test(c.name) ? c.args.slice(0, 3) : c.args.slice(0, 1);
    const hit = ctx.ssrfHit(urlArgs, c.at);
    if (hit) { out.set("ssrf", hit); break; }
  }
  path: for (const c of calls(code, masked, R.pathCalls)) {
    const pathArgs = /ServeFile/.test(c.name) ? c.args.slice(2, 3) : c.args.slice(0, 1);
    for (const a of pathArgs) {
      const hit = ctx.pathHit(a, c.at);
      if (hit) { out.set("path_traversal", hit); break path; }
    }
  }
  // SQL: the query text joined inline, or a variable assigned SQL joined with input and then passed to the call
  const sqlVars = new Set<string>();
  for (const a of ctx.assigns) {
    if (IDENT.test(a.lhs) || /^\$\w+$/.test(a.lhs)) if (joinsSql({ code: a.rhsCode, masked: a.rhsMasked }, taint, R, lang)) sqlVars.add(a.lhs);
  }
  for (const c of calls(code, masked, R.sqlCalls)) {
    const q = c.args.find((a) => !/^\s*(ctx|context|r\.Context\(\))\s*$/.test(a.masked));
    if (!q) continue;
    if (joinsSql(q, taint, R, lang) || sqlVars.has(q.masked.trim())) { out.set("sql_concat", { kind: "sql_concat" }); break; }
  }
  return { hits: [...out.values()] };
}
