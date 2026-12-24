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
/** a collection name that reads as an allow-list (ALLOWED_HOSTS, allowedHosts, safe_hosts, TRUSTED, whitelist...). */
const ALLOWY = "[\\w$.:]*(?:allow|Allow|ALLOW|whitelist|Whitelist|WHITELIST|safe|Safe|SAFE|trusted|Trusted|TRUSTED|permitted|Permitted|PERMITTED)[\\w$]*";
/** SSRF guard words anywhere in the handler: only lowers the confidence of a hit, never suppresses it. */
const SSRF_HINT = new RegExp(`(?<![\\w$.:])${ALLOWY}`);
const MEMBER_METHOD = new RegExp(`(?<![\\w$.:])(${ALLOWY})\\s*\\.\\s*(?:includes|has|contains|Contains|include\\?|containsKey|ContainsKey|contains_key|indexOf|member\\?)\\s*\\(`, "g");
const MEMBER_INDEX = new RegExp(`(?<![\\w$.:])${ALLOWY}\\s*\\[`, "g");
const MEMBER_IN = new RegExp(`\\s(?:not\\s+)?in\\s+${ALLOWY}(?![\\w$])`, "g");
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
    cmdCalls: /(?<![\w$.])(exec|execSync)\s*\(|\b(child_process|cp|childProcess|proc)\.(exec|execSync)\s*\(|(?<![\w$.])(spawn|spawnSync|execFile|execFileSync)\s*\(|\b(child_process|cp|childProcess)\.(spawn|spawnSync|execFile|execFileSync)\s*\(/g,
    cmd: (c) => (/exec(Sync)?$/.test(c.name) && !/execFile/.test(c.name) ? true : /\bshell\s*:\s*true\b/.test(c.all.masked)),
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
    cmd: (c) => (c.args.length === 1 && !/^\s*(?:\[|%w)/.test(c.args[0].masked)) || c.name === "%x", // one array argument = argv, no shell
    ssrfCalls: /\bNet::HTTP\.(?:get|get_response|post_form)\s*\(|\bURI\.open\s*\(|\bHTTParty\.(?:get|post)\s*\(|\bFaraday\.(?:get|post)\s*\(|\bRestClient\.(?:get|post)\s*\(/g,
    pathCalls: /\bFile\.(?:read|open|write|delete|binread)\s*\(|(?<![\w.])send_file\s*\(|\bIO\.read\s*\(/g,
    sqlCalls: /\.(?:where|find_by_sql|execute|exec_query|select_all|order|joins|group|having)\s*\(/g,
  },
  jvm: {
    source: /\brequest\.getParameter\s*\(|\brequest\.getHeader\s*\(|\bcall\.(parameters|receive\w*|request\.queryParameters)\b/,
    paramsAreInput: true,
    cmdCalls: /\bRuntime\.getRuntime\(\)\.exec\s*\(|\bnew\s+ProcessBuilder\s*\(/g,
    cmd: (c) => (/ProcessBuilder/.test(c.name) ? c.args.length >= 3 && SHELL_LIT.test(c.args[0].code) && SHELL_FLAG.test(c.args[1].code) : c.args.length === 1),
    ssrfCalls: /\bnew\s+URL\s*\(|\bHttpRequest\.newBuilder\s*\(|\bJsoup\.connect\s*\(|\brestTemplate\.(?:getForObject|getForEntity|exchange|postForObject|postForEntity)\s*\(|\.uri\s*\(/g,
    pathCalls: /\bnew\s+File(?:InputStream|OutputStream|Reader)?\s*\(|\bFiles\.(?:readAllBytes|readString|readAllLines|newInputStream|write|delete|copy)\s*\(|\bPaths\.get\s*\(|\bPath\.of\s*\(/g,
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
  js: /\b(?:const|let|var)\s+(\{[^}]{0,400}\}|\[[^\]]{0,200}\]|[A-Za-z_$][\w$]*)\s*=(?![=>])\s*([^;\n]+)/g,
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

function taintedNames(code: string, masked: string, R: Rules, lang: SinkLang): Set<string> {
  const taint = new Set<string>(R.paramsAreInput ? inputParams(code, masked, lang) : []);
  const re = ASSIGN[lang];
  for (let pass = 0; pass < 3; pass++) {
    const before = taint.size;
    for (const m of masked.matchAll(re)) {
      const lhsM = m[1] ?? m[3];
      const rhsAt = m.index! + m[0].length - (m[2] ?? m[4] ?? "").length;
      const rhsMasked = m[2] ?? m[4] ?? "";
      const rhsCode = code.slice(rhsAt, rhsAt + rhsMasked.length);
      if (!lhsM || !carries(rhsCode, rhsMasked, taint, R, lang)) continue;
      const names = lhsM.startsWith("{") || lhsM.startsWith("[")
        ? lhsM.slice(1, -1).split(",").map((p) => p.split("=")[0].split(":").pop()!.replace(/\.\.\./, "").trim())
        : lhsM.split(",").map((p) => p.trim());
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

/** `v` is checked against a base folder before offset `before`: v.startsWith(base), strings.HasPrefix(v, base),
 *  v.is_relative_to(base), str_starts_with($v, base), v.start_with?(base). */
function prefixChecked(v: string, masked: string, before: number): boolean {
  const n = esc(v);
  const re = new RegExp(`(?<![\\w$.])${n}\\s*\\.\\s*(?:startsWith|startswith|StartsWith|starts_with|start_with\\?|is_relative_to|relative_to)\\s*\\(|\\b(?:HasPrefix|str_starts_with)\\s*\\(\\s*${n}(?![\\w$])`);
  const m = re.exec(masked.slice(0, before));
  return m !== null;
}

/** Path traversal for one call argument: tied to the sink, or reported. Returns null (safe), or the hit. */
function pathHit(a: { code: string; masked: string }, at: number, code: string, masked: string, taint: Set<string>, R: Rules, lang: SinkLang): SinkHit | null {
  if (!carries(a.code, a.masked, taint, R, lang)) return null;
  // names that hold only a file name (assigned from basename(...)) or were checked against a base folder before the call
  const clean = new Set<string>();
  for (const m of masked.matchAll(ASSIGN[lang])) {
    if (m.index! >= at) break;
    const lhs = (m[1] ?? m[3] ?? "").trim();
    const rhsMasked = m[2] ?? m[4] ?? "";
    if (!IDENT.test(lhs) && !/^\$\w+$/.test(lhs)) continue;
    const rest = stripClean({ code: rhsMasked, masked: rhsMasked });
    if (rest.masked !== rhsMasked && !carries(rest.masked, rest.masked, taint, R, lang)) clean.add(lhs);
  }
  const stripped = stripClean(a);
  const left = new Set([...taint].filter((t) => !clean.has(t)));
  const used = usedTaint(stripped.code, stripped.masked, left, lang);
  const direct = R.source.test(stripped.masked);
  if (!direct && used.length === 0) return null;
  if (!direct && used.length <= 16 && used.every((v) => prefixChecked(v, masked, at))) return null;
  return PATH_HINT.test(masked) ? { kind: "path_traversal", weak: true } : { kind: "path_traversal" };
}

/** SSRF for one outbound call: suppressed only by an allow-list membership check, before the call, of a value the
 *  call's URL is made from; otherwise reported (lower confidence when allow-list words appear elsewhere). */
function ssrfHit(urlArgs: Call["args"], at: number, code: string, masked: string, taint: Set<string>, R: Rules, lang: SinkLang): SinkHit | null {
  const tainted = urlArgs.filter((a) => carries(a.code, a.masked, taint, R, lang));
  if (tainted.length === 0) return null;
  const urlNames = new Set(tainted.flatMap((a) => usedTaint(a.code, a.masked, taint, lang)));
  const direct = tainted.some((a) => R.source.test(a.masked));
  if (!direct && urlNames.size > 0) {
    // values made from the URL (host = new URL(url).hostname) count as the URL for the check
    const related = new Set(urlNames);
    for (const m of masked.matchAll(ASSIGN[lang])) {
      if (m.index! >= at) break;
      const lhs = (m[1] ?? m[3] ?? "").split(",").map((x) => x.trim());
      const rhsMasked = m[2] ?? m[4] ?? "";
      if (usedTaint(rhsMasked, rhsMasked, related, lang).length) for (const n of lhs) if (IDENT.test(n) || /^\$\w+$/.test(n)) related.add(n);
      for (const n of lhs) if (urlNames.has(n)) for (const u of usedTaint(rhsMasked, rhsMasked, taint, lang)) related.add(u);
    }
    const ties = (operand: string) => usedTaint(operand, operand, related, lang).length > 0;
    const before = masked.slice(0, at);
    for (const m of before.matchAll(MEMBER_METHOD)) {
      const args = callArgs(code, masked, m.index! + m[0].length - 1);
      if (args && args.some((x) => ties(x.masked))) return null;
    }
    for (const m of before.matchAll(MEMBER_INDEX)) {
      const lineStart = before.lastIndexOf("\n", m.index!) + 1;
      if (!/\bif\b/.test(before.slice(lineStart, m.index!))) continue;
      const close = before.indexOf("]", m.index!);
      if (close > 0 && close - m.index! < 400 && ties(before.slice(m.index! + m[0].length, close))) return null;
    }
    for (const m of before.matchAll(MEMBER_IN)) {
      const lineStart = before.lastIndexOf("\n", m.index!) + 1;
      if (ties(before.slice(lineStart, m.index!))) return null;
    }
    for (const m of before.matchAll(MEMBER_FN)) {
      const args = callArgs(code, masked, m.index! + m[0].length - 1);
      if (args && args.some((x) => new RegExp(`^\\s*&?${ALLOWY}\\s*$`).test(x.masked)) && args.some((x) => ties(x.masked))) return null;
    }
  }
  return SSRF_HINT.test(masked) ? { kind: "ssrf", weak: true } : { kind: "ssrf" };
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
  const taint = taintedNames(code, masked, R, lang);
  if (!R.source.test(masked) && taint.size === 0) return { hits: [] };
  const out = new Map<SinkKind, SinkHit>();
  const has = (a: { code: string; masked: string } | undefined) => !!a && carries(a.code, a.masked, taint, R, lang);

  for (const c of calls(code, masked, R.cmdCalls)) {
    if (!R.cmd(c)) continue;
    const shellArgs = lang === "go" ? (c.name.endsWith("Context") ? c.args.slice(3) : c.args.slice(2))
      : lang === "jvm" && /ProcessBuilder/.test(c.name) ? c.args.slice(2)
      : lang === "dotnet" || lang === "rust" ? c.args.slice(1)
      : lang === "js" && !/exec(Sync)?$/.test(c.name) ? c.args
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
  for (const c of calls(code, masked, R.ssrfCalls)) {
    // Java: `new URL(x)` alone sends nothing; `new URL(x).openStream()` / `.openConnection()` does
    if (lang === "jvm" && /^new\s+URL$/.test(c.name) && !/^\s*\([^;{}]{0,2000}?\)\s*\.\s*(?:openStream|openConnection|getContent)\s*\(/.test(masked.slice(c.at + c.name.length, c.at + c.name.length + 2100))) continue;
    const urlArgs = /NewRequest|\.request$|HttpRequestMessage/.test(c.name) ? c.args.slice(0, 3) : c.args.slice(0, 1);
    const hit = ssrfHit(urlArgs, c.at, code, masked, taint, R, lang);
    if (hit) { const prev = out.get("ssrf"); if (!prev || prev.weak) out.set("ssrf", hit); if (!hit.weak) break; }
  }
  for (const c of calls(code, masked, R.pathCalls)) {
    const pathArgs = /ServeFile/.test(c.name) ? c.args.slice(2, 3) : c.args.slice(0, 1);
    for (const a of pathArgs) {
      const hit = pathHit(a, c.at, code, masked, taint, R, lang);
      if (hit) { const prev = out.get("path_traversal"); if (!prev || prev.weak) out.set("path_traversal", hit); }
    }
    if (out.has("path_traversal") && !out.get("path_traversal")!.weak) break;
  }
  // SQL: the query text joined inline, or a variable assigned SQL joined with input and then passed to the call
  const sqlVars = new Set<string>();
  for (const m of masked.matchAll(ASSIGN[lang])) {
    const lhs = (m[1] ?? m[3] ?? "").trim();
    const rhsMasked = m[2] ?? m[4] ?? "";
    const rhsAt = m.index! + m[0].length - rhsMasked.length;
    if (IDENT.test(lhs) || /^\$\w+$/.test(lhs)) if (joinsSql({ code: code.slice(rhsAt, rhsAt + rhsMasked.length), masked: rhsMasked }, taint, R, lang)) sqlVars.add(lhs);
  }
  for (const c of calls(code, masked, R.sqlCalls)) {
    const q = c.args.find((a) => !/^\s*(ctx|context|r\.Context\(\))\s*$/.test(a.masked));
    if (!q) continue;
    if (joinsSql(q, taint, R, lang) || sqlVars.has(q.masked.trim())) { out.set("sql_concat", { kind: "sql_concat" }); break; }
  }
  return { hits: [...out.values()] };
}
