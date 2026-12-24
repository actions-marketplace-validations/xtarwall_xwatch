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

interface Call { name: string; args: { code: string; masked: string }[]; all: { code: string; masked: string } }

const SHELL_LIT = /^\s*["'`](?:\/bin\/|\/usr\/bin\/)?(?:sh|bash|zsh|dash|cmd|cmd\.exe|powershell|pwsh)["'`]\s*$/;
const SHELL_FLAG = /^\s*["'`](?:-c|\/c|\/C|-Command)["'`]\s*$/;
const SQL_TEXT = /\b(select\b[\s\S]{0,400}?\bfrom|insert\s+into|update\s+[\w"`.\[\]]+\s+set|delete\s+from|where\s+[\w"`.]+\s*(=|like|in)\b)/i;
const SSRF_SAFE = /\b(allow(?:ed)?_?(?:list|hosts?|domains?|origins?|urls?)|ALLOWED_\w+|allowed(?:Hosts?|Domains?|Origins?|Urls?)|allowlist|whitelist|safe_?hosts?|trusted_?hosts?|TRUSTED_\w+)\b/i;
const PATH_SAFE = /\b(basename|secure_filename|filepath\.Base|GetFileName|getFileName|normalize|realpath|is_relative_to|relative_to)\b|\b(startsWith|HasPrefix|startswith|StartsWith|starts_with|start_with\?)\s*\(/;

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
    cmd: (c) => c.args.length === 1 || c.name === "%x",
    ssrfCalls: /\bNet::HTTP\.(?:get|get_response|post_form)\s*\(|\bURI\.open\s*\(|\bHTTParty\.(?:get|post)\s*\(|\bFaraday\.(?:get|post)\s*\(|\bRestClient\.(?:get|post)\s*\(/g,
    pathCalls: /\bFile\.(?:read|open|write|delete|binread)\s*\(|(?<![\w.])send_file\s*\(|\bIO\.read\s*\(/g,
    sqlCalls: /\.(?:where|find_by_sql|execute|exec_query|select_all|order|joins|group|having)\s*\(/g,
  },
  jvm: {
    source: /\brequest\.getParameter\s*\(|\brequest\.getHeader\s*\(|\bcall\.(parameters|receive\w*|request\.queryParameters)\b/,
    paramsAreInput: true,
    cmdCalls: /\bRuntime\.getRuntime\(\)\.exec\s*\(|\bnew\s+ProcessBuilder\s*\(/g,
    cmd: (c) => (/ProcessBuilder/.test(c.name) ? c.args.length >= 3 && SHELL_LIT.test(c.args[0].code) && SHELL_FLAG.test(c.args[1].code) : c.args.length === 1),
    ssrfCalls: /\bnew\s+URL\s*\(|\bURI\.create\s*\(|\brestTemplate\.(?:getForObject|getForEntity|exchange|postForObject|postForEntity)\s*\(|\.uri\s*\(/g,
    pathCalls: /\bnew\s+File(?:InputStream|OutputStream|Reader)?\s*\(|\bFiles\.(?:readAllBytes|readString|readAllLines|newInputStream|write|delete|copy)\s*\(|\bPaths\.get\s*\(|\bPath\.of\s*\(/g,
    sqlCalls: /\.(?:executeQuery|executeUpdate|execute|createQuery|createNativeQuery|queryForObject|queryForList|query|update)\s*\(/g,
  },
  dotnet: {
    source: /\bRequest\.(Query|Form|Headers|RouteValues|Cookies)\b|\bcontext\.Request\.(Query|Form|Headers)\b/,
    paramsAreInput: true,
    cmdCalls: /\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\s*\(/g,
    cmd: (c) => c.args.length >= 2 && /^\s*"(?:cmd(?:\.exe)?|\/bin\/(?:ba)?sh|(?:ba)?sh|powershell(?:\.exe)?|pwsh)"\s*$/.test(c.args[0].code),
    ssrfCalls: /(?<![\w.])\w*[cC]lient\.(?:GetAsync|PostAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|GetFromJsonAsync|SendAsync)\s*\(|\bnew\s+HttpRequestMessage\s*\(|\bWebRequest\.Create\s*\(/g,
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
  const open = masked.indexOf("(");
  if (open < 0 || open > 2000) return [];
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
  python: /^[ \t]*([A-Za-z_]\w*(?:[ \t]*,[ \t]*[A-Za-z_]\w*)*)[ \t]*(?::[^=\n]{1,80})?=(?!=)[ \t]*([^\n]+)/gm,
  go: /\b([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*:?=(?!=)\s*([^\n;]+)/g,
  php: /(\$[A-Za-z_]\w*)\s*=(?![=>])\s*([^;\n]+)/g,
  ruby: /^[ \t]*([a-z_]\w*)[ \t]*=(?![=~>])[ \t]*([^\n]+)/gm,
  jvm: /\b(?:final\s+)?(?:String|var|val|Object|URL|URI|File|Path|[A-Z]\w*)\s+([A-Za-z_]\w*)\s*=(?!=)\s*([^;\n]+)|\b(?:val|var)\s+([A-Za-z_]\w*)\s*(?::[^=\n]{1,60})?=(?!=)\s*([^;\n]+)/g,
  dotnet: /\b(?:var|string|String|Uri|object)\s+([A-Za-z_]\w*)\s*=(?!=)\s*([^;\n]+)/g,
  rust: /\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=\n]{1,60})?=(?!=)\s*([^;\n]+)/g,
};

const esc = (s: string) => s.replace(/[$]/g, "\\$");

/** Does this expression carry request input? (masked: a source or a tainted name outside strings; code: an
 *  interpolation of a tainted name inside a template, f-string, "#{}", PHP "$x" or C# $"{x}".) */
function carries(code: string, masked: string, taint: Set<string>, R: Rules, lang: SinkLang): boolean {
  if (R.source.test(masked)) return true;
  for (const t of taint) {
    const name = esc(t);
    if (new RegExp(`(?<![\\w$.])${name}(?![\\w$])`).test(masked)) return true;
    if (new RegExp(`(?:\\$\\{|#\\{|\\{)\\s*${name}(?![\\w$])`).test(code)) return true;
    if (lang === "php" && t.startsWith("$") && new RegExp(`${name}(?!\\w)`).test(code)) return true;
  }
  return false;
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
      for (const n of names) if (taint.size < 64 && ((IDENT.test(n) || (lang === "php" && /^\$\w+$/.test(n))) && !NOT_INPUT.has(n) && n !== "err")) taint.add(n);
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
    yield { name: m[0].replace(/\s*\($/, "").trim(), args, all: { code: args.map((a) => a.code).join(","), masked: args.map((a) => a.masked).join(",") } };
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

/**
 * The injection-class sinks one handler reaches with request input. `lang` is the language pack ("js" for JavaScript /
 * TypeScript). Returns each kind at most once.
 */
export function handlerSinks(code: string, masked: string, lang: SinkLang): SinkKind[] {
  const R = RULES[lang];
  // a handler body over 256 KB (generated or hostile) is not read: the checks stay linear and say nothing
  if (!code || code.length !== masked.length || code.length > 256 * 1024) return [];
  const taint = taintedNames(code, masked, R, lang);
  if (!R.source.test(masked) && taint.size === 0) return [];
  const out = new Set<SinkKind>();
  const has = (a: { code: string; masked: string } | undefined) => !!a && carries(a.code, a.masked, taint, R, lang);

  for (const c of calls(code, masked, R.cmdCalls)) {
    if (!R.cmd(c)) continue;
    const shellArgs = lang === "go" ? (c.name.endsWith("Context") ? c.args.slice(3) : c.args.slice(2))
      : lang === "jvm" && /ProcessBuilder/.test(c.name) ? c.args.slice(2)
      : lang === "dotnet" || lang === "rust" ? c.args.slice(1)
      : lang === "js" && !/exec(Sync)?$/.test(c.name) ? c.args
      : c.args.slice(0, 1);
    if (shellArgs.some(has)) { out.add("cmd_injection"); break; }
  }
  // Rust: Command::new("sh").arg("-c").arg(<input>)
  if (lang === "rust" && !out.has("cmd_injection")) {
    for (const m of masked.matchAll(/\bCommand::new\s*\(/g)) {
      const end = masked.indexOf(";", m.index!);
      const chainCode = code.slice(m.index!, end < 0 ? m.index! + 600 : end);
      const chainMasked = masked.slice(m.index!, end < 0 ? m.index! + 600 : end);
      if (/Command::new\s*\(\s*"(?:\/bin\/)?(?:sh|bash)"\s*\)\s*\.arg\s*\(\s*"-c"\s*\)/.test(chainCode) && carries(chainCode, chainMasked, taint, R, lang)) { out.add("cmd_injection"); break; }
    }
  }
  if (!SSRF_SAFE.test(code)) {
    for (const c of calls(code, masked, R.ssrfCalls)) {
      const urlArgs = /NewRequest|\.request$|HttpRequestMessage/.test(c.name) ? c.args.slice(0, 3) : c.args.slice(0, 1);
      if (urlArgs.some(has)) { out.add("ssrf"); break; }
    }
  }
  if (!PATH_SAFE.test(masked)) {
    for (const c of calls(code, masked, R.pathCalls)) {
      const pathArgs = /ServeFile/.test(c.name) ? c.args.slice(2, 3) : c.args.slice(0, 1);
      if (pathArgs.some(has)) { out.add("path_traversal"); break; }
    }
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
    if (joinsSql(q, taint, R, lang) || [...sqlVars].some((v) => new RegExp(`^\\s*${esc(v)}\\s*$`).test(q.masked))) { out.add("sql_concat"); break; }
  }
  return [...out];
}
