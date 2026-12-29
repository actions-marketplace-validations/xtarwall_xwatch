/**
 * XW39 (26 Dec 2026): language keywords and built-in functions, moved out of xfile.ts unchanged so that sinks.ts can read
 * them too (xfile.ts imports sinks.ts: importing xfile.ts back would be a module cycle). A leaf module.
 */
import type { SinkLang } from "./sinks.ts";
import { PHP_BUILTIN_NAMES } from "./php-builtins.gen.ts";

/** language keywords and built-ins: never "unresolved" because a wildcard could not be read (the false-positive bar:
 *  library / built-in calls are not listed). JS uses the runtime's own globals too. */
const KW = "if for while switch catch return new typeof function super import require await yield delete void in of do else case throw";
const BUILTIN: Partial<Record<SinkLang, Set<string>>> = {
  js: new Set((KW + " String Number Boolean Array Object JSON Math Date RegExp Error Promise Map Set Symbol BigInt parseInt parseFloat isNaN isFinite encodeURIComponent decodeURIComponent encodeURI decodeURI escape unescape setTimeout setInterval clearTimeout clearInterval setImmediate queueMicrotask structuredClone fetch atob btoa console process Buffer URL URLSearchParams TextEncoder TextDecoder").split(" ")),
  python: new Set((KW + " abs all any ascii bin bool breakpoint bytearray bytes callable chr classmethod compile complex delattr dict dir divmod enumerate eval exec filter float format frozenset getattr globals hasattr hash help hex id input int isinstance issubclass iter len list locals map max memoryview min next object oct open ord pow print property range repr reversed round set setattr slice sorted staticmethod str sum tuple type vars zip __import__ elif not and or is lambda with assert").split(" ")),
  ruby: new Set((KW + " puts print p pp require require_relative raise fail format sprintf printf Integer Float String Array Hash Rational Complex rand srand sleep loop lambda proc block_given? binding catch throw exit exit! abort at_exit gets freeze attr_accessor attr_reader attr_writer include extend prepend private protected public module_function define_method send public_send respond_to? instance_variable_get instance_variable_set before_action after_action around_action skip_before_action render redirect_to head respond_to params helper_method rescue_from validates validate has_many belongs_to has_one scope get post put patch delete halt erb haml json content_type status unless elsif until then end begin ensure not and or").split(" ")),
  go: new Set((KW + " len cap make append copy delete panic recover print println close min max clear complex real imag").split(" ")),
};
/** XW33C item 5: PHP built-ins are the exact names of PHP 8.x's get_defined_functions()["internal"] (a generated data
 *  file: scripts/gen-php-builtins.mjs), plus the language constructs that are not functions, plus only the prefixes of
 *  PHP-owned extension namespaces (a project function is very rarely named `mb_x` / `preg_x`). Never an open prefix like
 *  `get` / `is_` / `str`: a project's `get_user()` behind a missing require is listed, not taken for a built-in. */
const PHP_CONSTRUCTS = new Set("echo print isset empty unset die exit eval list array include include_once require require_once new clone fn function if elseif else for foreach while do switch match return yield throw catch try declare goto instanceof static self parent".split(" "));
const PHP_OWNED_PREFIX = /^(?:mb|preg|curl|openssl|ctype|sodium|iconv|mysqli|pg|ldap|libxml|grapheme|gmp|pcntl|posix|socket|spl|opcache|apcu|xdebug|swoole|redis|igbinary|msgpack)_/;
/** W13A-F2 (AUTO-SEC-W13A A6): a name PHP itself owns EXACTLY (an internal function or a language construct), never by an
 *  extension prefix: a project may declare `mb_run_ping` and call it `MB_RUN_PING()`; only an exact built-in cannot be
 *  redeclared in a global file */
export function isExactPhpBuiltin(name: string): boolean { const n = name.toLowerCase(); return PHP_BUILTIN_NAMES.has(n) || PHP_CONSTRUCTS.has(n); }
export function isBuiltin(lang: SinkLang, name: string): boolean {
  if (lang === "php") { const n = name.toLowerCase(); return PHP_BUILTIN_NAMES.has(n) || PHP_CONSTRUCTS.has(n) || PHP_OWNED_PREFIX.test(n); }
  if (BUILTIN[lang]?.has(name)) return true;
  return lang === "js" && name in globalThis;
}

/** XW39 (0.2.10 item 6): Python standard-library top-level modules (`sys.stdlib_module_names` of 3.14, plus the modules
 *  removed since 3.12, so an older app's import is still known). An import from one of these is library code. */
export const PY_STDLIB = new Set("__future__ abc annotationlib antigravity argparse array ast asynchat asyncio asyncore atexit base64 bdb binascii bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd code codecs codeop collections colorsys compileall compression concurrent configparser contextlib contextvars copy copyreg crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis distutils doctest email encodings ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc genericpath getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac html http idlelib imaplib imghdr imp importlib inspect io ipaddress itertools json keyword lib2to3 linecache locale logging lzma mailbox mailcap marshal math mimetypes mmap modulefinder msilib msvcrt multiprocessing netrc nis nntplib nt ntpath nturl2path numbers opcode operator optparse os ossaudiodev pathlib pdb pickle pickletools pipes pkgutil platform plistlib poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data pyexpat queue quopri random re readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil signal site smtpd smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string stringprep struct subprocess sunau symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle turtledemo types typing unicodedata unittest urllib uu uuid venv warnings wave weakref webbrowser winreg winsound wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport zlib zoneinfo".split(" "));

/** XW39B (review XW39 1): the exact built-ins a blind (> 1 MiB) handler file may call with input and stay quiet: pure
 *  conversions, measures and output to stdout (no I/O a security sink cares about, no callback, no dynamic dispatch). A
 *  name is skipped only when the file's own text defines no such name (definedNames). Never a prefix, never globalThis. */
const SAFE_BUILTIN: Partial<Record<SinkLang, Set<string>>> = {
  js: new Set("String Number Boolean BigInt parseInt parseFloat isNaN isFinite encodeURIComponent decodeURIComponent encodeURI decodeURI".split(" ")),
  python: new Set("str int float bool len repr abs print".split(" ")),
  ruby: new Set("String Integer Float puts p".split(" ")),
  go: new Set("len cap".split(" ")),
  php: new Set("strlen intval strval floatval boolval count".split(" ")),
};
export function isSafeBuiltin(lang: SinkLang, name: string): boolean {
  return SAFE_BUILTIN[lang]?.has(lang === "php" ? name.toLowerCase() : name) ?? false;
}

/** XW39B (review XW39 1): every name a source text may define or bind, read in one pass over the raw text (comments and
 *  strings included: a name only seen there counts too, which keeps listing): after def / class / function / func / fn /
 *  const / let / var / alias / as, an assignment `name =` / `name :=`, and every identifier on an import line
 *  (`import ...`, `from x import ...`, `import { ... }`, `use ...;`) or in a destructuring `const { ... } =`. Linear:
 *  each bounded capture is read once. */
export function definedNames(text: string): Set<string> {
  const out = new Set<string>();
  // XW39C (review PR42 LOW): also every identifier after `for` up to its line end (loop / comprehension targets:
  // `for str in (os.system,):`, over-including the iterable, which only keeps more calls listed) and inside a def /
  // function's parameter list (`def f(str):`); each capture bounded, so the pass stays linear
  const RE = /(?<![\w$.])(?:def|class|function\*?|func|fn|const|let|var|alias|as)[ \t]+(?:self\.)?&?\$?([A-Za-z_$][\w$]*[!?]?)(?:[ \t]*\(([^)\n]{0,2000}))?|(?<![\w$.])\$?([A-Za-z_$][\w$]*)[ \t]*(?:=(?![=>~])|:=)|(?:^|[;{}])[ \t]*(?:from[ \t]+[\w.]+[ \t]+)?(?:import|use)\b([^\n;]{0,2000})|(?<![\w$.])(?:const|let|var)[ \t]*[{[]([^\n=]{0,2000})|(?<![\w$.])for\b([^\n]{0,2000})/gm;
  for (const m of text.matchAll(RE)) {
    if (m[1]) { out.add(m[1]); if (m[2]) for (const id of m[2].matchAll(/[A-Za-z_$][\w$]*/g)) out.add(id[0]); }
    else if (m[3]) out.add(m[3]);
    else for (const id of (m[4] ?? m[5] ?? m[6] ?? "").matchAll(/[A-Za-z_$][\w$]*/g)) out.add(id[0]);
  }
  return out;
}

/** XW39C (review PR42 H1): a manifest's lines, split at `\r\n`, `\r` or `\n` (pip and setuptools read universal newlines) */
export const manifestLines = (t: string): string[] => t.split(/\r\n|\r|\n/);

/** XW39C (review PR42 H1): `line` up to its comment: the first `#` at the start or after white space (pip's rule), or with
 *  `anyHash` the first `#` at all (setup.cfg). One forward indexOf scan: a regex `#.*$` backtracks at every `#` when a
 *  character `.` does not match (`\r`, U+2028) comes before the end, which was quadratic on a line of `#` runs. */
export function cutComment(line: string, anyHash = false): string {
  for (let i = line.indexOf("#"); i >= 0; i = line.indexOf("#", i + 1)) if (anyHash || i === 0 || /\s/.test(line[i - 1])) return line.slice(0, i);
  return line;
}
