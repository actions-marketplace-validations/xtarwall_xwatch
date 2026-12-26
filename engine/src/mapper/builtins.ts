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
export function isBuiltin(lang: SinkLang, name: string): boolean {
  if (lang === "php") { const n = name.toLowerCase(); return PHP_BUILTIN_NAMES.has(n) || PHP_CONSTRUCTS.has(n) || PHP_OWNED_PREFIX.test(n); }
  if (BUILTIN[lang]?.has(name)) return true;
  return lang === "js" && name in globalThis;
}
