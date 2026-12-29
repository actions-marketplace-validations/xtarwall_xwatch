/**
 * W12C-2 (XWATCH-0.2.10 list 51, REVIEW-XW-PR47 MEDIUM, AUTO-SEC-W12C 5): Composer's vendor folder, ONE anchored rule shared by
 * the reader (files.ts) and the cross-file linker (xfile.ts). Composer's vendor folder is the root `vendor/` plus
 * `<folder of a composer.json>/vendor/`; a composer.json that itself sits under any folder named vendor never adds one (a
 * copied package's manifest is not the project's). A folder named vendor anywhere else (`app/vendor/helpers.php`) is the
 * project's own code: read, or recorded as skipped, as any other project file. `config.vendor-dir` is not read (such a folder
 * stays project code: more is read, never less). Pure: no I/O.
 */
const VENDOR_SEG = /(^|\/)vendor\//;

/** a path with a folder named vendor anywhere in it (main's old unanchored rule): composer files there are no evidence */
export const hasVendorSegment = (p: string): boolean => VENDOR_SEG.test(p);

/** W13A-2 (XWATCH list 57, REVIEW-XW-PR47 LOW): a composer.json declares packages when its `require` or `require-dev` is a
 *  non-empty object. Unreadable or unparsable: false (its folder named vendor stays project code: more is read, never less) */
export function declaresPackages(text: string | undefined): boolean {
  if (text === undefined) return false;
  try {
    const j = JSON.parse(text) as Record<string, unknown> | null;
    const has = (o: unknown) => !!o && typeof o === "object" && !Array.isArray(o) && Object.keys(o).length > 0;
    return !!j && typeof j === "object" && (has(j.require) || has(j["require-dev"]));
  } catch { return false; }
}

/** the vendor roots (each ending in `/`) for the listed paths. W13A-2 (list 57): with `textOf`, a composer.json below the root
 *  adds `<folder>/vendor/` only when it declares packages (a stray `app/composer.json` no longer makes `app/vendor/`
 *  Composer's); the root `vendor/` always counts */
export function composerVendorRoots(paths: Iterable<string>, textOf?: (p: string) => string | undefined): string[] {
  const roots = new Set<string>(["vendor/"]);
  for (const c of paths) {
    if (c !== "composer.json" && !c.endsWith("/composer.json")) continue;
    if (VENDOR_SEG.test(c)) continue;
    if (c !== "composer.json" && textOf && !declaresPackages(textOf(c))) continue;
    roots.add(c === "composer.json" ? "vendor/" : `${c.slice(0, c.lastIndexOf("/"))}/vendor/`);
  }
  return [...roots];
}

/** true when `p` is inside one of `roots` (composerVendorRoots) */
export const inVendorRoots = (p: string, roots: readonly string[]): boolean => roots.some((r) => p.startsWith(r));
