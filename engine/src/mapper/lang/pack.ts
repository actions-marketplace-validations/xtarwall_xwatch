/**
 * Language packs run behind one guard: a pack that throws (a bug, or input nobody planned for) never takes the map down
 * with it. Its own route-ish files become "not understood" entries instead, and every other pack's results stand.
 */
import type { RepoFile } from "../files.ts";
import type { CoverageEntry, FoundRoute } from "../types.ts";
import type { AppFacts } from "../summary-v1.ts";

export interface PackResult { detected: boolean; found: FoundRoute[]; uncovered: CoverageEntry[]; app: AppFacts | null; depTags: string[] }

const ROUTE_ISH = /\bRoute::|#\[\s*(?:\\?[\w\\]{0,200}\\)?Route\b|\$routes->|@(?:app|router|bp|api)\.\w{1,20}\s*\(|\bpath\s*\(|@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b/;

export function runPack<T extends PackResult>(_name: string, files: RepoFile[], own: RegExp, fn: () => T): T | PackResult {
  try {
    return fn();
  } catch {
    const mine = files.filter((f) => own.test(f.path));
    let pick = mine.filter((f) => /(^|\/)routes?\//.test(f.path) || ROUTE_ISH.test(f.text.slice(0, 512 * 1024)));
    if (!pick.length) pick = mine.slice(0, 1);
    const uncovered: CoverageEntry[] = pick.map((f) => ({ file: f.path, line: 1, reason: "unparsed_export" }));
    return { detected: uncovered.length > 0, found: [], uncovered, app: null, depTags: [] };
  }
}
