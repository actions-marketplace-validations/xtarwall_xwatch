/**
 * Output paths must stay outside the scanned repo's work tree (shared by `xwatch scan` and `xwatch check`): in CI the
 * code under review must not choose where reports land inside its own checkout. A path that does not exist yet is
 * judged by its nearest existing parent, through realpath (so a symlinked parent is followed to where it really is).
 */
import { realpath } from "node:fs/promises";
import { resolve, dirname, basename, join } from "node:path";
import { RepoRefusal, within } from "../mcp/repo.ts";

export async function resolveNearest(p: string): Promise<string | null> {
  let cur = resolve(p);
  const tail: string[] = [];
  for (;;) {
    try { return join(await realpath(cur), ...tail.reverse()); } catch {
      const parent = dirname(cur);
      if (parent === cur) return null;
      tail.push(basename(cur)); cur = parent;
    }
  }
}

export async function refuseOutputsInside(top: string, outputs: readonly (string | undefined)[]): Promise<void> {
  for (const o of outputs) {
    if (!o) continue;
    const r = await resolveNearest(o);
    if (r && within(top, r)) throw new RepoRefusal("bad_output", "output files must be written outside the scanned repo (for example under $RUNNER_TEMP)");
  }
}
