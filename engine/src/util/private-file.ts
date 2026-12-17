/**
 * Owner-only checks for the files in the xwatch home (install.json, consent.json), the same on every platform.
 *
 * POSIX: the file is opened with O_NOFOLLOW (a link at the last component fails with ELOOP) and must have no group or
 * other permission bits.
 *
 * Windows has neither: Node derives `mode` from the read-only attribute alone (0o666 or 0o444), so a mode test always
 * fails, and `fs.constants.O_NOFOLLOW` is undefined, so `O_RDONLY | O_NOFOLLOW` silently follows a link. So on win32:
 *   - the link check is an lstat before the open, plus a check that the opened file is the one lstat saw (dev + ino);
 *   - the mode test is skipped. The file is private through the access list it inherits from its folder, which is the
 *     owner's own (plus SYSTEM and Administrators) under the user profile. When the xwatch home sits outside the profile
 *     (C:\xwatch, a temp folder) other users of the machine may be able to read it, so XWatch says so once on stderr.
 * No subprocess (icacls / Get-Acl output is localised and a PATH lookup) and no native module (a single executable
 * cannot load one).
 *
 * `seam` lets tests pick the platform and the profile folder without touching process.platform.
 */
import { lstat, open, type FileHandle } from "node:fs/promises";
import { constants as FS } from "node:fs";
import { homedir } from "node:os";
import { win32 } from "node:path";

export interface PlatformSeam {
  platform?: NodeJS.Platform;
  homedir?: () => string;
  warn?: (msg: string) => void;
}

const platformOf = (seam?: PlatformSeam): NodeJS.Platform => seam?.platform ?? process.platform;

function linkError(file: string): NodeJS.ErrnoException {
  return Object.assign(new Error(`${file} is a link`), { code: "ELOOP" });
}

/** Open `file` read-only without following a link at its last component. A link fails with code ELOOP on every
 *  platform (callers already map ELOOP to "is a link; refusing"); a missing file fails with ENOENT as open() does. */
export async function openNoFollow(file: string, seam?: PlatformSeam): Promise<FileHandle> {
  if (platformOf(seam) !== "win32") return open(file, FS.O_RDONLY | FS.O_NOFOLLOW);
  const seen = await lstat(file);
  if (seen.isSymbolicLink()) throw linkError(file);
  const fh = await open(file, FS.O_RDONLY);
  try {
    const got = await fh.stat();
    if (got.ino !== seen.ino || got.dev !== seen.dev) throw linkError(file); // swapped between lstat and open
  } catch (e) {
    await fh.close().catch(() => {});
    throw e;
  }
  return fh;
}

/** win32 only: refuse anything (a planted link included) already at a path we are about to create. */
export async function assertNothingAt(file: string, seam?: PlatformSeam): Promise<void> {
  if (platformOf(seam) !== "win32") return; // POSIX: O_EXCL | O_NOFOLLOW on the create does this
  try {
    await lstat(file);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return;
    throw e;
  }
  throw Object.assign(new Error(`${file} already exists`), { code: "EEXIST" });
}

/** true when `file` is strictly inside `home` (Windows paths, case-insensitive, another drive is outside). */
export function insideProfile(file: string, home: string): boolean {
  const rel = win32.relative(home.toLowerCase(), file.toLowerCase());
  return rel !== "" && rel !== ".." && !rel.startsWith("..\\") && !win32.isAbsolute(rel);
}

const warned = new Set<string>();

/** null when the file is private enough, else what is wrong (the caller adds the file name and throws its own error). */
export function privateModeProblem(mode: number, file: string, seam?: PlatformSeam): string | null {
  if (platformOf(seam) !== "win32") return (mode & 0o077) !== 0 ? "is readable by other users; run: chmod 600 on it" : null;
  const home = (seam?.homedir ?? homedir)();
  const dir = win32.dirname(file);
  if (!insideProfile(file, home) && !warned.has(dir.toLowerCase())) {
    warned.add(dir.toLowerCase());
    (seam?.warn ?? ((m: string) => process.stderr.write(m + "\n")))(
      `xwatch: warning: the xwatch home (${dir}) is outside your user profile (${home}). On Windows its files are kept private ` +
        `only by the folder's permissions, so other users of this machine may be able to read them. Set XWATCH_HOME to a folder under ${home}.`,
    );
  }
  return null;
}
