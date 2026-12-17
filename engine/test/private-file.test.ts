// Owner-only file checks on every platform (Windows `check`), and the opt-in safe.directory for CI checkouts (M2).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, symlink, chmod, mkdir, realpath, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { insideProfile, openNoFollow, privateModeProblem, assertNothingAt } from "../src/util/private-file.ts";
import { loadOrCreateInstall, readInstall } from "../src/brain/identity.ts";
import { readConsent, writeConsent } from "../src/brain/consent.ts";
import { writeFileAtomic } from "../src/util/safe-write.ts";
import { safeDirectoryArgs, trustedTop, TRUST_ENV } from "../src/mcp/repo.ts";

const tmp = () => mkdtemp(join(tmpdir(), "xw-pf-"));
const win = (home: string, warn?: (m: string) => void) => ({ platform: "win32" as const, homedir: () => home, warn: warn ?? (() => {}) });

test("POSIX keeps the owner-only mode test", () => {
  assert.match(privateModeProblem(0o100644, "/h/.xwatch/install.json", { platform: "linux" }) ?? "", /readable by other users/);
  assert.equal(privateModeProblem(0o100600, "/h/.xwatch/install.json", { platform: "linux" }), null);
});

test("win32: mode bits are ignored; a home under the profile passes without a warning", () => {
  const seen: string[] = [];
  assert.equal(privateModeProblem(0o100666, "C:\\Users\\ana\\.xwatch\\install.json", win("C:\\Users\\ana", (m) => seen.push(m))), null);
  assert.deepEqual(seen, []);
});

test("win32: a home outside the profile warns once (another folder or drive, case-insensitive compare)", () => {
  const seen: string[] = [];
  const s = win("C:\\Users\\ana", (m) => seen.push(m));
  assert.equal(privateModeProblem(0o100666, "C:\\xwatch-a\\install.json", s), null);
  assert.equal(privateModeProblem(0o100666, "C:\\xwatch-a\\consent.json", s), null);
  assert.equal(seen.length, 1);
  assert.match(seen[0]!, /outside your user profile/);
  assert.equal(insideProfile("D:\\Users\\ana\\.xwatch\\x", "C:\\Users\\ana"), false);
  assert.equal(insideProfile("c:\\users\\ANA\\.xwatch\\x", "C:\\Users\\ana"), true);
  assert.equal(insideProfile("C:\\Users\\ana2\\x", "C:\\Users\\ana"), false);
  assert.equal(insideProfile("C:\\Users\\..\\x", "C:\\Users\\ana"), false);
});

test("win32: openNoFollow refuses a link with ELOOP (O_NOFOLLOW is absent there) and opens a regular file", async () => {
  const d = await tmp();
  await writeFile(join(d, "real.json"), "{}");
  await symlink(join(d, "real.json"), join(d, "link.json"));
  await assert.rejects(openNoFollow(join(d, "link.json"), win(d)), (e: NodeJS.ErrnoException) => e.code === "ELOOP");
  const fh = await openNoFollow(join(d, "real.json"), win(d));
  assert.equal(await fh.readFile("utf8"), "{}");
  await fh.close();
  await assert.rejects(openNoFollow(join(d, "none.json"), win(d)), (e: NodeJS.ErrnoException) => e.code === "ENOENT");
  await assert.rejects(assertNothingAt(join(d, "link.json"), win(d)), (e: NodeJS.ErrnoException) => e.code === "EEXIST");
  await assertNothingAt(join(d, "free.tmp"), win(d));
});

test("readInstall / readConsent: a world-readable file passes on win32 and fails on POSIX; a link fails on both", async () => {
  const d = await tmp();
  const home = join(d, ".xwatch");
  const made = await loadOrCreateInstall(home);
  await chmod(join(home, "install.json"), 0o644);
  assert.equal((await readInstall(join(home, "install.json"), win(d)))?.id, made.id);
  await assert.rejects(readInstall(join(home, "install.json"), { platform: "linux" }), /readable by other users/);
  await writeConsent(home, "not_now");
  await chmod(join(home, "consent.json"), 0o644);
  assert.equal((await readConsent(home, win(d)))?.state, "not_now");
  await assert.rejects(readConsent(home, { platform: "linux" }), /readable by other users/);
  const h2 = join(d, "h2");
  await mkdir(h2);
  await symlink(join(home, "consent.json"), join(h2, "consent.json"));
  await symlink(join(home, "install.json"), join(h2, "install.json"));
  await assert.rejects(readConsent(h2, win(d)), /is a link/);
  await assert.rejects(readInstall(join(h2, "install.json"), win(d)), /is a link/);
  await assert.rejects(readConsent(h2, { platform: "linux" }), /is a link/);
});

test("writeFileAtomic works on the win32 path (lstat before the create)", async () => {
  const d = await tmp();
  await writeFileAtomic(join(d, "out.json"), "x", 0o600, win(d));
  assert.equal(await readFile(join(d, "out.json"), "utf8"), "x");
});

test(`${TRUST_ENV}: off by default; on, it names the checkout's top (found from a subfolder)`, async () => {
  const d = await realpath(await tmp());
  execFileSync("git", ["init", "-q", d]);
  await mkdir(join(d, "sub", "deep"), { recursive: true });
  assert.deepEqual(await safeDirectoryArgs(join(d, "sub", "deep"), {}), []);
  assert.deepEqual(await safeDirectoryArgs(join(d, "sub", "deep"), { [TRUST_ENV]: "1" }), ["-c", `safe.directory=${d}`]);
  assert.equal(await trustedTop(join(d, "sub"), { [TRUST_ENV]: "true" }), null); // exactly "1"
});

test(`${TRUST_ENV}: the -c safe.directory it adds lifts git's dubious-ownership guard for that checkout only`, async () => {
  const d = await realpath(await tmp());
  execFileSync("git", ["init", "-q", d]);
  await mkdir(join(d, "sub"));
  const env = { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TEST_ASSUME_DIFFERENT_OWNER: "1" };
  const rev = (pre: string[]) => execFileSync("git", [...pre, "-C", join(d, "sub"), "rev-parse", "--show-toplevel"], { env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  assert.throws(() => rev([]), /dubious ownership/);
  assert.equal(rev(await safeDirectoryArgs(join(d, "sub"), { [TRUST_ENV]: "1" })).trim(), d);
  assert.throws(() => rev(["-c", `safe.directory=${d}-other`]), /dubious ownership/);
});
