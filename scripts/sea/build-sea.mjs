#!/usr/bin/env node
/**
 * Build XWatch as ONE executable file (a Node single executable application), so a machine or CI without Node runs it.
 *
 *   node scripts/sea/build-sea.mjs [--out dir]      (needs Node 26 or newer: it uses `node --build-sea`)
 *
 * 1. esbuild bundles bin/dh.ts and everything it imports (engine/src/**, the MCP SDK) into one ES module. Inside a
 *    single executable, import() can load only built-in modules, so every subcommand must be inside the bundle.
 * 2. `node --build-sea` copies the running Node binary and embeds the bundle (mainFormat "module": the CLI uses
 *    top-level await). No postject, no network.
 * 3. macOS: ad-hoc signature (`codesign --sign -`), or the binary does not start on Apple silicon.
 *
 * Output: <out>/xwatch-<platform>-<arch>[.exe]. Runtime dependencies only: dev dependencies are never imported by bin/dh.ts.
 */
import { build } from "esbuild";
import { mkdirSync, writeFileSync, readFileSync, statSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { checkClientVersion } from "../build-dist.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const argOut = process.argv.indexOf("--out");
const out = resolve(argOut > 0 ? process.argv[argOut + 1] : join(root, "build", "sea"));
// The same release guard as npm and the image: the version must be one the brain accepts (CLIENT_VERSIONS).
checkClientVersion(root);
const major = Number(process.versions.node.split(".")[0]);
if (major < 26) {
  console.error(`build-sea: Node ${process.versions.node} is too old; use Node 26 or newer (node --build-sea, ESM main)`);
  process.exit(2);
}
const plat = process.platform === "win32" ? "windows" : process.platform;
const name = `xwatch-${plat}-${process.arch}${process.platform === "win32" ? ".exe" : ""}`;
mkdirSync(out, { recursive: true });

const bundle = join(out, "xwatch.bundle.mjs");
await build({
  entryPoints: [join(root, "bin", "dh.ts")],
  outfile: bundle,
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node26",
  legalComments: "eof",
  logLevel: "warning",
  // CommonJS packages inside the bundle call require() for built-ins; give the ES module a real require.
  banner: { js: 'import { createRequire as __xwCreateRequire } from "node:module"; const require = __xwCreateRequire(import.meta.url);' },
});
// The bundle must not reach for the file system at run time: no import() of a relative path may survive.
const text = readFileSync(bundle, "utf8").replace(/^#!.*\n/, "");
writeFileSync(bundle, text);
const stray = [...text.matchAll(/\bimport\(\s*["'](\.[^"']*)["']\s*\)/g)].map((m) => m[1]);
if (stray.length) { console.error(`build-sea: bundle still imports files: ${stray.join(", ")}`); process.exit(2); }

const exe = join(out, name);
const config = join(out, "sea-config.json");
writeFileSync(config, JSON.stringify({
  main: bundle,
  mainFormat: "module",
  output: exe,
  disableExperimentalSEAWarning: true,
  useCodeCache: false,
  useSnapshot: false,
}, null, 2));
execFileSync(process.execPath, ["--build-sea", config], { stdio: "inherit" });
if (process.platform === "darwin") execFileSync("codesign", ["--sign", "-", "--force", exe], { stdio: "inherit" });
console.error(`build-sea: ${exe} (${Math.round(statSync(exe).size / 1048576)} MB, Node ${process.versions.node})`);
