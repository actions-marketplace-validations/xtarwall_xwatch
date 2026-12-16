/**
 * XWatch's version: ONE source, package.json, copied into version.gen.ts by scripts/gen-version.mjs (run by the build,
 * by `npm version`, and checked before `npm test`). `xwatch --version`, the MCP server, the A2A agent card, SARIF and the
 * brain wire field all use it. No file is read at run time, so it works from the npm package, from JSR's npm-compatible
 * copy (whose package.json is renamed) and from Deno (modules served from https: URLs). engine/test/version.test.ts fails
 * if package.json, version.gen.ts, jsr.json and server.json differ.
 */
export { PACKAGE_VERSION } from "./version.gen.ts";

export const PACKAGE_NAME = "@xtarwall/xwatch";
