/**
 * server.json (MCP Registry entry) is valid against the registry's published schema (vendored in schemas/, so this
 * runs offline) and lists the hosted Xtarwall MCP as a remote server next to the npm package (roadmap row 68).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import AjvMod from "ajv";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..", "..");
const server = JSON.parse(readFileSync(join(ROOT, "server.json"), "utf8"));
const schema = JSON.parse(readFileSync(join(HERE, "schemas", "mcp-server-2025-12-11.schema.json"), "utf8"));
const Ajv = ((AjvMod as unknown as { default?: unknown }).default ?? AjvMod) as new (o: object) => { compile: (s: object) => ((d: unknown) => boolean) & { errors?: unknown } };

test("server.json names the schema version that is vendored here", () => {
  assert.equal(server.$schema, "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json");
});

test("server.json is valid against the MCP Registry server schema (2025-12-11)", () => {
  const v = new Ajv({ strict: false, allErrors: true, validateFormats: false }).compile(schema);
  const ok = v(server);
  assert.ok(ok, JSON.stringify(v.errors, null, 2));
});

test("server.json lists the hosted MCP as a remote: streamable HTTP, console.xtarwall.com/api/v1/mcp, bearer key", () => {
  assert.ok(Array.isArray(server.remotes), "remotes[] missing");
  const r = server.remotes.find((x: { url?: string }) => x.url === "https://console.xtarwall.com/api/v1/mcp");
  assert.ok(r, "no remote for https://console.xtarwall.com/api/v1/mcp");
  assert.equal(r.type, "streamable-http");
  const auth = (r.headers ?? []).find((h: { name?: string }) => h.name === "Authorization");
  assert.ok(auth, "no Authorization header");
  assert.equal(auth.isRequired, true);
  assert.equal(auth.isSecret, true);
  const m = /^Bearer \{([a-z_]+)\}$/.exec(auth.value ?? "");
  assert.ok(m, `Authorization value is not a "Bearer {key}" template: ${auth.value}`);
  const variable = auth.variables?.[m[1]];
  assert.ok(variable, `no variables entry for {${m[1]}}`);
  assert.equal(variable.isRequired, true);
  assert.equal(variable.isSecret, true);
  // The npm package (local stdio server) stays the first way in.
  assert.equal(server.packages[0].transport.type, "stdio");
});
