// XW-MODEL: the open model providers (openai-compatible / ollama, azure-openai, vertex, bedrock) against local fake
// servers on 127.0.0.1, AWS's published SigV4 vectors, and the factory's model-id grammar and money rules.
// No real provider is called and no real key is used.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { OpenAICompatibleAdapter } from "../src/model/providers/openai-compatible.ts";
import { AzureOpenAIAdapter } from "../src/model/providers/azure-openai.ts";
import { VertexAdapter } from "../src/model/providers/vertex.ts";
import { BedrockAdapter } from "../src/model/providers/bedrock.ts";
import { canonicalUri, credentialsFromIni, signV4 } from "../src/model/providers/sigv4.ts";
import { checkUserEndpoint } from "../src/model/providers/endpoint.ts";
import { ModelProviderError } from "../src/model/providers/base.ts";
import { modelsFromEnv, ModelConfigError, MODEL_KEY_VARS } from "../src/model/factory.ts";
import type { ModelPrice } from "../src/model/providers/prices.ts";

const PRICE: ModelPrice = { inUsdPerM: 1, outUsdPerM: 2, source: "test", readOn: "test" };
const KEY = "sk-test-SECRET-1234567890";
interface Seen { method?: string; url?: string; headers: IncomingMessage["headers"]; body: string }

async function fake(handler: (req: IncomingMessage, body: string, res: ServerResponse) => void): Promise<{ url: string; seen: Seen[]; close: () => Promise<void> }> {
  const seen: Seen[] = [];
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      seen.push({ method: req.method, url: req.url, headers: req.headers, body });
      handler(req, body, res);
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as AddressInfo).port;
  return { url: `http://127.0.0.1:${port}`, seen, close: () => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }) };
}
const json = (res: ServerResponse, status: number, obj: unknown) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
const CHAT_OK = { choices: [{ message: { content: "hello" }, finish_reason: "stop" }], usage: { prompt_tokens: 10, completion_tokens: 5 } };

async function rejectsKind(p: Promise<unknown>, kind: string): Promise<ModelProviderError> {
  try { await p; } catch (e) {
    assert.ok(e instanceof ModelProviderError, String(e));
    assert.equal(e.kind, kind);
    assert.ok(!e.message.includes(KEY) && !String(e.stack).includes(KEY), "key leaked into the error");
    return e;
  }
  assert.fail(`expected a ${kind} error`);
}

test("openai-compatible: chat-completions request shape, Bearer key, model in the body only, cost from usage", async () => {
  const s = await fake((_q, _b, res) => json(res, 200, CHAT_OK));
  try {
    const a = new OpenAICompatibleAdapter({ model: "meta-llama/Llama-3.3-70B-Instruct", tier: "cheap", apiKey: KEY, price: PRICE, endpoint: `${s.url}/v1/` });
    const r = await a.complete({ task: "routine", system: "sys", prompt: "hi", hint: { retrievalScore: 0.9, corpusEntryId: "c-1" } });
    assert.equal(r.text, "hello");
    assert.equal(r.adapter, "openai-compatible:meta-llama/Llama-3.3-70B-Instruct");
    assert.equal(r.costCents, (10 * 1 + 5 * 2) / 1e6 * 100);
    assert.equal(s.seen[0]!.url, "/v1/chat/completions");
    assert.equal(s.seen[0]!.headers.authorization, `Bearer ${KEY}`);
    const body = JSON.parse(s.seen[0]!.body);
    assert.deepEqual(body, { model: "meta-llama/Llama-3.3-70B-Instruct", messages: [{ role: "system", content: "sys" }, { role: "user", content: "hi" }], temperature: 0, max_tokens: 4096, stream: false });
    assert.ok(!s.seen[0]!.body.includes("c-1"), "routing hint must not go on the wire");
    assert.ok(!JSON.stringify(a).includes(KEY));
  } finally { await s.close(); }
});

test("openai-compatible (ollama shorthand): keyless sends no authorization header", async () => {
  const s = await fake((_q, _b, res) => json(res, 200, CHAT_OK));
  try {
    const a = new OpenAICompatibleAdapter({ model: "llama3.1:8b", tier: "cheap", apiKey: "", price: PRICE, endpoint: `${s.url}/v1`, provider: "ollama" });
    assert.equal(a.name, "ollama:llama3.1:8b");
    assert.equal(a.hasKey, true); // the router must not drop it for the mock
    await a.complete({ task: "routine", prompt: "hi" });
    assert.equal(s.seen[0]!.headers.authorization, undefined);
  } finally { await s.close(); }
});

test("errors never carry the key: 401 echoing the key, 429, 500", async () => {
  let status = 401;
  const s = await fake((q, _b, res) => { res.writeHead(status); res.end(`bad key ${q.headers.authorization}`); });
  try {
    const a = new OpenAICompatibleAdapter({ model: "m", tier: "cheap", apiKey: KEY, price: PRICE, endpoint: s.url });
    await rejectsKind(a.complete({ task: "routine", prompt: "x" }), "auth");
    status = 429; await rejectsKind(a.complete({ task: "routine", prompt: "x" }), "rate_limit");
    status = 500; await rejectsKind(a.complete({ task: "routine", prompt: "x" }), "server");
    await rejectsKind(a.complete({ task: "routine", prompt: `leak ${KEY}` }), "key_in_prompt");
  } finally { await s.close(); }
});

test("timeout, oversized response and redirect are refused (redirect target never contacted)", async () => {
  const hang = await fake(() => { /* never answers */ });
  const big = await fake((_q, _b, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end(`{"x":"${"a".repeat(4 * 1024 * 1024 + 10)}"}`); });
  const target = await fake((_q, _b, res) => json(res, 200, CHAT_OK));
  const redir = await fake((_q, _b, res) => { res.writeHead(307, { location: `${target.url}/v1/chat/completions` }); res.end(); });
  try {
    const mk = (url: string, timeoutMs?: number) => new OpenAICompatibleAdapter({ model: "m", tier: "cheap", apiKey: KEY, price: PRICE, endpoint: url, timeoutMs });
    await rejectsKind(mk(hang.url, 200).complete({ task: "routine", prompt: "x" }), "timeout");
    await rejectsKind(mk(big.url).complete({ task: "routine", prompt: "x" }), "bad_response");
    await assert.rejects(mk(redir.url).complete({ task: "routine", prompt: "x" }), (e: unknown) => e instanceof ModelProviderError && !e.message.includes(KEY));
    assert.equal(target.seen.length, 0, "the redirect was followed");
  } finally { await Promise.all([hang.close(), big.close(), target.close(), redir.close()]); }
});

test("user endpoints: https, or http only to loopback; no userinfo, query or fragment", () => {
  assert.equal(checkUserEndpoint("https://openrouter.ai/api/v1/", "X").url, "https://openrouter.ai/api/v1");
  assert.equal(checkUserEndpoint("http://localhost:11434/v1", "X").loopback, true);
  assert.equal(checkUserEndpoint("http://[::1]:8000/v1", "X").loopback, true);
  for (const bad of ["http://example.com/v1", "http://10.0.0.5:8000/v1", "ftp://x.example/v1", "https://u:p@x.example/v1", "https://x.example/v1?k=1", "https://x.example/v1#f", "file:///etc/passwd", "not a url", "https://x.example/a/../b"]) {
    assert.throws(() => checkUserEndpoint(bad, "XWATCH_MODEL_BASE_URL"), (e: Error) => !e.message.includes("x.example") && !e.message.includes("10.0.0.5"), bad);
  }
  assert.throws(() => checkUserEndpoint("https://r.openai.azure.com/openai", "X", { originOnly: true }));
});

test("XW-MODEL fix (MEDIUM): the backslash / '@' host trick is refused before parsing; host and path must be as written", () => {
  // "\\" in this source = ONE real backslash in the URL (WHATWG reads it as "/": the key would go to evil.com)
  const bad = [
    "https://evil.com\\@good.com/v1", "https://good.com@evil.com", "https://good.com%40evil.com/v1",
    "https://h.example/a/%2e%2e/b", "https://h.example/a/.%2E/b", "https://h.example/a%2fb", "https://h.example/v1/\\..\\..\\secret",
    "http://127.0.0.1\t/v1", "http://127.0.0.1:1234/\nv1", "https://h.example/v 1", "https://h.example/v1\u0000",
    "https://h.example:443/v1", "http://127.1:1234/v1", "https://h.example/v1/\u00fc",
  ];
  for (const b of bad) {
    assert.throws(() => checkUserEndpoint(b, "XWATCH_MODEL_BASE_URL"), (e: Error) => /XWATCH_MODEL_BASE_URL/.test(e.message) && !/evil|good\.com|h\.example/.test(e.message), JSON.stringify(b));
  }
  assert.equal(checkUserEndpoint("https://API.Example.com/v1", "X").url, "https://api.example.com/v1");
  assert.equal(checkUserEndpoint("https://r.openai.azure.com", "X", { originOnly: true }).url, "https://r.openai.azure.com");
  // localhost is never resolved: rewritten to 127.0.0.1, and the result passes the check again (adapters re-check it)
  const lh = checkUserEndpoint("http://localhost:11434/v1", "X");
  assert.deepEqual(lh, { url: "http://127.0.0.1:11434/v1", loopback: true });
  assert.deepEqual(checkUserEndpoint(lh.url, "X"), lh);
});

test("azure-openai: deployment path + api-version, api-key header (or Entra bearer), no model or temperature in the body", async () => {
  const s = await fake((_q, _b, res) => json(res, 200, CHAT_OK));
  try {
    const a = new AzureOpenAIAdapter({ model: "gpt-4o-mini-prod", tier: "frontier", apiKey: KEY, price: PRICE, endpoint: s.url });
    assert.equal((await a.complete({ task: "hard", prompt: "hi" })).text, "hello");
    assert.equal(s.seen[0]!.url, "/openai/deployments/gpt-4o-mini-prod/chat/completions?api-version=2024-10-21");
    assert.equal(s.seen[0]!.headers["api-key"], KEY);
    assert.equal(s.seen[0]!.headers.authorization, undefined);
    assert.deepEqual(JSON.parse(s.seen[0]!.body), { messages: [{ role: "user", content: "hi" }], max_completion_tokens: 4096 });
    const b = new AzureOpenAIAdapter({ model: "dep", tier: "frontier", apiKey: KEY, price: PRICE, endpoint: s.url, auth: "bearer", apiVersion: "2025-04-01-preview" });
    await b.complete({ task: "hard", prompt: "hi" });
    assert.equal(s.seen[1]!.headers.authorization, `Bearer ${KEY}`);
    assert.equal(s.seen[1]!.headers["api-key"], undefined);
    assert.match(s.seen[1]!.url!, /api-version=2025-04-01-preview$/);
  } finally { await s.close(); }
  assert.throws(() => new AzureOpenAIAdapter({ model: "../x", tier: "cheap", apiKey: KEY, price: PRICE, endpoint: "https://r.openai.azure.com" }));
  assert.throws(() => new AzureOpenAIAdapter({ model: "d", tier: "cheap", apiKey: KEY, price: PRICE, endpoint: "https://r.openai.azure.com", apiVersion: "1&x=y" }));
});

test("vertex: project/location path, Bearer token re-read before every call, Gemini body", async () => {
  const s = await fake((_q, _b, res) => json(res, 200, { candidates: [{ content: { parts: [{ text: "ok" }] }, finishReason: "STOP" }], usageMetadata: { promptTokenCount: 3, candidatesTokenCount: 2 } }));
  let n = 0;
  try {
    const a = new VertexAdapter({ model: "gemini-2.5-flash", tier: "cheap", apiKey: "tok-0", price: PRICE, project: "my-proj-123", location: "europe-west4", baseUrl: s.url, keyProvider: async () => `tok-${++n}` });
    assert.equal((await a.complete({ task: "routine", system: "s", prompt: "p" })).text, "ok");
    await a.complete({ task: "routine", prompt: "p" });
    assert.equal(s.seen[0]!.url, "/v1/projects/my-proj-123/locations/europe-west4/publishers/google/models/gemini-2.5-flash:generateContent");
    assert.equal(s.seen[0]!.headers.authorization, "Bearer tok-1");
    assert.equal(s.seen[1]!.headers.authorization, "Bearer tok-2");
    assert.deepEqual(JSON.parse(s.seen[0]!.body), { systemInstruction: { parts: [{ text: "s" }] }, contents: [{ role: "user", parts: [{ text: "p" }] }], generationConfig: { maxOutputTokens: 4096 } });
  } finally { await s.close(); }
  for (const bad of [{ project: "x", location: "us-central1" }, { project: "my-proj-123", location: "us-central1.evil.com/" }, { project: "my-proj-123", location: "US" }]) {
    assert.throws(() => new VertexAdapter({ model: "gemini-2.5-flash", tier: "cheap", apiKey: "t", price: PRICE, ...bad }));
  }
});

// AWS SigV4 test suite (published by AWS; copy in botocore: tests/unit/auth/aws4_testsuite, read 2026-12-17).
const AWS_TEST = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };
const STS_TOKEN = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";
const CRED = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request";
const VECTORS: { name: string; method: string; url: string; headers?: Record<string, string>; body?: string; token?: string; authz: string }[] = [
  { name: "get-vanilla", method: "GET", url: "https://example.amazonaws.com/", authz: `${CRED}, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31` },
  { name: "post-vanilla", method: "POST", url: "https://example.amazonaws.com/", authz: `${CRED}, SignedHeaders=host;x-amz-date, Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b` },
  { name: "get-vanilla-query-order-key-case", method: "GET", url: "https://example.amazonaws.com/?Param2=value2&Param1=value1", authz: `${CRED}, SignedHeaders=host;x-amz-date, Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500` },
  { name: "post-x-www-form-urlencoded", method: "POST", url: "https://example.amazonaws.com/", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "Param1=value1", authz: `${CRED}, SignedHeaders=content-type;host;x-amz-date, Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a` },
  { name: "post-sts-header-before", method: "POST", url: "https://example.amazonaws.com/", token: STS_TOKEN, authz: `${CRED}, SignedHeaders=host;x-amz-date;x-amz-security-token, Signature=85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead` },
];

test("SigV4 matches AWS's published test vectors", () => {
  for (const v of VECTORS) {
    const h = signV4({ method: v.method, url: new URL(v.url), headers: v.headers ?? {}, body: v.body ?? "", region: "us-east-1", service: "service", amzDate: "20150830T123600Z", credentials: { ...AWS_TEST, ...(v.token ? { sessionToken: v.token } : {}) } });
    assert.equal(h.authorization, v.authz, v.name);
    assert.equal(h["x-amz-date"], "20150830T123600Z");
    if (v.token) assert.equal(h["x-amz-security-token"], v.token);
  }
});

test("SigV4 canonical URI encodes each path segment again (a Bedrock model id with ':')", () => {
  assert.equal(canonicalUri("/model/anthropic.claude-v2%3A1/converse"), "/model/anthropic.claude-v2%253A1/converse");
  assert.equal(canonicalUri("/"), "/");
});

test("bedrock: Converse body, encoded model id in the path, a valid SigV4 header over the exact body; bearer API key", async () => {
  const s = await fake((_q, _b, res) => json(res, 200, { output: { message: { role: "assistant", content: [{ text: "done" }] } }, stopReason: "end_turn", usage: { inputTokens: 7, outputTokens: 3 } }));
  try {
    const creds = { accessKeyId: "AKIDTEST", secretAccessKey: "SECRETKEYTEST/abc", sessionToken: "SESSIONTOKENTEST" };
    const a = new BedrockAdapter({ model: "anthropic.claude-3-haiku-20240307-v1:0", tier: "cheap", price: PRICE, region: "us-west-2", credentials: creds, baseUrl: s.url });
    const r = await a.complete({ task: "routine", system: "s", prompt: "p" });
    assert.equal(r.text, "done");
    assert.equal(r.costCents, (7 * 1 + 3 * 2) / 1e6 * 100);
    const seen = s.seen[0]!;
    assert.equal(seen.url, "/model/anthropic.claude-3-haiku-20240307-v1%3A0/converse");
    assert.deepEqual(JSON.parse(seen.body), { messages: [{ role: "user", content: [{ text: "p" }] }], system: [{ text: "s" }], inferenceConfig: { maxTokens: 4096, temperature: 0 } });
    assert.equal(seen.headers["x-amz-security-token"], "SESSIONTOKENTEST");
    // recompute the signature the server would: same URL, body, date
    const amzDate = String(seen.headers["x-amz-date"]);
    const expect = signV4({ method: "POST", url: new URL(s.url + seen.url), headers: { "content-type": "application/json" }, body: seen.body, region: "us-west-2", service: "bedrock", credentials: creds, amzDate });
    assert.equal(seen.headers.authorization, expect.authorization);
    assert.match(String(seen.headers.authorization), /Credential=AKIDTEST\/\d{8}\/us-west-2\/bedrock\/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token,/);
    assert.ok(!String(seen.headers.authorization).includes("SECRETKEYTEST"));
    await rejectsKind(a.complete({ task: "routine", prompt: "SESSIONTOKENTEST" }), "key_in_prompt");
    await assert.rejects(a.complete({ task: "routine", prompt: "x SECRETKEYTEST/abc" }), (e: unknown) => e instanceof ModelProviderError && e.kind === "key_in_prompt");

    const b = new BedrockAdapter({ model: "amazon.nova-micro-v1:0", tier: "cheap", price: PRICE, region: "us-east-1", bearerToken: KEY, baseUrl: s.url });
    await b.complete({ task: "routine", prompt: "p" });
    assert.equal(s.seen[1]!.headers.authorization, `Bearer ${KEY}`);
  } finally { await s.close(); }
  assert.throws(() => new BedrockAdapter({ model: "arn:aws:bedrock:us-east-1:1:inference-profile/x", tier: "cheap", price: PRICE, region: "us-east-1", bearerToken: KEY }));
  assert.throws(() => new BedrockAdapter({ model: "m", tier: "cheap", price: PRICE, region: "evil.com/x", bearerToken: KEY }));
});

test("bedrock guardrail stop = refused", async () => {
  const s = await fake((_q, _b, res) => json(res, 200, { output: { message: { content: [{ text: "blocked" }] } }, stopReason: "guardrail_intervened", usage: { inputTokens: 1, outputTokens: 1 } }));
  try {
    const a = new BedrockAdapter({ model: "m", tier: "cheap", price: PRICE, region: "us-east-1", bearerToken: KEY, baseUrl: s.url });
    const r = await a.complete({ task: "routine", prompt: "p" });
    assert.equal(r.refused, true);
    assert.equal(r.text, "");
  } finally { await s.close(); }
});

test("AWS credentials file: profile section only; credential_process is never run", () => {
  const ini = "[default]\naws_access_key_id = AKID1\naws_secret_access_key = S1\n\n[work]\naws_access_key_id=AKID2\naws_secret_access_key=S2\naws_session_token=T2\n[sso]\ncredential_process = /bin/evil\n";
  assert.deepEqual(credentialsFromIni(ini, "default"), { accessKeyId: "AKID1", secretAccessKey: "S1" });
  assert.deepEqual(credentialsFromIni(ini, "work"), { accessKeyId: "AKID2", secretAccessKey: "S2", sessionToken: "T2" });
  assert.equal(credentialsFromIni(ini, "sso"), undefined);
});

// ---- factory grammar and money rules ----
const files = (m: Record<string, string>) => async (p: string) => { if (!(p in m)) throw new Error("ENOENT"); return m[p]!; };
const mode600 = async () => ({ mode: 0o100600 });

test("factory: open providers must be named; ids split at the first ':'; ambiguous or path-like ids are refused", async () => {
  const base = { XWATCH_MODEL_BASE_URL: "http://127.0.0.1:1234/v1", XTARWALL_MODEL_CHEAP_PRICE: "0,0" };
  const ok = await modelsFromEnv({ ...base, XTARWALL_MODEL_CHEAP: "ollama:llama3.1:8b" });
  assert.deepEqual(ok.tiers.map((t) => [t.tier, t.vendor, t.model]), [["cheap", "ollama", "llama3.1:8b"], ["frontier", "ollama", "llama3.1:8b"]]);
  const oc = await modelsFromEnv({ ...base, XTARWALL_MODEL_CHEAP: "openai-compatible:qwen/qwen3-32b" });
  assert.equal(oc.tiers[0]!.adapter, "openai-compatible:qwen/qwen3-32b");
  for (const spec of ["llama3.1:8b", "openai-compatible:../x", "openai-compatible:a/../b", "openai-compatible:", "bedrock:a/b", "vertex:Gemini/x", "azure-openai:dep:1", "openai:qwen/x", "qwen/qwen3"]) {
    await assert.rejects(modelsFromEnv({ ...base, XTARWALL_MODEL_CHEAP: spec, AWS_REGION: "us-east-1" }), ModelConfigError, spec);
  }
});

test("factory: open providers are never auto-picked (AWS / Azure env alone selects nothing)", async () => {
  const s = await modelsFromEnv({ AWS_ACCESS_KEY_ID: "AKID", AWS_SECRET_ACCESS_KEY: "S", AWS_REGION: "us-east-1", AZURE_OPENAI_ENDPOINT: "https://r.openai.azure.com" });
  assert.equal(s.adapters.length, 0);
  assert.ok(!MODEL_KEY_VARS.includes("AWS_ACCESS_KEY_ID" as never));
});

test("factory money rules: no price = refused; '0,0' only on a loopback endpoint; never for the priced vendors", async () => {
  await assert.rejects(modelsFromEnv({ XTARWALL_MODEL_CHEAP: "ollama:llama3" }), /no price for ollama:llama3.*"0,0"/);
  await assert.rejects(modelsFromEnv({ XTARWALL_MODEL_CHEAP: "openai-compatible:m", XWATCH_MODEL_BASE_URL: "https://api.example.com/v1", XTARWALL_MODEL_CHEAP_PRICE: "0,0" }), /must be > 0/);
  await assert.rejects(modelsFromEnv({ XTARWALL_MODEL_CHEAP: "openai:gpt-5-nano", OPENAI_API_KEY: "k", XTARWALL_MODEL_CHEAP_PRICE: "0,0" }), /must be > 0/);
  await assert.rejects(modelsFromEnv({ XTARWALL_MODEL_CHEAP: "bedrock:amazon.nova-micro-v1:0", AWS_REGION: "us-east-1", AWS_BEARER_TOKEN_BEDROCK: "t", XTARWALL_MODEL_CHEAP_PRICE: "0,0" }), /must be > 0/);
  const free = await modelsFromEnv({ XTARWALL_MODEL_CHEAP: "ollama:llama3", XTARWALL_MODEL_CHEAP_PRICE: "0,0", XTARWALL_MODEL_FRONTIER_PRICE: "0,0" });
  assert.match(free.tiers[0]!.price.source, /user declared free/);
  assert.equal(free.adapters[0]!.estimateFor!({ task: "routine", prompt: "x" }), 0);
  const paid = await modelsFromEnv({ XTARWALL_MODEL_CHEAP: "bedrock:amazon.nova-micro-v1:0", AWS_REGION: "us-east-1", AWS_BEARER_TOKEN_BEDROCK: "t", XTARWALL_MODEL_CHEAP_PRICE: "0.035,0.14", XTARWALL_MODEL_FRONTIER_PRICE: "0.035,0.14" });
  assert.equal(paid.tiers[0]!.keyFrom, "AWS_BEARER_TOKEN_BEDROCK");
  assert.ok(paid.adapters[0]!.estimateFor!({ task: "routine", prompt: "x" })! > 0);
});

test("factory keys: openai-compatible never takes OPENAI_API_KEY or the generic key; http to a remote host is refused", async () => {
  const s = await fake((_q, _b, res) => json(res, 200, CHAT_OK));
  try {
    const env = { XTARWALL_MODEL_CHEAP: "openai-compatible:m", XWATCH_MODEL_BASE_URL: `${s.url}/v1`, XTARWALL_MODEL_CHEAP_PRICE: "0,0", OPENAI_API_KEY: "sk-openai", DH_MODEL_API_KEY: "generic", XTARWALL_MODEL_KEY_FILE: "/k" };
    const m = await modelsFromEnv(env);
    assert.equal(m.tiers[0]!.keyFrom, "none (no key sent)");
    await m.adapters[0]!.complete({ task: "routine", prompt: "x" });
    assert.equal(s.seen[0]!.headers.authorization, undefined);
  } finally { await s.close(); }
  await assert.rejects(modelsFromEnv({ XTARWALL_MODEL_CHEAP: "openai-compatible:m", XWATCH_MODEL_BASE_URL: "http://api.example.com/v1", XTARWALL_MODEL_CHEAP_PRICE: "1,1" }), /must use https/);
  await assert.rejects(modelsFromEnv({ XTARWALL_MODEL_CHEAP: "openai-compatible:m", XTARWALL_MODEL_CHEAP_PRICE: "1,1" }), /needs XWATCH_MODEL_BASE_URL/);
});

test("factory key files: absolute path, chmod 600 enforced off Windows, skipped on win32", async () => {
  const env = { XTARWALL_MODEL_CHEAP: "openai-compatible:m", XWATCH_MODEL_BASE_URL: "https://api.example.com/v1", XTARWALL_MODEL_CHEAP_PRICE: "1,1", XWATCH_MODEL_API_KEY_FILE: "/keys/k" };
  const readFile = files({ "/keys/k": "sk-file\n" });
  const ok = await modelsFromEnv(env, { readFile, stat: mode600, platform: "linux" });
  assert.equal(ok.tiers[0]!.keyFrom, "XWATCH_MODEL_API_KEY_FILE");
  await assert.rejects(modelsFromEnv(env, { readFile, stat: async () => ({ mode: 0o100644 }), platform: "linux" }), /readable by other users/);
  const win = await modelsFromEnv(env, { readFile, stat: async () => ({ mode: 0o100666 }), platform: "win32" });
  assert.equal(win.adapters.length, 2);
  await assert.rejects(modelsFromEnv({ ...env, XWATCH_MODEL_API_KEY_FILE: "keys/k" }, { readFile, stat: mode600, platform: "linux" }), /absolute path/);
});

test("factory bedrock: env keys, then the AWS_PROFILE section of the credentials file; nothing = tier off", async () => {
  const env = { XTARWALL_MODEL_CHEAP: "bedrock:amazon.nova-micro-v1:0", AWS_REGION: "eu-west-1", XTARWALL_MODEL_CHEAP_PRICE: "1,1", XTARWALL_MODEL_FRONTIER_PRICE: "1,1" };
  const fromEnv = await modelsFromEnv({ ...env, AWS_ACCESS_KEY_ID: "AKID", AWS_SECRET_ACCESS_KEY: "S" });
  assert.equal(fromEnv.tiers[0]!.keyFrom, "AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY");
  const readFile = files({ "/home/u/.aws/credentials": "[work]\naws_access_key_id=AKID2\naws_secret_access_key=S2\n" });
  const fromFile = await modelsFromEnv({ ...env, AWS_PROFILE: "work" }, { readFile, stat: mode600, platform: "linux", homedir: "/home/u" });
  assert.equal(fromFile.tiers[0]!.keyFrom, "~/.aws/credentials [work]");
  const none = await modelsFromEnv(env, { readFile: files({}), stat: async () => { throw new Error("ENOENT"); }, platform: "linux", homedir: "/home/u" });
  assert.equal(none.adapters.length, 0);
  assert.match(none.warnings.join("\n"), /tier off/);
  await assert.rejects(modelsFromEnv({ ...env, AWS_REGION: "us-east-1.evil.com", AWS_BEARER_TOKEN_BEDROCK: "t" }), ModelConfigError);
});

test("factory azure + vertex: endpoint / project required; tokens from file are re-read per call", async () => {
  await assert.rejects(modelsFromEnv({ XTARWALL_MODEL_CHEAP: "azure-openai:dep", XTARWALL_MODEL_CHEAP_PRICE: "1,1", AZURE_OPENAI_API_KEY: "k" }), /AZURE_OPENAI_ENDPOINT/);
  const az = await modelsFromEnv({ XTARWALL_MODEL_CHEAP: "azure-openai:dep", XTARWALL_MODEL_CHEAP_PRICE: "1,1", XTARWALL_MODEL_FRONTIER_PRICE: "1,1", AZURE_OPENAI_API_KEY: "k", AZURE_OPENAI_ENDPOINT: "https://r.openai.azure.com" });
  assert.equal(az.tiers[0]!.keyFrom, "AZURE_OPENAI_API_KEY");
  await assert.rejects(modelsFromEnv({ XTARWALL_MODEL_CHEAP: "vertex:gemini-2.5-flash", XTARWALL_MODEL_CHEAP_PRICE: "1,1", XWATCH_VERTEX_ACCESS_TOKEN: "t" }), /XWATCH_VERTEX_PROJECT/);
  const s = await fake((_q, _b, res) => json(res, 200, { candidates: [{ content: { parts: [{ text: "ok" }] } }], usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 1 } }));
  try {
    const store: Record<string, string> = { "/t/tok": "tok-A" };
    const vx = await modelsFromEnv(
      { XTARWALL_MODEL_CHEAP: "vertex:gemini-2.5-flash", XTARWALL_MODEL_CHEAP_PRICE: "1,1", XTARWALL_MODEL_FRONTIER_PRICE: "1,1", GOOGLE_CLOUD_PROJECT: "my-proj-123", XWATCH_VERTEX_ACCESS_TOKEN_FILE: "/t/tok" },
      { readFile: async (p) => store[p]!, stat: mode600, platform: "linux", baseUrls: { vertex: s.url } },
    );
    assert.equal(vx.tiers[0]!.keyFrom, "XWATCH_VERTEX_ACCESS_TOKEN_FILE");
    await vx.adapters[0]!.complete({ task: "routine", prompt: "p" });
    store["/t/tok"] = "tok-B";
    await vx.adapters[0]!.complete({ task: "routine", prompt: "p" });
    assert.deepEqual(s.seen.map((x) => x.headers.authorization), ["Bearer tok-A", "Bearer tok-B"]);
    assert.match(s.seen[0]!.url!, /\/locations\/global\//);
  } finally { await s.close(); }
});
