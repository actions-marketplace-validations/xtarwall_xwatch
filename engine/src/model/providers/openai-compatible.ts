/**
 * XW-MODEL: any OpenAI-compatible Chat Completions server (the ONE file that knows that wire format for user-chosen
 * endpoints): Ollama, LM Studio, vLLM, llama.cpp server, OpenRouter, Together, Fireworks, DeepSeek, Mistral, xAI, ...
 *   POST <base URL>/chat/completions ; `Authorization: Bearer <key>` only when a key is set (a local server needs none) ;
 *   body { model, messages: [{ role: "system" }, { role: "user" }], temperature: 0, max_tokens, stream: false } ;
 *   reply choices[0].message.content + finish_reason ; usage { prompt_tokens, completion_tokens }.
 * `max_tokens` (not `max_completion_tokens`) on purpose: it is the field the local servers and most hosted
 * compatible APIs accept. OpenAI's own reasoning models go through the openai: provider instead.
 * Not read against each server's docs on this date (verify per server): finish_reason "content_filter" and a
 * `message.refusal` string are treated as a refusal, as for Groq. Tested against a local fake server only.
 * The model goes in the JSON body only, never in the URL.
 */
import { tokenCount, VendorAdapter, type ParsedReply, type RequestContext, type VendorAdapterOptions } from "./base.ts";
import { checkUserEndpoint } from "./endpoint.ts";
import type { OpenProvider } from "./prices.ts";

export const OLLAMA_DEFAULT_BASE_URL = "http://127.0.0.1:11434/v1";

/** the chat-completions reply, shared with azure-openai.ts. */
export function parseChatCompletion(json: unknown): ParsedReply {
  const j = (json ?? {}) as { choices?: unknown; usage?: Record<string, unknown> };
  const c = (Array.isArray(j.choices) ? j.choices[0] : undefined) as { message?: { content?: unknown; refusal?: unknown }; finish_reason?: unknown } | undefined;
  const content = c?.message?.content;
  const text = typeof content === "string" ? content : "";
  const refused = c?.finish_reason === "content_filter" || (typeof c?.message?.refusal === "string" && c.message.refusal !== "");
  const u = j.usage ?? {};
  // a 200 with no choices[0] object is the wrong shape: bad_response (the router falls back), not an empty answer
  const malformed = !c || typeof c !== "object";
  return { text, refused, inputTokens: tokenCount(u.prompt_tokens), outputTokens: tokenCount(u.completion_tokens), ...(malformed ? { malformed: true } : {}) };
}

export function chatMessages(r: { system?: string; prompt: string }): { role: string; content: string }[] {
  return [...(r.system ? [{ role: "system", content: r.system }] : []), { role: "user", content: r.prompt }];
}

export interface OpenAICompatibleOptions extends VendorAdapterOptions {
  /** the user's base URL, e.g. https://openrouter.ai/api/v1 or http://127.0.0.1:11434/v1 (checked by endpoint.ts). */
  endpoint: string;
  /** "ollama" for the shorthand (name only; same wire format). */
  provider?: Extract<OpenProvider, "openai-compatible" | "ollama">;
}

export class OpenAICompatibleAdapter extends VendorAdapter {
  readonly vendor: "openai-compatible" | "ollama";
  constructor(o: OpenAICompatibleOptions) {
    const provider = o.provider ?? "openai-compatible";
    const { url } = checkUserEndpoint(o.endpoint, `${provider} base URL`);
    super(provider, url, { ...o, keyOptional: true });
    this.vendor = provider;
  }
  protected path(): string { return "/chat/completions"; }
  protected headers(key: string, _ctx: RequestContext): Record<string, string> { return key === "" ? {} : { authorization: `Bearer ${key}` }; }
  protected body(r: { system?: string; prompt: string }): unknown {
    return { model: this.model, messages: chatMessages(r), temperature: 0, max_tokens: this.maxOutputTokens, stream: false };
  }
  protected parse(json: unknown): ParsedReply { return parseChatCompletion(json); }
}
