/**
 * XW-MODEL: Azure OpenAI / Azure AI Foundry (Azure OpenAI deployments) chat completions (the ONE file that knows
 * Azure's URL and auth shape).
 *   POST <endpoint>/openai/deployments/<deployment>/chat/completions?api-version=<version> ;
 *   auth `api-key: <key>` (a resource key) or `Authorization: Bearer <Entra ID token>` ;
 *   body { messages, max_completion_tokens } (no `model`: the deployment names it; no `temperature`: reasoning
 *   deployments reject it) ; reply in the chat-completions shape (parseChatCompletion).
 * Not read against Azure's pages on this date (verify): the default api-version "2024-10-21" and that every
 * deployment accepts max_completion_tokens on it. Tested against a local fake server only.
 * The endpoint must be the resource's https base URL with no path, e.g. https://my-resource.openai.azure.com.
 */
import { VendorAdapter, type ParsedReply, type RequestContext, type VendorAdapterOptions } from "./base.ts";
import { checkUserEndpoint } from "./endpoint.ts";
import { chatMessages, parseChatCompletion } from "./openai-compatible.ts";

export const AZURE_DEFAULT_API_VERSION = "2024-10-21";
const DEPLOYMENT = /^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$/;
const API_VERSION = /^\d{4}-\d{2}-\d{2}(?:-preview)?$/;

export interface AzureOpenAIOptions extends VendorAdapterOptions {
  endpoint: string;
  apiVersion?: string;
  /** "api-key" (resource key, default) or "bearer" (an Entra ID access token). */
  auth?: "api-key" | "bearer";
}

export class AzureOpenAIAdapter extends VendorAdapter {
  readonly vendor = "azure-openai" as const;
  readonly #apiVersion: string;
  readonly #auth: "api-key" | "bearer";
  constructor(o: AzureOpenAIOptions) {
    if (!DEPLOYMENT.test(o.model)) throw new Error("azure-openai: deployment name has characters not allowed in a URL path");
    const apiVersion = o.apiVersion ?? AZURE_DEFAULT_API_VERSION;
    if (!API_VERSION.test(apiVersion)) throw new Error("azure-openai: api-version must look like 2024-10-21 or 2025-04-01-preview");
    const { url } = checkUserEndpoint(o.endpoint, "azure-openai endpoint", { originOnly: true });
    super("azure-openai", url, o);
    this.#apiVersion = apiVersion;
    this.#auth = o.auth ?? "api-key";
  }
  protected path(): string { return `/openai/deployments/${this.model}/chat/completions?api-version=${this.#apiVersion}`; }
  protected headers(key: string, _ctx: RequestContext): Record<string, string> {
    return this.#auth === "bearer" ? { authorization: `Bearer ${key}` } : { "api-key": key };
  }
  protected body(r: { system?: string; prompt: string }): unknown {
    return { messages: chatMessages(r), max_completion_tokens: this.maxOutputTokens };
  }
  protected parse(json: unknown): ParsedReply { return parseChatCompletion(json); }
}
