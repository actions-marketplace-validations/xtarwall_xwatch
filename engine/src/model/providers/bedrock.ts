/**
 * XW-MODEL: Amazon Bedrock Converse API (the ONE file that knows Bedrock's wire format).
 *   POST https://bedrock-runtime.<region>.amazonaws.com/model/<modelId>/converse ;
 *   auth: SigV4 (service "bedrock", hand-written in sigv4.ts) with the user's access key, or `Authorization: Bearer`
 *   with a Bedrock API key (AWS_BEARER_TOKEN_BEDROCK) ;
 *   body { messages: [{ role: "user", content: [{ text }] }], system?: [{ text }], inferenceConfig: { maxTokens,
 *   temperature: 0 } } ; reply output.message.content[].text, stopReason ("guardrail_intervened" / "content_filtered" =
 *   refused), usage { inputTokens, outputTokens }.
 * Not read against AWS's pages on this date (verify): the field names above and the stopReason values. Tested against
 * a local fake server and AWS's published SigV4 vectors only. The model id goes in the URL path, URI-encoded.
 */
import { tokenCount, VendorAdapter, type ParsedReply, type RequestContext, type VendorAdapterOptions } from "./base.ts";
import { signV4, type AwsCredentials } from "./sigv4.ts";

/** Bedrock model ids and inference-profile ids, e.g. anthropic.claude-3-haiku-20240307-v1:0, us.meta.llama3-3-70b-instruct-v1:0.
 *  No "/" (ARNs are not accepted: they would put a path in the URL). */
export const BEDROCK_MODEL = /^[A-Za-z0-9][A-Za-z0-9._:\-]{0,199}$/;
export const AWS_REGION_RE = /^[a-z]{2}(?:-[a-z0-9]+){1,3}-\d{1,2}$/;
const REFUSED = new Set(["guardrail_intervened", "content_filtered"]);

export interface BedrockOptions extends Omit<VendorAdapterOptions, "apiKey"> {
  region: string;
  /** SigV4 credentials, or `bearerToken` (a Bedrock API key). Exactly one. */
  credentials?: AwsCredentials;
  bearerToken?: string;
}

export class BedrockAdapter extends VendorAdapter {
  readonly vendor = "bedrock" as const;
  readonly #region: string;
  readonly #accessKeyId: string | undefined;
  readonly #sessionToken: string | undefined;
  readonly #sigv4: boolean;
  constructor(o: BedrockOptions) {
    if (!BEDROCK_MODEL.test(o.model)) throw new Error("bedrock: model id must be a Bedrock model or inference-profile id (no ARN)");
    if (!AWS_REGION_RE.test(o.region)) throw new Error("bedrock: AWS region must look like us-east-1");
    // China (*.amazonaws.com.cn) and the ISO partitions (us-iso*, us-isob*, eu-isoe*, ...) use other hosts: refused
    // rather than sending a credential to a host the user did not mean. GovCloud (us-gov-*) is in reach and allowed.
    if (/^cn-|^[a-z]{2}-iso/.test(o.region)) throw new Error("bedrock: AWS China and ISO partition regions are not supported (their hosts differ); use a commercial or GovCloud region");
    if (!!o.credentials === !!o.bearerToken) throw new Error("bedrock: give either AWS credentials or a Bedrock API key");
    // the base class keeps ONE secret in its private field: the secret access key, or the bearer token
    super("bedrock", `https://bedrock-runtime.${o.region}.amazonaws.com`, { ...o, apiKey: o.credentials ? o.credentials.secretAccessKey : o.bearerToken! });
    this.#region = o.region;
    this.#sigv4 = !!o.credentials;
    this.#accessKeyId = o.credentials?.accessKeyId;
    this.#sessionToken = o.credentials?.sessionToken;
  }
  protected path(): string { return `/model/${encodeURIComponent(this.model)}/converse`; }
  protected extraSecrets(): string[] { return this.#sessionToken ? [this.#sessionToken] : []; }
  protected headers(key: string, ctx: RequestContext): Record<string, string> {
    if (!this.#sigv4) return { authorization: `Bearer ${key}` };
    return signV4({
      method: "POST", url: ctx.url, headers: { "content-type": "application/json" }, body: ctx.body, region: this.#region, service: "bedrock",
      credentials: { accessKeyId: this.#accessKeyId!, secretAccessKey: key, ...(this.#sessionToken ? { sessionToken: this.#sessionToken } : {}) },
    });
  }
  protected body(r: { system?: string; prompt: string }): unknown {
    return {
      messages: [{ role: "user", content: [{ text: r.prompt }] }],
      ...(r.system ? { system: [{ text: r.system }] } : {}),
      inferenceConfig: { maxTokens: this.maxOutputTokens, temperature: 0 },
    };
  }
  protected parse(json: unknown): ParsedReply {
    const j = (json ?? {}) as { output?: { message?: { content?: unknown } }; stopReason?: unknown; usage?: Record<string, unknown> };
    const shaped = Array.isArray(j.output?.message?.content);
    const content = shaped ? j.output!.message!.content as { text?: unknown }[] : [];
    const text = content.filter((c) => typeof c?.text === "string").map((c) => c.text as string).join("");
    const refused = typeof j.stopReason === "string" && REFUSED.has(j.stopReason);
    const u = j.usage ?? {};
    return { text, refused, inputTokens: tokenCount(u.inputTokens), outputTokens: tokenCount(u.outputTokens), ...(!shaped && !refused ? { malformed: true } : {}) };
  }
}
