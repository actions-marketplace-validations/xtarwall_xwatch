/**
 * XW-MODEL: Gemini on Google Cloud Vertex AI (generateContent; the ONE file that knows Vertex's URL and auth shape).
 *   POST https://<location>-aiplatform.googleapis.com/v1/projects/<project>/locations/<location>/publishers/google/
 *        models/<model>:generateContent   (location "global" uses https://aiplatform.googleapis.com) ;
 *   `Authorization: Bearer <OAuth access token>` ; request and reply in the Gemini shape (geminiBody / geminiParse).
 * The token is one the user provides (e.g. the output of `gcloud auth print-access-token`, written to a file); a token
 * file is read again before every call, because those tokens expire after about an hour. No Google auth library and no
 * service-account signing here. Not read against Google's pages on this date (verify): the host pattern and that the
 * global location has no region prefix. Tested against a local fake server only.
 */
import { VendorAdapter, type ParsedReply, type RequestContext, type VendorAdapterOptions } from "./base.ts";
import { geminiBody, geminiParse } from "./google.ts";

const MODEL = /^[a-z0-9][a-z0-9.\-]{0,80}$/;
const PROJECT = /^[a-z][a-z0-9\-]{4,28}[a-z0-9]$/;
const LOCATION = /^[a-z][a-z0-9]{0,19}(?:-[a-z0-9]{1,20}){0,3}$/;

export function vertexOrigin(location: string): string {
  return location === "global" ? "https://aiplatform.googleapis.com" : `https://${location}-aiplatform.googleapis.com`;
}

export interface VertexOptions extends VendorAdapterOptions { project: string; location: string }

export class VertexAdapter extends VendorAdapter {
  readonly vendor = "vertex" as const;
  readonly #project: string;
  readonly #location: string;
  constructor(o: VertexOptions) {
    if (!MODEL.test(o.model)) throw new Error("vertex: model id has characters not allowed in a URL path");
    if (!PROJECT.test(o.project)) throw new Error("vertex: project id must be 6-30 lowercase letters, digits or hyphens");
    if (!LOCATION.test(o.location)) throw new Error("vertex: location must look like us-central1, europe-west4 or global");
    super("vertex", vertexOrigin(o.location), o);
    this.#project = o.project;
    this.#location = o.location;
  }
  protected path(): string {
    return `/v1/projects/${this.#project}/locations/${this.#location}/publishers/google/models/${this.model}:generateContent`;
  }
  protected headers(key: string, _ctx: RequestContext): Record<string, string> { return { authorization: `Bearer ${key}` }; }
  protected body(r: { system?: string; prompt: string }): unknown { return geminiBody(r, this.maxOutputTokens); }
  protected parse(json: unknown): ParsedReply { return geminiParse(json); }
}
