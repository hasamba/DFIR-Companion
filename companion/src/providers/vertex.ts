import { OpenAIProvider, type OpenAIOptions } from "./openai.js";
import { type ChatMessageWire } from "./openaiTools.js";
import { ProviderConfigError, type ProviderError } from "./provider.js";
import type { ConverseRequest, ConverseResult } from "./toolCalling.js";
import { defaultVertexAuth, vertexAuthHeaders, type VertexHeaderSource } from "./vertexAuth.js";
import { vertexHttpError } from "./vertexErrors.js";
import { vertexToolBody, withVertexSignatures } from "./vertexTools.js";

export interface VertexOptions extends Omit<OpenAIOptions, "apiKey" | "baseUrl"> {
  /** DFIR_AI_VERTEX_PROJECT: the Google Cloud project the requests are billed to and run in. */
  project?: string;
  /** DFIR_AI_VERTEX_REGION: e.g. europe-west4, or `global` (no processing-location guarantee). */
  region?: string;
  /** Tests pass a token source; production builds the ADC one lazily, on the first call. */
  auth?: (project: string) => VertexHeaderSource;
}

// Google project IDs: 6-30 chars, lower case, digits and hyphens; legacy domain-scoped ones carry a
// `domain:` prefix. Regions are `<area>-<place><n>` or `global`. Both are checked strictly because
// they go into the hostname and path the bearer token is sent to.
const PROJECT = /^(?:[a-z0-9][a-z0-9.-]{0,61}[a-z0-9]:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const REGION = /^(?:global|[a-z]+(?:-[a-z]+)+[0-9]{1,2})$/;

function configError(message: string): ProviderError {
  return new ProviderConfigError(`Google Vertex AI: ${message}`, "other");
}

/** A bare Gemini ID gets the `google/` publisher prefix the OpenAI-compatible endpoint uses. */
export function vertexModelId(model: string): string {
  const m = model.trim();
  return m && !m.includes("/") ? `google/${m}` : m;
}

/** The chat-completions URL for one project and region, or the configuration error to fix. */
export function vertexChatUrl(
  project: string | undefined,
  region: string | undefined,
  model: string,
): string {
  const p = project?.trim() ?? "";
  const r = region?.trim() ?? "";
  if (!p)
    throw configError(
      "set the Google Cloud project (DFIR_AI_VERTEX_PROJECT) in Settings → AI, then restart.",
    );
  if (!PROJECT.test(p))
    throw configError(`"${p.slice(0, 64)}" is not a Google Cloud project ID (DFIR_AI_VERTEX_PROJECT).`);
  if (!r)
    throw configError(
      "set the region (DFIR_AI_VERTEX_REGION) in Settings → AI, e.g. europe-west4 or us-central1, then restart.",
    );
  if (!REGION.test(r))
    throw configError(`"${r.slice(0, 40)}" is not a Vertex AI region (DFIR_AI_VERTEX_REGION).`);
  if (!model) throw configError("set the model field to a Gemini model, e.g. gemini-3.5-flash.");
  if (/claude|^anthropic\//i.test(model)) {
    throw configError(
      "Claude on Vertex AI is not served by this provider. Use the Claude Code provider with its Vertex AI setting.",
    );
  }
  if (!model.startsWith("google/")) {
    throw configError(`this provider runs Gemini models only ("${model.slice(0, 64)}").`);
  }
  const host = r === "global" ? "aiplatform.googleapis.com" : `${r}-aiplatform.googleapis.com`;
  return `https://${host}/v1/projects/${encodeURIComponent(p).replace(/%3A/g, ":")}/locations/${r}/endpoints/openapi/chat/completions`;
}

// Gemini on Vertex AI over the OpenAI-compatible chat-completions endpoint (#3155), signed with a
// Google Cloud access token. No key and no base URL: the token only ever goes to the Google host the
// region names. Configuration errors are raised when a call is made, never at construction, so an
// unconfigured Vertex cannot stop the server starting. Claude on Vertex stays on the claude-code route.
export class VertexProvider extends OpenAIProvider {
  override readonly name = "vertex";
  override readonly endpoint: string;
  private readonly project: string | undefined;
  private readonly region: string | undefined;
  private readonly makeAuth: (project: string) => VertexHeaderSource;
  private source: VertexHeaderSource | undefined;

  constructor(opts: VertexOptions) {
    super({ ...opts, model: vertexModelId(opts.model), apiKey: "", baseUrl: "" });
    this.project = opts.project?.trim() || undefined;
    this.region = opts.region?.trim() || undefined;
    this.makeAuth = opts.auth ?? defaultVertexAuth;
    const r = this.region ?? "";
    this.endpoint = REGION.test(r)
      ? `https://${r === "global" ? "" : `${r}-`}aiplatform.googleapis.com`
      : "https://aiplatform.googleapis.com";
  }

  protected override chatUrl(): string {
    return vertexChatUrl(this.project, this.region, this.opts.model);
  }

  protected override authHeaders(): Record<string, string> {
    return {};
  }

  protected override requestAuthHeaders(signal: AbortSignal): Promise<Record<string, string>> {
    this.source ??= this.makeAuth(this.project ?? "");
    return vertexAuthHeaders(this.source, this.chatUrl(), signal);
  }

  protected override providerHttpError(
    status: number,
    body: string,
    tools: boolean,
  ): ProviderError | undefined {
    return vertexHttpError(status, body, {
      label: "Google Vertex AI",
      model: this.opts.model,
      region: this.region ?? "",
      tools,
    });
  }

  protected override toolBody(
    req: ConverseRequest,
    extras: Record<string, unknown>,
  ): Record<string, unknown> {
    return vertexToolBody(super.toolBody(req, extras), req, this.opts.model);
  }

  protected override parseTurn(
    message: ChatMessageWire,
    req: ConverseRequest,
  ): Omit<ConverseResult, "usage"> {
    return withVertexSignatures(message, super.parseTurn(message, req), this.opts.model);
  }
}
