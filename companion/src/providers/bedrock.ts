// AWS Bedrock as a built-in AI provider (#3112), over the Bedrock Runtime Converse API — one request
// shape for Claude, Nova, Llama, Mistral and the other Bedrock models, with images and tool use.
//
// Credentials: a Bedrock API key (bearer) when one is set for the role; otherwise the standard AWS
// chain — environment keys, a named profile (DFIR_AI_BEDROCK_PROFILE, or AWS_PROFILE), SSO, web
// identity, or the instance / task role. The region comes from DFIR_AI_BEDROCK_REGION, else the AWS
// SDK's own resolution (AWS_REGION, the profile's region). The client is built lazily on the first
// call: buildProviderFrom constructs every provider on every build, so construction does no I/O and
// never throws for a missing region or credentials — the call that needs them reports it.
import { BedrockRuntimeClient, ConverseCommand } from "@aws-sdk/client-bedrock-runtime";
import { fromIni } from "@aws-sdk/credential-providers";
import { NodeHttpHandler } from "@smithy/node-http-handler";
import {
  type AIProvider,
  type AnalyzeImage,
  type AnalyzeRequest,
  type AnalyzeResult,
  billedChecks,
  cancelledError,
  outputLimitError,
  ProviderConfigError,
  ProviderError,
  requestSignal,
  safetyStopError,
  withoutSecrets,
} from "./provider.js";
import { safeEndpoint, validateBaseUrl } from "./urlValidation.js";
import type { ConverseRequest, ConverseResult } from "./toolCalling.js";
import { bedrockError } from "./bedrockErrors.js";
import { bedrockHasXhigh, bedrockMaxOutput, bedrockThinkingMode } from "./bedrockModels.js";
import {
  type ConverseBlock,
  type ConverseUsageWire,
  bedrockEchoedText,
  bedrockToolBody,
  bedrockUsage,
  parseBedrockTurn,
} from "./bedrockTools.js";
import { effortForBudget } from "./claudeEffort.js";

/** The AWS region name pattern (e.g. us-east-1, eu-central-2, us-gov-west-1). */
export const AWS_REGION_PATTERN = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;

const MIN_THINKING_TOKENS = 1024;
// Keep this much output room above a fixed thinking budget (budget_tokens must be < max_tokens).
const THINKING_OUTPUT_HEADROOM = 4096;
const CONNECT_TIMEOUT_MS = 15_000;
// Converse limits (SDK docs for Message): at most 20 images, each at most 3.75 MB.
const MAX_IMAGES = 20;
const MAX_IMAGE_BYTES = 3.75 * 1024 * 1024;
const IMAGE_FORMATS: Readonly<Record<string, string>> = {
  "image/png": "png",
  "image/jpeg": "jpeg",
  "image/jpg": "jpeg",
  "image/gif": "gif",
  "image/webp": "webp",
};
// Stop reasons that mean a safety layer stopped the answer.
const SAFETY_STOPS = new Set(["guardrail_intervened", "content_filtered"]);
// Stop reasons that mean the model wrote output nobody can use.
const MALFORMED_STOPS = new Set(["malformed_tool_use", "malformed_model_output"]);

/** The parts of the SDK client this provider uses; a test passes a recording handler instead of the network. */
export interface BedrockOptions {
  model: string;
  region?: string;
  profile?: string;
  /** A Bedrock API key (bearer). Blank: the AWS credential chain. */
  apiKey?: string;
  /** An endpoint override (e.g. a VPC interface endpoint). Blank: the regional AWS endpoint. */
  baseUrl?: string;
  timeoutMs?: number;
  maxTokens?: number;
  /** Tests only: a Smithy request handler, and fixed credentials so no chain runs. */
  requestHandler?: unknown;
  credentials?: { accessKeyId: string; secretAccessKey: string; sessionToken?: string };
}

type ConverseOutput = {
  output?: { message?: { content?: ConverseBlock[] } };
  stopReason?: string;
  usage?: ConverseUsageWire;
};

export class BedrockProvider implements AIProvider {
  readonly name = "bedrock";
  readonly model: string;
  readonly supportsTools = true;
  readonly endpoint: string;
  private client: BedrockRuntimeClient | undefined;
  private readonly label: string;

  constructor(private readonly opts: BedrockOptions) {
    this.model = opts.model;
    this.label = `Bedrock (${opts.model})`;
    const region = opts.region?.trim();
    this.endpoint = opts.baseUrl?.trim()
      ? safeEndpoint(opts.baseUrl.trim())
      : `https://bedrock-runtime.${region || "<region from AWS config>"}.amazonaws.com`;
  }

  // Deep reasoning acts only on Claude models whose thinking fields are known (#1468): a budget on
  // Claude 3.7 and 4.0–4.5, adaptive thinking with an effort tier on 4.6 and later.
  get supportsThinking(): boolean {
    return bedrockThinkingMode(this.model) !== "none";
  }

  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    const content: ConverseBlock[] = [{ text: req.userPrompt }, ...imageBlocks(req.images, this.label)];
    const { inferenceConfig, additional } = this.inference(req.thinkingTokens);
    const out = await this.send(
      {
        system: [{ text: req.systemPrompt }],
        messages: [{ role: "user", content }],
        inferenceConfig,
        ...(additional ? { additionalModelRequestFields: additional } : {}),
      },
      req.signal,
      false,
    );
    const usage = bedrockUsage(out.usage);
    const text = billedChecks(usage, () =>
      this.replyText(out, req.rejectTruncated === true, inferenceConfig.maxTokens),
    );
    return { rawText: text, ...(usage ? { usage } : {}) };
  }

  echoedReadableText(req: ConverseRequest): string[] {
    return bedrockEchoedText(bedrockToolBody(req, this.model, this.binding()));
  }

  // One tool-calling turn (Watson). No thinking fields are sent: Claude 5+ think adaptively by
  // default, and their reasoning blocks are echoed back by bedrockToolBody.
  async converse(req: ConverseRequest): Promise<ConverseResult> {
    const { prefixHash, ...body } = bedrockToolBody(req, this.model, this.binding());
    const maxTokens = this.cap();
    const out = await this.send(
      { ...body, ...(maxTokens ? { inferenceConfig: { maxTokens } } : {}) },
      req.signal,
      true,
    );
    const usage = bedrockUsage(out.usage);
    const turn = billedChecks(usage, () => {
      this.checkStop(out.stopReason);
      if (out.stopReason === "max_tokens") throw outputLimitError("Bedrock", maxTokens);
      const t = parseBedrockTurn(out.output?.message?.content ?? [], prefixHash, req.idSalt);
      if (!t.text && t.calls.length === 0) throw new ProviderError("Bedrock returned no content", "other");
      return t;
    });
    return { ...turn, ...(usage ? { usage } : {}) };
  }

  // DFIR_AI_MAX_TOKENS, lowered to the model's published output ceiling when it is known (Nova: 10K).
  private cap(): number | undefined {
    const ceiling = bedrockMaxOutput(this.model);
    const cap = this.opts.maxTokens;
    return cap && ceiling ? Math.min(cap, ceiling) : (cap ?? ceiling);
  }

  private binding(): unknown {
    return { model: this.model };
  }

  private inference(thinkingTokens: number | undefined): {
    inferenceConfig: { maxTokens?: number };
    additional?: Record<string, unknown>;
  } {
    const cap = this.cap();
    const budget = thinkingTokens !== undefined && thinkingTokens >= MIN_THINKING_TOKENS ? thinkingTokens : 0;
    const mode = budget ? bedrockThinkingMode(this.model) : "none";
    if (mode === "budget") {
      const maxTokens = Math.max(cap ?? 0, budget + THINKING_OUTPUT_HEADROOM);
      return {
        inferenceConfig: { maxTokens },
        additional: { thinking: { type: "enabled", budget_tokens: budget } },
      };
    }
    if (mode === "adaptive") {
      let effort: string | undefined = effortForBudget(budget);
      if (effort === "xhigh" && !bedrockHasXhigh(this.model)) effort = "high";
      return {
        inferenceConfig: cap ? { maxTokens: cap } : {},
        additional: { thinking: { type: "adaptive" }, ...(effort ? { output_config: { effort } } : {}) },
      };
    }
    return { inferenceConfig: cap ? { maxTokens: cap } : {} };
  }

  // A safety stop, a context overflow or malformed output is an error even when text came back.
  private checkStop(stop: string | undefined): void {
    if (stop && SAFETY_STOPS.has(stop)) throw safetyStopError(this.label, `Stop reason: ${stop}.`);
    if (stop === "model_context_window_exceeded")
      throw new ProviderError(
        `${this.label} stopped: the prompt and answer exceed the model's context window. Reduce the input or lower DFIR_AI_CONTEXT_TOKENS (an approximate size limit).`,
        "context",
      );
    if (stop && MALFORMED_STOPS.has(stop))
      throw new ProviderError(
        `${this.label} wrote output it could not finish (stop reason ${stop})`,
        "other",
      );
  }

  private replyText(out: ConverseOutput, rejectTruncated: boolean, maxTokens: number | undefined): string {
    this.checkStop(out.stopReason);
    const text = (out.output?.message?.content ?? [])
      .map((b) => (typeof b.text === "string" ? b.text : ""))
      .join("");
    if (out.stopReason === "max_tokens" && (!text || rejectTruncated))
      throw outputLimitError("Bedrock", maxTokens);
    if (!text) throw new ProviderError("Bedrock returned no content", "other");
    return text;
  }

  private getClient(): BedrockRuntimeClient {
    if (this.client) return this.client;
    const baseUrl = this.opts.baseUrl?.trim() || undefined;
    const urlErr = validateBaseUrl(baseUrl);
    if (urlErr) throw new ProviderConfigError(urlErr, "transport");
    const region = this.opts.region?.trim() || undefined;
    if (region && !AWS_REGION_PATTERN.test(region))
      throw new ProviderError(
        `The Bedrock region "${region.slice(0, 40)}" is not an AWS region name (e.g. us-east-1). Fix DFIR_AI_BEDROCK_REGION in Settings and restart.`,
        "model",
      );
    this.client = new BedrockRuntimeClient({
      ...(region ? { region } : {}),
      ...(baseUrl ? { endpoint: baseUrl } : {}),
      ...this.authConfig(),
      // The endpoint is DFIR_AI_BASE_URL_BEDROCK or the regional AWS endpoint, nothing else: an
      // endpoint_url in some AWS profile must not redirect signed case data (#3112 review).
      ignoreConfiguredEndpointUrls: true,
      // Our retry layer decides retries (a paid inference is never re-sent behind its back).
      maxAttempts: 1,
      // HTTP/1.1 with no idle cap of its own: the request's abort signal is the only deadline, so a
      // long synthesis is not cut at the SDK's default HTTP/2 session timeout.
      requestHandler: (this.opts.requestHandler ??
        new NodeHttpHandler({ connectionTimeout: CONNECT_TIMEOUT_MS, requestTimeout: 0 })) as NodeHttpHandler,
    });
    return this.client;
  }

  private authConfig(): Record<string, unknown> {
    const key = this.opts.apiKey?.trim();
    const profile = this.opts.profile?.trim() || undefined;
    // The selected profile drives region resolution whatever signs the request.
    const where = profile ? { profile } : {};
    if (key) return { ...where, token: { token: key }, authSchemePreference: ["httpBearerAuth"] };
    // An explicit profile or test credentials sign with SigV4, even if AWS_BEARER_TOKEN_BEDROCK is set.
    if (this.opts.credentials)
      return { ...where, credentials: this.opts.credentials, authSchemePreference: ["sigv4"] };
    // An explicitly chosen profile signs with that profile or fails: never a silent fall-through to
    // the instance or task role (fromNodeProviderChain would), which may be another account.
    if (profile) return { profile, credentials: fromIni({ profile }), authSchemePreference: ["sigv4"] };
    return {};
  }

  private async send(input: Record<string, unknown>, signal: AbortSignal | undefined, tools: boolean) {
    const timeoutMs = this.opts.timeoutMs ?? 60_000;
    if (signal?.aborted) throw cancelledError("Bedrock");
    const client = this.getClient();
    try {
      const out = await client.send(new ConverseCommand({ ...input, modelId: this.model }), {
        abortSignal: requestSignal(timeoutMs, signal),
      });
      return out as ConverseOutput;
    } catch (err) {
      if (signal?.aborted) throw cancelledError("Bedrock");
      const name = (err as Error | undefined)?.name;
      if (name === "AbortError" || name === "TimeoutError")
        throw new ProviderError(`Bedrock request timed out after ${timeoutMs}ms`, "transport");
      // Before the message is shortened, so a key the cut would split is still found whole.
      if (err instanceof Error) err.message = withoutSecrets(err.message, [this.opts.apiKey?.trim()]);
      throw bedrockError(err, this.model, tools);
    }
  }
}

/** The images as Converse image blocks, or an error an analyst can act on. */
function imageBlocks(images: AnalyzeImage[], label: string): ConverseBlock[] {
  if (images.length > MAX_IMAGES)
    throw new ProviderError(
      `${label} accepts at most ${MAX_IMAGES} images per request; got ${images.length}.`,
      "context",
    );
  return images.map((img) => {
    const format = IMAGE_FORMATS[img.mimeType.toLowerCase()];
    if (!format)
      throw new ProviderError(
        `${label} cannot read ${img.mimeType.slice(0, 40)} images (PNG, JPEG, GIF or WebP only).`,
        "other",
      );
    const bytes = new Uint8Array(Buffer.from(img.base64, "base64"));
    if (bytes.byteLength > MAX_IMAGE_BYTES)
      throw new ProviderError(
        `${label} accepts images up to 3.75 MB; one screenshot is ${(bytes.byteLength / 1048576).toFixed(1)} MB.`,
        "context",
      );
    return { image: { format, source: { bytes } } };
  });
}
