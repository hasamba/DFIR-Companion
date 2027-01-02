import {
  type AIProvider,
  billedChecks,
  cancelledError,
  type AnalyzeRequest,
  type AnalyzeResult,
  type ProviderUsage,
  ProviderConfigError,
  ProviderError,
  httpErrorKind,
  httpErrorMessage,
  outputLimitError,
  requestSignal,
  safetyStopError,
  transportDetail,
  withoutSecrets,
} from "./provider.js";
import { safeEndpoint, validateBaseUrl } from "./urlValidation.js";
import { readBoundedJson, readBoundedText, RESPONSE_SIZE_LIMITS } from "./boundedResponse.js";
import {
  type ConverseRequest,
  type ConverseResult,
  isToolsRejection,
  ToolsUnsupportedError,
} from "./toolCalling.js";
import { type ChatMessageWire, openAiEchoedText, openAiToolBody, parseOpenAiTurn } from "./openaiTools.js";

type FetchFn = typeof fetch;

export interface OpenAIOptions {
  apiKey: string;
  model: string;
  baseUrl?: string;
  fetchFn?: FetchFn;
  timeoutMs?: number;
  // Cap on completion tokens. Bounds cost AND keeps OpenRouter's per-request
  // affordability check (credits >= (input + max_output) * price) from reserving the
  // model's full max output — the usual cause of a 402 on a large (e.g. THOR) request.
  maxTokens?: number;
  // The model's context window, in tokens. When set (>0), a pre-flight guard estimates the
  // request and keeps it inside this window — reducing the sent max_tokens if the prompt is
  // large-but-fits, or failing fast with a clear "context" error if the prompt alone is too
  // big — instead of a cryptic upstream "maximum context length is N tokens" 400. 0/unset
  // disables the guard.
  contextTokens?: number;
  // "high" tiles the image at full resolution (best for reading small text in
  // forensic screenshots); "low" downscales to one tile (cheaper, blurrier).
  imageDetail?: "high" | "low" | "auto";
}

// Rough token estimate (~4 chars/token) — mirrors analysis/promptBudget without coupling the
// provider layer to it. Conservative enough with the 5% margin the guard applies.
function estTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

// The chat-completions response fields this provider reads. `finish_reason` is "length" when the
// model hit max_tokens. `message.reasoning` is the thinking text hosted Ollama (and OpenRouter)
// return; OpenAI proper reports only a count, in usage.completion_tokens_details.
interface ChatCompletion {
  choices?: { message?: ChatMessageWire; finish_reason?: string }[];
  usage?: {
    prompt_tokens?: number;
    completion_tokens?: number;
    cost?: number;
    completion_tokens_details?: { reasoning_tokens?: number };
    prompt_tokens_details?: { cached_tokens?: number };
  };
}

// Tokens the model spent on hidden reasoning: the provider's own count when it sends one, else an
// estimate from the returned reasoning text, else undefined.
function reasoningTokensOf(json: ChatCompletion): number | undefined {
  const reported = json.usage?.completion_tokens_details?.reasoning_tokens;
  if (typeof reported === "number") return reported;
  const reasoning = json.choices?.[0]?.message?.reasoning;
  return typeof reasoning === "string" && reasoning.length > 0 ? estTokens(reasoning) : undefined;
}

/** Azure's prompt-side content filter: an error body whose parsed `error.code` is "content_filter". */
export function isContentFilterRejection(body: string): boolean {
  try {
    const parsed: unknown = JSON.parse(body);
    const error = (parsed as { error?: { code?: unknown } } | null)?.error;
    return error?.code === "content_filter";
  } catch {
    return false;
  }
}

/**
 * #3157: a reasoning (o-series) model's refusal of `max_tokens` — an error body whose parsed
 * `error.param` is "max_tokens", or whose message names both `max_tokens` and `max_completion_tokens`.
 */
export function isMaxTokensRejection(body: string): boolean {
  try {
    const parsed: unknown = JSON.parse(body);
    const error = (parsed as { error?: { param?: unknown; message?: unknown } } | null)?.error;
    if (error?.param === "max_tokens") return true;
    const message = typeof error?.message === "string" ? error.message : "";
    return message.includes("max_tokens") && message.includes("max_completion_tokens");
  } catch {
    return false;
  }
}

/** The request fields the reasoning hook reads. A tool turn sends no thinking budget. */
export type ReasoningRequest = Pick<AnalyzeRequest, "thinkingTokens">;

export class OpenAIProvider implements AIProvider {
  readonly name: string = "openai";
  readonly model: string;
  // Native tool calling (Watson phase 5): converse() sends one tool turn. LiteLLM turns it off.
  readonly supportsTools: boolean = true;
  readonly endpoint: string;
  private readonly fetchFn: FetchFn;
  protected readonly baseUrl: string;
  private readonly baseUrlError: string | null;
  // #3157: set once the endpoint refused `max_tokens`; later calls send `max_completion_tokens`.
  private useMaxCompletionTokens = false;
  constructor(protected readonly opts: OpenAIOptions) {
    this.model = opts.model;
    this.fetchFn = opts.fetchFn ?? fetch;
    // #3111: a trailing slash (Azure documents `…/openai/v1/`) must not become `//chat/completions`.
    this.baseUrl = (opts.baseUrl ?? "https://api.openai.com/v1").replace(/\/+$/, "");
    this.endpoint = safeEndpoint(this.baseUrl);
    // #3159: a bad base URL is refused when a call is made, never here, so a typo saved in Settings
    // cannot stop the server starting (startup builds every AI role's provider).
    this.baseUrlError = validateBaseUrl(this.baseUrl);
  }

  // Human-friendly name for error messages — subclasses share this OpenAI-compatible
  // request path, so resolve the label from the (possibly overridden) provider name
  // rather than hardcoding "OpenAI".
  private get label(): string {
    switch (this.name) {
      case "openrouter":
        return "OpenRouter";
      case "ollama":
        return "Ollama";
      case "litellm":
        return "LiteLLM";
      case "azure":
        return "Azure OpenAI";
      case "vertex":
        return "Google Vertex AI";
      default:
        return "OpenAI";
    }
  }

  // Extra request-body fields to enable Chain-of-Thought / reasoning (issue #121). The base
  // OpenAI chat-completions shape has no portable reasoning flag, so this is a NO-OP here; gateways
  // that DO expose one (OpenRouter's unified `reasoning`) override this. Returns {} unless enabled.
  protected reasoningBody(_req: ReasoningRequest): Record<string, unknown> {
    return {};
  }

  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    const detail = this.opts.imageDetail ?? "high";
    const content: unknown[] = [{ type: "text", text: req.userPrompt }];
    for (const img of req.images) {
      content.push({
        type: "image_url",
        image_url: { url: `data:${img.mimeType};base64,${img.base64}`, detail },
      });
    }

    // Context guard input: ~1100 tokens per full-detail image tile (upper bound); "low" is one tile.
    const imageTokens = req.images.length * (detail === "low" ? 400 : 1200);
    const maxTokens = this.fitContext(estTokens(req.systemPrompt) + estTokens(req.userPrompt) + imageTokens);
    const body = {
      model: this.opts.model,
      response_format: { type: "json_object" },
      ...this.tokenCap(maxTokens),
      ...this.reasoningBody(req), // Chain-of-Thought hook (#121) — no-op unless a subclass adds it
      ...this.usageFlag(),
      messages: [
        { role: "system", content: req.systemPrompt },
        { role: "user", content },
      ],
    };
    const json = await this.send(body, req.signal, false);
    // #2663: usage first — a refused or cut-off reply was still billed, and the error carries it.
    const usage = this.usageOf(json.usage);
    const text = billedChecks(usage, () => this.answerText(json, req, maxTokens));
    return { rawText: text, ...(usage ? { usage } : {}) };
  }

  // One tool-calling turn (Watson phase 5). The same max_tokens, context guard and provider extras
  // as analyze, with no thinking budget. A model or gateway without tool support raises
  // ToolsUnsupportedError, so the caller falls back to the one-step lookup.
  echoedReadableText(req: ConverseRequest): string[] {
    const extras = { model: this.opts.model, ...this.reasoningBody({}), ...this.usageFlag() };
    return openAiEchoedText(this.toolBody(req, extras));
  }

  // One tool turn's body and the parse of its reply. Vertex (#3155) overrides both for thought signatures.
  protected toolBody(req: ConverseRequest, extras: Record<string, unknown>): Record<string, unknown> {
    return openAiToolBody(req, extras, this.name);
  }

  protected parseTurn(message: ChatMessageWire, req: ConverseRequest): Omit<ConverseResult, "usage"> {
    return parseOpenAiTurn(message, this.name, this.opts.model, req.idSalt);
  }

  async converse(req: ConverseRequest): Promise<ConverseResult> {
    const extras = { model: this.opts.model, ...this.reasoningBody({}), ...this.usageFlag() };
    const draft = this.toolBody(req, extras);
    const maxTokens = this.fitContext(estTokens(JSON.stringify([draft.messages, draft.tools])));
    const body = { ...draft, ...this.tokenCap(maxTokens) };
    const json = await this.send(body, req.signal, true);
    const choice = json.choices?.[0];
    const usage = this.usageOf(json.usage);
    const turn = billedChecks(usage, () => {
      this.checkSafety(choice);
      if (choice?.finish_reason === "length")
        throw outputLimitError(this.label, maxTokens, reasoningTokensOf(json));
      const t = this.parseTurn(choice?.message ?? {}, req);
      if (!t.text && t.calls.length === 0)
        throw new ProviderError(`${this.label} returned no content`, "other");
      return t;
    });
    return { ...turn, ...(usage ? { usage } : {}) };
  }

  // Pre-flight context guard: keep the request inside the model's window so an oversized prompt
  // fails fast with an actionable message (or sends with reduced output room), rather than a cryptic
  // upstream "maximum context length" 400. Returns the max_tokens to send.
  private fitContext(promptTokens: number): number | undefined {
    const maxTokens = this.opts.maxTokens;
    const ctx = this.opts.contextTokens ?? 0;
    if (ctx <= 0) return maxTokens;
    const margin = Math.max(1000, Math.ceil(ctx * 0.05));
    const MIN_OUTPUT = 1024;
    if (promptTokens + margin >= ctx - MIN_OUTPUT) {
      throw new ProviderError(
        `${this.label} prompt is ~${promptTokens.toLocaleString()} tokens, over the model's ${ctx.toLocaleString()}-token context. ` +
          `Reduce the input (lower DFIR_AI_SYNTH_MAX_EVENTS, split the import into smaller files / fewer rows per batch) ` +
          `or set DFIR_AI_CONTEXT_TOKENS to your model's real window.`,
        "context",
      );
    }
    const room = ctx - promptTokens - margin; // shrink reserved output to fit if needed
    return maxTokens === undefined || maxTokens > room ? Math.max(MIN_OUTPUT, room) : maxTokens;
  }

  // The output cap under the key this endpoint accepts (#3157); {} when no cap is set.
  private tokenCap(maxTokens: number | undefined): Record<string, number> {
    if (!maxTokens) return {};
    return this.useMaxCompletionTokens ? { max_completion_tokens: maxTokens } : { max_tokens: maxTokens };
  }

  // Where one chat-completions request goes, and how it authenticates. Azure (#3111) overrides both.
  protected chatUrl(): string {
    return `${this.baseUrl}/chat/completions`;
  }

  protected authHeaders(): Record<string, string> {
    return { authorization: `Bearer ${this.opts.apiKey}` };
  }

  // The auth headers for one request, after chatUrl() and before the fetch, under the request's own
  // deadline. Vertex (#3155) fetches a short-lived Google token here.
  protected requestAuthHeaders(_signal: AbortSignal): Promise<Record<string, string>> {
    return Promise.resolve(this.authHeaders());
  }

  // A provider's own reading of an HTTP error body, or undefined for the generic mapping (#3155).
  protected providerHttpError(_status: number, _body: string, _tools: boolean): ProviderError | undefined {
    return undefined;
  }

  // Extra fetch options. #3158: every provider refuses redirects, so neither a key header nor the
  // evidence body is ever forwarded to a host the analyst did not configure.
  protected fetchOptions(): Pick<RequestInit, "redirect"> {
    return { redirect: "error" };
  }

  // Ask OpenRouter for the exact per-call cost.
  private usageFlag(): Record<string, unknown> {
    return this.name === "openrouter" ? { usage: { include: true } } : {};
  }

  // POST one chat-completions request: transport and HTTP errors mapped to ProviderError kinds, and
  // a bounded JSON read. On a tool request a "no tool support" refusal is ToolsUnsupportedError.
  private async send(
    body: Record<string, unknown>,
    signal: AbortSignal | undefined,
    tools: boolean,
  ): Promise<ChatCompletion> {
    if (this.baseUrlError) throw new ProviderConfigError(this.baseUrlError, "transport");
    const timeoutMs = this.opts.timeoutMs ?? 60_000;
    const url = this.chatUrl(); // a configuration error surfaces here, before anything is sent
    const deadline = requestSignal(timeoutMs, signal); // one deadline for the credentials and the request
    const auth = await this.requestAuthHeaders(deadline);
    let res: Response;
    try {
      res = await this.fetchFn(url, {
        method: "POST",
        headers: { "content-type": "application/json", ...auth },
        body: JSON.stringify(body),
        signal: deadline,
        ...this.fetchOptions(),
      });
    } catch (err) {
      if (signal?.aborted) throw cancelledError(this.label); // an analyst Stop, never a transport fault
      const msg =
        (err as Error).name === "TimeoutError"
          ? `${this.label} request timed out after ${timeoutMs}ms`
          : `${this.label} transport error: ${transportDetail(err)}`;
      throw new ProviderError(msg, "transport");
    }
    if (!res.ok) {
      const raw = await readBoundedText(res, {
        maxBytes: RESPONSE_SIZE_LIMITS.text,
        context: this.label,
      }).catch(() => "");
      const text = withoutSecrets(raw, [auth.authorization, auth["api-key"]]);
      // #3111: Azure's prompt filter answers HTTP 400 with error.code "content_filter" — the safety filter,
      // raised as safety_stop so the synthesis safety fallback runs, whichever provider points at Azure.
      if (res.status === 400 && isContentFilterRejection(text)) {
        throw safetyStopError(
          `${this.label} (${this.opts.model})`,
          "The prompt was blocked (error code content_filter).",
        );
      }
      // #3157: a reasoning model refuses max_tokens. Resend once with the same value under
      // max_completion_tokens and remember it; the resent body has no max_tokens, so this cannot loop.
      if (res.status === 400 && "max_tokens" in body && isMaxTokensRejection(text)) {
        this.useMaxCompletionTokens = true;
        const { max_tokens: cap, ...rest } = body;
        return this.send({ ...rest, max_completion_tokens: cap }, signal, tools);
      }
      const own = this.providerHttpError(res.status, text, tools);
      if (own)
        throw tools && isToolsRejection(res.status, text) ? new ToolsUnsupportedError(own.message) : own;
      const message = httpErrorMessage(this.label, res.status, text);
      if (tools && isToolsRejection(res.status, text)) throw new ToolsUnsupportedError(message);
      const failed = new ProviderError(message, httpErrorKind(res.status, text));
      if (tools && failed.kind === "context") failed.notAboutTools = true;
      throw failed;
    }
    return readBoundedJson<ChatCompletion>(res, { maxBytes: RESPONSE_SIZE_LIMITS.json, context: this.label });
  }

  // #2083: a content filter or a refusal is the safety filter — the same safety_stop Claude Code
  // raises, so the synthesis safety retries and fallback run and the generic retry never resends it.
  private checkSafety(choice: NonNullable<ChatCompletion["choices"]>[number] | undefined): void {
    if (choice?.finish_reason === "content_filter" || choice?.message?.refusal) {
      throw safetyStopError(
        `${this.label} (${this.opts.model})`,
        choice.finish_reason === "content_filter" ? "Finish reason: content_filter." : undefined,
      );
    }
  }

  // The answer text, or the error that explains why there is none. finish_reason "length" means
  // the model hit max_tokens: with no answer (a reasoning model thought the whole limit away), or
  // when the caller cannot use a cut-off answer, that is an output_limit error naming the limit
  // actually sent. A cut-off answer the caller can salvage is returned as-is.
  private answerText(json: ChatCompletion, req: AnalyzeRequest, maxTokens: number | undefined): string {
    const choice = json.choices?.[0];
    const text = choice?.message?.content;
    this.checkSafety(choice);
    if (choice?.finish_reason === "length" && (!text || req.rejectTruncated)) {
      throw outputLimitError(this.label, maxTokens, reasoningTokensOf(json));
    }
    if (!text) throw new ProviderError(`${this.label} returned no content`, "other");
    return text;
  }

  private usageOf(u: ChatCompletion["usage"]): ProviderUsage | undefined {
    return (
      u && {
        ...(u.prompt_tokens !== undefined
          ? { inputTokens: u.prompt_tokens, inputIncludesCache: true as const }
          : {}),
        // #2663: the cached part of prompt_tokens, when the endpoint reports it.
        ...(typeof u.prompt_tokens_details?.cached_tokens === "number"
          ? { cacheReadTokens: u.prompt_tokens_details.cached_tokens }
          : {}),
        ...(u.completion_tokens !== undefined ? { outputTokens: u.completion_tokens } : {}),
        // Only OpenRouter (this.name === "openrouter") ever sends `usage.cost` — it's populated by
        // the `usage: { include: true }` request flag above, which only that branch sends. A plain
        // OpenAI/Ollama/LiteLLM endpoint that happened to echo a `cost` field is intentionally ignored
        // here so a $ figure is never shown for a provider that didn't actually price the call.
        ...(this.name === "openrouter" && u.cost !== undefined ? { costUSD: u.cost } : {}),
      }
    );
  }
}
