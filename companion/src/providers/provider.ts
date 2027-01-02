import { isContextRefusal } from "./contextRefusal.js";
import type { ConverseRequest, ConverseResult } from "./toolCalling.js";

export interface AnalyzeImage {
  base64: string;
  mimeType: string; // e.g. "image/webp"
}

export interface AnalyzeRequest {
  systemPrompt: string;
  userPrompt: string;
  images: AnalyzeImage[];
  // Chain-of-Thought / extended-thinking budget in tokens (issue #121). When set (≥1024), a
  // supporting provider lets the model reason step-by-step BEFORE answering — used for the complex
  // synthesis call. Ignored by providers/models without a thinking/reasoning mode (graceful no-op).
  thinkingTokens?: number;
  // External cancellation (#225). A background job (e.g. synthesis) threads its AbortSignal here so
  // the analyst can cancel a long call; providers combine it with their own timeout via requestSignal.
  signal?: AbortSignal;
  // Refuse an answer the model cut off at its output limit, instead of returning the partial text.
  // Synthesis sets it: a cut-off synthesis loses its last findings and its summary, and the JSON
  // repair then hands the schema a stub that fails with a misleading "field missing" error.
  // Other callers leave it unset and keep salvaging partial output.
  rejectTruncated?: boolean;
  /**
   * The leading part of userPrompt a provider may cache (#2658). On a request a PROVIDER receives it is
   * set by the masking gate and userPrompt starts with it: masked when anonymization is on, the clear text
   * when it is off (#2675 — the prompt is clear then anyway). Providers that cannot
   * mark a cache boundary ignore it — userPrompt is always the whole prompt.
   */
  cachePrefix?: string;
}

// Token accounting a provider reports back, when it does. All optional — most providers
// don't surface it and callers must not depend on it. `cache*` fields confirm whether
// prompt caching actually fired (a cache marker on a sub-threshold prefix silently no-ops).
export interface ProviderUsage {
  inputTokens?: number;
  outputTokens?: number;
  cacheCreationTokens?: number; // input tokens written to the cache on this call
  cacheReadTokens?: number; // input tokens served from the cache on this call
  // #2663: inputTokens ALREADY contains the cached part (Gemini promptTokenCount, OpenAI prompt_tokens).
  // Absent: inputTokens excludes cache reads and writes (Anthropic API, Claude Code).
  inputIncludesCache?: true;
  costUSD?: number; // real dollar cost, when the provider reports one (OpenRouter only today)
  // The concrete model id the provider actually served the request with, when it differs from (or
  // resolves) the configured DFIR_*_MODEL — e.g. an alias like "sonnet" resolving to
  // "claude-sonnet-4-6". Only the claude-code provider reports this today (its CLI's result event
  // echoes the resolved id back); other providers leave it unset.
  resolvedModel?: string;
}

export interface AnalyzeResult {
  rawText: string; // expected to be JSON matching deltaSchema
  usage?: ProviderUsage; // present only when the provider reports token usage
}

export type ProviderErrorKind =
  | "auth"
  | "billing"
  | "rate_limit"
  | "timeout"
  | "transport"
  | "context"
  | "output_limit"
  | "safety_stop"
  // The configured model is not available to this account or provider (#2042): a settings change,
  // never a transient failure.
  | "model"
  | "other";

/**
 * The model's safety filter stopped the answer partway (#1734). Claude Code then asks the model not
 * to repeat the content, and whatever it writes next is not the answer that was asked for. The
 * generic retry never retries this kind, so this message names no retry setting: it reaches every
 * AI path. Synthesis runs its own retries and fallback (#1740) and, when they run out, replaces this
 * error with synthesisSafetyExhaustedError. The direct Anthropic API's refusal, OpenAI's content
 * filter and Gemini's safety block raise it too (#2083); `detail` names the provider's own reason.
 */
export function safetyStopError(label: string, detail?: string): ProviderError {
  return new ProviderError(
    `${label}'s safety filter stopped the answer partway. The same evidence can stop it again. ` +
      "Choose another model for this work." +
      (detail ? ` ${detail}` : ""),
    "safety_stop",
  );
}

/**
 * The model stopped at its output-token limit before it finished the answer. A reasoning model
 * spends part of that limit on hidden thinking, so it can use the whole limit and write little or
 * no answer — the same request fails the same way every time, so this kind is never retried.
 * `reasoningTokens` is the thinking share when the provider reports or implies it.
 */
export function outputLimitError(
  label: string,
  limit: number | undefined,
  reasoningTokens?: number,
): ProviderError {
  const cap = limit ? `its output limit of ${limit.toLocaleString("en-US")} tokens` : "its output limit";
  const thinking =
    reasoningTokens && reasoningTokens > 0
      ? ` About ${reasoningTokens.toLocaleString("en-US")} of those tokens went on the model's hidden reasoning.`
      : "";
  return new ProviderError(
    `${label} stopped at ${cap} before it finished the answer.${thinking} ` +
      "Raise AI max tokens (DFIR_AI_MAX_TOKENS) in Settings and restart, or choose a model that reasons less.",
    "output_limit",
  );
}

export class ProviderError extends Error {
  /** The usage of a billed response this error was raised after (cut off, refused): it still costs. */
  usage?: ProviderUsage;
  /** The vendor says this is about auth, quota, input size or region, not the tool request (F3). */
  notAboutTools?: boolean;
  constructor(
    message: string,
    readonly kind: ProviderErrorKind,
  ) {
    super(message);
    this.name = "ProviderError";
  }
}

/** #3170: a call refused for its configuration (a bad or cleartext base URL, an Azure endpoint that
 *  does not resolve) before anything is sent. It fails the same way on every attempt, so the retry
 *  classifier never retries it. Keeps the caller's kind, so metrics and messages do not change. */
export class ProviderConfigError extends ProviderError {
  constructor(message: string, kind: ProviderErrorKind) {
    super(message, kind);
    this.name = "ProviderConfigError";
  }
}

/** #2779: the CLI run was killed because the caller's signal aborted (an analyst Stop), not by the
 *  timeout. Named "AbortError" so retry skips it and the pipeline logs it as a cancel. */
export function cancelledError(label: string): Error {
  return Object.assign(new Error(`${label} call cancelled by the analyst`), { name: "AbortError" });
}

/** Run checks on a billed response; a ProviderError they throw carries that response's usage. */
export function billedChecks<T>(usage: ProviderUsage | undefined, run: () => T): T {
  try {
    return run();
  } catch (err) {
    if (usage && err instanceof ProviderError && !err.usage) err.usage = usage;
    throw err;
  }
}

// Map an HTTP status from a chat-completions call to an error kind.
export function httpErrorKind(status: number, body = ""): ProviderErrorKind {
  // #4417: only a 400 — a 429 that names a token limit is a rate limit.
  if (status === 400 && isContextRefusal(body)) return "context";
  if (status === 402) return "billing";
  if (status === 401 || status === 403) return "auth";
  if (status === 429) return "rate_limit";
  if (status === 408 || status >= 500) return "transport";
  return "other";
}

/** A server may quote the key back in its refusal: error text never carries a credential we sent. */
export function withoutSecrets(text: string, secrets: readonly (string | undefined)[]): string {
  return secrets.reduce<string>((out, secret) => {
    const value = secret?.replace(/^Bearer\s+/i, "").trim();
    return value && value.length >= 8 ? out.split(value).join("[redacted]") : out;
  }, text);
}

// A clear, actionable error message for a failed provider call. 402/401/429 are the
// common operator problems (no credits, bad key, rate limit) — say what to DO, and
// include a short snippet of the provider's own error body when present.
export function httpErrorMessage(provider: string, status: number, body?: string): string {
  const snippet = body ? ` — ${body.replace(/\s+/g, " ").trim().slice(0, 180)}` : "";
  // A 400 about context length is the model rejecting an oversized prompt — say what to DO.
  if (
    status === 400 &&
    body &&
    (isContextRefusal(body) || /context length|maximum context|too many tokens|reduce the length/i.test(body))
  ) {
    return (
      `${provider} HTTP 400 (context too large): the prompt exceeds the model's context window. ` +
      `Reduce the input (lower DFIR_AI_SYNTH_MAX_EVENTS, split the import into smaller files / fewer rows per batch) ` +
      `or lower DFIR_AI_CONTEXT_TOKENS (an approximate size limit) so the tool trims more.${snippet}`
    );
  }
  switch (status) {
    case 402:
      return (
        `${provider} HTTP 402 (payment required): the ${provider} account is out of credits or has no active billing. ` +
        `Add credits/billing on the provider, or switch the AI model (DFIR_VISION_* for screenshots, DFIR_AI_SYNTH_* for text — e.g. a cheaper model, OpenRouter, or local Ollama).${snippet}`
      );
    case 401:
    case 403:
      return `${provider} HTTP ${status} (auth): the API key is missing, invalid, or lacks access to the model. Check the AI key/model config (DFIR_VISION_* for screenshots, DFIR_AI_SYNTH_* for text).${snippet}`;
    case 429:
      return `${provider} HTTP 429 (rate limit / quota): too many requests or quota exhausted. Wait and retry, slow imports, or switch model/provider.${snippet}`;
    default:
      return `${provider} HTTP ${status}${snippet}`;
  }
}

// #3158: every AI provider request is sent with `redirect: "error"` — a cross-origin 307/308 would
// carry a custom key header (x-api-key, x-goog-api-key) and the evidence body to a host the analyst
// did not configure. Undici reports a refused redirect as "fetch failed" with cause "unexpected
// redirect"; this turns that into a message the analyst can act on.
export const REFUSED_REDIRECT_MESSAGE =
  "the provider answered with a redirect, which is not followed; check the base URL";

export function isRefusedRedirect(err: unknown): boolean {
  const cause = (err as { cause?: unknown } | null)?.cause;
  return cause instanceof Error && cause.message === "unexpected redirect";
}

export function transportDetail(err: unknown): string {
  return isRefusedRedirect(err) ? REFUSED_REDIRECT_MESSAGE : (err as Error).message;
}

// Build the AbortSignal for a provider request: the per-request timeout, combined with an optional
// external cancel signal (#225) via AbortSignal.any so EITHER firing aborts the fetch. When the
// caller passes no external signal this is just the timeout (unchanged behavior).
export function requestSignal(timeoutMs: number, external?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  return external ? AbortSignal.any([external, timeout]) : timeout;
}

export interface AIProvider {
  readonly name: string;
  readonly model: string;
  // True only on a provider that ACTS on `AnalyzeRequest.thinkingTokens` (#1468): anthropic
  // (budget_tokens or an effort tier), openrouter (unified `reasoning`), ollama (`reasoning_effort`),
  // claude-code (`--effort` tier). Unset/false means the 🧠 deep-reasoning toggle is a no-op here,
  // and the dashboard says so instead of silently accepting the click.
  readonly supportsThinking?: boolean;
  // True on a provider that implements `converse()` (native tool calling, Watson phase 5).
  readonly supportsTools?: boolean;
  // The provider's base URL, for diagnostics. Never a secret.
  readonly endpoint?: string;
  // One tool-calling turn: send the transcript once, return tool calls or final text.
  converse?(req: ConverseRequest): Promise<ConverseResult>;
  // The readable signed reasoning converse(req) would echo, after the adapter's own drops and the
  // caller's `withhold`. Pure: builds the body the same way and sends nothing.
  echoedReadableText?(req: ConverseRequest): string[];
  analyze(req: AnalyzeRequest): Promise<AnalyzeResult>;
  // Anything the send itself would otherwise await (a cloud access token, #3155). Callers await it
  // BEFORE their final anonymization check, so no await separates that check from the request.
  readyToSend?(signal?: AbortSignal): Promise<void>;
}

export class ProviderRegistry {
  private providers = new Map<string, AIProvider>();
  register(p: AIProvider): void {
    this.providers.set(p.name, p);
  }
  get(name: string): AIProvider {
    const p = this.providers.get(name);
    if (!p) throw new ProviderError(`unknown provider: ${name}`, "other");
    return p;
  }
}

export class MockProvider implements AIProvider {
  constructor(
    readonly name: string,
    private readonly canned: string,
    readonly model: string = "mock-model",
  ) {}
  async analyze(_req: AnalyzeRequest): Promise<AnalyzeResult> {
    return { rawText: this.canned };
  }
}
