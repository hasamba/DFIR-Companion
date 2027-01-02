import {
  cancelledError,
  withoutSecrets,
  type AIProvider,
  billedChecks,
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
} from "./provider.js";
import { safeEndpoint, validateBaseUrl } from "./urlValidation.js";
import { readBoundedJson, readBoundedText, RESPONSE_SIZE_LIMITS } from "./boundedResponse.js";
import {
  type ConverseRequest,
  type ConverseResult,
  isToolsRejection,
  ToolsUnsupportedError,
} from "./toolCalling.js";
import { geminiKeepsKind, geminiToolError } from "./geminiErrors.js";
import { type GeminiPart, geminiEchoedText, geminiToolBody, parseGeminiTurn } from "./geminiTools.js";

type FetchFn = typeof fetch;

export interface GeminiOptions {
  apiKey: string;
  model: string; // e.g. "gemini-1.5-pro"
  baseUrl?: string;
  fetchFn?: FetchFn;
  timeoutMs?: number;
  maxTokens?: number; // cap on output tokens (maxOutputTokens)
}

export class GeminiProvider implements AIProvider {
  readonly name = "gemini";
  readonly model: string;
  // Native tool calling (Watson phase 5): converse() sends one tool turn.
  readonly supportsTools = true;
  readonly endpoint: string;
  private readonly fetchFn: FetchFn;
  private readonly baseUrl: string;
  private readonly baseUrlError: string | null;
  constructor(private readonly opts: GeminiOptions) {
    this.model = opts.model;
    this.fetchFn = opts.fetchFn ?? fetch;
    this.baseUrl = opts.baseUrl ?? "https://generativelanguage.googleapis.com/v1beta";
    this.endpoint = safeEndpoint(this.baseUrl);
    // #3159: a bad base URL is refused when a call is made, never here, so a typo saved in Settings
    // cannot stop the server starting (startup builds every AI role's provider).
    this.baseUrlError = validateBaseUrl(this.baseUrl);
  }

  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    const parts: unknown[] = [{ text: `${req.systemPrompt}\n\n${req.userPrompt}` }];
    for (const img of req.images) {
      parts.push({ inline_data: { mime_type: img.mimeType, data: img.base64 } });
    }
    const body = {
      contents: [{ role: "user", parts }],
      generationConfig: {
        responseMimeType: "application/json",
        ...(this.opts.maxTokens ? { maxOutputTokens: this.opts.maxTokens } : {}),
      },
    };
    const json = await this.send(body, req.signal, false);
    // #2663: usage first — a blocked or cut-off reply was still billed, and the error carries it.
    const usage = parseUsage(json.usageMetadata);
    const text = billedChecks(usage, () =>
      replyText(json, req, this.opts.maxTokens, `Gemini (${this.opts.model})`),
    );
    return { rawText: text, ...(usage ? { usage } : {}) };
  }

  // One tool-calling turn (Watson phase 5). A model without function calling raises
  // ToolsUnsupportedError, so the caller falls back to the one-step lookup.
  echoedReadableText(req: ConverseRequest): string[] {
    return geminiEchoedText(geminiToolBody(req, this.opts.model, this.opts.maxTokens));
  }

  async converse(req: ConverseRequest): Promise<ConverseResult> {
    const json = await this.send(geminiToolBody(req, this.opts.model, this.opts.maxTokens), req.signal, true);
    const usage = parseUsage(json.usageMetadata);
    const turn = billedChecks(usage, () => {
      const parts = toolTurnParts(json, this.opts.maxTokens, `Gemini (${this.opts.model})`);
      const t = parseGeminiTurn(parts, this.opts.model, req.idSalt);
      if (!t.text && t.calls.length === 0) throw new ProviderError("Gemini returned no content", "other");
      return t;
    });
    return { ...turn, ...(usage ? { usage } : {}) };
  }

  // POST one generateContent request: transport and HTTP errors mapped to ProviderError kinds, and a
  // bounded JSON read. The key goes in a header, never the query string: a URL is written into the
  // request line, so ?key=... lands in the access log of every proxy or gateway on the path — and
  // baseUrl is operator-configurable, so that path is not always one they control.
  private async send(
    body: unknown,
    signal: AbortSignal | undefined,
    tools: boolean,
  ): Promise<GeminiResponse> {
    if (this.baseUrlError) throw new ProviderConfigError(this.baseUrlError, "transport");
    const url = `${this.baseUrl}/models/${this.opts.model}:generateContent`;
    const timeoutMs = this.opts.timeoutMs ?? 60_000;
    let res: Response;
    try {
      res = await this.fetchFn(url, {
        method: "POST",
        headers: { "content-type": "application/json", "x-goog-api-key": this.opts.apiKey },
        body: JSON.stringify(body),
        signal: requestSignal(timeoutMs, signal),
        redirect: "error", // #3158: a redirect would carry the key and the evidence elsewhere
      });
    } catch (err) {
      if (signal?.aborted) throw cancelledError("Gemini"); // an analyst Stop, never a transport fault
      const msg =
        (err as Error).name === "TimeoutError"
          ? `Gemini request timed out after ${timeoutMs}ms`
          : `Gemini transport error: ${transportDetail(err)}`;
      throw new ProviderError(msg, "transport");
    }
    if (!res.ok) {
      const raw = await readBoundedText(res, {
        maxBytes: RESPONSE_SIZE_LIMITS.text,
        context: "Gemini",
      }).catch(() => "");
      const text = withoutSecrets(raw, [this.opts.apiKey]);
      const message = httpErrorMessage("Gemini", res.status, text);
      if (tools && isToolsRejection(res.status, text)) throw new ToolsUnsupportedError(message);
      const toolError = tools ? geminiToolError(res.status, text, message) : undefined;
      if (toolError) throw toolError;
      const err = new ProviderError(message, httpErrorKind(res.status, text));
      if (tools && geminiKeepsKind(res.status, text)) err.notAboutTools = true;
      throw err;
    }
    return readBoundedJson<GeminiResponse>(res, { maxBytes: RESPONSE_SIZE_LIMITS.json, context: "Gemini" });
  }
}

// Gemini finish reasons that mean its safety filter stopped the answer (#2083). RECITATION is a
// copyright stop, not a safety one, and stays a plain "no content" error.
const SAFETY_FINISH_REASONS = new Set(["SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "IMAGE_SAFETY"]);

type GeminiResponse = {
  candidates?: { content?: { parts?: GeminiPart[] }; finishReason?: string }[];
  promptFeedback?: { blockReason?: string };
  usageMetadata?: {
    promptTokenCount?: number;
    candidatesTokenCount?: number;
    cachedContentTokenCount?: number;
    thoughtsTokenCount?: number;
  };
};

/**
 * The answer text, or a thrown error. finishReason MAX_TOKENS means the model hit maxOutputTokens —
 * on a thinking model the hidden thoughts count against it. A cut-off with no text, or any cut-off
 * when the caller rejects truncated output, is an output_limit error; otherwise the partial text is
 * returned for the caller to salvage. A safety block — of the prompt (promptFeedback.blockReason) or
 * of the answer (a SAFETY_FINISH_REASONS finish) — is a safety_stop (#2083), never partial text.
 */
function replyText(
  json: GeminiResponse,
  req: AnalyzeRequest,
  maxTokens: number | undefined,
  label: string,
): string {
  const blocked = json.promptFeedback?.blockReason;
  if (blocked) throw safetyStopError(label, `Prompt blocked: ${blocked}.`);
  const candidate = json.candidates?.[0];
  const finish = candidate?.finishReason;
  if (finish && SAFETY_FINISH_REASONS.has(finish)) throw safetyStopError(label, `Finish reason: ${finish}.`);
  const text = candidate?.content?.parts?.[0]?.text;
  if (candidate?.finishReason === "MAX_TOKENS" && (!text || req.rejectTruncated)) {
    throw outputLimitError("Gemini", maxTokens, json.usageMetadata?.thoughtsTokenCount);
  }
  if (!text) throw new ProviderError("Gemini returned no content", "other");
  return text;
}

// The parts of a tool-turn reply, or a thrown error: a safety block, a cut-off (a partial call is
// never run), or a function call the model wrote malformed.
function toolTurnParts(json: GeminiResponse, maxTokens: number | undefined, label: string): GeminiPart[] {
  const blocked = json.promptFeedback?.blockReason;
  if (blocked) throw safetyStopError(label, `Prompt blocked: ${blocked}.`);
  const candidate = json.candidates?.[0];
  const finish = candidate?.finishReason;
  if (finish && SAFETY_FINISH_REASONS.has(finish)) throw safetyStopError(label, `Finish reason: ${finish}.`);
  if (finish === "MAX_TOKENS")
    throw outputLimitError("Gemini", maxTokens, json.usageMetadata?.thoughtsTokenCount);
  if (finish === "MALFORMED_FUNCTION_CALL") {
    throw new ProviderError(`${label} wrote a malformed tool call (finish reason ${finish})`, "other");
  }
  return candidate?.content?.parts ?? [];
}

// Google's Generative Language response includes usageMetadata (promptTokenCount,
// candidatesTokenCount, cachedContentTokenCount). Parse it so the Diagnostics "AI cost — this
// case" card shows real token counts for Gemini instead of always 0/0 (bug #3). Google does
// not report a dollar cost, so costUSD is omitted (matching the other providers).
function parseUsage(u: GeminiResponse["usageMetadata"]): ProviderUsage | undefined {
  return (
    u && {
      ...(u.promptTokenCount !== undefined ? { inputTokens: u.promptTokenCount } : {}),
      ...(u.candidatesTokenCount !== undefined ? { outputTokens: u.candidatesTokenCount } : {}),
      ...(u.cachedContentTokenCount !== undefined ? { cacheReadTokens: u.cachedContentTokenCount } : {}),
      ...(u.promptTokenCount !== undefined ? { inputIncludesCache: true as const } : {}),
    }
  );
}
