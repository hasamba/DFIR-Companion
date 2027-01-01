import { describe, it, expect } from "vitest";
import { isContextRefusal } from "../../src/providers/contextRefusal.js";
import { ClaudeCodeProvider } from "../../src/providers/claudeCode.js";
import { AnthropicProvider } from "../../src/providers/anthropic.js";
import { GeminiProvider } from "../../src/providers/gemini.js";
import { OpenAIProvider } from "../../src/providers/openai.js";
import { hopFallback } from "../../src/analysis/ai/watson/toolStep.js";
import { codexFailure } from "../../src/providers/codexErrors.js";
import { httpErrorKind, httpErrorMessage, ProviderError } from "../../src/providers/provider.js";

// #4417: an over-long refusal is kind "context" in every provider that can tell, so it is not resent
// unchanged. An unrelated 400 keeps its old kind.

const REFUSALS = [
  // OpenAI, OpenRouter, vLLM
  `{"error":{"message":"This model's maximum context length is 128000 tokens. However, you requested 153000 tokens.","code":"context_length_exceeded"}}`,
  `{"error":{"message":"This endpoint's maximum context length is 128000 tokens. However, you requested about 251167 tokens."}}`,
  // Anthropic
  `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 213000 tokens > 200000 maximum"}}`,
  `{"type":"error","error":{"type":"invalid_request_error","message":"input length and \`max_tokens\` exceed context limit: 188240 + 21333 > 200000, decrease input length or \`max_tokens\` and try again"}}`,
  // Gemini, Vertex
  `{"error":{"code":400,"message":"The input token count (35868) exceeds the maximum number of tokens allowed (32768).","status":"INVALID_ARGUMENT"}}`,
  // llama.cpp server, LiteLLM
  `{"error":{"message":"too big for this slot","type":"exceed_context_size_error"}}`,
  `{"error":{"message":"litellm.ContextWindowExceededError: too big"}}`,
];

const UNRELATED = [
  `{"error":{"message":"max_tokens is too large: 200000. This model supports at most 16384 completion tokens"}}`,
  `{"error":{"message":"Invalid value for temperature"}}`,
  `{"error":{"message":"the string exceeds the maximum length"}}`,
  `{"error":{"message":"invalid token in request"}}`,
];

const reply = (status: number, body: string) =>
  (async () => new Response(body, { status })) as unknown as typeof fetch;

const ask = { systemPrompt: "s", userPrompt: "u", images: [] };

const kindOf = async (p: { analyze: (r: typeof ask) => Promise<unknown> }): Promise<string> =>
  p.analyze(ask).then(
    () => "answered",
    (e: unknown) => (e as ProviderError).kind,
  );

describe("over-long refusals (#4417)", () => {
  it.each(REFUSALS)("reads %s as context", (body) => {
    expect(isContextRefusal(body)).toBe(true);
    expect(httpErrorKind(400, body)).toBe("context");
  });

  it.each(UNRELATED)("leaves %s as it was", (body) => {
    expect(httpErrorKind(400, body)).toBe("other");
  });

  it("only a 400 is read this way: a rate limit stays a rate limit", () => {
    expect(httpErrorKind(429, REFUSALS[0])).toBe("rate_limit");
    expect(httpErrorKind(500, REFUSALS[2])).toBe("transport");
  });

  it("the message says the setting is approximate and to lower it", () => {
    expect(httpErrorMessage("Anthropic", 400, REFUSALS[2])).toMatch(
      /context too large.*lower DFIR_AI_CONTEXT_TOKENS/s,
    );
  });

  it.each([
    ["Prompt is too long", "context"],
    ["Input is too long for requested model", "context"],
    ["API Error: 400 something else", "other"],
  ])("claude-code reads %s as %s", async (result, kind) => {
    const line = JSON.stringify({ type: "result", subtype: "success", is_error: true, result });
    const runner = async () => ({ code: 1, stdout: line, stderr: "" });
    expect(await kindOf(new ClaudeCodeProvider({ model: "haiku", runner }))).toBe(kind);
  });

  it.each([
    ["openai", (f: typeof fetch) => new OpenAIProvider({ apiKey: "k", model: "m", fetchFn: f })],
    ["anthropic", (f: typeof fetch) => new AnthropicProvider({ apiKey: "k", model: "m", fetchFn: f })],
    ["gemini", (f: typeof fetch) => new GeminiProvider({ apiKey: "k", model: "m", fetchFn: f })],
  ] as const)("%s classifies the refusal and an unrelated 400", async (_name, make) => {
    expect(await kindOf(make(reply(400, REFUSALS[2])))).toBe("context");
    expect(await kindOf(make(reply(400, UNRELATED[1])))).toBe("other");
  });

  it("codex classifies its own refusal, and the API's behind a 4xx", () => {
    const own = "Codex ran out of room in the model's context window. Start a new thread and retry.";
    expect(codexFailure([own]).kind).toBe("context");
    const envelope = { status: 400, error: { message: "This model's maximum context length is 8 tokens." } };
    expect(codexFailure([JSON.stringify(envelope)]).kind).toBe("context");
    expect(codexFailure(["warning: maximum context length is near"]).kind).toBeUndefined();
  });

  it("Watson keeps its one-step fallback for an over-long tool turn that is not marked otherwise", () => {
    const error = new ProviderError("Anthropic HTTP 400 (context too large): too long", "context");
    expect(hopFallback(error)).toBe("once");
    error.notAboutTools = true;
    expect(hopFallback(error)).toBeNull();
  });
});
