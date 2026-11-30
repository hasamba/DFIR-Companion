// #3157: reasoning (o-series) models refuse `max_tokens` with an HTTP 400 and want
// `max_completion_tokens`. The OpenAI-compatible sender retries once on that exact refusal with the
// same value under the new key, and remembers it for later calls. Models and keys are synthetic.
import { describe, it, expect } from "vitest";
import { fetchMock, jsonResponse } from "../helpers/fetchMock.js";
import { OpenAIProvider, isMaxTokensRejection } from "../../src/providers/openai.js";
import { ProviderError } from "../../src/providers/provider.js";
import { req } from "./anthropicToolsHelpers.js";

const REJECTION = {
  error: {
    message:
      "Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.",
    type: "invalid_request_error",
    param: "max_tokens",
    code: "unsupported_parameter",
  },
};

const OK = { choices: [{ message: { content: '{"summary":"ok"}' }, finish_reason: "stop" }] };
const analyzeReq = { systemPrompt: "s", userPrompt: "u", images: [] };

// Answers the first call with the rejection when the body carries max_tokens, then succeeds.
function reasoningEndpoint() {
  return fetchMock(async (_url, init) => {
    const body = JSON.parse(init?.body as string) as Record<string, unknown>;
    return "max_tokens" in body ? jsonResponse(REJECTION, 400) : jsonResponse(OK);
  });
}

function bodyOf(fetchFn: ReturnType<typeof fetchMock>, i: number): Record<string, unknown> {
  return JSON.parse((fetchFn.mock.calls[i][1] as RequestInit).body as string) as Record<string, unknown>;
}

describe("isMaxTokensRejection (#3157)", () => {
  it("matches error.param max_tokens", () => {
    expect(isMaxTokensRejection(JSON.stringify(REJECTION))).toBe(true);
  });

  it("matches a message naming both keys when param is missing", () => {
    const body = JSON.stringify({
      error: { message: "max_tokens is not supported, use max_completion_tokens" },
    });
    expect(isMaxTokensRejection(body)).toBe(true);
  });

  it("does not match another 400 or a non-JSON body", () => {
    expect(
      isMaxTokensRejection(JSON.stringify({ error: { message: "Invalid model", param: "model" } })),
    ).toBe(false);
    expect(isMaxTokensRejection("Bad Request")).toBe(false);
    expect(isMaxTokensRejection("")).toBe(false);
  });
});

describe("OpenAIProvider — max_completion_tokens fallback (#3157)", () => {
  it("retries once with max_completion_tokens carrying the same value, without max_tokens", async () => {
    const fetchFn = reasoningEndpoint();
    const p = new OpenAIProvider({ apiKey: "test-key", model: "o3", fetchFn, maxTokens: 8192 });
    const result = await p.analyze(analyzeReq);
    expect(result.rawText).toBe('{"summary":"ok"}');
    expect(fetchFn).toHaveBeenCalledTimes(2);
    expect(bodyOf(fetchFn, 0).max_tokens).toBe(8192);
    const retry = bodyOf(fetchFn, 1);
    expect(retry.max_completion_tokens).toBe(8192);
    expect(retry).not.toHaveProperty("max_tokens");
  });

  it("sends max_completion_tokens straight away on the next call", async () => {
    const fetchFn = reasoningEndpoint();
    const p = new OpenAIProvider({ apiKey: "test-key", model: "o3", fetchFn, maxTokens: 4096 });
    await p.analyze(analyzeReq);
    await p.analyze(analyzeReq);
    expect(fetchFn).toHaveBeenCalledTimes(3);
    expect(bodyOf(fetchFn, 2).max_completion_tokens).toBe(4096);
    expect(bodyOf(fetchFn, 2)).not.toHaveProperty("max_tokens");
  });

  it("does not retry any other 400", async () => {
    const fetchFn = fetchMock(async () =>
      jsonResponse({ error: { message: "Invalid value for 'model'", param: "model" } }, 400),
    );
    const p = new OpenAIProvider({ apiKey: "test-key", model: "gpt-4o", fetchFn, maxTokens: 4096 });
    await expect(p.analyze(analyzeReq)).rejects.toThrow(ProviderError);
    expect(fetchFn).toHaveBeenCalledOnce();
  });

  it("does not retry when no max_tokens was sent", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(REJECTION, 400));
    const p = new OpenAIProvider({ apiKey: "test-key", model: "o3", fetchFn });
    await expect(p.analyze(analyzeReq)).rejects.toThrow(/HTTP 400/);
    expect(fetchFn).toHaveBeenCalledOnce();
  });

  it("raises the second refusal instead of looping", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(REJECTION, 400));
    const p = new OpenAIProvider({ apiKey: "test-key", model: "o3", fetchFn, maxTokens: 4096 });
    await expect(p.analyze(analyzeReq)).rejects.toThrow(/HTTP 400/);
    expect(fetchFn).toHaveBeenCalledTimes(2);
  });

  it("resends the value the context guard shrank, not the configured cap", async () => {
    const fetchFn = reasoningEndpoint();
    const p = new OpenAIProvider({
      apiKey: "test-key",
      model: "o3",
      fetchFn,
      maxTokens: 16_000,
      contextTokens: 10_000,
    });
    await p.analyze({ systemPrompt: "s", userPrompt: "x".repeat(8000), images: [] });
    const shrunk = bodyOf(fetchFn, 0).max_tokens as number;
    expect(shrunk).toBeLessThan(16_000);
    expect(bodyOf(fetchFn, 1).max_completion_tokens).toBe(shrunk);
  });

  it("handles a converse tool turn the same way", async () => {
    const fetchFn = fetchMock(async (_url, init) => {
      const body = JSON.parse(init?.body as string) as Record<string, unknown>;
      return "max_tokens" in body
        ? jsonResponse(REJECTION, 400)
        : jsonResponse({ choices: [{ message: { content: "done" }, finish_reason: "stop" }] });
    });
    const p = new OpenAIProvider({ apiKey: "test-key", model: "o4-mini", fetchFn, maxTokens: 2048 });
    const turn = await p.converse(req());
    expect(turn.text).toBe("done");
    expect(fetchFn).toHaveBeenCalledTimes(2);
    expect(bodyOf(fetchFn, 1).max_completion_tokens).toBe(2048);
    expect(bodyOf(fetchFn, 1)).not.toHaveProperty("max_tokens");
  });

  it("leaves a non-reasoning model on max_tokens", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    const p = new OpenAIProvider({ apiKey: "test-key", model: "gpt-4o", fetchFn, maxTokens: 4096 });
    await p.analyze(analyzeReq);
    await p.analyze(analyzeReq);
    expect(bodyOf(fetchFn, 1).max_tokens).toBe(4096);
    expect(bodyOf(fetchFn, 1)).not.toHaveProperty("max_completion_tokens");
  });
});
