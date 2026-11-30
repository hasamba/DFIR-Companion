import { describe, it, expect, vi } from "vitest";
import { fetchMock, jsonResponse } from "../helpers/fetchMock.js";
import { AnthropicProvider } from "../../src/providers/anthropic.js";
import { ProviderError } from "../../src/providers/provider.js";
import { withRetry } from "../../src/analysis/ai/retry.js";

const OK = { content: [{ type: "text", text: '{"summary":"done"}' }] };

describe("AnthropicProvider — base URL validation (#246)", () => {
  // #262 wired validateBaseUrl() into OpenAIProvider and GeminiProvider but NOT AnthropicProvider
  // — a real gap, since this is a Claude-oriented tool where Anthropic is a very plausible default
  // provider. These confirm the request path actually enforces it, not just the standalone function.
  // #3159: a bad base URL is refused when a call is made, never at construction, so a typo saved in
  // Settings cannot stop the server starting. Nothing is ever sent to the bad URL, and the message is
  // the validation message, not a rewrapped "transport error".
  it("builds with an http:// base URL to a public host, then refuses the call without sending", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    const p = new AnthropicProvider({
      apiKey: "k",
      model: "claude-haiku-4-5-20251001",
      baseUrl: "http://attacker.example.com/v1",
      fetchFn,
    });
    const call = p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    await expect(call).rejects.toThrow(ProviderError);
    await expect(call).rejects.toThrow(/^base URL .*cleartext/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("builds with a base URL missing its scheme, then refuses the call without sending", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    const p = new AnthropicProvider({
      apiKey: "k",
      model: "claude-haiku-4-5-20251001",
      baseUrl: "example-gateway.test/v1",
      fetchFn,
    });
    await expect(p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] })).rejects.toThrow(
      /^base URL is not a valid URL$/,
    );
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("allows http:// to a loopback host", () => {
    expect(
      () =>
        new AnthropicProvider({
          apiKey: "k",
          model: "claude-haiku-4-5-20251001",
          baseUrl: "http://127.0.0.1:4000/v1",
        }),
    ).not.toThrow();
  });

  it("allows https:// to any host, including the provider default", () => {
    expect(() => new AnthropicProvider({ apiKey: "k", model: "claude-haiku-4-5-20251001" })).not.toThrow();
  });
});

describe("AnthropicProvider", () => {
  it("sends images and returns assistant text", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    const p = new AnthropicProvider({ apiKey: "k", model: "claude-haiku-4-5-20251001", fetchFn });
    const result = await p.analyze({
      systemPrompt: "s",
      userPrompt: "u",
      images: [{ base64: "AAAA", mimeType: "image/webp" }],
    });
    expect(result.rawText).toBe('{"summary":"done"}');
    const body = JSON.parse((fetchFn.mock.calls[0][1] as RequestInit).body as string);
    expect(body.model).toBe("claude-haiku-4-5-20251001");
    expect(body.messages[0].content[1]).toMatchObject({
      type: "image",
      source: { type: "base64", media_type: "image/webp", data: "AAAA" },
    });
  });

  it("caches ONLY the static system prompt — the breakpoint never sits on case content (OPSEC)", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    const p = new AnthropicProvider({ apiKey: "k", model: "claude-sonnet-4-6", fetchFn });
    await p.analyze({
      systemPrompt: "SYSTEM",
      userPrompt: "CASE EVIDENCE",
      images: [{ base64: "AAAA", mimeType: "image/png" }],
    });
    const body = JSON.parse((fetchFn.mock.calls[0][1] as RequestInit).body as string);

    // system is a content-block array with an ephemeral cache breakpoint on the static prompt
    expect(body.system).toEqual([{ type: "text", text: "SYSTEM", cache_control: { type: "ephemeral" } }]);

    // the user message (case evidence + screenshots) carries NO cache_control anywhere —
    // forensic content must never be the cached region.
    expect(JSON.stringify(body.messages)).not.toContain("cache_control");
  });

  it("parses cache usage back from the response so caching can be confirmed", async () => {
    const fetchFn = fetchMock(async () =>
      jsonResponse({
        ...OK,
        usage: {
          input_tokens: 12,
          output_tokens: 34,
          cache_creation_input_tokens: 2048,
          cache_read_input_tokens: 0,
        },
      }),
    );
    const p = new AnthropicProvider({ apiKey: "k", model: "claude-sonnet-4-6", fetchFn });
    const result = await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    expect(result.usage).toEqual({
      inputTokens: 12,
      outputTokens: 34,
      cacheCreationTokens: 2048,
      cacheReadTokens: 0,
    });
  });

  it("omits usage when the provider does not report it", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    const p = new AnthropicProvider({ apiKey: "k", model: "claude-sonnet-4-6", fetchFn });
    const result = await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    expect(result.usage).toBeUndefined();
  });

  it("sends max_tokens (bounds cost) and the anthropic-version header", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    const p = new AnthropicProvider({ apiKey: "k", model: "claude-haiku-4-5", fetchFn, maxTokens: 8192 });
    await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    const init = fetchFn.mock.calls[0][1] as RequestInit;
    expect(JSON.parse(init.body as string).max_tokens).toBe(8192);
    expect((init.headers as Record<string, string>)["anthropic-version"]).toBe("2023-06-01");
  });

  it("enables extended thinking and bumps max_tokens above the budget when a CoT budget is set (#121)", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    const p = new AnthropicProvider({
      apiKey: "k",
      model: "claude-haiku-4-5-20251001",
      fetchFn,
      maxTokens: 16000,
    });
    await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [], thinkingTokens: 8000 });
    const body = JSON.parse((fetchFn.mock.calls[0][1] as RequestInit).body as string);
    expect(body.thinking).toEqual({ type: "enabled", budget_tokens: 8000 });
    expect(body.max_tokens).toBeGreaterThan(8000); // headroom for the answer above the budget
  });

  it("raises max_tokens so the budget always fits when the configured cap is too low", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    const p = new AnthropicProvider({ apiKey: "k", model: "claude-sonnet-4-5", fetchFn, maxTokens: 4000 });
    await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [], thinkingTokens: 10000 });
    const body = JSON.parse((fetchFn.mock.calls[0][1] as RequestInit).body as string);
    expect(body.max_tokens).toBeGreaterThan(body.thinking.budget_tokens);
  });

  it.each([
    ["claude-opus-5", 8000, "high"],
    ["claude-opus-4-8", 32000, "xhigh"],
    ["claude-sonnet-4-6", 32000, "high"],
    ["claude-opus-5", 2048, "medium"],
  ])(
    "sends adaptive thinking + effort, never budget_tokens, on %s at %i tokens",
    async (model, tokens, effort) => {
      const fetchFn = fetchMock(async () => jsonResponse(OK));
      const p = new AnthropicProvider({ apiKey: "k", model, fetchFn });
      await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [], thinkingTokens: tokens });
      const body = JSON.parse((fetchFn.mock.calls[0][1] as RequestInit).body as string);
      expect(body.thinking).toEqual({ type: "adaptive" });
      expect(body.output_config).toEqual({ effort });
    },
  );

  it.each([
    "claude-haiku-4-5",
    "claude-opus-4-5-20251101",
    "claude-sonnet-4-20250514",
    "claude-3-7-sonnet-latest",
  ])("keeps budget_tokens on %s, which predates adaptive thinking", async (model) => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    const p = new AnthropicProvider({ apiKey: "k", model, fetchFn });
    await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [], thinkingTokens: 8000 });
    const body = JSON.parse((fetchFn.mock.calls[0][1] as RequestInit).body as string);
    expect(body.thinking).toEqual({ type: "enabled", budget_tokens: 8000 });
    expect(body.output_config).toBeUndefined();
  });

  it("reserves thinking room above the configured cap on current models, which think by default", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    await new AnthropicProvider({ apiKey: "k", model: "claude-opus-5", fetchFn, maxTokens: 8192 }).analyze({
      systemPrompt: "s",
      userPrompt: "u",
      images: [],
    });
    await new AnthropicProvider({ apiKey: "k", model: "claude-haiku-4-5", fetchFn, maxTokens: 8192 }).analyze(
      {
        systemPrompt: "s",
        userPrompt: "u",
        images: [],
      },
    );
    const [current, legacy] = fetchFn.mock.calls.map((c) => JSON.parse((c[1] as RequestInit).body as string));
    expect(current.max_tokens).toBeGreaterThan(8192);
    expect(legacy.max_tokens).toBe(8192);
  });

  it.each([
    ["refusal", { category: "cyber" }, /safety filter.*Refusal category: cyber/s],
    ["max_tokens", null, /Anthropic stopped at its output limit of 32,000 tokens/],
  ])(
    "throws a clear error on stop_reason %s instead of reading a partial reply",
    async (stop_reason, stop_details, msg) => {
      const fetchFn = fetchMock(async () => jsonResponse({ ...OK, stop_reason, stop_details }));
      const p = new AnthropicProvider({ apiKey: "k", model: "claude-opus-5", fetchFn });
      await expect(p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] })).rejects.toThrow(msg);
    },
  );

  it("labels a cut-off as an output_limit error and a refusal as a safety_stop (#2083)", async () => {
    const kinds: string[] = [];
    for (const stop_reason of ["max_tokens", "refusal"]) {
      const fetchFn = fetchMock(async () => jsonResponse({ ...OK, stop_reason }));
      const p = new AnthropicProvider({ apiKey: "k", model: "claude-opus-5", fetchFn });
      const err = await p
        .analyze({ systemPrompt: "s", userPrompt: "u", images: [] })
        .catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ProviderError);
      kinds.push((err as ProviderError).kind);
    }
    expect(kinds).toEqual(["output_limit", "safety_stop"]);
  });

  // #2083: the refusal used to be "other", so the generic retry resent the same evidence and the
  // synthesis safety retries and fallback model never ran for the direct API.
  it("never resends a refusal through the generic retry (#2083)", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({ ...OK, stop_reason: "refusal" }));
    const p = new AnthropicProvider({ apiKey: "k", model: "claude-opus-5", fetchFn });
    const err = await withRetry(
      () => p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] }),
      3,
      0,
    ).catch((e: unknown) => e);
    expect((err as ProviderError).kind).toBe("safety_stop");
    expect((err as ProviderError).message).toContain("Anthropic (claude-opus-5)");
    expect(fetchFn).toHaveBeenCalledOnce();
  });

  it("names the max_tokens actually sent (cap plus thinking room) and throws even on an empty answer", async () => {
    // Current models get THINKING_ROOM (16000) added on top of the configured cap, so the message
    // must name the limit the API really enforced, not the configured one.
    const fetchFn = fetchMock(async () =>
      jsonResponse({ content: [{ type: "thinking", thinking: "..." }], stop_reason: "max_tokens" }),
    );
    const p = new AnthropicProvider({ apiKey: "k", model: "claude-opus-5", maxTokens: 8000, fetchFn });
    const err = await p
      .analyze({ systemPrompt: "s", userPrompt: "u", images: [], rejectTruncated: true })
      .catch((e: unknown) => e);
    expect((err as ProviderError).kind).toBe("output_limit");
    expect((err as ProviderError).message).toContain("24,000 tokens");
  });

  it("does NOT enable thinking without a budget, or below the 1024-token minimum", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(OK));
    const p = new AnthropicProvider({ apiKey: "k", model: "m", fetchFn });
    await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [], thinkingTokens: 500 });
    for (const call of fetchFn.mock.calls) {
      expect(JSON.parse((call[1] as RequestInit).body as string).thinking).toBeUndefined();
    }
  });

  it("returns the text answer even when a thinking block precedes it in the response", async () => {
    const fetchFn = fetchMock(async () =>
      jsonResponse({
        content: [
          { type: "thinking", thinking: "let me reason about this..." },
          { type: "text", text: '{"summary":"reasoned"}' },
        ],
      }),
    );
    const p = new AnthropicProvider({ apiKey: "k", model: "m", fetchFn });
    const result = await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [], thinkingTokens: 2048 });
    expect(result.rawText).toBe('{"summary":"reasoned"}');
  });

  it("maps 529 (overloaded) to a rate_limit ProviderError", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({ error: "overloaded" }, 529));
    const p = new AnthropicProvider({ apiKey: "k", model: "m", fetchFn });
    await expect(p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] })).rejects.toMatchObject({
      kind: "rate_limit",
    } as Partial<ProviderError>);
  });

  it("exposes the configured model", () => {
    const p = new AnthropicProvider({ apiKey: "k", model: "claude-sonnet-4-6", fetchFn: vi.fn() });
    expect(p.model).toBe("claude-sonnet-4-6");
  });
});

describe("AnthropicProvider — supportsThinking (#1468)", () => {
  it("declares that it acts on thinkingTokens (budget_tokens)", () => {
    const p = new AnthropicProvider({ apiKey: "k", model: "claude-sonnet-4-6" });
    expect(p.supportsThinking).toBe(true);
  });
});
