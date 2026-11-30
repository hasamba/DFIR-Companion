import { describe, it, expect } from "vitest";
import { GeminiProvider } from "../../src/providers/gemini.js";
import { ProviderError, type AnalyzeResult } from "../../src/providers/provider.js";
import { fetchMock, jsonResponse } from "../helpers/fetchMock.js";

describe("GeminiProvider — base URL validation (#246)", () => {
  // validateBaseUrl() has its own unit tests (urlValidation.test.ts); these confirm it's actually
  // WIRED into the real request path, not just written and left uncalled.
  // #3159: a bad base URL is refused when a call is made, never at construction, so a typo saved in
  // Settings cannot stop the server starting. Nothing is ever sent to the bad URL.
  it("builds with an http:// base URL to a public host, then refuses the call without sending", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({}));
    const p = new GeminiProvider({
      apiKey: "k",
      model: "gemini-1.5-pro",
      baseUrl: "http://attacker.example.com/v1",
      fetchFn,
    });
    const call = p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    await expect(call).rejects.toThrow(ProviderError);
    await expect(call).rejects.toThrow(/cleartext/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("builds with a base URL missing its scheme, then refuses the call without sending", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({}));
    const p = new GeminiProvider({
      apiKey: "k",
      model: "gemini-1.5-pro",
      baseUrl: "example-gateway.test/v1",
      fetchFn,
    });
    await expect(p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] })).rejects.toThrow(
      /not a valid URL/,
    );
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("allows http:// to a loopback host", () => {
    expect(
      () => new GeminiProvider({ apiKey: "k", model: "gemini-1.5-pro", baseUrl: "http://127.0.0.1:4000/v1" }),
    ).not.toThrow();
  });

  it("allows https:// to any host, including the provider default", () => {
    expect(() => new GeminiProvider({ apiKey: "k", model: "gemini-1.5-pro" })).not.toThrow();
  });
});

describe("GeminiProvider — API key placement (#516)", () => {
  // A key in the query string is written into the request line, so it lands in the access log of
  // any proxy or gateway on the path — and baseUrl is user-configurable, so that path can be one
  // the operator does not control. Google accepts the key as a header; nothing needs it in the URL.
  it("sends the key in the x-goog-api-key header and keeps it out of the URL", async () => {
    let seenUrl = "";
    let seenHeaders: Record<string, string> = {};
    const provider = new GeminiProvider({
      apiKey: "super-secret-key",
      model: "gemini-2.5-pro",
      fetchFn: async (input: RequestInfo | URL, init?: RequestInit) => {
        seenUrl = String(input);
        seenHeaders = (init?.headers ?? {}) as Record<string, string>;
        return jsonResponse({ candidates: [{ content: { parts: [{ text: '{"findings":[]}' }] } }] });
      },
    });
    await provider.analyze({ systemPrompt: "s", userPrompt: "x", images: [] });

    expect(seenUrl).not.toContain("super-secret-key");
    expect(seenUrl).not.toContain("key=");
    expect(seenHeaders["x-goog-api-key"]).toBe("super-secret-key");
  });
});

describe("GeminiProvider — usageMetadata parsing (#3)", () => {
  it("reports input/output/cacheRead tokens from usageMetadata so the AI cost card is not always 0/0", async () => {
    const provider = new GeminiProvider({
      apiKey: "k",
      model: "gemini-2.5-pro",
      fetchFn: async () =>
        jsonResponse({
          candidates: [{ content: { parts: [{ text: '{"findings":[]}' }] } }],
          usageMetadata: { promptTokenCount: 42, candidatesTokenCount: 7, cachedContentTokenCount: 3 },
        }),
    });
    const result: AnalyzeResult = await provider.analyze({ systemPrompt: "s", userPrompt: "x", images: [] });
    expect(result.usage).toBeDefined();
    expect(result.usage!.inputTokens).toBe(42);
    expect(result.usage!.outputTokens).toBe(7);
    expect(result.usage!.cacheReadTokens).toBe(3);
    // Google does not report a dollar cost.
    expect(result.usage!.costUSD).toBeUndefined();
  });

  it("omits usage when usageMetadata is absent (no regression)", async () => {
    const provider = new GeminiProvider({
      apiKey: "k",
      model: "gemini-2.5-pro",
      fetchFn: async () =>
        jsonResponse({ candidates: [{ content: { parts: [{ text: '{"findings":[]}' }] } }] }),
    });
    const result = await provider.analyze({ systemPrompt: "s", userPrompt: "x", images: [] });
    expect(result.usage).toBeUndefined();
  });
});

describe("GeminiProvider — output-token limit (finishReason MAX_TOKENS)", () => {
  const cutOff = (text: string | undefined, usageMetadata?: Record<string, number>) =>
    new GeminiProvider({
      apiKey: "k",
      model: "gemini-2.5-pro",
      maxTokens: 16000,
      fetchFn: async () =>
        jsonResponse({
          candidates: [
            { content: { parts: text === undefined ? [] : [{ text }] }, finishReason: "MAX_TOKENS" },
          ],
          ...(usageMetadata ? { usageMetadata } : {}),
        }),
    });
  const run = (p: GeminiProvider, rejectTruncated?: boolean) =>
    p
      .analyze({
        systemPrompt: "s",
        userPrompt: "x",
        images: [],
        ...(rejectTruncated ? { rejectTruncated } : {}),
      })
      .catch((e: unknown) => e);

  it("throws output_limit when the model was cut off with no answer text", async () => {
    const err = await run(cutOff(undefined));
    expect(err).toBeInstanceOf(ProviderError);
    expect((err as ProviderError).kind).toBe("output_limit");
    expect((err as ProviderError).message).toContain("16,000 tokens");
  });

  it("throws output_limit on a cut-off with text when the caller rejects truncated output", async () => {
    const err = await run(cutOff('{"findings":['), true);
    expect((err as ProviderError).kind).toBe("output_limit");
  });

  it("returns the partial text on a cut-off when the caller does not reject truncated output", async () => {
    const result = (await run(cutOff('{"findings":['))) as AnalyzeResult;
    expect(result.rawText).toBe('{"findings":[');
  });

  it("names the thinking tokens from usageMetadata.thoughtsTokenCount", async () => {
    const err = await run(cutOff(undefined, { candidatesTokenCount: 20, thoughtsTokenCount: 15980 }));
    expect((err as ProviderError).message).toContain("15,980");
  });

  it("keeps the plain no-content error when the reply was not cut off", async () => {
    const p = new GeminiProvider({
      apiKey: "k",
      model: "gemini-2.5-pro",
      fetchFn: async () => jsonResponse({ candidates: [{ content: { parts: [] }, finishReason: "STOP" }] }),
    });
    const err = await run(p);
    expect((err as ProviderError).kind).toBe("other");
    expect((err as ProviderError).message).toBe("Gemini returned no content");
  });
});

// #2083: Gemini's safety block must raise the same safety_stop Claude Code raises, so the
// synthesis safety retries and fallback model run instead of a "no content" error being retried.
describe("GeminiProvider — safety stops (#2083)", () => {
  const run = (body: unknown) =>
    new GeminiProvider({ apiKey: "k", model: "gemini-2.5-pro", fetchFn: async () => jsonResponse(body) })
      .analyze({ systemPrompt: "s", userPrompt: "x", images: [] })
      .catch((e: unknown) => e);

  it.each(["SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII"])(
    "raises safety_stop on finishReason %s",
    async (finishReason) => {
      const err = await run({ candidates: [{ content: { parts: [{ text: "{" }] }, finishReason }] });
      expect(err).toBeInstanceOf(ProviderError);
      expect((err as ProviderError).kind).toBe("safety_stop");
      expect((err as ProviderError).message).toContain("Gemini (gemini-2.5-pro)");
    },
  );

  it("raises safety_stop when the prompt itself was blocked (promptFeedback.blockReason)", async () => {
    const err = await run({ promptFeedback: { blockReason: "SAFETY" } });
    expect((err as ProviderError).kind).toBe("safety_stop");
    expect((err as ProviderError).message).toContain("SAFETY");
  });
});
