// #3159: a malformed base URL saved in Settings → AI must never stop the server starting. Startup
// builds every AI role's provider, so a constructor that throws on the URL took the whole tool down.
// The URL is now checked when a call is made, before anything is sent (the azure precedent, #3111).
// Mocked fetch only; synthetic hosts.
import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchMock, jsonResponse } from "../helpers/fetchMock.js";
import { buildProvider, buildProviderFrom } from "../../src/server.js";
import { withRetry } from "../../src/analysis/ai/retry.js";
import { AzureOpenAIProvider } from "../../src/providers/azure.js";
import { ProviderConfigError, ProviderError } from "../../src/providers/provider.js";
import { bedrockWith, converse } from "./bedrockHelpers.js";

const PROVIDERS = ["openai", "openrouter", "ollama", "litellm", "gemini", "anthropic"];
const BAD_URLS: Array<[string, RegExp]> = [
  ["example-gateway.test/v1", /not a valid URL/],
  ["http://example-gateway.test/v1", /cleartext/],
];
const REQ = { systemPrompt: "s", userPrompt: "u", images: [] };

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("a bad base URL builds, and the call is refused without sending (#3159)", () => {
  for (const provider of PROVIDERS) {
    for (const [baseUrl, reason] of BAD_URLS) {
      it(`${provider}: ${baseUrl}`, async () => {
        const fetchFn = fetchMock(async () => jsonResponse({}));
        vi.stubGlobal("fetch", fetchFn);
        const p = buildProviderFrom({ provider, model: "m", baseUrl, apiKey: "test-key" });
        expect(p?.name).toBe(provider);
        await expect(p!.analyze(REQ)).rejects.toThrow(reason);
        expect(fetchFn).not.toHaveBeenCalled();
      });
    }
  }

  it("the vision role from env (the issue's example) builds with a scheme-less URL", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({}));
    vi.stubGlobal("fetch", fetchFn);
    const p = buildProvider({
      DFIR_VISION_PROVIDER: "openai",
      DFIR_AI_KEY_OPENAI: "test-key",
      DFIR_AI_BASE_URL_OPENAI: "example-gateway.test/v1",
    });
    expect(p?.name).toBe("openai");
    await expect(p!.analyze(REQ)).rejects.toThrow(/not a valid URL/);
    expect(fetchFn).not.toHaveBeenCalled();
  });
});

// #3170: the refusal above is a configuration error. It never changes on retry, so the shared retry
// loop (pipeline and Watson) must surface it on the first attempt, with no backoff wait.
describe("a bad base URL is not retried (#3170)", () => {
  async function attemptsUntilRejected(call: () => Promise<unknown>): Promise<number> {
    let attempts = 0;
    const counted = () => {
      attempts++;
      return call();
    };
    await expect(withRetry(counted, 3, 1)).rejects.toBeInstanceOf(ProviderConfigError);
    return attempts;
  }

  for (const provider of ["openai", "gemini", "anthropic"]) {
    it(`${provider}: fails on the first attempt`, async () => {
      const fetchFn = fetchMock(async () => jsonResponse({}));
      vi.stubGlobal("fetch", fetchFn);
      const p = buildProviderFrom({
        provider,
        model: "m",
        baseUrl: "example-gateway.test/v1",
        apiKey: "test-key",
      });
      expect(await attemptsUntilRejected(() => p!.analyze(REQ))).toBe(1);
      expect(fetchFn).not.toHaveBeenCalled();
    });
  }

  it("azure: a scheme-less base URL fails on the first attempt", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({}));
    const p = new AzureOpenAIProvider({
      apiKey: "test-key",
      model: "dep",
      baseUrl: "example-res.example.com",
      fetchFn,
    });
    expect(await attemptsUntilRejected(() => p.analyze(REQ))).toBe(1);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("bedrock: a cleartext endpoint fails on the first attempt and keeps its kind", async () => {
    const { provider, requests } = bedrockWith([converse([{ text: "x" }])], {
      baseUrl: "http://bedrock.example.com",
    });
    expect(await attemptsUntilRejected(() => provider.analyze(REQ))).toBe(1);
    await expect(provider.analyze(REQ)).rejects.toMatchObject({ kind: "transport" });
    expect(requests).toHaveLength(0);
  });

  it("a real transport failure is still retried", async () => {
    let attempts = 0;
    const failing = () => {
      attempts++;
      return Promise.reject(new ProviderError("connection reset", "transport"));
    };
    await expect(withRetry(failing, 2, 1)).rejects.toThrow(/connection reset/);
    expect(attempts).toBe(3);
  });
});
