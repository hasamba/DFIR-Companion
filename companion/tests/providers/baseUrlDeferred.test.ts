// #3159: a malformed base URL saved in Settings → AI must never stop the server starting. Startup
// builds every AI role's provider, so a constructor that throws on the URL took the whole tool down.
// The URL is now checked when a call is made, before anything is sent (the azure precedent, #3111).
// Mocked fetch only; synthetic hosts.
import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchMock, jsonResponse } from "../helpers/fetchMock.js";
import { buildProvider, buildProviderFrom } from "../../src/server.js";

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
