// Azure OpenAI provider (#3111). Built against Microsoft's documented request shapes and checked with
// a mocked fetch only — no live Azure resource. Resource names and keys are synthetic.
import { describe, it, expect } from "vitest";
import { fetchMock, jsonResponse } from "../helpers/fetchMock.js";
import { AzureOpenAIProvider } from "../../src/providers/azure.js";
import { resolveAzureEndpoint } from "../../src/providers/azureEndpoint.js";
import { ProviderError } from "../../src/providers/provider.js";
import { req } from "./anthropicToolsHelpers.js";

const V1 = "https://example-res.openai.azure.com/openai/v1";

function azureWith(baseUrl: string | undefined, over: { model?: string; apiVersion?: string } = {}) {
  const fetchFn = fetchMock(async () =>
    jsonResponse({
      choices: [{ message: { content: '{"summary":"ok"}' }, finish_reason: "stop" }],
      usage: { prompt_tokens: 3, completion_tokens: 2 },
    }),
  );
  const provider = new AzureOpenAIProvider({
    apiKey: "azure-test-key",
    model: over.model ?? "my-gpt-deploy",
    baseUrl,
    fetchFn,
    ...(over.apiVersion !== undefined ? { apiVersion: over.apiVersion } : {}),
  });
  return { provider, fetchFn };
}

const analyzeReq = { systemPrompt: "s", userPrompt: "u", images: [] };

describe("resolveAzureEndpoint (#3111)", () => {
  it("uses the v1 chat completions URL for a v1 base URL", () => {
    expect(resolveAzureEndpoint({ baseUrl: V1, model: "dep" }).url).toBe(`${V1}/chat/completions`);
  });

  it("accepts the documented trailing-slash spelling", () => {
    expect(resolveAzureEndpoint({ baseUrl: `${V1}/`, model: "dep" }).url).toBe(`${V1}/chat/completions`);
  });

  it("uses v1 for a bare resource root with no API version", () => {
    const e = resolveAzureEndpoint({ baseUrl: "https://example-res.openai.azure.com", model: "dep" });
    expect(e).toMatchObject({ mode: "v1", url: `${V1}/chat/completions` });
  });

  it("uses v1 for a Foundry services host too", () => {
    const e = resolveAzureEndpoint({
      baseUrl: "https://example-res.services.ai.azure.com/openai/v1/",
      model: "d",
    });
    expect(e.url).toBe("https://example-res.services.ai.azure.com/openai/v1/chat/completions");
  });

  it("builds the legacy deployment URL when an API version is set on a resource root", () => {
    const e = resolveAzureEndpoint({
      baseUrl: "https://example-res.openai.azure.com",
      model: "my-gpt-deploy",
      apiVersion: "2024-10-21",
    });
    expect(e).toMatchObject({ mode: "deployment", deployment: "my-gpt-deploy" });
    expect(e.url).toBe(
      "https://example-res.openai.azure.com/openai/deployments/my-gpt-deploy/chat/completions?api-version=2024-10-21",
    );
  });

  it("an explicit /openai/v1 base URL wins over a global API version", () => {
    const e = resolveAzureEndpoint({ baseUrl: V1, model: "dep", apiVersion: "2024-10-21" });
    expect(e).toMatchObject({ mode: "v1", url: `${V1}/chat/completions` });
  });

  it("reads deployment and API version from a pasted legacy Target URI", () => {
    const e = resolveAzureEndpoint({
      baseUrl:
        "https://example-res.openai.azure.com/openai/deployments/gpt-dep/chat/completions?api-version=2025-01-01-preview",
      model: "",
    });
    expect(e.url).toBe(
      "https://example-res.openai.azure.com/openai/deployments/gpt-dep/chat/completions?api-version=2025-01-01-preview",
    );
  });

  it("the API version in a pasted URL wins over the global setting", () => {
    const e = resolveAzureEndpoint({
      baseUrl:
        "https://example-res.openai.azure.com/openai/deployments/gpt-dep?api-version=2025-01-01-preview",
      model: "gpt-dep",
      apiVersion: "2024-10-21",
    });
    expect(e.url).toContain("api-version=2025-01-01-preview");
  });

  it("refuses a pasted deployment URL whose deployment differs from the model field", () => {
    expect(() =>
      resolveAzureEndpoint({
        baseUrl: "https://example-res.openai.azure.com/openai/deployments/vision-dep?api-version=2024-10-21",
        model: "synth-dep",
      }),
    ).toThrow(/vision-dep.*synth-dep|synth-dep.*vision-dep/);
  });

  it("refuses a deployment URL with no API version anywhere", () => {
    expect(() =>
      resolveAzureEndpoint({
        baseUrl: "https://example-res.openai.azure.com/openai/deployments/d",
        model: "d",
      }),
    ).toThrow(/DFIR_AI_AZURE_API_VERSION/);
  });

  it("keeps a gateway route prefix in front of /openai", () => {
    const e = resolveAzureEndpoint({ baseUrl: "https://apim.example.test/team-a/openai/v1", model: "d" });
    expect(e.url).toBe("https://apim.example.test/team-a/openai/v1/chat/completions");
    const g = resolveAzureEndpoint({
      baseUrl: "https://apim.example.test/team-a",
      model: "d",
      apiVersion: "2024-10-21",
    });
    expect(g.url).toBe(
      "https://apim.example.test/team-a/openai/deployments/d/chat/completions?api-version=2024-10-21",
    );
  });

  it("explains a missing base URL, naming the setting", () => {
    expect(() => resolveAzureEndpoint({ baseUrl: "", model: "d" })).toThrow(/DFIR_AI_BASE_URL_AZURE/);
    expect(() => resolveAzureEndpoint({ baseUrl: undefined, model: "d" })).toThrow(ProviderError);
  });

  it("explains a missing deployment name", () => {
    expect(() => resolveAzureEndpoint({ baseUrl: V1, model: "  " })).toThrow(/deployment name/);
  });

  it("refuses a malformed API version", () => {
    expect(() =>
      resolveAzureEndpoint({
        baseUrl: "https://example-res.openai.azure.com",
        model: "d",
        apiVersion: "latest",
      }),
    ).toThrow(/API version/);
  });

  it("refuses an unrecognized path after /openai", () => {
    expect(() =>
      resolveAzureEndpoint({ baseUrl: "https://example-res.openai.azure.com/openai/assistants", model: "d" }),
    ).toThrow(/not an Azure OpenAI/);
  });
});

describe("AzureOpenAIProvider (#3111)", () => {
  it("is named azure and keeps Watson tool calling on", () => {
    const { provider } = azureWith(V1);
    expect(provider.name).toBe("azure");
    expect(provider.supportsTools).toBe(true);
    expect(provider.endpoint).toBe(V1);
  });

  it("sends the api-key header and no Authorization header", async () => {
    const { provider, fetchFn } = azureWith(V1);
    const result = await provider.analyze(analyzeReq);
    expect(result.rawText).toBe('{"summary":"ok"}');
    const [url, init] = fetchFn.mock.calls[0];
    expect(url).toBe(`${V1}/chat/completions`);
    const headers = init?.headers as Record<string, string>;
    expect(headers["api-key"]).toBe("azure-test-key");
    expect(Object.keys(headers).map((h) => h.toLowerCase())).not.toContain("authorization");
  });

  it("never follows a redirect, so the key cannot be forwarded", async () => {
    const { provider, fetchFn } = azureWith(V1);
    await provider.analyze(analyzeReq);
    expect(fetchFn.mock.calls[0][1]?.redirect).toBe("error");
  });

  it("sends the deployment name as the model on v1, with vision and JSON mode", async () => {
    const { provider, fetchFn } = azureWith(V1);
    await provider.analyze({ ...analyzeReq, images: [{ base64: "AAAA", mimeType: "image/png" }] });
    const body = JSON.parse(fetchFn.mock.calls[0][1]?.body as string);
    expect(body.model).toBe("my-gpt-deploy");
    expect(body.response_format).toEqual({ type: "json_object" });
    expect(body.messages[1].content[1].image_url.url).toBe("data:image/png;base64,AAAA");
  });

  it("posts to the legacy deployment URL when an API version is configured", async () => {
    const { provider, fetchFn } = azureWith("https://example-res.openai.azure.com", {
      apiVersion: "2024-10-21",
    });
    await provider.analyze(analyzeReq);
    expect(fetchFn.mock.calls[0][0]).toBe(
      "https://example-res.openai.azure.com/openai/deployments/my-gpt-deploy/chat/completions?api-version=2024-10-21",
    );
  });

  it("does not throw at construction without a base URL; the call explains it", async () => {
    const { provider, fetchFn } = azureWith(undefined);
    await expect(provider.analyze(analyzeReq)).rejects.toThrow(/DFIR_AI_BASE_URL_AZURE/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  // #3167: a blank key is a setup error, named before any request leaves the machine.
  it.each([
    ["empty", ""],
    ["whitespace", "   "],
  ])("refuses a call with an %s API key, naming the setting, and sends nothing", async (_label, apiKey) => {
    const fetchFn = fetchMock(async () => jsonResponse({}));
    const provider = new AzureOpenAIProvider({ apiKey, model: "dep", baseUrl: V1, fetchFn });
    const err = await provider.analyze(analyzeReq).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ProviderError);
    expect(err).toMatchObject({ kind: "auth", message: /DFIR_AI_KEY_AZURE/ });
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("refuses a Watson tool turn with no API key too, without sending", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({}));
    const provider = new AzureOpenAIProvider({ apiKey: "", model: "dep", baseUrl: V1, fetchFn });
    await expect(provider.converse(req())).rejects.toThrow(/DFIR_AI_KEY_AZURE/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("does not throw at construction with a blank API key", () => {
    expect(() => new AzureOpenAIProvider({ apiKey: "", model: "dep", baseUrl: V1 })).not.toThrow();
  });

  it("runs a Watson tool turn against the same endpoint", async () => {
    const fetchFn = fetchMock(async () =>
      jsonResponse({
        choices: [
          {
            message: {
              role: "assistant",
              content: null,
              tool_calls: [
                { id: "c1", type: "function", function: { name: "forensic_lookup", arguments: '{"q":"x"}' } },
              ],
            },
            finish_reason: "tool_calls",
          },
        ],
      }),
    );
    const provider = new AzureOpenAIProvider({ apiKey: "k", model: "dep", baseUrl: V1, fetchFn });
    const turn = await provider.converse(req());
    expect(turn.calls).toHaveLength(1);
    expect(fetchFn.mock.calls[0][0]).toBe(`${V1}/chat/completions`);
    expect(JSON.parse(fetchFn.mock.calls[0][1]?.body as string).tools).toHaveLength(1);
  });

  it("names Azure OpenAI in an auth error", async () => {
    const fetchFn = fetchMock(async () => new Response("bad key", { status: 401 }));
    const provider = new AzureOpenAIProvider({ apiKey: "k", model: "dep", baseUrl: V1, fetchFn });
    await expect(provider.analyze(analyzeReq)).rejects.toMatchObject({
      kind: "auth",
      message: /Azure OpenAI/,
    });
  });

  it("recovers a reasoning deployment that refuses max_tokens (#3157)", async () => {
    const fetchFn = fetchMock(async (_url, init) => {
      const body = JSON.parse(init?.body as string) as Record<string, unknown>;
      return "max_tokens" in body
        ? jsonResponse(
            { error: { message: "Unsupported parameter: 'max_tokens'", param: "max_tokens" } },
            400,
          )
        : jsonResponse({ choices: [{ message: { content: '{"summary":"ok"}' }, finish_reason: "stop" }] });
    });
    const provider = new AzureOpenAIProvider({
      apiKey: "azure-test-key",
      model: "o-reasoning-dep",
      baseUrl: V1,
      fetchFn,
      maxTokens: 8192,
    });
    const result = await provider.analyze(analyzeReq);
    expect(result.rawText).toBe('{"summary":"ok"}');
    expect(fetchFn).toHaveBeenCalledTimes(2);
    const [url, init] = fetchFn.mock.calls[1];
    expect(url).toBe(`${V1}/chat/completions`);
    expect((init?.headers as Record<string, string>)["api-key"]).toBe("azure-test-key");
    expect(JSON.parse(init?.body as string)).toMatchObject({ max_completion_tokens: 8192 });
  });
});
