// #3111: the azure provider wired into the role factory, the provider key slots, the model picker
// and the local-provider check. Mocked fetch only; synthetic resource names and keys.
import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchMock, jsonResponse } from "../helpers/fetchMock.js";
import { buildProvider, buildProviderFrom, buildSynthesisProvider } from "../../src/server.js";
import { PROVIDER_ENV_NAMES, resolveAiRoleSetting } from "../../src/config/aiEnv.js";
import { listProviderModels } from "../../src/providers/modelCatalog.js";
import { isLocalAiProvider } from "../../src/analysis/localAiProvider.js";

const V1 = "https://example-res.openai.azure.com/openai/v1";
const reply = { choices: [{ message: { content: "{}" }, finish_reason: "stop" }] };

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("buildProviderFrom — azure wiring", () => {
  it("resolves the azure provider by name", () => {
    expect(buildProviderFrom({ provider: "azure", model: "dep", baseUrl: V1 })?.name).toBe("azure");
  });

  it("building another provider never trips over the azure provider's missing base URL", () => {
    expect(buildProviderFrom({ provider: "openai", model: "gpt-4o" })?.name).toBe("openai");
    expect(buildProviderFrom({ provider: "claude-code", model: "sonnet" })?.name).toBe("claude-code");
    expect(
      buildProviderFrom({ provider: "openai", model: "gpt-4o", baseUrl: "https://gateway.example.test/v1" })
        ?.name,
    ).toBe("openai");
  });

  it("an azure role with no base URL builds, and the call explains what to set", async () => {
    const p = buildProviderFrom({ provider: "azure", model: "dep" });
    await expect(p!.analyze({ systemPrompt: "s", userPrompt: "u", images: [] })).rejects.toThrow(
      /DFIR_AI_BASE_URL_AZURE/,
    );
  });

  it("vision and synthesis read the API version from the env they are given", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(reply));
    vi.stubGlobal("fetch", fetchFn);
    const env = {
      DFIR_VISION_PROVIDER: "azure",
      DFIR_VISION_MODEL: "vision-dep",
      DFIR_AI_SYNTH_MODEL: "synth-dep",
      DFIR_AI_KEY_AZURE: "azure-test-key",
      DFIR_AI_BASE_URL_AZURE: "https://example-res.openai.azure.com",
      DFIR_AI_AZURE_API_VERSION: "2024-10-21",
    };
    await buildProvider(env)!.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    await buildSynthesisProvider(env)!.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    expect(fetchFn.mock.calls.map(([url]) => url)).toEqual([
      "https://example-res.openai.azure.com/openai/deployments/vision-dep/chat/completions?api-version=2024-10-21",
      "https://example-res.openai.azure.com/openai/deployments/synth-dep/chat/completions?api-version=2024-10-21",
    ]);
    const headers = fetchFn.mock.calls[0][1]?.headers as Record<string, string>;
    expect(headers["api-key"]).toBe("azure-test-key");
  });
});

describe("azure base URL problems never stop the server starting (#3111)", () => {
  it("a typo (no https://) builds, and the call says what is wrong", async () => {
    const p = buildProviderFrom({ provider: "azure", model: "dep", baseUrl: "example-res.openai.azure.com" });
    await expect(p!.analyze({ systemPrompt: "s", userPrompt: "u", images: [] })).rejects.toThrow(
      /https:\/\//,
    );
  });

  it("a cleartext http:// address to a public host is refused at call time", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(reply));
    vi.stubGlobal("fetch", fetchFn);
    const p = buildProviderFrom({
      provider: "azure",
      model: "dep",
      baseUrl: "http://example-res.openai.azure.com/openai/v1",
    });
    await expect(p!.analyze({ systemPrompt: "s", userPrompt: "u", images: [] })).rejects.toThrow(/cleartext/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("an unknown provider name still fails clearly", () => {
    expect(() => buildProviderFrom({ provider: "nope", model: "m" })).toThrow(/unknown provider/);
  });
});

describe("a pasted Target URI with a blank model field (#3111)", () => {
  it("runs on, sends and records the deployment the URI names", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(reply));
    vi.stubGlobal("fetch", fetchFn);
    const p = buildProviderFrom({
      provider: "azure",
      model: "",
      apiKey: "azure-test-key",
      baseUrl:
        "https://example-res.openai.azure.com/openai/deployments/gpt-dep/chat/completions?api-version=2024-10-21",
    });
    expect(p!.model).toBe("gpt-dep");
    await p!.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    expect(JSON.parse(fetchFn.mock.calls[0][1]?.body as string).model).toBe("gpt-dep");
  });
});

describe("azure provider key slots", () => {
  it("saves one key and base URL for azure, like the other API providers", () => {
    expect(PROVIDER_ENV_NAMES.azure).toBe("AZURE");
    const env = { DFIR_AI_SYNTH_PROVIDER: "azure", DFIR_AI_KEY_AZURE: "k-az", DFIR_AI_BASE_URL_AZURE: V1 };
    expect(resolveAiRoleSetting(env, "synthesis", "KEY")).toBe("k-az");
    expect(resolveAiRoleSetting(env, "synthesis", "BASE_URL")).toBe(V1);
  });

  it("never borrows another provider's LAN address for an azure role", () => {
    const env = {
      DFIR_VISION_PROVIDER: "ollama",
      DFIR_VISION_BASE_URL: "http://192.168.1.20:11434/v1",
      DFIR_AI_SYNTH_PROVIDER: "azure",
      DFIR_AI_KEY_AZURE: "k-az",
    };
    expect(resolveAiRoleSetting(env, "synthesis", "BASE_URL")).toBeUndefined();
    // Another provider still keeps its own local address (the existing rule is unchanged).
    expect(resolveAiRoleSetting({ ...env, DFIR_AI_SYNTH_PROVIDER: "litellm" }, "synthesis", "BASE_URL")).toBe(
      "http://192.168.1.20:11434/v1",
    );
  });

  it("never lends the OpenAI key to an azure role", () => {
    const env = {
      DFIR_VISION_PROVIDER: "openai",
      DFIR_VISION_KEY: "k-openai",
      DFIR_AI_SYNTH_PROVIDER: "azure",
    };
    expect(resolveAiRoleSetting(env, "synthesis", "KEY")).toBeUndefined();
  });
});

describe("model picker on Azure", () => {
  it("azure asks nothing and offers manual entry of the deployment name", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({ data: [] }));
    const result = await listProviderModels({ provider: "azure", apiKey: "k", baseUrl: V1, fetchFn });
    expect(result).toMatchObject({ models: [], manualEntry: true });
    expect(result.note).toMatch(/deployment name/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("anthropic on a Foundry host asks nothing (Foundry has no Models API)", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({ data: [] }));
    const result = await listProviderModels({
      provider: "anthropic",
      apiKey: "k",
      baseUrl: "https://example-res.services.ai.azure.com/anthropic/v1",
      fetchFn,
    });
    expect(result.note).toMatch(/Foundry/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("anthropic on another host still lists models", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({ data: [{ id: "claude-sonnet-5" }] }));
    const result = await listProviderModels({
      provider: "anthropic",
      apiKey: "k",
      baseUrl: "https://gateway.example.test/v1",
      fetchFn,
    });
    expect(result.models).toEqual(["claude-sonnet-5"]);
  });
});

describe("Azure counts as external in the local-provider check", () => {
  it.each([
    ["azure", V1],
    ["azure", "https://example-res.openai.azure.us/openai/v1"],
    ["openai", V1],
    ["openai", "https://example-res.openai.azure.us/openai/v1"],
    ["anthropic", "https://example-res.services.ai.azure.com/anthropic/v1"],
    // Fail closed: even a loopback address (a local test gateway) never makes the azure provider local.
    ["azure", "http://127.0.0.1:8080/openai/v1"],
  ])("%s at %s is external", (provider, baseUrl) => {
    expect(isLocalAiProvider(provider, baseUrl, "dep")).toBe(false);
  });
});
