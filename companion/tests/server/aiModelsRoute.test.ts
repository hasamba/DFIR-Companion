import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { fetchMock, jsonResponse } from "../helpers/fetchMock.js";

const originalSynthKey = process.env.DFIR_AI_SYNTH_KEY;
const originalReconcileKey = process.env.DFIR_AI_RECONCILE_KEY;
const originalFallbackKey = process.env.DFIR_AI_SYNTH_FALLBACK_KEY;
const originalGeminiKey = process.env.DFIR_AI_KEY_GEMINI;
const originalLitellmUrl = process.env.DFIR_AI_BASE_URL_LITELLM;
const originalSynthUrl = process.env.DFIR_AI_SYNTH_BASE_URL;

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-ai-models-route-"));
  return createApp(new CaseStore(root));
}

afterEach(() => {
  vi.unstubAllGlobals();
  delete process.env.DFIR_AI_WATSON_KEY;
  delete process.env.DFIR_AI_WATSON_PROVIDER;
  delete process.env.DFIR_AI_SYNTH_PROVIDER;
  if (originalSynthKey === undefined) delete process.env.DFIR_AI_SYNTH_KEY;
  else process.env.DFIR_AI_SYNTH_KEY = originalSynthKey;
  if (originalReconcileKey === undefined) delete process.env.DFIR_AI_RECONCILE_KEY;
  else process.env.DFIR_AI_RECONCILE_KEY = originalReconcileKey;
  if (originalFallbackKey === undefined) delete process.env.DFIR_AI_SYNTH_FALLBACK_KEY;
  else process.env.DFIR_AI_SYNTH_FALLBACK_KEY = originalFallbackKey;
  if (originalGeminiKey === undefined) delete process.env.DFIR_AI_KEY_GEMINI;
  else process.env.DFIR_AI_KEY_GEMINI = originalGeminiKey;
  if (originalLitellmUrl === undefined) delete process.env.DFIR_AI_BASE_URL_LITELLM;
  else process.env.DFIR_AI_BASE_URL_LITELLM = originalLitellmUrl;
  if (originalSynthUrl === undefined) delete process.env.DFIR_AI_SYNTH_BASE_URL;
  else process.env.DFIR_AI_SYNTH_BASE_URL = originalSynthUrl;
});

describe("POST /settings/ai-models", () => {
  it("validates the request body instead of asserting its wire shape", async () => {
    const app = await harness();
    const res = await request(app).post("/settings/ai-models").send({ provider: 42, role: [] });

    expect(res.status).toBe(400);
    expect(res.body.error).toContain("provider");
  });

  it("accepts the azure provider and asks the analyst to type the deployment name (#3111)", async () => {
    const fetchFn = fetchMock(async () => jsonResponse({ data: [] }));
    vi.stubGlobal("fetch", fetchFn);
    const app = await harness();
    const res = await request(app).post("/settings/ai-models").send({ provider: "azure", role: "synthesis" });
    expect(res.status).toBe(200);
    expect(res.body.models).toEqual([]);
    expect(res.body.note).toMatch(/deployment name/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("uses the saved role credential when the masked password field is left blank", async () => {
    process.env.DFIR_AI_SYNTH_KEY = "saved-synth-secret";
    const fetchFn = fetchMock(async () => jsonResponse({ data: [{ id: "gpt-4o" }] }));
    vi.stubGlobal("fetch", fetchFn);
    const app = await harness();

    const res = await request(app)
      .post("/settings/ai-models")
      .send({ provider: "openai", role: "synthesis" });

    expect(res.status).toBe(200);
    expect(res.body.models).toEqual(["gpt-4o"]);
    expect((fetchFn.mock.calls[0][1]?.headers as Record<string, string>).authorization).toBe(
      "Bearer saved-synth-secret",
    );
  });

  it("lists models for the 2nd-opinion referee role with its own saved key (#1466)", async () => {
    process.env.DFIR_AI_RECONCILE_KEY = "saved-referee-secret";
    const fetchFn = fetchMock(async () => jsonResponse({ data: [{ id: "o3" }] }));
    vi.stubGlobal("fetch", fetchFn);
    const app = await harness();

    const res = await request(app)
      .post("/settings/ai-models")
      .send({ provider: "openai", role: "reconcile" });

    expect(res.status).toBe(200);
    expect(res.body.models).toEqual(["o3"]);
    expect((fetchFn.mock.calls[0][1]?.headers as Record<string, string>).authorization).toBe(
      "Bearer saved-referee-secret",
    );
  });

  it("never sends a role's saved key to a provider the role does not run on", async () => {
    process.env.DFIR_AI_SYNTH_PROVIDER = "anthropic";
    process.env.DFIR_AI_WATSON_KEY = "saved-watson-anthropic-secret"; // trufflehog:ignore
    const fetchFn = fetchMock(async () => jsonResponse({ data: [{ id: "gpt-6-sol" }] }));
    vi.stubGlobal("fetch", fetchFn);
    const app = await harness();

    await request(app).post("/settings/ai-models").send({ provider: "openai", role: "watson" });

    const auth =
      (fetchFn.mock.calls[0]?.[1]?.headers as Record<string, string> | undefined)?.authorization ?? "";
    expect(auth).not.toContain("saved-watson-anthropic-secret");
  });

  it("lists models for the Watson role with its own saved key", async () => {
    process.env.DFIR_AI_WATSON_KEY = "saved-watson-secret"; // trufflehog:ignore
    const fetchFn = fetchMock(async () => jsonResponse({ data: [{ id: "gpt-6-sol" }] }));
    vi.stubGlobal("fetch", fetchFn);
    const app = await harness();

    const res = await request(app).post("/settings/ai-models").send({ provider: "openai", role: "watson" });

    expect(res.status).toBe(200);
    expect(res.body.models).toEqual(["gpt-6-sol"]);
    expect((fetchFn.mock.calls[0][1]?.headers as Record<string, string>).authorization).toBe(
      "Bearer saved-watson-secret", // trufflehog:ignore
    );
  });

  it("a blank Watson key on the synthesis provider lists models with the saved synthesis key", async () => {
    process.env.DFIR_AI_SYNTH_PROVIDER = "openai";
    process.env.DFIR_AI_SYNTH_KEY = "saved-synth-secret"; // trufflehog:ignore
    const fetchFn = fetchMock(async () => jsonResponse({ data: [{ id: "gpt-6-sol" }] }));
    vi.stubGlobal("fetch", fetchFn);
    const app = await harness();

    const res = await request(app).post("/settings/ai-models").send({ provider: "openai", role: "watson" });

    expect(res.status).toBe(200);
    expect((fetchFn.mock.calls[0][1]?.headers as Record<string, string>).authorization).toBe(
      "Bearer saved-synth-secret", // trufflehog:ignore
    );
  });

  it("lists models for the synthesis fallback role with its own saved key (#1734)", async () => {
    process.env.DFIR_AI_SYNTH_FALLBACK_KEY = "saved-fallback-secret";
    const fetchFn = fetchMock(async () => jsonResponse({ data: [{ id: "gpt-6-sol" }] }));
    vi.stubGlobal("fetch", fetchFn);
    const app = await harness();

    const res = await request(app)
      .post("/settings/ai-models")
      .send({ provider: "openai", role: "synthesis-fallback" });

    expect(res.status).toBe(200);
    expect(res.body.models).toEqual(["gpt-6-sol"]);
    expect((fetchFn.mock.calls[0][1]?.headers as Record<string, string>).authorization).toBe(
      "Bearer saved-fallback-secret",
    );
  });

  // The reported failure: a synthesis role saved with an OpenRouter key, switched to Gemini. The
  // role key must not reach Google when a Gemini key is saved — Google answers a foreign key 400.
  it("sends the saved provider key, not another provider's role key, when the role key is blank", async () => {
    process.env.DFIR_AI_SYNTH_KEY = "";
    process.env.DFIR_AI_KEY_GEMINI = "saved-gemini-secret";
    const fetchFn = fetchMock(async () =>
      jsonResponse({
        models: [{ name: "models/gemini-2.5-pro", supportedGenerationMethods: ["generateContent"] }],
      }),
    );
    vi.stubGlobal("fetch", fetchFn);
    const app = await harness();

    const res = await request(app)
      .post("/settings/ai-models")
      .send({ provider: "gemini", role: "synthesis" });

    expect(res.status).toBe(200);
    expect(res.body.models).toEqual(["gemini-2.5-pro"]);
    expect((fetchFn.mock.calls[0][1]?.headers as Record<string, string>)["x-goog-api-key"]).toBe(
      "saved-gemini-secret",
    );
  });

  // #3123: a legacy vision key behind a blank new name, with no vision provider named, belongs to no
  // known provider. The picker must send the saved Gemini key, not that legacy key.
  it("never sends a legacy vision key with no known provider to the provider the picker asks about", async () => {
    const saved = Object.fromEntries(
      ["DFIR_VISION_KEY", "DFIR_AI_KEY", "DFIR_VISION_PROVIDER", "DFIR_AI_PROVIDER"].map((k) => [
        k,
        process.env[k],
      ]),
    );
    process.env.DFIR_VISION_KEY = "";
    process.env.DFIR_AI_KEY = "legacy-unowned-secret"; // trufflehog:ignore
    delete process.env.DFIR_VISION_PROVIDER;
    delete process.env.DFIR_AI_PROVIDER;
    process.env.DFIR_AI_KEY_GEMINI = "saved-gemini-secret";
    const fetchFn = fetchMock(async () =>
      jsonResponse({
        models: [{ name: "models/gemini-2.5-pro", supportedGenerationMethods: ["generateContent"] }],
      }),
    );
    vi.stubGlobal("fetch", fetchFn);
    try {
      const app = await harness();
      await request(app).post("/settings/ai-models").send({ provider: "gemini", role: "vision" });
      expect((fetchFn.mock.calls[0][1]?.headers as Record<string, string>)["x-goog-api-key"]).toBe(
        "saved-gemini-secret",
      );
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it("lists models from the saved provider base URL when the role URL is blank", async () => {
    process.env.DFIR_AI_SYNTH_BASE_URL = "";
    process.env.DFIR_AI_BASE_URL_LITELLM = "https://litellm.example.com/v1";
    const fetchFn = fetchMock(async () => jsonResponse({ data: [{ id: "local-model" }] }));
    vi.stubGlobal("fetch", fetchFn);
    const app = await harness();

    const res = await request(app)
      .post("/settings/ai-models")
      .send({ provider: "litellm", role: "synthesis" });

    expect(res.status).toBe(200);
    expect(String(fetchFn.mock.calls[0][0])).toBe("https://litellm.example.com/v1/models");
  });
});
