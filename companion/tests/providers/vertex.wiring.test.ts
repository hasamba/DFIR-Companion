import { describe, it, expect, afterEach } from "vitest";
import { buildProviderFrom } from "../../src/server.js";
import { isLocalAiProvider } from "../../src/analysis/anonymize.js";
import { activeAiRoleDestinations, externalAiRoles } from "../../src/analysis/localAiProvider.js";
import { listProviderModels } from "../../src/providers/modelCatalog.js";
import { resolveRoleSetting } from "../../src/config/aiEnv.js";

describe("buildProviderFrom — vertex wiring (#3155)", () => {
  afterEach(() => {
    delete process.env.DFIR_AI_VERTEX_PROJECT;
    delete process.env.DFIR_AI_VERTEX_REGION;
  });

  it("builds the vertex provider by name with no Google settings, credentials or I/O", () => {
    const p = buildProviderFrom({ provider: "vertex", model: "gemini-3.5-flash" });
    expect(p?.name).toBe("vertex");
    expect(p?.model).toBe("google/gemini-3.5-flash");
    expect(p?.supportsTools).toBe(true);
  });

  it("names the region's Google host as its endpoint, never a base URL", () => {
    process.env.DFIR_AI_VERTEX_PROJECT = "ir-lab-123";
    process.env.DFIR_AI_VERTEX_REGION = "europe-west4";
    const p = buildProviderFrom({
      provider: "vertex",
      model: "gemini-3.5-flash",
      baseUrl: "http://127.0.0.1:4000",
    });
    expect(p?.endpoint).toBe("https://europe-west4-aiplatform.googleapis.com");
  });
});

describe("Vertex always counts as external", () => {
  it("is never local, even with a loopback base URL", () => {
    expect(isLocalAiProvider("vertex", undefined, "gemini-3.5-flash")).toBe(false);
    expect(isLocalAiProvider("vertex", "http://127.0.0.1:4000", "gemini-3.5-flash")).toBe(false);
  });

  it("names a Vertex synthesis role in Diagnostics' external list", () => {
    const env = {
      DFIR_VISION_PROVIDER: "ollama",
      DFIR_VISION_MODEL: "llava",
      DFIR_VISION_BASE_URL: "http://127.0.0.1:11434/v1",
      DFIR_AI_SYNTH_PROVIDER: "vertex",
      DFIR_AI_SYNTH_MODEL: "gemini-3.5-flash",
      DFIR_AI_VELO_PROVIDER: "ollama",
      DFIR_AI_VELO_MODEL: "llama3",
      DFIR_AI_BASE_URL_OLLAMA: "http://127.0.0.1:11434/v1",
    };
    expect(externalAiRoles(activeAiRoleDestinations(env), env)).toEqual(["synthesis", "watson"]);
  });

  it("never borrows another provider's LAN base URL", () => {
    const env = { DFIR_VISION_PROVIDER: "litellm", DFIR_VISION_BASE_URL: "http://192.168.1.20:4000/v1" };
    expect(resolveRoleSetting(env, "vertex", "BASE_URL", undefined)).toBeUndefined();
  });
});

describe("Vertex model picker", () => {
  it("offers current Gemini models with manual entry", async () => {
    const list = await listProviderModels({ provider: "vertex", role: "vision" });
    expect(list.manualEntry).toBe(true);
    expect(list.models).toContain("gemini-3.5-flash");
    expect(list.models.some((m) => m.startsWith("gemini-2."))).toBe(false);
    expect(list.note).toMatch(/Claude Code/);
  });
});
