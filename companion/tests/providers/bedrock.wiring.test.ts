import { describe, it, expect } from "vitest";
import { buildProviderFrom } from "../../src/server.js";
import { isLocalAiProvider } from "../../src/analysis/anonymize.js";
import { activeAiRoleDestinations, externalAiRoles } from "../../src/analysis/localAiProvider.js";
import { listProviderModels } from "../../src/providers/modelCatalog.js";

describe("buildProviderFrom — bedrock wiring (#3112)", () => {
  it("builds the bedrock provider by name without AWS settings, credentials or I/O", () => {
    const p = buildProviderFrom({ provider: "bedrock", model: "us.anthropic.claude-sonnet-4-6" });
    expect(p?.name).toBe("bedrock");
    expect(p?.model).toBe("us.anthropic.claude-sonnet-4-6");
    expect(p?.supportsTools).toBe(true);
  });

  it("building any other provider never fails because Bedrock is unconfigured", () => {
    expect(buildProviderFrom({ provider: "openai", model: "gpt-4o-mini", apiKey: "k" })?.name).toBe("openai");
  });
});

describe("Bedrock always counts as external", () => {
  it("is never local, even with a loopback endpoint override", () => {
    expect(isLocalAiProvider("bedrock", undefined, "us.anthropic.claude-sonnet-4-6")).toBe(false);
    expect(isLocalAiProvider("bedrock", "http://127.0.0.1:4000", "anthropic.claude-sonnet-4-6")).toBe(false);
    expect(isLocalAiProvider("bedrock", "https://vpce-1.bedrock-runtime.us-east-1.vpce.amazonaws.com")).toBe(
      false,
    );
  });

  it("names a Bedrock synthesis role in Diagnostics' external list", () => {
    const env = {
      DFIR_VISION_PROVIDER: "ollama",
      DFIR_VISION_MODEL: "llava",
      DFIR_VISION_BASE_URL: "http://127.0.0.1:11434/v1",
      DFIR_AI_SYNTH_PROVIDER: "bedrock",
      DFIR_AI_SYNTH_MODEL: "us.anthropic.claude-sonnet-4-6",
      DFIR_AI_VELO_PROVIDER: "ollama",
      DFIR_AI_VELO_MODEL: "llama3",
      DFIR_AI_BASE_URL_OLLAMA: "http://127.0.0.1:11434/v1",
    };
    expect(externalAiRoles(activeAiRoleDestinations(env), env)).toEqual(["synthesis", "watson"]);
  });
});

describe("Bedrock model picker", () => {
  it("offers a static starting list with manual entry, image models only for screenshots", async () => {
    const text = await listProviderModels({ provider: "bedrock", role: "text" });
    expect(text.manualEntry).toBe(true);
    expect(text.note).toMatch(/model access and region/);
    expect(text.models).toContain("mistral.mistral-large-2407-v1:0");
    const vision = await listProviderModels({ provider: "bedrock", role: "vision" });
    expect(vision.models).not.toContain("mistral.mistral-large-2407-v1:0");
    expect(vision.models).toContain("us.anthropic.claude-sonnet-4-6");
  });
});
