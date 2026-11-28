import { describe, expect, it } from "vitest";
import {
  AI_ROLE_SOURCES,
  resolveAiRoleSetting,
  roleOwnSetting,
  visionEnv,
  withVisionEnvAliases,
} from "../../src/config/aiEnv.js";

/**
 * A BLANK VALUE MEANS "NOT SET" (#1785).
 *
 * `KEY=` in .env loads as "", and "" passes a `??` fallback. For DFIR_VISION_IMAGE_DETAIL that
 * sent `detail: ""` to the vision API instead of the "high" default. For a role provider it built
 * no provider at all (buildProviderFrom refuses ""), so a blank second-opinion or synthesis
 * provider switched the role off instead of running it on the main provider.
 */
describe("visionEnv treats a blank value as unset", () => {
  it("returns undefined for a blank new name with no legacy value", () => {
    expect(visionEnv({ DFIR_VISION_IMAGE_DETAIL: "" }, "IMAGE_DETAIL")).toBeUndefined();
    expect(visionEnv({ DFIR_VISION_PROVIDER: "  " }, "PROVIDER")).toBeUndefined();
  });

  it("falls back to the legacy name when the new one is blank", () => {
    expect(visionEnv({ DFIR_VISION_PROVIDER: "", DFIR_AI_PROVIDER: "openai" }, "PROVIDER")).toBe("openai");
  });

  it("returns undefined when the legacy name is blank too", () => {
    expect(visionEnv({ DFIR_AI_IMAGE_DETAIL: "" }, "IMAGE_DETAIL")).toBeUndefined();
  });
});

describe("withVisionEnvAliases shows what runtime uses for a blank new name", () => {
  it("surfaces the legacy value under a blank new name", () => {
    expect(withVisionEnvAliases({ DFIR_VISION_MODEL: "", DFIR_AI_MODEL: "gpt" }).DFIR_VISION_MODEL).toBe(
      "gpt",
    );
  });
});

describe("role providers inherit on a blank value", () => {
  const env = { DFIR_VISION_PROVIDER: "openrouter" };

  it("second opinion runs on the main provider when its own is blank", () => {
    expect(AI_ROLE_SOURCES["second-opinion"].provider({ ...env, DFIR_AI_SECOND_OPINION_PROVIDER: "" })).toBe(
      "openrouter",
    );
  });

  it("synthesis runs on the main provider when its own is blank", () => {
    expect(AI_ROLE_SOURCES.synthesis.provider({ ...env, DFIR_AI_SYNTH_PROVIDER: " " })).toBe("openrouter");
  });

  it("the synthesis fallback follows a blank synthesis provider to the main provider", () => {
    expect(
      AI_ROLE_SOURCES["synthesis-fallback"].provider({
        ...env,
        DFIR_AI_SYNTH_PROVIDER: "",
        DFIR_AI_SYNTH_FALLBACK_PROVIDER: "",
      }),
    ).toBe("openrouter");
  });

  it("a named provider still wins", () => {
    expect(
      AI_ROLE_SOURCES["second-opinion"].provider({ ...env, DFIR_AI_SECOND_OPINION_PROVIDER: "gemini" }),
    ).toBe("gemini");
  });
});

/**
 * #3123: a blank role key or base URL is unset all the way down — own value (new name, then the
 * legacy name), then the provider's saved value, then the vision value — the same as a missing one.
 * A blank field must never send a role to its provider's hosted default when the analyst configured
 * an endpoint, and must never hand another provider's key to the role.
 */
describe("a blank role key or base URL is unset all the way down (#3123)", () => {
  const local = "http://localhost:11434/v1";

  it("a blank vision base URL falls back to the legacy name", () => {
    const env = { DFIR_VISION_PROVIDER: "ollama", DFIR_VISION_BASE_URL: "", DFIR_AI_BASE_URL: local };
    expect(roleOwnSetting(env, "vision", "BASE_URL")).toBe(local);
    expect(resolveAiRoleSetting(env, "vision", "BASE_URL")).toBe(local);
  });

  it("a blank synthesis base URL falls back to the vision base URL", () => {
    const env = { DFIR_VISION_PROVIDER: "ollama", DFIR_VISION_BASE_URL: local, DFIR_AI_SYNTH_BASE_URL: "" };
    expect(resolveAiRoleSetting(env, "synthesis", "BASE_URL")).toBe(local);
  });

  it("blank and missing role values resolve the same", () => {
    const base = {
      DFIR_VISION_PROVIDER: "openrouter",
      DFIR_VISION_KEY: "v-key",
      DFIR_VISION_BASE_URL: local,
    };
    for (const setting of ["KEY", "BASE_URL"] as const) {
      expect(
        resolveAiRoleSetting({ ...base, [`DFIR_AI_SYNTH_${setting}`]: "  " }, "synthesis", setting),
      ).toBe(resolveAiRoleSetting(base, "synthesis", setting));
    }
  });

  it("a blank vision key with a provider slot still uses the slot before the vision value", () => {
    const env = { DFIR_VISION_PROVIDER: "gemini", DFIR_VISION_KEY: "", DFIR_AI_KEY_GEMINI: "g-key" };
    expect(resolveAiRoleSetting(env, "vision", "KEY")).toBe("g-key");
  });

  it("a blank new vision name lets a set legacy value win over the provider slot, like a missing one", () => {
    const env = {
      DFIR_VISION_PROVIDER: "gemini",
      DFIR_VISION_KEY: "",
      DFIR_AI_KEY: "legacy",
      DFIR_AI_KEY_GEMINI: "g",
    };
    expect(resolveAiRoleSetting(env, "vision", "KEY")).toBe("legacy");
  });

  it("never hands the vision key to a role on another provider", () => {
    const env = {
      DFIR_VISION_PROVIDER: "openrouter",
      DFIR_VISION_KEY: "or-key",
      DFIR_AI_SYNTH_PROVIDER: "gemini",
    };
    expect(resolveAiRoleSetting({ ...env, DFIR_AI_SYNTH_KEY: "" }, "synthesis", "KEY")).toBeUndefined();
    expect(resolveAiRoleSetting(env, "synthesis", "KEY")).toBeUndefined();
  });

  it("never hands a vision key with no known provider to another role", () => {
    const env = { DFIR_AI_KEY: "legacy", DFIR_AI_SYNTH_PROVIDER: "gemini", DFIR_AI_SYNTH_KEY: "" };
    expect(resolveAiRoleSetting(env, "synthesis", "KEY")).toBeUndefined();
    expect(resolveAiRoleSetting({ DFIR_AI_KEY: "legacy" }, "velociraptor", "KEY")).toBeUndefined();
  });

  it("shares the vision key with a role on the same provider", () => {
    const env = { DFIR_VISION_PROVIDER: "OpenRouter", DFIR_VISION_KEY: "or-key", DFIR_AI_SYNTH_KEY: "" };
    expect(resolveAiRoleSetting({ ...env, DFIR_AI_SYNTH_PROVIDER: " openrouter " }, "synthesis", "KEY")).toBe(
      "or-key",
    );
    expect(resolveAiRoleSetting(env, "velociraptor", "KEY")).toBe("or-key");
  });

  it("keeps the vision base URL for a role on another provider rather than its hosted default", () => {
    const env = {
      DFIR_VISION_PROVIDER: "openai",
      DFIR_VISION_BASE_URL: local,
      DFIR_AI_SYNTH_PROVIDER: "ollama",
    };
    expect(resolveAiRoleSetting({ ...env, DFIR_AI_SYNTH_BASE_URL: "" }, "synthesis", "BASE_URL")).toBe(local);
    expect(resolveAiRoleSetting(env, "synthesis", "BASE_URL")).toBe(local);
  });

  it("returns undefined, not a blank, when nothing is set", () => {
    expect(resolveAiRoleSetting({ DFIR_AI_SYNTH_BASE_URL: "" }, "synthesis", "BASE_URL")).toBeUndefined();
  });

  it("a blank Watson or fallback key still sends exactly what synthesis sends (#1734)", () => {
    const env = {
      DFIR_AI_SYNTH_PROVIDER: "gemini",
      DFIR_AI_SYNTH_KEY: "g-key",
      DFIR_VISION_PROVIDER: "openrouter",
      DFIR_VISION_KEY: "or-key",
      DFIR_AI_WATSON_KEY: "",
      DFIR_AI_SYNTH_FALLBACK_KEY: "",
    };
    expect(resolveAiRoleSetting(env, "watson", "KEY")).toBe("g-key");
    expect(resolveAiRoleSetting(env, "synthesis-fallback", "KEY")).toBe("g-key");
  });
});
