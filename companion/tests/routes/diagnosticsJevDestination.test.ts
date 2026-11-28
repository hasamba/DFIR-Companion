import { describe, expect, it } from "vitest";
import { jevDestination } from "../../src/routes/diagnosticsReport.js";
import { buildAiDiagnostics } from "../../src/analysis/diagnostics.js";

// #3115: a usable Jev sends case data, so Diagnostics counts it; a disabled or keyless one does not.
const ALL_LOCAL = {
  DFIR_VISION_PROVIDER: "ollama",
  DFIR_VISION_MODEL: "llava",
  DFIR_AI_BASE_URL_OLLAMA: "http://localhost:11434/v1",
  DFIR_AI_VELO_PROVIDER: "ollama",
};

describe("jevDestination", () => {
  it("counts nothing while Jev is off", () => {
    expect(jevDestination({ ...ALL_LOCAL, DFIR_JEV_KEY: "k" })).toEqual([]);
  });

  it("counts nothing when Jev is on but has no key to use", () => {
    expect(jevDestination({ ...ALL_LOCAL, DFIR_JEV_ENABLED: "1" })).toEqual([]);
  });

  it("makes an otherwise-local setup external when a hosted Jev is usable, and never carries the key", () => {
    const env = { ...ALL_LOCAL, DFIR_JEV_ENABLED: "1", DFIR_JEV_KEY: "sk-jev-secret" };
    const jev = jevDestination(env);
    expect(jev.map((d) => [d.role, d.provider])).toEqual([["jev", "openrouter"]]);
    expect(JSON.stringify(jev)).not.toContain("sk-jev-secret");
    const ai = buildAiDiagnostics(env, jev);
    expect(ai.local).toBe(false);
    expect(ai.externalRoles).toEqual(["Jev decision model"]);
  });
});
