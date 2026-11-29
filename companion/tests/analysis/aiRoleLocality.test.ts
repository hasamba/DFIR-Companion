import { describe, expect, it } from "vitest";
import { buildAiDiagnostics } from "../../src/analysis/diagnostics.js";
import {
  activeAiRoleDestinations,
  externalAiRoles,
  presidioDestination,
} from "../../src/analysis/localAiProvider.js";

// #3115: Diagnostics' overall "local" covers every AI role that can send case data, not just the
// screenshot model. Every role is pinned to an on-box address here so one change flips one role.
const LOCAL = "http://localhost:11434/v1";
const ALL_LOCAL = {
  DFIR_VISION_PROVIDER: "ollama",
  DFIR_VISION_MODEL: "llava",
  DFIR_AI_BASE_URL_OLLAMA: LOCAL,
  DFIR_AI_VELO_PROVIDER: "ollama",
  DFIR_AI_VELO_MODEL: "qwen",
};

const roles = (env: Record<string, string>) => activeAiRoleDestinations(env).map((d) => d.role);

describe("activeAiRoleDestinations — which roles can send case data", () => {
  it("counts vision, synthesis, Watson and VQL hunts on a plain install, and nothing that is off", () => {
    expect(roles(ALL_LOCAL)).toEqual(["vision", "synthesis", "watson", "velociraptor"]);
  });

  it("counts nothing when no AI is configured", () => {
    expect(activeAiRoleDestinations({})).toEqual([]);
  });

  it("counts the opt-in roles only once their model is set", () => {
    const env = {
      ...ALL_LOCAL,
      DFIR_AI_SYNTH_FALLBACK_MODEL: "fb",
      DFIR_AI_SECOND_OPINION_MODEL: "b",
      DFIR_AI_RECONCILE_MODEL: "ref",
      DFIR_AI_LIGHT_MODEL: "small",
    };
    expect(roles(env)).toEqual([
      "vision",
      "synthesis",
      "synthesis-fallback",
      "watson",
      "second-opinion",
      "reconcile",
      "light",
      "velociraptor",
    ]);
  });

  it("ignores a fallback that names the synthesis model itself", () => {
    expect(roles({ ...ALL_LOCAL, DFIR_AI_SYNTH_FALLBACK_MODEL: "llava" })).not.toContain(
      "synthesis-fallback",
    );
  });

  it("ignores a referee that is model A or B", () => {
    const so = { ...ALL_LOCAL, DFIR_AI_SECOND_OPINION_MODEL: "b" };
    expect(roles({ ...so, DFIR_AI_RECONCILE_MODEL: "same-as-a" })).not.toContain("reconcile");
    expect(roles({ ...so, DFIR_AI_RECONCILE_MODEL: "SAME-AS-B" })).not.toContain("reconcile");
  });

  it("counts a custom referee even with the second opinion off: a saved referee failure can be retried", () => {
    expect(roles({ ...ALL_LOCAL, DFIR_AI_RECONCILE_MODEL: "ref" })).toContain("reconcile");
  });

  it("ignores Watson when it is off (another provider, no model of its own)", () => {
    expect(roles({ ...ALL_LOCAL, DFIR_AI_WATSON_PROVIDER: "anthropic" })).not.toContain("watson");
  });

  it("gives Watson the synthesis connection when its own provider is blank", () => {
    const env = {
      ...ALL_LOCAL,
      DFIR_AI_SYNTH_PROVIDER: "anthropic",
      DFIR_AI_SYNTH_MODEL: "claude",
      DFIR_AI_SYNTH_BASE_URL: "https://api.anthropic.com",
    };
    const watson = activeAiRoleDestinations(env).find((d) => d.role === "watson");
    expect(watson).toEqual({
      role: "watson",
      provider: "anthropic",
      baseUrl: "https://api.anthropic.com",
      model: "claude",
    });
  });

  it("defaults VQL hunts to OpenRouter's default model when DFIR_AI_VELO_* is unset", () => {
    const { DFIR_AI_VELO_PROVIDER: _p, DFIR_AI_VELO_MODEL: _m, ...env } = ALL_LOCAL;
    const velo = activeAiRoleDestinations(env).find((d) => d.role === "velociraptor");
    expect(velo?.provider).toBe("openrouter");
    expect(velo?.baseUrl).toBeUndefined();
  });
});

describe("externalAiRoles", () => {
  it("is empty when every role is on this machine", () => {
    expect(externalAiRoles(activeAiRoleDestinations(ALL_LOCAL), ALL_LOCAL)).toEqual([]);
  });

  it("names a hosted synthesis and the Watson that inherits it (the issue's case)", () => {
    const env = {
      ...ALL_LOCAL,
      DFIR_AI_SYNTH_PROVIDER: "anthropic",
      DFIR_AI_SYNTH_MODEL: "claude",
      DFIR_AI_SYNTH_BASE_URL: "https://api.anthropic.com",
    };
    expect(externalAiRoles(activeAiRoleDestinations(env), env)).toEqual(["synthesis", "watson"]);
  });

  it("names a cloud-tagged Watson model even on a local synthesis connection", () => {
    const env = { ...ALL_LOCAL, DFIR_AI_WATSON_MODEL: "gpt-oss:120b-cloud" };
    expect(externalAiRoles(activeAiRoleDestinations(env), env)).toEqual(["watson"]);
  });

  it("names VQL hunts left on the OpenRouter default", () => {
    const { DFIR_AI_VELO_PROVIDER: _p, DFIR_AI_VELO_MODEL: _m, ...env } = ALL_LOCAL;
    expect(externalAiRoles(activeAiRoleDestinations(env), env)).toEqual(["velociraptor"]);
  });

  it("lets a role on another provider inherit a loopback vision base URL, as its builder does", () => {
    const env = {
      DFIR_VISION_PROVIDER: "openai",
      DFIR_VISION_MODEL: "m",
      DFIR_VISION_BASE_URL: "http://127.0.0.1:1234/v1",
      DFIR_AI_LIGHT_PROVIDER: "litellm",
      DFIR_AI_LIGHT_MODEL: "small",
      DFIR_AI_VELO_PROVIDER: "openai", // VQL hunts default to openrouter; keep them on the local URL
    };
    const light = activeAiRoleDestinations(env).find((d) => d.role === "light");
    expect(light?.baseUrl).toBe("http://127.0.0.1:1234/v1");
    // #3124: a loopback LiteLLM proxy may forward to a hosted model, so it is external until listed.
    expect(externalAiRoles(activeAiRoleDestinations(env), env)).toEqual(["light"]);
    const marked = { ...env, DFIR_AI_LITELLM_LOCAL_MODELS: "small" };
    expect(externalAiRoles(activeAiRoleDestinations(marked), marked)).toEqual([]);
  });

  // #3124: a role on another provider that inherits the LiteLLM vision URL talks to that proxy, so
  // the LiteLLM model check applies to it too.
  it("judges a role that inherits a loopback LiteLLM vision URL by the LiteLLM model list", () => {
    const env = {
      DFIR_VISION_PROVIDER: "litellm",
      DFIR_VISION_MODEL: "llava",
      DFIR_VISION_BASE_URL: "http://127.0.0.1:4000/v1",
      DFIR_AI_LITELLM_LOCAL_MODELS: "llava",
    };
    // Synthesis runs on the vision model; VQL hunts default to openrouter + an unlisted model.
    expect(externalAiRoles(activeAiRoleDestinations(env), env)).toEqual(["velociraptor"]);
    const marked = { ...env, DFIR_AI_VELO_MODEL: "llava" };
    expect(externalAiRoles(activeAiRoleDestinations(marked), marked)).toEqual([]);
  });

  it("judges a role whose base URL is the saved LiteLLM proxy URL as LiteLLM", () => {
    const env = {
      DFIR_VISION_PROVIDER: "ollama",
      DFIR_VISION_MODEL: "llava",
      DFIR_AI_BASE_URL_OLLAMA: "http://127.0.0.1:11434/v1",
      DFIR_AI_BASE_URL_LITELLM: "http://127.0.0.1:4000/v1",
      DFIR_AI_LIGHT_PROVIDER: "openai",
      DFIR_AI_LIGHT_MODEL: "small",
      DFIR_AI_LIGHT_BASE_URL: "http://127.0.0.1:4000/v1/",
      DFIR_AI_VELO_PROVIDER: "ollama",
    };
    expect(externalAiRoles(activeAiRoleDestinations(env), env)).toEqual(["light"]);
  });

  it("uses a provider-saved base URL over the vision one", () => {
    const env = {
      DFIR_VISION_PROVIDER: "openai",
      DFIR_VISION_MODEL: "m",
      DFIR_VISION_BASE_URL: "http://127.0.0.1:1234/v1",
      DFIR_AI_SECOND_OPINION_PROVIDER: "openrouter",
      DFIR_AI_SECOND_OPINION_MODEL: "b",
      DFIR_AI_BASE_URL_OPENROUTER: "https://openrouter.ai/api/v1",
      DFIR_AI_VELO_PROVIDER: "openai", // VQL hunts default to openrouter, which this URL makes hosted too
    };
    expect(externalAiRoles(activeAiRoleDestinations(env), env)).toEqual(["second-opinion"]);
  });

  it("names each opt-in role on a hosted address", () => {
    const hosted = "https://api.example.com/v1";
    const env = {
      ...ALL_LOCAL,
      DFIR_AI_SYNTH_FALLBACK_PROVIDER: "openai",
      DFIR_AI_SYNTH_FALLBACK_MODEL: "fb",
      DFIR_AI_SYNTH_FALLBACK_BASE_URL: hosted,
      DFIR_AI_LIGHT_PROVIDER: "openai",
      DFIR_AI_LIGHT_MODEL: "small",
      DFIR_AI_LIGHT_BASE_URL: hosted,
      DFIR_AI_SECOND_OPINION_MODEL: "b",
      DFIR_AI_RECONCILE_PROVIDER: "openai",
      DFIR_AI_RECONCILE_MODEL: "ref",
      DFIR_AI_RECONCILE_BASE_URL: hosted,
    };
    expect(externalAiRoles(activeAiRoleDestinations(env), env)).toEqual([
      "synthesis-fallback",
      "reconcile",
      "light",
    ]);
  });
});

describe("buildAiDiagnostics — overall local status (#3115)", () => {
  it("is local only when every active role is local", () => {
    const ai = buildAiDiagnostics(ALL_LOCAL);
    expect(ai.local).toBe(true);
    expect(ai.visionLocal).toBe(true);
    expect(ai.externalRoles).toEqual([]);
  });

  it("is not local when synthesis is hosted, while the screenshot model itself stays local", () => {
    const ai = buildAiDiagnostics({
      DFIR_VISION_PROVIDER: "openai",
      DFIR_VISION_MODEL: "m",
      DFIR_AI_BASE_URL_OPENAI: "http://localhost:1234/v1",
      DFIR_AI_SYNTH_PROVIDER: "anthropic",
      DFIR_AI_SYNTH_MODEL: "claude",
      DFIR_AI_SYNTH_BASE_URL: "https://api.anthropic.com",
      DFIR_AI_VELO_PROVIDER: "openai",
    });
    expect(ai.local).toBe(false);
    expect(ai.visionLocal).toBe(true);
    expect(ai.watson).toBeNull(); // the Watson row still only shows Watson's own connection
    expect(ai.externalRoles).toEqual(["synthesis", "Watson"]);
  });

  it("is not local when nothing is configured", () => {
    const ai = buildAiDiagnostics({});
    expect(ai.local).toBe(false);
    expect(ai.externalRoles).toEqual([]);
  });

  it("counts an extra role the caller passes in (Jev)", () => {
    const ai = buildAiDiagnostics(ALL_LOCAL, [
      { role: "jev", provider: "openrouter", baseUrl: "https://openrouter.ai/api/v1", model: "x" },
    ]);
    expect(ai.local).toBe(false);
    expect(ai.externalRoles).toEqual(["Jev decision model"]);
  });

  it("is not local when only a hosted synthesis role is set and vision is not configured", () => {
    const ai = buildAiDiagnostics({ DFIR_AI_SYNTH_PROVIDER: "anthropic", DFIR_AI_SYNTH_MODEL: "claude" });
    expect(ai.configured).toBe(false);
    expect(ai.local).toBe(false);
    expect(ai.externalRoles).toContain("synthesis");
  });
});

// #3122: a Presidio analyzer receives masked prompt text; one off this machine counts like a role.
describe("presidioDestination — a Presidio analyzer off this machine (#3122)", () => {
  const presidio = (url: string) => presidioDestination({ DFIR_PRESIDIO_URL: url }).map((d) => d.role);

  it("counts a LAN, public or malformed analyzer address", () => {
    expect(presidio("http://10.0.0.5:5002")).toEqual(["presidio"]);
    expect(presidio("https://presidio.example.invalid")).toEqual(["presidio"]);
    expect(presidio("http://localhost@remote.example.invalid:5002")).toEqual(["presidio"]);
    expect(presidio("not a url")).toEqual(["presidio"]);
    expect(presidio("ftp://localhost:5002")).toEqual(["presidio"]);
    // The Compose service name can resolve to a LAN analyzer on a native install, so it counts.
    expect(presidio("http://presidio-analyzer:3000")).toEqual(["presidio"]);
  });

  it("does not count an unset or loopback analyzer", () => {
    expect(presidioDestination({})).toEqual([]);
    expect(presidio("   ")).toEqual([]);
    expect(presidio("http://localhost:5002")).toEqual([]);
    expect(presidio("http://127.0.0.2:5002")).toEqual([]);
    expect(presidio("http://[::1]:5002")).toEqual([]);
  });

  it("never carries the analyzer URL into the role list", () => {
    const d = presidioDestination({ DFIR_PRESIDIO_URL: "http://10.0.0.5:5002" });
    expect(externalAiRoles(d, {})).toEqual(["presidio"]);
  });
});

describe("buildAiDiagnostics — Presidio and MCP investigations (#3122)", () => {
  it("names a remote Presidio even when every AI role is local", () => {
    const ai = buildAiDiagnostics({ ...ALL_LOCAL, DFIR_PRESIDIO_URL: "http://10.0.0.5:5002" });
    expect(ai.local).toBe(false);
    expect(ai.externalRoles).toEqual(["Presidio"]);
    expect(JSON.stringify(ai.externalRoles)).not.toContain("10.0.0.5");
  });

  it("names a remote Presidio with no AI role configured", () => {
    const ai = buildAiDiagnostics({ DFIR_PRESIDIO_URL: "http://10.0.0.5:5002" });
    expect(ai.local).toBe(false);
    expect(ai.externalRoles).toEqual(["Presidio"]);
  });

  it("gives no assurance from a loopback Presidio alone", () => {
    const ai = buildAiDiagnostics({ DFIR_PRESIDIO_URL: "http://localhost:5002" });
    expect(ai.local).toBe(false);
    expect(ai.externalRoles).toEqual([]);
  });

  it("names MCP investigations passed in by the caller, beside a remote Presidio", () => {
    const ai = buildAiDiagnostics({ ...ALL_LOCAL, DFIR_PRESIDIO_URL: "http://10.0.0.5:5002" }, [
      { role: "mcp", provider: "claude-code", baseUrl: undefined, model: undefined },
    ]);
    expect(ai.local).toBe(false);
    expect(ai.externalRoles).toEqual(["MCP investigations", "Presidio"]);
  });
});
