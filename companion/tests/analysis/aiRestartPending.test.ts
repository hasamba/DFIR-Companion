import { describe, expect, it } from "vitest";
import {
  aiRestartPending,
  liveAiRoleDestinations,
  snapshotAiStartup,
} from "../../src/analysis/aiRestartPending.js";
import {
  buildAiDiagnostics,
  buildDiagnosticsText,
  type DiagnosticsReport,
} from "../../src/analysis/diagnostics.js";

// #3121: the analysis pipeline builds its AI models once at startup. A Settings save reloads the env
// but not the pipeline, so Diagnostics must not claim "stays on this machine" from the saved settings
// while the running pipeline may still send elsewhere — it says a restart is pending instead.

const HOSTED = {
  DFIR_VISION_PROVIDER: "openrouter",
  DFIR_VISION_MODEL: "vision-x",
  DFIR_AI_SYNTH_PROVIDER: "openrouter",
  DFIR_AI_SYNTH_MODEL: "synth-x",
  DFIR_AI_KEY_OPENROUTER: "sk-placeholder-old",
};

const ALL_LOCAL = {
  DFIR_VISION_PROVIDER: "ollama",
  DFIR_VISION_MODEL: "llava",
  DFIR_AI_SYNTH_PROVIDER: "ollama",
  DFIR_AI_SYNTH_MODEL: "llama3",
  DFIR_AI_VELO_PROVIDER: "ollama",
  DFIR_AI_BASE_URL_OLLAMA: "http://localhost:11434/v1",
};

describe("aiRestartPending", () => {
  it("is not pending when nothing was captured at startup (a bare test app)", () => {
    expect(aiRestartPending(undefined, ALL_LOCAL)).toBe(false);
  });

  it("is not pending while the saved AI settings match the startup ones", () => {
    expect(aiRestartPending(snapshotAiStartup(HOSTED), { ...HOSTED })).toBe(false);
  });

  it("is pending after a save moves every role to a loopback provider without a restart", () => {
    expect(aiRestartPending(snapshotAiStartup(HOSTED), ALL_LOCAL)).toBe(true);
  });

  it("is pending after a key-only or timeout-only change — both are built into the running models", () => {
    const startup = snapshotAiStartup(HOSTED);
    expect(aiRestartPending(startup, { ...HOSTED, DFIR_AI_KEY_OPENROUTER: "sk-placeholder-new" })).toBe(true);
    expect(aiRestartPending(startup, { ...HOSTED, DFIR_AI_TIMEOUT_MS: "1000" })).toBe(true);
  });

  it("is pending when a saved AI setting is removed", () => {
    const { DFIR_AI_SYNTH_MODEL: _gone, ...rest } = HOSTED;
    expect(aiRestartPending(snapshotAiStartup(HOSTED), rest)).toBe(true);
  });

  it("ignores Watson's own settings — Watson is built per message, so a save is already live", () => {
    expect(aiRestartPending(snapshotAiStartup(HOSTED), { ...HOSTED, DFIR_AI_WATSON_MODEL: "w" })).toBe(false);
  });

  it("ignores non-AI settings and a legacy vision name saved under its new name", () => {
    const legacy = { ...HOSTED, DFIR_VISION_MODEL: undefined, DFIR_AI_MODEL: "vision-x" };
    const startup = snapshotAiStartup(legacy);
    expect(
      aiRestartPending(startup, { ...HOSTED, DFIR_AI_MODEL: "vision-x", DFIR_VISION_BASE_URL: "" }),
    ).toBe(false);
    expect(aiRestartPending(startup, { ...legacy, DFIR_MISP_URL: "https://misp.example.invalid" })).toBe(
      false,
    );
  });

  it("is not pending when a save writes untouched fields as blank — blank is unset for every role (#3123)", () => {
    const startupEnv = { ...ALL_LOCAL, DFIR_AI_SYNTH_PROVIDER: "openai" };
    const saved = { ...startupEnv, DFIR_AI_SYNTH_BASE_URL: "", DFIR_AI_SYNTH_KEY: " " };
    const startup = snapshotAiStartup(startupEnv);
    expect(aiRestartPending(startup, saved)).toBe(false);
    expect(buildAiDiagnostics(saved, [], startup).restartPending).toBe(false);
  });

  it("is pending after a Presidio URL change, and keeps the startup remote analyzer listed (#3122)", () => {
    const startup = snapshotAiStartup({
      ...ALL_LOCAL,
      DFIR_PRESIDIO_URL: "https://presidio.example.invalid",
    });
    expect(aiRestartPending(startup, { ...ALL_LOCAL, DFIR_PRESIDIO_URL: "http://127.0.0.1:5002" })).toBe(
      true,
    );
    const ai = buildAiDiagnostics({ ...ALL_LOCAL, DFIR_PRESIDIO_URL: "http://127.0.0.1:5002" }, [], startup);
    expect(ai.local).toBe(false);
    expect(ai.externalRoles.length).toBeGreaterThan(0);
  });

  it("ignores settings read on every call, such as the synthesis event cap", () => {
    const startup = snapshotAiStartup({ ...HOSTED, DFIR_AI_SYNTH_MAX_EVENTS: "50" });
    expect(aiRestartPending(startup, { ...HOSTED, DFIR_AI_SYNTH_MAX_EVENTS: "500" })).toBe(false);
  });

  it("never keeps a plaintext key in the startup snapshot", () => {
    expect(JSON.stringify(snapshotAiStartup(HOSTED))).not.toContain("sk-placeholder-old");
  });
});

describe("liveAiRoleDestinations", () => {
  it("uses the startup pipeline roles while a restart is pending, and Watson's current settings", () => {
    const roles = liveAiRoleDestinations(snapshotAiStartup(HOSTED), ALL_LOCAL);
    const byRole = Object.fromEntries(roles.map((r) => [r.role, r.provider]));
    expect(byRole.synthesis).toBe("openrouter");
    expect(byRole.vision).toBe("openrouter");
    // Watson inherits synthesis's CURRENT provider per message.
    expect(byRole.watson).toBe("ollama");
  });
});

describe("buildAiDiagnostics with a restart pending", () => {
  it("drops the local assurance and names the roles still sending off-box", () => {
    const ai = buildAiDiagnostics(ALL_LOCAL, [], snapshotAiStartup(HOSTED));
    expect(ai.restartPending).toBe(true);
    expect(ai.local).toBe(false);
    expect(ai.externalRoles).toEqual(expect.arrayContaining(["screenshots", "synthesis"]));
    expect(ai.externalRoles).not.toContain("Watson");
  });

  it("drops the local assurance even when every role is local before and after", () => {
    const changed = { ...ALL_LOCAL, DFIR_AI_SYNTH_MODEL: "llama3.1" };
    const ai = buildAiDiagnostics(changed, [], snapshotAiStartup(ALL_LOCAL));
    expect(ai.restartPending).toBe(true);
    expect(ai.local).toBe(false);
    expect(ai.externalRoles).toEqual([]);
  });

  it("keeps the local assurance when nothing is waiting for a restart", () => {
    const ai = buildAiDiagnostics(ALL_LOCAL, [], snapshotAiStartup(ALL_LOCAL));
    expect(ai.restartPending).toBe(false);
    expect(ai.local).toBe(true);
  });

  it("writes 'restart pending' into the copy-to-clipboard text instead of 'stays on this machine'", () => {
    const ai = buildAiDiagnostics(
      { ...ALL_LOCAL, DFIR_AI_SYNTH_MODEL: "llama3.1" },
      [],
      snapshotAiStartup(ALL_LOCAL),
    );
    const text = buildDiagnosticsText(minimalReport(ai));
    expect(text).toContain("case data: restart pending");
    expect(text).not.toContain("stays on this machine");
  });
});

function minimalReport(ai: ReturnType<typeof buildAiDiagnostics>): DiagnosticsReport {
  return {
    generatedAt: "2026-01-01T00:00:00.000Z",
    uptimeMs: 1000,
    disk: {
      totalBytes: 2,
      freeBytes: 1,
      usedPct: 50,
      level: "none",
      thresholds: { warnPct: 70, dangerPct: 85, criticalPct: 95 },
    },
    cases: { count: 0, open: 0, closed: 0, archived: 0 },
    queue: {
      bufferedCaptures: 0,
      casesBuffering: 0,
      oldestBufferedAgeMs: null,
      synthInFlight: 0,
      pendingAnalysisCases: 0,
    },
    ai: { ...ai, recentErrors: [], errorCounts: {} },
    importers: {
      attempts: { total: 0, last24h: 0, last7d: 0 },
      recentFailures: [],
      customImporters: 0,
      perImporter: [],
      loadErrors: [],
    },
    backups: { enabled: false, totalCount: 0, totalBytes: 0, retain: 0, maxBytes: 0, overBudgetCases: 0 },
    evidenceIntegrity: {
      enabled: false,
      verifyOnOpen: false,
      intervalMs: 0,
      onOpenThrottleMs: 0,
      lastRunAt: null,
      lastDurationMs: null,
      casesVerified: 0,
      artifacts: 0,
      failedArtifacts: 0,
      chainBreaks: 0,
      problemCaseIds: [],
    },
  };
}
