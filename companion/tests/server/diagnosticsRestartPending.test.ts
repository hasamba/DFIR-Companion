import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import { snapshotAiStartup } from "../../src/analysis/aiRestartPending.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";

// #3121: through the real GET /diagnostics path — the AI card data, the copy text and the support
// bundle preview all say "restart pending" while saved AI settings differ from the startup ones,
// and none of them carries a key or a URL.

const HOSTED = {
  DFIR_VISION_PROVIDER: "openrouter",
  DFIR_VISION_MODEL: "vision-x",
  DFIR_AI_SYNTH_PROVIDER: "openrouter",
  DFIR_AI_SYNTH_MODEL: "synth-x",
  DFIR_AI_KEY_OPENROUTER: "sk-placeholder-route",
};
const ALL_LOCAL = {
  DFIR_VISION_PROVIDER: "ollama",
  DFIR_VISION_MODEL: "llava",
  DFIR_AI_SYNTH_PROVIDER: "ollama",
  DFIR_AI_SYNTH_MODEL: "llama3",
  DFIR_AI_VELO_PROVIDER: "ollama",
  DFIR_AI_BASE_URL_OLLAMA: "http://127.0.0.1:11434/v1",
};
const TOUCHED = [...new Set([...Object.keys(HOSTED), ...Object.keys(ALL_LOCAL)])];
const saved = Object.fromEntries(TOUCHED.map((k) => [k, process.env[k]]));

function setEnv(values: Record<string, string>): void {
  for (const key of TOUCHED) delete process.env[key];
  Object.assign(process.env, values);
}

afterEach(() => {
  for (const key of TOUCHED) {
    if (saved[key] === undefined) delete process.env[key];
    else process.env[key] = saved[key];
  }
});

async function diagnostics(startupEnv: Record<string, string>, nowEnv: Record<string, string>) {
  const root = await mkdtemp(join(tmpdir(), "dfir-diag-restart-"));
  const app = createApp(new CaseStore(root), { aiStartup: snapshotAiStartup(startupEnv) });
  setEnv(nowEnv);
  const res = await request(app).get("/diagnostics");
  expect(res.status).toBe(200);
  return res.body as {
    report: { ai: { local: boolean; restartPending: boolean; externalRoles: string[] } };
    text: string;
    supportPreview: string;
  };
}

describe("GET /diagnostics while a saved AI change waits for a restart (#3121)", () => {
  it("drops the local assurance everywhere after a hosted → local save without a restart", async () => {
    const body = await diagnostics(HOSTED, ALL_LOCAL);
    const { ai } = body.report;
    expect(ai.restartPending).toBe(true);
    expect(ai.local).toBe(false);
    expect(ai.externalRoles).toContain("synthesis");
    expect(body.text).toContain("case data: restart pending");
    expect(body.text).not.toContain("stays on this machine");
    const support = JSON.parse(body.supportPreview) as {
      system: { ai: { local: boolean; restartPending: boolean } };
    };
    const { ai: bundle } = support.system;
    expect(bundle).toMatchObject({ restartPending: true, local: false });
    expect(body.supportPreview).not.toContain("sk-placeholder-route");
    expect(body.supportPreview).not.toContain("127.0.0.1");
    expect(body.supportPreview).not.toContain("openrouter");
  });

  it("keeps the local assurance when the saved settings are the startup ones", async () => {
    const body = await diagnostics(ALL_LOCAL, ALL_LOCAL);
    const { ai } = body.report;
    expect(ai.restartPending).toBe(false);
    expect(ai.local).toBe(true);
    expect(body.text).toContain("case data: stays on this machine");
    expect(JSON.parse(body.supportPreview).system.ai.restartPending).toBe(false);
  });
});
