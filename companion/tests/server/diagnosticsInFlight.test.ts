import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  inFlightAiDestinations,
  jevInFlightDestination,
  type ReleaseInFlight,
} from "../../src/analysis/inFlightAiDestinations.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";

// #3142: Watson and Jev are built per request, but work already queued or running keeps the provider
// it started with. Diagnostics must not say "case data stays on this machine" while such work still
// sends to a hosted provider, and must name that role once until the work ends.

const ALL_LOCAL = {
  DFIR_VISION_PROVIDER: "ollama",
  DFIR_VISION_MODEL: "llava",
  DFIR_AI_SYNTH_PROVIDER: "ollama",
  DFIR_AI_SYNTH_MODEL: "llama3",
  DFIR_AI_VELO_PROVIDER: "ollama",
  DFIR_AI_BASE_URL_OLLAMA: "http://127.0.0.1:11434/v1",
  DFIR_AI_WATSON_PROVIDER: "",
  DFIR_AI_WATSON_MODEL: "",
  DFIR_AI_WATSON_BASE_URL: "",
  DFIR_JEV_ENABLED: "",
  DFIR_PRESIDIO_URL: "",
};
const HOSTED_WATSON = {
  role: "watson" as const,
  provider: "openai",
  baseUrl: "https://api.example.com/v1",
  model: "test-model",
};

let releases: ReleaseInFlight[] = [];
const hold = (d: Parameters<typeof inFlightAiDestinations.hold>[0]) => {
  const release = inFlightAiDestinations.hold(d);
  releases.push(release);
  return release;
};

beforeEach(() => {
  for (const [k, v] of Object.entries(ALL_LOCAL)) vi.stubEnv(k, v);
});

afterEach(() => {
  for (const release of releases) release();
  releases = [];
  vi.unstubAllEnvs();
});

async function diagnostics() {
  const root = await mkdtemp(join(tmpdir(), "dfir-diag-inflight-"));
  const res = await request(createApp(new CaseStore(root))).get("/diagnostics");
  expect(res.status).toBe(200);
  return res.body as {
    report: { ai: { local: boolean; externalRoles: string[] } };
    text: string;
    supportPreview: string;
  };
}

describe("GET /diagnostics while AI work with an older provider is in flight (#3142)", () => {
  it("baseline: everything local says case data stays on this machine", async () => {
    const body = await diagnostics();
    expect(body.report).toMatchObject({ ai: { local: true } });
    expect(body.report.ai.externalRoles).toEqual([]);
  });

  it("a queued Watson round on a hosted provider withholds the assurance, then it returns", async () => {
    const release = hold(HOSTED_WATSON);
    const body = await diagnostics();
    expect(body.report).toMatchObject({ ai: { local: false } });
    expect(body.report.ai.externalRoles).toEqual(["Watson"]);
    expect(body.text).toContain("case data: can leave this machine — Watson");
    expect(body.text).not.toContain("api.example.com");
    const bundle = JSON.parse(body.supportPreview) as { system: { ai: { local: boolean } } };
    expect(bundle.system).toMatchObject({ ai: { local: false } });
    release();
    expect((await diagnostics()).report.ai.local).toBe(true);
  });

  it("names Watson once when both the saved and the in-flight Watson are hosted", async () => {
    vi.stubEnv("DFIR_AI_WATSON_PROVIDER", "openai");
    vi.stubEnv("DFIR_AI_WATSON_MODEL", "test-model");
    vi.stubEnv("DFIR_AI_WATSON_BASE_URL", "https://api.example.com/v1");
    hold(HOSTED_WATSON);
    hold(HOSTED_WATSON);
    const body = await diagnostics();
    expect(body.report.ai.externalRoles.filter((r) => r === "Watson")).toHaveLength(1);
  });

  it("a running Jev review keeps Jev named after Jev is disabled, until it ends", async () => {
    const release = hold(
      jevInFlightDestination({
        provider: "openai",
        baseUrl: "https://jev.example.com/v1",
        model: "test-model",
      }),
    );
    const body = await diagnostics();
    expect(body.report).toMatchObject({ ai: { local: false } });
    expect(body.report.ai.externalRoles).toEqual(["Jev decision model"]);
    release();
    expect((await diagnostics()).report.ai.local).toBe(true);
  });

  it("an in-flight round on a loopback provider keeps the assurance", async () => {
    hold({ ...HOSTED_WATSON, provider: "ollama", baseUrl: "http://127.0.0.1:11434/v1" });
    expect((await diagnostics()).report.ai.local).toBe(true);
  });
});
