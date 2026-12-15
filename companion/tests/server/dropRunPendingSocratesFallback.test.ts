// #3636. "Run tools on these files" (POST /cases/:id/drop/run-pending) is the manual twin of the drop
// sweep, but it chose tools by extension only — skipping the sweep's SO-CRATES fallback for a raw file
// no tool claims — and refused the whole batch with a 501 when there was no process spawner, which
// SO-CRATES (an HTTP tool) does not need.
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach } from "vitest";
import { mkdtemp, mkdir, writeFile, readFile, readdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { DROP_LOG_FILE } from "../../src/analysis/dropLog.js";
import { dropToolFor, loadAllToolConfigs } from "../../src/integrations/tools/toolConfig.js";
import type { ToolRunner } from "../../src/integrations/tools/toolRunner.js";

const hooks = vi.hoisted(() => ({ probed: 0 }));

// No network: every sample is "already analyzed", so nothing is uploaded and no poller starts.
vi.mock("../../src/integrations/socrates/socratesApi.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/integrations/socrates/socratesApi.js")>();
  return {
    ...real,
    probeAnalysis: async () => {
      hooks.probed++;
      return { status: "ready" as const };
    },
    uploadBuffer: async () => ({ md5: "" }),
  };
});
vi.mock("../../src/composition/socratesJobRunner.js", () => ({
  createSocratesJobRunner: () => ({
    jobs: { upsert: async () => {} },
    reserve: () => {},
    launch: () => {},
    openSubmission: () => {},
    sealSubmission: () => {},
    resumeAll: async () => {},
  }),
}));

const SOCRATES = "http://198.51.100.7:8080";
const HAYABUSA = "/opt/hayabusa";

let prevDropEnabled: string | undefined;
beforeAll(() => {
  prevDropEnabled = process.env.DFIR_DROP_ENABLED;
  process.env.DFIR_DROP_ENABLED = "off"; // no poller sweeps racing the route
});
afterAll(() => {
  if (prevDropEnabled === undefined) delete process.env.DFIR_DROP_ENABLED;
  else process.env.DFIR_DROP_ENABLED = prevDropEnabled;
});
beforeEach(() => {
  hooks.probed = 0;
});

interface Setup {
  env: Record<string, string>;
  toolRunner?: ToolRunner;
  relpath: string;
  ext: string;
  suggestedTool: string;
  configured: boolean;
}

async function runPending(s: Setup) {
  const root = await mkdtemp(join(tmpdir(), "dfir-run-pending-socrates-"));
  const store = new CaseStore(root);
  const dropStatusStore = new DropStatusStore(store);
  const app = createApp(store, {
    ...(s.toolRunner ? { toolRunner: s.toolRunner } : {}),
    loadToolConfigs: () => loadAllToolConfigs(s.env),
    dropStatusStore,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const dropDir = join(store.caseDir("c1"), "drop");
  await mkdir(dropDir, { recursive: true });
  await writeFile(join(dropDir, s.relpath), Buffer.from([0x00, 0x01, 0x02, 0xfe, 0xff, 0x53, 0x59, 0x4e]));
  await dropStatusStore.record("c1", {
    dropPath: dropDir,
    imported: [],
    failed: [],
    pendingRawInputs: [
      { relpath: s.relpath, ext: s.ext, suggestedTool: s.suggestedTool, configured: s.configured },
    ],
  });
  const res = await request(app).post("/cases/c1/drop/run-pending").send({});
  const pending = (await dropStatusStore.load("c1")).pendingRawInputs ?? [];
  const log = await readFile(join(dropDir, DROP_LOG_FILE), "utf8").catch(() => "");
  const failedDir = await readdir(join(dropDir, "_failed")).catch(() => [] as string[]);
  return { res, pending, log, failedDir, stillInDrop: existsSync(join(dropDir, s.relpath)) };
}

const spawnerNeverCalled: ToolRunner = async () => {
  throw new Error("the spawner must not run for an HTTP tool");
};

describe("run-pending falls back to SO-CRATES like the drop sweep (#3636)", () => {
  it("hands an extensionless file no tool claims to SO-CRATES", async () => {
    const r = await runPending({
      env: { DFIR_TOOL_SOCRATES_URL: SOCRATES },
      toolRunner: spawnerNeverCalled,
      relpath: "blob",
      ext: "",
      suggestedTool: "socrates",
      configured: true,
    });
    expect(r.res.status).toBe(200);
    expect(r.res.body).toMatchObject({ ran: 1, skipped: 0, failed: 0 });
    expect(hooks.probed).toBe(1);
    expect(r.log).toMatch(/SUBMITTED.*blob.*handed to socrates/);
    expect(r.pending).toEqual([]);
  });

  it("hands an .evtx to SO-CRATES when Hayabusa is not configured", async () => {
    const r = await runPending({
      env: { DFIR_TOOL_SOCRATES_URL: SOCRATES },
      toolRunner: spawnerNeverCalled,
      relpath: "Security.evtx",
      ext: ".evtx",
      suggestedTool: "socrates",
      configured: true,
    });
    expect(r.res.status).toBe(200);
    expect(r.res.body).toMatchObject({ ran: 1, skipped: 0 });
    expect(hooks.probed).toBe(1);
    expect(r.pending).toEqual([]);
  });

  it("runs SO-CRATES with no process spawner instead of answering 501", async () => {
    const r = await runPending({
      env: { DFIR_TOOL_SOCRATES_URL: SOCRATES },
      relpath: "blob",
      ext: "",
      suggestedTool: "socrates",
      configured: true,
    });
    expect(r.res.status).toBe(200);
    expect(r.res.body).toMatchObject({ ran: 1, skipped: 0 });
    expect(hooks.probed).toBe(1);
  });

  it("leaves a spawn tool's file pending when there is no spawner, not failed", async () => {
    const r = await runPending({
      env: { DFIR_TOOL_HAYABUSA_BINARY: HAYABUSA },
      relpath: "Security.evtx",
      ext: ".evtx",
      suggestedTool: "hayabusa",
      configured: true,
    });
    expect(r.res.status).toBe(200);
    expect(r.res.body).toMatchObject({ ran: 0, failed: 0, skipped: 1 });
    expect(r.stillInDrop).toBe(true);
    expect(r.failedDir).toEqual([]);
    expect(r.pending).toEqual([
      { relpath: "Security.evtx", ext: ".evtx", suggestedTool: "hayabusa", configured: true },
    ]);
  });

  it("keeps a file pending as unconfigured when no tool at all is configured", async () => {
    const r = await runPending({
      env: {},
      toolRunner: spawnerNeverCalled,
      relpath: "blob",
      ext: "",
      suggestedTool: "socrates",
      configured: false,
    });
    expect(r.res.status).toBe(200);
    expect(r.res.body).toMatchObject({ ran: 0, skipped: 1 });
    expect(r.stillInDrop).toBe(true);
    expect(r.pending).toHaveLength(1);
    expect(r.pending[0]).toMatchObject({ relpath: "blob", configured: false });
  });
});

describe("dropToolFor: the shared drop tool choice (#3636)", () => {
  const configured = loadAllToolConfigs({
    DFIR_TOOL_SOCRATES_URL: SOCRATES,
    DFIR_TOOL_HAYABUSA_BINARY: HAYABUSA,
  });
  const byExt = (ext: string): string | null => (ext === ".evtx" ? "hayabusa" : null);

  it("prefers the tool that claims the extension", () => {
    expect(dropToolFor(".evtx", configured, byExt)).toBe("hayabusa");
  });
  it("falls back to SO-CRATES when no tool claims the file", () => {
    expect(dropToolFor("", configured, byExt)).toBe("socrates");
  });
  it("is null when neither is configured", () => {
    expect(dropToolFor("", loadAllToolConfigs({}), byExt)).toBeNull();
  });
});
