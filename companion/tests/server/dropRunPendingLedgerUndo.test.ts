import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { loadToolConfig, type ToolId, type ToolConfig } from "../../src/integrations/tools/toolConfig.js";
import type { ToolRunner } from "../../src/integrations/tools/toolRunner.js";
import { hayabusaExport } from "../helpers/siemLogFixtures.js";

// #3372. "Run tools on these N files" (POST /cases/:id/drop/run-pending) pushes ONE undo step,
// "Tools: drop batch (N files)". Hayabusa output records into the case's record ledger (#3361), but
// that step named no stored output file, so it claimed none of the ledger batches the run committed:
// Undo removed the rows and left the batches active, and running the tool again skipped every record
// as already imported. Synthetic: example.test host, RFC 5737 address.

let prevDropEnabled: string | undefined;
beforeAll(() => {
  prevDropEnabled = process.env.DFIR_DROP_ENABLED;
  process.env.DFIR_DROP_ENABLED = "off"; // no poller sweeps racing the route
});
afterAll(() => {
  if (prevDropEnabled === undefined) delete process.env.DFIR_DROP_ENABLED;
  else process.env.DFIR_DROP_ENABLED = prevDropEnabled;
});

async function toolApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-run-pending-ledger-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const dropStatusStore = new DropStatusStore(cases);
  const records = new CloudRecordStore(cases);
  const importLock = new ImportLock();
  const runner: ToolRunner = async (_binary, args) => {
    if (args.includes("--version")) return { stdout: "Hayabusa v3.2.0", stderr: "", code: 0 };
    await writeFile(args[args.indexOf("-o") + 1], hayabusaExport(0, 20), "utf8");
    return { stdout: "", stderr: "", code: 0 };
  };
  const cfg = loadToolConfig("hayabusa", { DFIR_TOOL_HAYABUSA_BINARY: "/opt/hayabusa" })!;
  const app = createApp(cases, {
    pipeline: buildRuntimePipeline({
      stateStore,
      store: cases,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    }),
    stateStore,
    cloudRecordStore: records,
    importUndoStore: new ImportUndoStore(cases),
    importLock,
    toolRunner: runner,
    loadToolConfigs: () => new Map<ToolId, ToolConfig>([["hayabusa", cfg]]),
    dropStatusStore,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const dropDir = join(cases.caseDir("c1"), "drop");
  await mkdir(dropDir, { recursive: true });

  /** Drop a raw .evtx, mark it pending, and press "Run tools" on it. */
  const runPending = async (name: string) => {
    await writeFile(join(dropDir, name), Buffer.from([0x45, 0x6c, 0x66, 0x46, 0x69, 0x6c, 0x65, 0x00]));
    await dropStatusStore.record("c1", {
      dropPath: dropDir,
      imported: [],
      failed: [],
      pendingRawInputs: [{ relpath: name, ext: ".evtx", suggestedTool: "hayabusa", configured: true }],
    });
    const res = await request(app).post("/cases/c1/drop/run-pending").send({});
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(res.body.ran, JSON.stringify(res.body)).toBe(1);
    await importLock.runExclusive("c1", async () => undefined); // settle + checkpoint done
  };
  const hayabusaCount = async () =>
    (await stateStore.load("c1")).forensicTimeline
      .filter((e) => e.sources?.includes("Hayabusa"))
      .reduce((n, e) => n + (e.count ?? 1), 0);
  return { app, records, runPending, hayabusaCount };
}

describe("run-pending: undo of a Tools drop batch forgets its record-ledger batches (#3372)", () => {
  it("tool batch -> undo -> running the tool again adds the rows back", async () => {
    const h = await toolApp();
    await h.runPending("Security.evtx");
    expect(await h.hayabusaCount()).toBe(20);

    const stack = (await request(h.app).get("/cases/c1/import/undo-stack")).body;
    expect(stack.nextUndo?.label).toBe("Tools: drop batch (1 file)");

    const undo = await request(h.app).post("/cases/c1/import/undo").send({});
    expect(undo.status, JSON.stringify(undo.body)).toBe(200);
    expect(await h.hayabusaCount()).toBe(0);

    await h.runPending("Security-again.evtx");
    expect(await h.hayabusaCount()).toBe(20);
  });
});
