// #4085 — an import that only teaches the case a hostname rename moves rows the super-timeline alone
// holds, so it must record an Undo step, and Undo must take the rename back. Through the Import button
// route, a manual tool run and "Run tools" on a dropped file. All values are synthetic.
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { loadToolConfig, type ToolId, type ToolConfig } from "../../src/integrations/tools/toolConfig.js";
import type { ToolRunner } from "../../src/integrations/tools/toolRunner.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { pollFor } from "../helpers/poll.js";

let prevDropEnabled: string | undefined;
beforeAll(() => {
  prevDropEnabled = process.env.DFIR_DROP_ENABLED;
  process.env.DFIR_DROP_ENABLED = "off";
});
afterAll(() => {
  if (prevDropEnabled === undefined) delete process.env.DFIR_DROP_ENABLED;
  else process.env.DFIR_DROP_ENABLED = prevDropEnabled;
});

/** One informational Chainsaw hit on System 6011: the machine says it was renamed. */
const RENAME_EXPORT = JSON.stringify([
  {
    group: "Sigma",
    kind: "individual",
    name: "Computer Name Changed",
    level: "info",
    timestamp: "2026-06-01T12:00:00Z",
    document: {
      kind: "evtx",
      path: "C:\\Windows\\System32\\winevt\\Logs\\System.evtx",
      data: {
        Event: {
          System: {
            Provider: { "#attributes": { Name: "EventLog" } },
            EventID: 6011,
            Channel: "System",
            Computer: "NEW-HOST",
            EventRecordID: 41,
            TimeCreated: { "#attributes": { SystemTime: "2026-06-01T12:00:00Z" } },
          },
          EventData: { Data: ["OLD-HOST", "NEW-HOST"] },
        },
      },
    },
  },
]);

const INFO: ForensicEvent = {
  id: "info-only",
  timestamp: "2026-05-30T10:00:00Z",
  description: "Logon info-only @ OLD-HOST",
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: ["0001_first.json"],
  asset: "OLD-HOST",
  assetRecord: "OLD-HOST",
};

async function harness() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-rename-undo-")));
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const dropStatusStore = new DropStatusStore(cases);
  const importLock = new ImportLock();
  const runner: ToolRunner = async (_binary, args) => {
    if (args.includes("--version")) return { stdout: "chainsaw 2.9.0", stderr: "", code: 0 };
    await writeFile(args[args.indexOf("--output") + 1], RENAME_EXPORT, "utf8");
    return { stdout: "", stderr: "", code: 0 };
  };
  const rules = await mkdtemp(join(tmpdir(), "dfir-rename-rules-"));
  await writeFile(join(rules, "a.yml"), "title: x", "utf8");
  const cfg = loadToolConfig("chainsaw", {
    DFIR_TOOL_CHAINSAW_BINARY: "/opt/chainsaw",
    DFIR_TOOL_CHAINSAW_RULES: rules,
    DFIR_TOOL_CHAINSAW_DEFINITIONS: join(rules, "a.yml"),
  })!;
  const app = createApp(cases, {
    pipeline: buildRuntimePipeline({
      stateStore,
      store: cases,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    }),
    stateStore,
    superTimelineStore,
    importUndoStore: new ImportUndoStore(cases),
    importLock,
    forensicGateControlStore: new ForensicGateControlStore(cases),
    toolRunner: runner,
    loadToolConfigs: () => new Map<ToolId, ToolConfig>([["chainsaw", cfg]]),
    dropStatusStore,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  // A row only the raw record holds, under the former name: nothing in the forensic timeline moves.
  await superTimelineStore.append("c1", [INFO]);
  const dropDir = join(cases.caseDir("c1"), "drop");
  await mkdir(dropDir, { recursive: true });

  const settled = () => importLock.runExclusive("c1", async () => undefined);
  const host = async () => (await superTimelineStore.get("c1", "info-only"))?.asset;
  const renames = async () => (await stateStore.load("c1")).hostRenames ?? [];
  const nextUndo = async () => (await request(app).get("/cases/c1/import/undo-stack")).body.nextUndo;
  /** The import taught the rename, moved the raw row, and Undo takes both back. */
  const expectUndoable = async () => {
    await settled();
    expect(await renames()).toHaveLength(1);
    expect(await host()).toBe("NEW-HOST");
    expect((await stateStore.load("c1")).forensicTimeline).toEqual([]);
    expect(await nextUndo()).toBeTruthy();
    const undo = await request(app).post("/cases/c1/import/undo").send({});
    expect(undo.status, JSON.stringify(undo.body)).toBe(200);
    expect(await host()).toBe("OLD-HOST");
    expect(await renames()).toEqual([]);
  };
  return { app, cases, dropDir, dropStatusStore, expectUndoable, renames };
}

const EVTX_MAGIC = Buffer.from([0x45, 0x6c, 0x66, 0x46, 0x69, 0x6c, 0x65, 0x00]);

describe("an import that only teaches a host rename can be undone (#4085)", () => {
  it("through the Import button", async () => {
    const h = await harness();
    const res = await request(h.app)
      .post("/cases/c1/import")
      .send({ text: RENAME_EXPORT, filename: "chainsaw.json" });
    expect(res.status, JSON.stringify(res.body)).toBeLessThan(300);
    // 202: wait for the import to reach the case, then expectUndoable waits out its section.
    await pollFor("the rename", async () => ((await h.renames()).length ? true : null));
    await h.expectUndoable();
  });

  it("through a manual tool run", async () => {
    const h = await harness();
    await writeFile(join(h.cases.caseDir("c1"), "drop", "System.evtx"), EVTX_MAGIC);
    const res = await request(h.app).post("/cases/c1/tools/chainsaw/run").send({ path: "drop/System.evtx" });
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    await h.expectUndoable();
  });

  it("through Run tools on a dropped file", async () => {
    const h = await harness();
    await writeFile(join(h.dropDir, "System.evtx"), EVTX_MAGIC);
    await h.dropStatusStore.record("c1", {
      dropPath: h.dropDir,
      imported: [],
      failed: [],
      pendingRawInputs: [
        { relpath: "System.evtx", ext: ".evtx", suggestedTool: "chainsaw", configured: true },
      ],
    });
    const res = await request(h.app).post("/cases/c1/drop/run-pending").send({});
    expect(res.body.ran, JSON.stringify(res.body)).toBe(1);
    await h.expectUndoable();
  });
});
