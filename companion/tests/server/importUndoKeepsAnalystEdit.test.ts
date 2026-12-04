import { describe, it, expect } from "vitest";
import type { Express } from "express";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { pollFor, POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #3352: an Attack Path the analyst saves while an import holds the case, or after it finished,
// survives Undo of that import; the import's rows are still taken back, and Redo still works.

const hit = (ts: string, image: string) => ({
  group: "Sigma",
  kind: "individual",
  document: {
    kind: "evtx",
    path: "Sysmon.evtx",
    data: {
      Event: {
        System: {
          Provider: { "#attributes": { Name: "Microsoft-Windows-Sysmon" } },
          EventID: 1,
          Channel: "Microsoft-Windows-Sysmon/Operational",
          Computer: "WIN-HOST01.example.test",
          TimeCreated: { "#attributes": { SystemTime: ts } },
        },
        EventData: {
          UtcTime: ts.replace("T", " ").replace("Z", ""),
          Image: image,
          CommandLine: `${image} -x`,
          ParentImage: "C:\\Windows\\explorer.exe",
        },
      },
    },
  },
  rule: { name: "Rule high", level: "high", tags: ["attack.execution"] },
  timestamp: ts,
});

const FILE = {
  filename: "hunt.json",
  text: JSON.stringify([hit("2023-01-02T10:00:00.000Z", "C:\\Users\\Public\\evil.exe")]),
};

/** Pauses the import inside its section: after the baseline, before the undo checkpoint is pushed. */
class GatedImportMetaStore extends ImportMetaStore {
  gate: Promise<void> | null = null;
  entered: (() => void) | null = null;
  override async record(...args: Parameters<ImportMetaStore["record"]>) {
    this.entered?.();
    if (this.gate) await this.gate;
    return super.record(...args);
  }
}

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-3352-undo-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const importMetaStore = new GatedImportMetaStore(store);
  const importLock = new ImportLock();
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, {
    pipeline,
    stateStore,
    importMetaStore,
    importLock,
    importUndoStore: new ImportUndoStore(store, 5),
    superTimelineStore: new SuperTimelineStore(store),
    forensicGateControlStore: new ForensicGateControlStore(store),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, stateStore, importMetaStore, importLock };
}

async function canUndo(app: Express): Promise<void> {
  await pollFor("the import's undo checkpoint", async () => {
    const res = await request(app).get("/cases/c1/import/undo-stack");
    return res.body.canUndo ? true : undefined;
  });
}

async function saveAttackPath(app: Express, text: string): Promise<void> {
  const res = await request(app).put("/cases/c1/attack-path").send({ attackerPath: text });
  expect(res.status).toBe(200);
}

describe("#3352 — Undo of an import keeps the analyst's Attack Path", () => {
  it(
    "keeps an edit saved while the import held the case, and Redo brings the import back",
    async () => {
      const { app, stateStore, importMetaStore, importLock } = await makeApp();
      let open!: () => void;
      importMetaStore.gate = new Promise<void>((r) => (open = r));
      const inside = new Promise<void>((r) => (importMetaStore.entered = r));
      expect((await request(app).post("/cases/c1/import").send(FILE)).status).toBe(202);
      await inside;
      expect(importLock.isBusy("c1")).toBe(true); // the import's section is still held
      await saveAttackPath(app, "analyst path (during)");
      open();
      await canUndo(app);
      expect((await stateStore.load("c1")).forensicTimeline).toHaveLength(1);

      expect((await request(app).post("/cases/c1/import/undo")).status).toBe(200);
      const undone = await stateStore.load("c1");
      expect(undone.forensicTimeline).toHaveLength(0);
      expect(undone.attackerPath).toBe("analyst path (during)");
      expect(undone.analystEdits?.attackerPath?.editedBy).toBeTruthy();

      expect((await request(app).post("/cases/c1/import/redo")).status).toBe(200);
      const redone = await stateStore.load("c1");
      expect(redone.forensicTimeline).toHaveLength(1);
      expect(redone.attackerPath).toBe("analyst path (during)");
      expect(redone.analystEdits?.attackerPath).toEqual(undone.analystEdits?.attackerPath);
    },
    POLL_TIMEOUT_MS * 2,
  );

  it(
    "keeps an edit saved after the import finished",
    async () => {
      const { app, stateStore } = await makeApp();
      expect((await request(app).post("/cases/c1/import").send(FILE)).status).toBe(202);
      await canUndo(app);
      await saveAttackPath(app, "analyst path (after)");

      expect((await request(app).post("/cases/c1/import/undo")).status).toBe(200);
      const undone = await stateStore.load("c1");
      expect(undone.forensicTimeline).toHaveLength(0);
      expect(undone.attackerPath).toBe("analyst path (after)");
      expect(undone.analystEdits?.attackerPath).toBeDefined();
    },
    POLL_TIMEOUT_MS * 2,
  );
  it(
    "#3353: Redo brings the import's row back and keeps an edit saved between Undo and Redo",
    async () => {
      const { app, stateStore } = await makeApp();
      expect((await request(app).post("/cases/c1/import").send(FILE)).status).toBe(202);
      await canUndo(app);
      expect((await request(app).post("/cases/c1/import/undo")).status).toBe(200);
      expect((await stateStore.load("c1")).forensicTimeline).toHaveLength(0);
      await saveAttackPath(app, "analyst path (between)");
      const mark = (await stateStore.load("c1")).analystEdits?.attackerPath;
      expect(mark?.editedBy).toBeTruthy();

      expect((await request(app).post("/cases/c1/import/redo")).status).toBe(200);
      const redone = await stateStore.load("c1");
      expect(redone.forensicTimeline).toHaveLength(1);
      expect(redone.attackerPath).toBe("analyst path (between)");
      expect(redone.analystEdits?.attackerPath).toEqual(mark);
    },
    POLL_TIMEOUT_MS * 2,
  );
});
