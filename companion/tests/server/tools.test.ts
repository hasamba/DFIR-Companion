import { describe, it, expect } from "vitest";
import { mkdtemp, mkdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { loadToolConfig, type ToolId, type ToolConfig } from "../../src/integrations/tools/toolConfig.js";
import type { ToolRunner } from "../../src/integrations/tools/toolRunner.js";
import { pollFor } from "../helpers/poll.js";

// A canned yara config (stdout mode, rules set so runToolAgainstFile doesn't reject).
function yaraCfg(): Map<ToolId, ToolConfig> {
  const cfg = loadToolConfig("yara", {
    DFIR_TOOL_YARA_BINARY: "yara",
    DFIR_TOOL_YARA_RULES: "/rules/r.yar",
  })!;
  return new Map<ToolId, ToolConfig>([["yara", cfg]]);
}

// A stub runner that returns canned YARA output for a run and canned text for an update — never spawns.
const stubRunner: ToolRunner = async (binary) =>
  binary === "yara"
    ? { stdout: "EvilRule /x/a.bin\n0x10:$s: 4d 5a", stderr: "", code: 0 }
    : { stdout: "updated", stderr: "", code: 0 };

async function harness(opts: { withTools?: boolean; importLock?: ImportLock } = {}) {
  const root = await mkdtemp(join(tmpdir(), "dfir-tools-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const importUndoStore = new ImportUndoStore(store);
  const app = createApp(store, {
    pipeline,
    stateStore,
    importUndoStore,
    ...(opts.withTools ? { toolRunner: stubRunner, loadToolConfigs: yaraCfg } : {}),
    ...(opts.importLock ? { importLock: opts.importLock } : {}),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, store, stateStore };
}

describe("external tools routes (#211)", () => {
  it("GET /tools/status reflects configured tools", async () => {
    const { app } = await harness({ withTools: true });
    const r = await request(app).get("/tools/status");
    expect(r.status).toBe(200);
    expect(r.body.enabled).toBe(true);
    const yara = r.body.tools.find((t: { id: string }) => t.id === "yara");
    expect(yara.configured).toBe(true);
    expect(yara.importKind).toBe("yara");
    const snort = r.body.tools.find((t: { id: string }) => t.id === "snort");
    expect(snort.configured).toBe(false);
  });

  it("501s the run route when tools are not configured", async () => {
    const { app } = await harness({ withTools: false });
    const r = await request(app).post("/cases/c1/tools/yara/run").send({ path: "drop/a.bin" });
    expect(r.status).toBe(501);
  });

  it("runs a tool and flows its output through the import chain into state", async () => {
    const { app, store } = await harness({ withTools: true });
    await mkdir(join(store.caseDir("c1"), "drop"), { recursive: true });
    await writeFile(join(store.caseDir("c1"), "drop", "a.bin"), "sample");

    const r = await request(app).post("/cases/c1/tools/yara/run").send({ path: "drop/a.bin" });
    expect(r.status).toBe(200);
    expect(r.body.ok).toBe(true);
    expect(r.body.addedEvents).toBeGreaterThan(0);

    const state = await request(app).get("/cases/c1/state");
    expect(
      state.body.forensicTimeline.some((e: { description: string }) => /YARA: EvilRule/.test(e.description)),
    ).toBe(true);
  });

  it("a manual tool run pushes an undo checkpoint, and undo reverts the import", async () => {
    const { app, store } = await harness({ withTools: true });
    await mkdir(join(store.caseDir("c1"), "drop"), { recursive: true });
    await writeFile(join(store.caseDir("c1"), "drop", "a.bin"), "sample");

    await request(app).post("/cases/c1/tools/yara/run").send({ path: "drop/a.bin" });
    expect((await request(app).get("/cases/c1/state")).body.forensicTimeline.length).toBeGreaterThan(0);

    const stack = await request(app).get("/cases/c1/import/undo-stack");
    expect(stack.body.canUndo).toBe(true);
    expect(stack.body.nextUndo.label).toMatch(/Tool: yara/);

    const undo = await request(app).post("/cases/c1/import/undo").send({});
    expect(undo.status).toBe(200);
    expect((await request(app).get("/cases/c1/state")).body.forensicTimeline.length).toBe(0);
  });

  // #3340: the checkpoint is built inside the ingest's own import section. Another import that holds
  // the case while the tool run waits commits its rows before this run's baseline is taken, so Undo of
  // the tool run leaves them alone.
  it("undo of a tool run keeps another import's row that committed while the run waited", async () => {
    const importLock = new ImportLock();
    const { app, store, stateStore } = await harness({ withTools: true, importLock });
    await mkdir(join(store.caseDir("c1"), "drop"), { recursive: true });
    await writeFile(join(store.caseDir("c1"), "drop", "a.bin"), "sample");

    const release = await importLock.acquire("c1");
    const run = request(app)
      .post("/cases/c1/tools/yara/run")
      .send({ path: "drop/a.bin" })
      .then((r) => r);
    try {
      // The run has stored the tool's output and now waits for the held section.
      await pollFor(
        () => "the yara output to be recorded as an import",
        async () => {
          const log = await readFile(store.importsLogPath("c1"), "utf8").catch(() => "");
          return log.includes("a.bin.yara.out") || undefined;
        },
      );
      // The held import commits its own row inside its section.
      const held = await stateStore.load("c1");
      const foreign: ForensicEvent = {
        id: "foreign-3340",
        timestamp: "2026-06-01T00:00:00Z",
        description: "FOREIGN-3340",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      };
      await stateStore.save({ ...held, forensicTimeline: [...held.forensicTimeline, foreign] });
    } finally {
      release();
    }
    const r = await run;
    expect(r.status).toBe(200);
    expect(r.body.addedEvents).toBeGreaterThan(0);

    const stack = await request(app).get("/cases/c1/import/undo-stack");
    expect(stack.body.nextUndo.label).toMatch(/Tool: yara/);

    expect((await request(app).post("/cases/c1/import/undo").send({})).status).toBe(200);
    const descriptions = (await stateStore.load("c1")).forensicTimeline.map((e) => e.description);
    expect(descriptions).toContain("FOREIGN-3340");
    expect(descriptions.some((d) => /YARA: EvilRule/.test(d))).toBe(false);
  });

  it("rejects a path that escapes the case directory", async () => {
    const { app } = await harness({ withTools: true });
    const r = await request(app).post("/cases/c1/tools/yara/run").send({ path: "../../etc/passwd" });
    expect(r.status).toBe(400);
    expect(r.body.error).toMatch(/outside the case/i);
  });

  it("rejects an unknown tool id", async () => {
    const { app } = await harness({ withTools: true });
    const r = await request(app).post("/cases/c1/tools/bogus/run").send({ path: "drop/a.bin" });
    expect(r.status).toBe(400);
  });

  it("POST /tools/reconnect returns configured tools", async () => {
    const { app } = await harness({ withTools: true });
    const r = await request(app).post("/tools/reconnect").send({});
    expect(r.status).toBe(200);
    expect(r.body.ok).toBe(true);
    expect(r.body.enabled).toBe(true);
  });

  it("update-rules runs the tool's update command (no import)", async () => {
    // yara has no default update command → 400; suricata does. Build a suricata-configured harness.
    const root = await mkdtemp(join(tmpdir(), "dfir-tools-upd-"));
    const store = new CaseStore(root);
    const stateStore = new StateStore(store);
    const pipeline = buildRuntimePipeline({
      provider: undefined,
      synthesisProvider: undefined,
      stateStore,
      store,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    // Suricata has no DEFAULT update command (suricata-update is Linux-only) → configure one explicitly.
    const suricata = loadToolConfig("suricata", {
      DFIR_TOOL_SURICATA_BINARY: "suricata",
      DFIR_TOOL_SURICATA_UPDATE_CMD: "suricata-update",
    })!;
    const app = createApp(store, {
      pipeline,
      stateStore,
      toolRunner: stubRunner,
      loadToolConfigs: () => new Map<ToolId, ToolConfig>([["suricata", suricata]]),
    });
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });

    const r = await request(app).post("/cases/c1/tools/suricata/update-rules").send({});
    expect(r.status).toBe(200);
    expect(r.body.ok).toBe(true);
    expect(r.body.output).toMatch(/updated/);
    expect(r.body.exitCode).toBe(0); // #3175: the dashboard offers a case re-scan only on a clean exit

    // Without a configured update command, the route 400s (no silent Linux-only default).
    const noCmd = loadToolConfig("suricata", { DFIR_TOOL_SURICATA_BINARY: "suricata" })!;
    expect(noCmd.updateCommand).toBeUndefined();
  });
});
