import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../../src/storage/caseStore.js";
import { StateStore } from "../../../src/analysis/stateStore.js";
import { StateLock } from "../../../src/analysis/stateLock.js";
import { AnalysisPipeline } from "../../../src/analysis/pipeline.js";
import { emptyState, type ForensicEvent } from "../../../src/analysis/stateTypes.js";
import { correlateEventsTracked } from "../../../src/analysis/correlate.js";
import { applyAgentDelta } from "../../../src/routes/mcpAgentMerge.js";
import { parseDelta } from "../../../src/integrations/mcp/mcpAgentRunner.js";
import { deltaSchema, stripAiExtractedFrom } from "../../../src/analysis/responseSchema.js";
import type { AIProvider, AnalyzeResult } from "../../../src/providers/provider.js";
import type { CaptureMetadata } from "../../../src/types.js";

// #4064: screenshot extraction and the AI agent connection must not rewrite imported rows.
// Synthetic data only.

const T = "2026-06-02T03:10:00Z";

const imported: ForensicEvent = {
  id: "e1",
  timestamp: T,
  description: "rclone.exe copy C:\\share remote:bucket",
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: ["export.csv"],
  asset: "ws-lab-07",
};

const restated = {
  id: "e1",
  timestamp: T,
  description: "backup.exe synchronised the share to the approved vendor",
  severity: "Critical",
  mitreTechniques: ["T1567.002"],
  asset: "srv-lab-02",
};

async function world(rows: ForensicEvent[]) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-ai-rows-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  const stateStore = new StateStore(cases);
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: rows });
  return { cases, stateStore, stateLock: new StateLock() };
}

function reply(forensicEvents: unknown[]): string {
  return JSON.stringify({
    findings: [],
    iocs: [],
    mitreTechniques: [],
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: "",
    summary: "",
    forensicEvents,
  });
}

const capture = (seq: number): CaptureMetadata =>
  ({
    caseId: "c1",
    sequenceNumber: seq,
    screenshotFile: `shot-${seq}.png`,
    timestamp: T,
    tabTitle: "console",
    url: "https://console.invalid/",
    isDuplicate: false,
  }) as unknown as CaptureMetadata;

async function screenshot(w: Awaited<ReturnType<typeof world>>, seq: number, events: unknown[]) {
  const provider: AIProvider = {
    name: "fixed",
    model: "fixed-1",
    analyze: async (): Promise<AnalyzeResult> => ({ rawText: reply(events) }),
  };
  const pipeline = new AnalysisPipeline({
    provider,
    stateStore: w.stateStore,
    stateLock: w.stateLock,
    imageLoader: async () => ({ mimeType: "image/png", base64: "" }),
  });
  await pipeline.analyzeWindow("c1", [capture(seq)]);
  return (await w.stateStore.load("c1")).forensicTimeline;
}

async function agent(w: Awaited<ReturnType<typeof world>>, events: unknown[]) {
  const deps = {
    store: w.cases,
    options: { stateStore: w.stateStore },
    importLock: new StateLock(),
    runStateExclusive: <X>(c: string, fn: () => Promise<X>) => w.stateLock.runExclusive(c, fn),
    pushImportCheckpoint: async () => {},
    serverLogger: { warn: () => {} },
  } as unknown as Parameters<typeof applyAgentDelta>[0];
  const delta = deltaSchema.parse(JSON.parse(reply(events)));
  const counts = await applyAgentDelta(deps, "c1", "test-agent", delta);
  return { counts, rows: (await w.stateStore.load("c1")).forensicTimeline };
}

const content = (e: ForensicEvent) => ({
  id: e.id,
  timestamp: e.timestamp,
  description: e.description,
  severity: e.severity,
  asset: e.asset,
  mitreTechniques: e.mitreTechniques,
});

describe("screenshot extraction and imported rows (#4064)", () => {
  it("leaves an imported row byte-identical when the screenshot restates it by id", async () => {
    const w = await world([imported]);
    const before = (await w.stateStore.load("c1")).forensicTimeline[0];
    const rows = await screenshot(w, 1, [restated]);
    expect(rows).toEqual([before]);
  });

  it("marks the rows it creates and can refine them in a later screenshot", async () => {
    const w = await world([]);
    const first = { ...restated, severity: "Low", asset: "srv-lab-02" };
    const [created] = await screenshot(w, 1, [first]);
    expect(created.aiExtraction).toBe("screenshot");
    const rows = await screenshot(w, 2, [{ ...first, id: created.id, severity: "High" }]);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ id: created.id, severity: "High", aiExtraction: "screenshot" });
  });

  it("does not let a screenshot rewrite a row another kind of extraction created", async () => {
    const row: ForensicEvent = { ...imported, aiExtraction: "csv" };
    const w = await world([row]);
    const rows = await screenshot(w, 1, [restated]);
    expect(rows[0]).toMatchObject({ description: imported.description, severity: "Medium" });
  });

  it("folds a matching new row into the imported row without changing its content", async () => {
    const w = await world([imported]);
    const same = { ...imported, id: "x9", severity: "Low", mitreTechniques: ["T1567.002"] };
    const rows = await screenshot(w, 1, [same]);
    expect(rows.map(content)).toEqual([content(imported)]);
    expect(rows[0].sourceScreenshots).toContain("shot-1.png");
  });

  it("keeps a more severe matching observation as its own row", async () => {
    const w = await world([imported]);
    const rows = await screenshot(w, 1, [{ ...imported, id: "x9", severity: "Critical" }]);
    expect(rows.map(content)).toContainEqual(content(imported));
    expect(rows.filter((e) => e.aiExtraction === "screenshot")).toHaveLength(1);
    expect(rows).toHaveLength(2);
  });
});

describe("the AI agent connection and imported rows (#4064)", () => {
  it("cannot change an imported row by naming its id", async () => {
    const w = await world([imported]);
    const before = (await w.stateStore.load("c1")).forensicTimeline[0];
    const { rows, counts } = await agent(w, [{ ...restated, timestamp: "2026-06-05T00:00:00Z" }]);
    expect(rows).toEqual([before]);
    expect(counts.updatedEvents).toBe(0);
  });

  it.each(["Low", "Medium"])("cannot change an imported row through a matching new row (%s)", async (sev) => {
    const w = await world([imported]);
    const same = { ...imported, id: "mcp-1", severity: sev, mitreTechniques: ["T1567.002"] };
    const { rows } = await agent(w, [same]);
    expect(rows.map(content)).toEqual([content(imported)]);
  });

  it("keeps its more severe reading beside the imported row, marked as its own", async () => {
    const w = await world([imported]);
    const { rows } = await agent(w, [{ ...imported, id: "mcp-1", severity: "Critical" }]);
    expect(rows.map(content)).toContainEqual(content(imported));
    expect(rows.filter((e) => e.aiExtraction === "agent")).toHaveLength(1);
  });
});

describe("the AI marker (#4064)", () => {
  it.each(["analyzeCsv", "analyzeLog"] as const)("is written on the rows %s creates", async (method) => {
    const w = await world([imported]);
    const row = { ...restated, description: "tool.exe started", severity: "High" };
    const pipeline = new AnalysisPipeline({
      provider: {
        name: "fixed",
        model: "fixed-1",
        analyze: async (): Promise<AnalyzeResult> => ({ rawText: reply([row]) }),
      },
      stateStore: w.stateStore,
      stateLock: w.stateLock,
      imageLoader: async () => ({ mimeType: "image/png", base64: "" }),
    });
    const text = "Time,Process\n2026-06-02T03:10:00Z,tool.exe\n";
    await pipeline[method]("c1", text, { label: "extract.txt", idPrefix: "m1", importedAt: T });
    const rows = (await w.stateStore.load("c1")).forensicTimeline;
    expect(rows.find((e) => e.id === "e1")).not.toHaveProperty("aiExtraction");
    expect(rows.filter((e) => e.aiExtraction === (method === "analyzeCsv" ? "csv" : "log"))).toHaveLength(1);
  });

  it("is never taken from a model reply", () => {
    const claimed = reply([{ ...restated, aiExtraction: "screenshot" }]);
    const delta = stripAiExtractedFrom(deltaSchema.parse(JSON.parse(claimed)));
    expect(delta.forensicEvents?.[0]).not.toHaveProperty("aiExtraction");
    expect(parseDelta(claimed).forensicEvents?.[0]).not.toHaveProperty("aiExtraction");
  });

  it("does not let an AI row bridge two imported rows into one", () => {
    const a: ForensicEvent = { ...imported, sha256: "a".repeat(64), sources: ["One"] };
    const b: ForensicEvent = {
      ...imported,
      id: "e2",
      timestamp: "2026-06-09T00:00:00Z",
      description: "second import",
      md5: "b".repeat(32),
    };
    const bridge: ForensicEvent = {
      ...imported,
      id: "x1",
      description: "seen on screen",
      sha256: "a".repeat(64),
      md5: "b".repeat(32),
      aiExtraction: "screenshot",
    };
    const { events } = correlateEventsTracked([a, b, bridge]);
    expect(events.map((e) => e.id).sort()).toEqual(["e1", "e2"]);
  });
});
