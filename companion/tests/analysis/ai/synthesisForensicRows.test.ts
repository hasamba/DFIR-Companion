import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../../src/storage/caseStore.js";
import { StateStore } from "../../../src/analysis/stateStore.js";
import { StateLock } from "../../../src/analysis/stateLock.js";
import { AnalysisPipeline } from "../../../src/analysis/pipeline.js";
import { emptyState, type ForensicEvent } from "../../../src/analysis/stateTypes.js";
import type { AIProvider, AnalyzeResult } from "../../../src/providers/provider.js";
import type { Logger } from "../../../src/logging/logger.js";

// #4056: synthesis draws conclusions; it does not write evidence. A reply that carries timeline rows
// must leave the forensic timeline exactly as a reply without them does. Synthetic data only.

const imported: ForensicEvent = {
  id: "e1",
  timestamp: "2026-06-02T03:10:00Z",
  description: "rclone.exe copy C:\\share remote:bucket",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "ws-lab-07",
};

const restated = {
  id: "e1",
  timestamp: "2026-06-05T11:00:00Z",
  description: "backup.exe synchronised the share to the approved vendor",
  severity: "Low",
  mitreTechniques: ["T1567.002"],
  asset: "srv-lab-02",
};

const invented = {
  id: "e900",
  timestamp: "2026-06-02T04:00:00Z",
  description: "psexec.exe \\\\srv-lab-02 cmd.exe started by svc-lab",
  severity: "Critical",
  mitreTechniques: ["T1569.002"],
  asset: "srv-lab-02",
};

function reply(forensicEvents: unknown[] | undefined, cited: string[]): string {
  return JSON.stringify({
    findings: [
      {
        id: "f-model",
        severity: "High",
        title: "Data copied to remote storage",
        description: "rclone copied the share.",
        relatedIocs: [],
        mitreTechniques: [],
        relatedEventIds: cited,
        status: "open",
      },
    ],
    iocs: [],
    mitreTechniques: [],
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: "",
    summary: "Model summary",
    ...(forensicEvents ? { forensicEvents } : {}),
  });
}

async function synthesize(rawText: string, opts: { dryRun?: boolean } = {}) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-synth-rows-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  const stateStore = new StateStore(cases);
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: [imported] });
  const provider: AIProvider = {
    name: "fixed",
    model: "fixed-1",
    analyze: async (): Promise<AnalyzeResult> => ({ rawText }),
  };
  const warnings: string[] = [];
  const logger = {
    debug: () => {},
    info: () => {},
    warn: (m: string) => warnings.push(m),
    error: () => {},
  } as unknown as Logger;
  const pipeline = new AnalysisPipeline({
    provider,
    stateStore,
    stateLock: new StateLock(),
    logger,
    imageLoader: async () => ({ mimeType: "image/png", base64: "" }),
  });
  const returned = await pipeline.synthesize("c1", opts);
  return { state: await stateStore.load("c1"), returned, warnings };
}

describe("synthesis does not write forensic timeline rows (#4056)", () => {
  it("does not overwrite an imported row the reply restates", async () => {
    const control = await synthesize(reply(undefined, ["e1"]));
    const got = await synthesize(reply([restated], ["e1"]));

    expect(got.state.forensicTimeline[0]).toMatchObject({
      description: imported.description,
      severity: "High",
      timestamp: control.state.forensicTimeline[0].timestamp,
      mitreTechniques: [],
      asset: "ws-lab-07",
    });
    expect(got.state.forensicTimeline[0].revisions).toBeUndefined();
    expect(got.state.forensicTimeline).toEqual(control.state.forensicTimeline);
  });

  it("does not add a row no import produced, nor keep a citation of it", async () => {
    const control = await synthesize(reply(undefined, ["e1"]));
    const got = await synthesize(reply([invented], ["e1", "e900"]));

    expect(got.state.forensicTimeline.map((e) => e.id)).toEqual(["e1"]);
    expect(got.state.forensicTimeline).toEqual(control.state.forensicTimeline);
    const finding = got.state.findings.find((f) => f.title === "Data copied to remote storage");
    expect(finding?.relatedEventIds).toEqual(["e1"]);
  });

  it("logs how many rows it ignored, without the model's text", async () => {
    const got = await synthesize(reply([restated, invented], ["e1"]));
    const line = got.warnings.find((w) => w.includes("timeline row"));
    expect(line).toContain("2");
    expect(line).not.toContain("psexec");
    expect(line).not.toContain("backup.exe");
  });

  it("keeps the rows out of the unsaved second-opinion pass too", async () => {
    const got = await synthesize(reply([restated, invented], ["e1"]), { dryRun: true });

    expect(got.returned.forensicTimeline).toMatchObject([
      { id: "e1", description: imported.description, severity: "High" },
    ]);
  });

  it("still takes the conclusions when a reply row is malformed", async () => {
    const got = await synthesize(reply([{ id: "e901" }], ["e1"]));

    expect(got.state.findings.map((f) => f.title)).toContain("Data copied to remote storage");
    expect(got.state.forensicTimeline.map((e) => e.id)).toEqual(["e1"]);
  });
});
