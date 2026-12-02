import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { HostDuplicateDismissalStore } from "../../src/analysis/hostDuplicateDismissals.js";
import { emptyState } from "../../src/analysis/stateTypes.js";

// #3248 end to end: an import through the pipeline reads the case's Duplicate Hosts dismissals, so
// a bare ws01 the analyst called a different machine never folds into ws01.east on a shared hash.
const SHA = "c".repeat(64);
const sighting = (computer: string, at: string) =>
  JSON.stringify([
    {
      "@timestamp": at,
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: computer,
      event_id: 1,
      event_data: {
        Image: "C:\\Users\\alice\\Downloads\\tool.exe",
        CommandLine: "tool.exe",
        ParentImage: "C:\\Windows\\explorer.exe",
        Hashes: `SHA256=${SHA}`,
      },
    },
  ]);

let cases: CaseStore;
let stateStore: StateStore;
let dismissals: HostDuplicateDismissalStore;
let pipeline: AnalysisPipeline;

beforeEach(async () => {
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-pipedismiss-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  await stateStore.save(emptyState("c1"));
  dismissals = new HostDuplicateDismissalStore(cases);
  pipeline = new AnalysisPipeline({
    stateStore,
    superTimelineStore: new SuperTimelineStore(cases),
    stateLock: new StateLock(),
    hostDuplicateDismissalStore: dismissals,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
});

const importBoth = async () => {
  await pipeline.importSiem("c1", sighting("ws01.east.example.test", "2023-03-15T08:00:00.000Z"), {
    label: "east.json",
    idPrefix: "h1",
    importedAt: "2026-09-10T11:00:00Z",
  });
  await pipeline.importSiem("c1", sighting("ws01", "2023-03-15T13:00:00.000Z"), {
    label: "bare.json",
    idPrefix: "h2",
    importedAt: "2026-09-10T11:01:00Z",
  });
  return (await stateStore.load("c1")).forensicTimeline.filter((e) => e.sha256 === SHA);
};

describe("pipeline imports honour a Duplicate Hosts dismissal (#3248)", () => {
  it("without a dismissal the bare row folds into the FQDN row (today's join)", async () => {
    expect(await importBoth()).toHaveLength(1);
  });

  it("after the pair is dismissed, the two rows stay apart", async () => {
    await dismissals.append("c1", {
      canonical: "ws01.east.example.test",
      other: "ws01",
      dismissedAt: "2026-09-10T10:00:00Z",
      dismissedBy: "alice",
    });
    const rows = await importBoth();
    expect(rows.map((e) => e.asset).sort()).toEqual(["ws01", "ws01.east.example.test"]);
  });
});
