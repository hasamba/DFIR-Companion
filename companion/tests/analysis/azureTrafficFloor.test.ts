import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import { parseAzureTraffic } from "../../src/analysis/azureTrafficFile.js";
import { floorApplies, floorKept } from "../../src/analysis/ingest/azureTrafficOverflow.js";
import type { InvestigationState, Severity } from "../../src/analysis/stateTypes.js";
import { egressRow, jsonl, netRow, pub } from "../helpers/azureTrafficFixtures.js";

// #3757: the minimum-severity floor's "does this import grade at all" decision read the kept rows only,
// while the over-cap path read kept + over-cap. With a tagger-raised flow (own grade Info) in the one kept
// slot and the importer's own Medium flow past the cap, the kept side said "ungraded, import everything"
// and a High row got through a Critical floor. Synthetic data only: 10.x and RFC 5737 addresses.

const grader = createPreGrader(
  compileRuleset({
    watched_peer: {
      any: [{ field: "dstIp", equals: "203.0.113.50" }],
      severity: "High",
      tags: ["watched"],
    },
  }),
);
const MIB = 1024 ** 2;

/** One rule-raised flow (own Info, oldest), one own-Medium egress flow, one ordinary flow. */
const FILE = jsonl([
  egressRow([pub("203.0.113.50", 1000, 500)], { FlowStartTime: "2026-01-10T02:01:00.000Z" }),
  egressRow([pub("198.51.100.7", 150 * MIB, 0)], { FlowStartTime: "2026-01-10T02:02:00.000Z" }),
  netRow({ DestIp: "10.20.3.1", FlowStartTime: "2026-01-10T02:03:00.000Z" }),
]);

async function withCap<T>(cap: string, fn: () => Promise<T>): Promise<T> {
  const prev = process.env.DFIR_MAX_EVENTS;
  process.env.DFIR_MAX_EVENTS = cap;
  try {
    return await fn();
  } finally {
    if (prev === undefined) delete process.env.DFIR_MAX_EVENTS;
    else process.env.DFIR_MAX_EVENTS = prev;
  }
}

async function importWith(minSeverity: Severity) {
  const root = await mkdtemp(join(tmpdir(), "dfir-nta-floor-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const superTimelineStore = new SuperTimelineStore(cases);
  const pipeline = new AnalysisPipeline({
    stateStore: new StateStore(cases),
    cloudRecordStore: new CloudRecordStore(cases),
    superTimelineStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const state = await withCap("1", () =>
    runInImportPreGrade(grader, () =>
      pipeline.importAzureTraffic("c1", FILE, {
        label: "t1.jsonl",
        idPrefix: "t1",
        importedAt: "2026-03-02T00:00:00Z",
        minSeverity,
      }),
    ),
  );
  const superRows = (await superTimelineStore.collect("c1", (e) => e)).filter((e) =>
    e.sources?.includes("Azure traffic analytics"),
  );
  return { state, superRows };
}

const lastNote = (s: InvestigationState): string => s.timeline[s.timeline.length - 1]?.description ?? "";

describe("the traffic analytics floor reads one row set (#3757)", () => {
  it("the fixture puts the rule-raised flow in the kept slot and the own-graded flow past the cap", async () => {
    const r = await runInImportPreGrade(grader, () => parseAzureTraffic(FILE, { maxEvents: 1 }));
    expect(r.events.map((e) => [e.dstIp, e.severity, e.taggerRaisedFrom])).toEqual([
      ["203.0.113.50", "High", "Info"],
    ]);
    expect(r.overflow.find((e) => e.dstIp === "198.51.100.7")?.severity).toBe("Medium");
    expect(r.overflow.find((e) => e.dstIp === "10.20.3.1")?.severity).toBe("Info");
  });

  it("a Critical floor holds the rule-raised High flow back, and the note says why", async () => {
    const { state, superRows } = await importWith("Critical");
    expect(state.forensicTimeline.some((e) => e.dstIp === "203.0.113.50")).toBe(false);
    expect(superRows).toHaveLength(0); // the Info over-cap group is under the floor too
    expect(lastNote(state)).toContain("1 event(s) below the severity floor");
  });

  it("a High floor keeps the rule-raised High flow", async () => {
    const { state } = await importWith("High");
    expect(state.forensicTimeline.find((e) => e.dstIp === "203.0.113.50")?.severity).toBe("High");
  });
});

describe("floorApplies / floorKept", () => {
  const raised = { severity: "High" as const, taggerRaisedFrom: "Info" as const };
  const info = { severity: "Info" as const };
  const medium = { severity: "Medium" as const };

  it("decides on kept and over-cap rows together", () => {
    expect(floorApplies([raised], [medium, info], "Critical")).toBe(true);
    expect(floorKept([raised], [medium, info], "Critical")).toEqual([]);
  });

  it("a rule hit alone still leaves an all-Info import unfloored (the shared rule, unchanged)", () => {
    expect(floorApplies([raised], [info], "Critical")).toBe(false);
    expect(floorKept([raised], [info], "Critical")).toEqual([raised]);
  });

  it("no floor or an Info floor never applies", () => {
    expect(floorApplies([medium], [], undefined)).toBe(false);
    expect(floorApplies([medium], [], "Info")).toBe(false);
  });
});
