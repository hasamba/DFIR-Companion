import { describe, it, expect, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { createImportDebugRecorder } from "../../src/analysis/importDebug.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";
import { everyMinutes, fortiFail, syslogFail, syslogInfo } from "../helpers/logLedgerFixtures.js";
import { awsFlowLine } from "../helpers/flowLogFixtures.js";

// #3294 AC7 and AC11 through the pipeline with a real record ledger on a temp case: a record a floor or
// the cap dropped is not marked seen, and a ledger write failure after the save never fails the import.

async function makePipeline() {
  const root = await mkdtemp(join(tmpdir(), "dfir-logledger-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const cloudRecordStore = new CloudRecordStore(cases);
  const pipeline = new AnalysisPipeline({
    stateStore: new StateStore(cases),
    cloudRecordStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  return { pipeline, cloudRecordStore };
}

const opts = (idPrefix: string) => ({
  label: `${idPrefix}.log`,
  idPrefix,
  importedAt: "2026-03-02T00:00:00Z",
});
const lastNote = (s: InvestigationState): string => s.timeline[s.timeline.length - 1]?.description ?? "";

describe("AC7: a record dropped by the floor or the cap is not marked seen (#3294)", () => {
  const MIXED = [
    ...everyMinutes(10, 11, 10, (h, m) => syslogInfo(h, m)),
    ...everyMinutes(10, 11, 10, (h, m) => syslogFail(h, m)),
  ].join("\n");

  it("severity floor: the Info lines it dropped are new on a later import", async () => {
    const { pipeline } = await makePipeline();
    const first = await pipeline.importSyslog("c1", MIXED, { ...opts("s1"), minSeverity: "Low" });
    expect(first.forensicTimeline.every((e) => e.severity !== "Info")).toBe(true);
    const second = await pipeline.importSyslog("c1", MIXED, opts("s2"));
    // Only the 6 failures the first import kept are duplicates; the 6 floored Info lines come in now.
    expect(lastNote(second)).toContain("6 duplicate record(s) skipped");
    expect(second.forensicTimeline.some((e) => e.description.includes("session opened"))).toBe(true);
  });

  it("event cap: the group the cap dropped is new on a later import", async () => {
    const { pipeline } = await makePipeline();
    await pipeline.importSyslog("c1", MIXED, { ...opts("s1"), syslog: { maxEvents: 1 } });
    const second = await pipeline.importSyslog("c1", MIXED, opts("s2"));
    expect(lastNote(second)).toContain("6 duplicate record(s) skipped");
    expect(second.forensicTimeline.some((e) => e.description.includes("session opened"))).toBe(true);
  });
});

describe("the caller of an ssh line is stored on the case row (#4204)", () => {
  const ssh = "Failed password for dana from 203.0.113.10 port 41000 ssh2";
  const line = `<38>1 2026-03-01T10:00:00Z web01 sshd 9 - - ${ssh}`;
  const journal = { __REALTIME_TIMESTAMP: "1772359200000000", MESSAGE: ssh, SYSLOG_IDENTIFIER: "sshd" };
  const sentinel = {
    TimeGenerated: "2026-03-01T10:00:00Z",
    Computer: "web01",
    Facility: "auth",
    ProcessName: "sshd",
    SyslogMessage: ssh,
    Type: "Syslog",
  };
  type Pipeline = Awaited<ReturnType<typeof makePipeline>>["pipeline"];
  const imports: Record<string, (p: Pipeline) => Promise<InvestigationState>> = {
    syslog: (p) => p.importSyslog("c1", line, opts("s1")),
    journald: (p) => p.importJournald("c1", JSON.stringify(journal), opts("j1")),
    sentinel: (p) => p.importSentinelLinux("c1", JSON.stringify(sentinel), opts("l1")),
    fortigate: (p) => p.importFirewall("c1", line, { ...opts("f1"), kind: "fortigate" }),
  };
  it.each(Object.entries(imports))("%s", async (_name, run) => {
    const { pipeline } = await makePipeline();
    const { forensicTimeline } = await run(pipeline);
    expect(forensicTimeline.map((e) => e.canonical?.labelAddresses)).toEqual([
      [{ address: "203.0.113.10", role: "source" }],
    ]);
  });
});

describe("#3361: an AWS VPC flow record the cap dropped is not marked seen", () => {
  // Two hourly groups of two records each; a cap of one event keeps only one group.
  const FILE = [awsFlowLine(5, 100), awsFlowLine(6, 100), awsFlowLine(65, 100), awsFlowLine(66, 100)].join(
    "\n",
  );

  it("only the kept group's records are duplicates on a later import", async () => {
    const { pipeline } = await makePipeline();
    await pipeline.importAwsFlowLog("c1", FILE, { ...opts("v1"), awsFlowLog: { maxEvents: 1 } });
    const second = await pipeline.importAwsFlowLog("c1", FILE, opts("v2"));
    expect(lastNote(second)).toContain("2 duplicate record(s) skipped");
  });

  it("the same file twice: every record is a duplicate and the import says so", async () => {
    const { pipeline } = await makePipeline();
    await pipeline.importAwsFlowLog("c1", FILE, opts("v1"));
    const second = await pipeline.importAwsFlowLog("c1", FILE, opts("v2"));
    expect(lastNote(second)).toContain("4 duplicate record(s) skipped");
  });
});

describe("AC11: a ledger write failure after the save (#3294)", () => {
  it("is recorded on the import's debug record and does not fail the import", async () => {
    const { pipeline, cloudRecordStore } = await makePipeline();
    vi.spyOn(cloudRecordStore, "commit").mockRejectedValue(new Error("disk full")); // the retry fails too (#3778)
    const debug = createImportDebugRecorder();
    const file = everyMinutes(10, 11, 10, (h, m) => fortiFail(h, m)).join("\n");
    const state = await pipeline.importFirewall("c1", file, { ...opts("f1"), kind: "fortigate", debug });
    expect(state.forensicTimeline.length).toBeGreaterThan(0);
    expect(debug.summary().observations?.record_ledger_write_failed).toBe(1);
  });
});

describe("without a record ledger (#3294)", () => {
  it("imports exactly as before: no provenance, no duplicate note", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-logledger-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const pipeline = new AnalysisPipeline({
      stateStore: new StateStore(cases),
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const file = everyMinutes(10, 11, 10, (h, m) => fortiFail(h, m)).join("\n");
    await pipeline.importFirewall("c1", file, { ...opts("f1"), kind: "fortigate" });
    const again = await pipeline.importFirewall("c1", file, { ...opts("f2"), kind: "fortigate" });
    expect(again.forensicTimeline.every((e) => e.sourceRecords === undefined)).toBe(true);
    expect(lastNote(again)).not.toContain("duplicate");
  });
});
