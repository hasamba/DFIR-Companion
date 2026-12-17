import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { preGradedPipeline } from "../../src/analysis/importPreGrade.js";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { TaggerStore } from "../../src/analysis/taggerStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { MockProvider } from "../../src/providers/provider.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { settleForensicImport, type SettleDeps } from "../../src/routes/importSettle.js";
import { createImportDemote } from "../../src/composition/importDemote.js";
import { autoTagNewEvents } from "../../src/analysis/taggerAuto.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import type { AppOptions } from "../../src/composition/appOptions.js";

// #3727: a whole-file Defender import kept DFIR_MAX_EVENTS groups, cut by grade, BEFORE the content
// tagger ran at the settle — so a row only a rule grades High (the importer and #3744 leave it Low), timed after a page of Low rows, was cut as
// Low and reached neither timeline. Through the import scope the rule grades it before the cut.
// Synthetic rows only.

const RULES = `office-child-ps:
  any:
    - { field: commandLine, contains: ['reportgen.exe -mode weekly'] }
  tags: ['office-child']
  mitre: ['T1059.001']
  severity: High
`;
const line = (i: number, file: string, cmd: string, parent: string, t: string) =>
  JSON.stringify({
    Timestamp: t,
    DeviceName: "ws01.example.test",
    ActionType: "ProcessCreated",
    FileName: file,
    FolderPath: `C:\\Windows\\System32\\${file}`,
    ProcessCommandLine: cmd,
    InitiatingProcessFileName: parent,
    AccountName: "user1",
    ReportId: i,
  });
const evidence = [
  ...[1, 2, 3].map((i) =>
    line(i, `svc${i}.exe`, `svc${i}.exe -run ${i}`, "cmd.exe", `2026-01-01T00:00:0${i}.000Z`),
  ),
  line(9, "reportgen.exe", "reportgen.exe -mode weekly-export", "WINWORD.EXE", "2026-01-02T00:00:00.000Z"),
].join("\n");

let root: string;
let stateStore: StateStore;
let superStore: SuperTimelineStore;
let tagsStore: TagsStore;
let taggerStore: TaggerStore;
let lock: StateLock;
let pipeline: AnalysisPipeline;
let gate: ForensicGateControlStore;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "settle-retag-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  stateStore = new StateStore(cases);
  superStore = new SuperTimelineStore(cases);
  tagsStore = new TagsStore(cases);
  await writeFile(join(root, "rules.yaml"), RULES);
  taggerStore = new TaggerStore(join(root, "user.yaml"), [join(root, "rules.yaml")]);
  lock = new StateLock();
  pipeline = new AnalysisPipeline({
    provider: new MockProvider("mock", "{}"),
    stateStore,
    stateLock: lock,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  gate = new ForensicGateControlStore(cases);
});
afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

const runExclusive = <T>(c: string, fn: () => Promise<T>) => lock.runExclusive(c, fn);

function deps(): SettleDeps {
  const options = {
    stateStore,
    superTimelineStore: superStore,
    forensicGateControlStore: gate,
  } as unknown as AppOptions;
  const demote = createImportDemote({ options, runStateExclusive: runExclusive });
  return {
    stateStore,
    runStateExclusive: runExclusive,
    superTimelineStore: superStore,
    autoTagImported: (c, added) =>
      autoTagNewEvents({ taggerStore, tagsStore, stateStore, runStateExclusive: runExclusive }, c, added),
    demoteForensic: demote.demoteForensic,
  };
}

async function importOnce(label: string, opts: { scoped: boolean; minSeverity?: "Medium" }) {
  const baseline = await captureImportBaseline(stateStore, "c1");
  try {
    const p = opts.scoped ? preGradedPipeline(pipeline, taggerStore)! : pipeline;
    await p.importMdeHunting("c1", evidence, {
      label,
      idPrefix: "1",
      importedAt: "2026-09-01T00:00:00Z",
      ...(opts.minSeverity ? { minSeverity: opts.minSeverity } : {}),
    });
    return await settleForensicImport(deps(), "c1", baseline, label);
  } finally {
    await releaseImportBaseline(stateStore, baseline);
  }
}

const ruleRow = async () =>
  (await stateStore.load("c1")).forensicTimeline.find((e) => e.commandLine?.includes("reportgen"));

describe("a whole-file import grades with the tagger before its cap and floor (#3727)", () => {
  beforeEach(() => {
    process.env.DFIR_MAX_EVENTS = "3";
  });
  afterEach(() => {
    delete process.env.DFIR_MAX_EVENTS;
  });

  it("without the scope the rule's row is cut at the cap and never reaches the timeline", async () => {
    await importOnce("a.json", { scoped: false });
    expect(await ruleRow()).toBeUndefined();
  });

  it("through the import scope it survives the cap at High, with its raw grade recorded", async () => {
    await importOnce("a.json", { scoped: true });
    const row = await ruleRow();
    expect(row).toMatchObject({ severity: "High", taggerRaisedFrom: "Low" });
    expect(row?.mitreTechniques).toContain("T1059.001");
    const state = await stateStore.load("c1");
    expect(state.timeline.map((t) => t.description).join(" ")).toContain("raise DFIR_MAX_EVENTS");
  });

  it("survives a Medium severity floor, and a re-import keeps it unrevised", async () => {
    await importOnce("a.json", { scoped: true, minSeverity: "Medium" });
    expect(await ruleRow()).toMatchObject({ severity: "High" });
    await importOnce("a-again.json", { scoped: true, minSeverity: "Medium" });
    const again = await ruleRow();
    expect(again).toMatchObject({ severity: "High", taggerRaisedFrom: "Low" });
    expect(again?.revisions).toBeUndefined();
  });
});
