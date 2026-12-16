import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";
import { everyMinutes, fortiFail } from "../helpers/logLedgerFixtures.js";

// #3587: "saved" is an import's commit point for every importer, not only the batched one (#3583).
// A failure after the save (the dashboards' notice) or a write that committed and then lost its
// reply keeps the import: it reports success, so nothing re-imports it. A write that did not commit,
// or whose outcome cannot be checked, still fails the import as before.

const NOTE = /import: \d+ event\(s\) from \d+ line\(s\)/;
const RCLONE_NOTE = /^rclone\/MEGAsync import:/;
const RCLONE_LOG = `2026/01/02 09:00:00 INFO  : rclone v1.65.0 starting
2026/01/02 09:00:01 INFO  : docs/report.pdf: Copied (new)
2026/01/02 09:00:02 INFO  : docs/salaries.xlsx: Copied (replaced existing)
`;

let dir: string;
let stateStore: StateStore;
let cloudRecordStore: CloudRecordStore;
let warnings: string[];

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-commit-point-"));
  const cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  cloudRecordStore = new CloudRecordStore(cases);
  warnings = [];
  vi.spyOn(getServerLogger(), "warn").mockImplementation((msg: string) => {
    warnings.push(msg);
  });
});

afterEach(async () => {
  vi.restoreAllMocks();
  await rm(dir, { recursive: true, force: true });
});

function makePipeline(
  o: {
    incremental?: boolean;
    onState?: (s: InvestigationState) => void;
    onStateChanged?: (caseId: string) => void;
  } = {},
): AnalysisPipeline {
  return new AnalysisPipeline({
    stateStore,
    cloudRecordStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    ...(o.incremental ? { incrementalMerge: true } : {}),
    ...(o.onState ? { onState: o.onState } : {}),
    ...(o.onStateChanged ? { onStateChanged: o.onStateChanged } : {}),
  });
}

const firewallFile = (fromHour = 10) =>
  everyMinutes(fromHour, fromHour + 1, 10, (h, m) => fortiFail(h, m)).join("\n");

function importFirewall(p: AnalysisPipeline, idPrefix = "f1", fromHour = 10) {
  return p.importFirewall("c1", firewallFile(fromHour), {
    label: `${idPrefix}.log`,
    idPrefix,
    importedAt: `2026-03-02T0${fromHour - 9}:00:00Z`,
    kind: "fortigate",
  });
}

const noteCount = async (re: RegExp) =>
  (await stateStore.load("c1")).timeline.filter((t) => re.test(t.description)).length;

const hasNote = (s: InvestigationState | string, re: RegExp) =>
  typeof s !== "string" && s.timeline.some((t) => re.test(t.description));

// Fault the write carrying `re`'s note: "before" fails without writing, "after" writes and then fails.
function faultWrite(
  method: "save" | "saveFullForMerge" | "mergeApply",
  when: "before" | "after",
  msg: string,
  re = NOTE,
) {
  const real = (StateStore.prototype[method] as (...a: unknown[]) => Promise<unknown>).bind(stateStore);
  return vi.spyOn(stateStore, method as "save").mockImplementation((async (...args: unknown[]) => {
    const first = args[0] as InvestigationState | string;
    const state = typeof first === "string" ? (args[1] as { overview: InvestigationState }).overview : first;
    if (!hasNote(state, re)) return real(...args);
    if (when === "after") await real(...args);
    throw new Error(msg);
  }) as never);
}

async function seedIndexedCase(): Promise<void> {
  await importFirewall(makePipeline({ incremental: true }), "f0", 12);
}

describe("pipeline merge: a write that committed and then lost its reply keeps the import (#3587)", () => {
  it("full path (saveFullForMerge)", async () => {
    const write = faultWrite("saveFullForMerge", "after", "worker reply lost");
    const commit = vi.spyOn(cloudRecordStore, "commit");
    const state = await importFirewall(makePipeline({ incremental: true }));
    expect(write).toHaveBeenCalled();
    expect(state.forensicTimeline.length).toBeGreaterThan(0);
    expect(await noteCount(NOTE)).toBe(1);
    expect(warnings.some((w) => /worker reply lost.*it committed/.test(w))).toBe(true);
    expect(commit).toHaveBeenCalled(); // the record ledger was settled
  });

  it("incremental path (mergeApply)", async () => {
    await seedIndexedCase();
    const write = faultWrite("mergeApply", "after", "worker reply lost");
    const commit = vi.spyOn(cloudRecordStore, "commit");
    await importFirewall(makePipeline({ incremental: true }));
    expect(write).toHaveBeenCalled();
    expect(await noteCount(NOTE)).toBe(2); // the seed's and this import's, once each
    expect(commit).toHaveBeenCalled();
  });
});

describe("a write that did not commit, or cannot be checked, still fails the import (#3587)", () => {
  it("a full save that failed without committing rejects", async () => {
    faultWrite("saveFullForMerge", "before", "disk I/O error");
    await expect(importFirewall(makePipeline({ incremental: true }))).rejects.toThrow(/disk I\/O error/);
    expect(await noteCount(NOTE)).toBe(0);
  });

  it("an incremental write that failed without committing rejects", async () => {
    await seedIndexedCase();
    faultWrite("mergeApply", "before", "disk I/O error");
    await expect(importFirewall(makePipeline({ incremental: true }))).rejects.toThrow(/disk I\/O error/);
    expect(await noteCount(NOTE)).toBe(1);
  });

  it("a write whose outcome cannot be checked rejects with the write's error", async () => {
    faultWrite("saveFullForMerge", "after", "worker reply lost");
    vi.spyOn(stateStore, "loadOverviewWithoutIocs").mockRejectedValue(new Error("database is locked"));
    await expect(importFirewall(makePipeline({ incremental: true }))).rejects.toThrow(/worker reply lost/);
  });
});

describe("a notice that throws after the save keeps the import (#3587)", () => {
  const throwOnNote = (s: InvestigationState) => {
    if (hasNote(s, NOTE)) throw new Error("notice failed");
  };

  it("minimal wiring: onState throws after a good save", async () => {
    const commit = vi.spyOn(cloudRecordStore, "commit");
    const state = await importFirewall(makePipeline({ onState: throwOnNote }));
    expect(hasNote(state, NOTE)).toBe(true);
    expect(await noteCount(NOTE)).toBe(1);
    expect(warnings.some((w) => /saved; its notice failed: notice failed — the import is kept/.test(w))).toBe(
      true,
    );
    expect(commit).toHaveBeenCalled();
  });

  it("minimal wiring: a save that committed and then failed", async () => {
    faultWrite("save", "after", "worker reply lost");
    await importFirewall(makePipeline());
    expect(await noteCount(NOTE)).toBe(1);
  });

  it("pipeline merge, incremental path: the case-changed notice throws", async () => {
    await seedIndexedCase();
    const apply = vi.spyOn(stateStore, "mergeApply");
    const p = makePipeline({
      incremental: true,
      onStateChanged: () => {
        throw new Error("notice failed");
      },
    });
    await importFirewall(p);
    expect(apply).toHaveBeenCalled();
    expect(await noteCount(NOTE)).toBe(2);
  });
});

describe("hand-saved endpoint importers keep a saved import too (#3587)", () => {
  const rclone = (p: AnalysisPipeline) =>
    p.importRclone("c1", RCLONE_LOG, {
      label: "rclone.log",
      idPrefix: "r1",
      importedAt: "2026-03-02T00:00:00Z",
    });

  it("rclone: a save that committed and then failed", async () => {
    faultWrite("save", "after", "worker reply lost", RCLONE_NOTE);
    const state = await rclone(makePipeline());
    expect(hasNote(state, RCLONE_NOTE)).toBe(true);
    expect(await noteCount(RCLONE_NOTE)).toBe(1);
  });

  it("rclone: the notice throws after the save", async () => {
    await rclone(
      makePipeline({
        onState: () => {
          throw new Error("notice failed");
        },
      }),
    );
    expect(await noteCount(RCLONE_NOTE)).toBe(1);
  });

  it("rclone: a save that failed without committing rejects", async () => {
    faultWrite("save", "before", "disk I/O error", RCLONE_NOTE);
    await expect(rclone(makePipeline())).rejects.toThrow(/disk I\/O error/);
    expect(await noteCount(RCLONE_NOTE)).toBe(0);
  });
});
