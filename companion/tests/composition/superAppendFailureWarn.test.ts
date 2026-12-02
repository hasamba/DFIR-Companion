// #3183: a super-timeline append that throws during the demote capture or the paged import settle used to
// be swallowed with no log line. Both now WARN — the demote once per demote, the settle once per settle
// (not once per page) — naming the case, the row count and the error, never row contents.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { SCAN_PAGE_ROWS, type ForensicRowStore } from "../../src/analysis/forensicRows.js";
import { createImportDemote } from "../../src/composition/importDemote.js";
import { dualWriteAndTagPaged, type DualWriteDeps } from "../../src/routes/importSettlePaged.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

function ev(id: string, severity: ForensicEvent["severity"]): ForensicEvent {
  return {
    id,
    timestamp: "2026-05-02T10:00:00Z",
    description: `secret-content ${id} on WS-A`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: ["0001_security.evtx.jsonl"],
    sources: ["Sysmon"],
  };
}

let root: string;
let warn: ReturnType<typeof vi.spyOn>;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-super-append-warn-"));
  warn = vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
});

afterEach(async () => {
  vi.restoreAllMocks();
  await rm(root, { recursive: true, force: true });
});

const messages = (): string[] => warn.mock.calls.map(([m]: unknown[]) => String(m));

describe("demote capture failure (#3183)", () => {
  it("keeps the rows and warns once with the case, the count and the error", async () => {
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "alice", aiProvider: null });
    const stateStore = new StateStore(cases);
    const superStore = new SuperTimelineStore(cases);
    vi.spyOn(superStore, "append").mockRejectedValue(new Error("disk full"));
    const lock = new StateLock();
    const demote = createImportDemote({
      options: {
        stateStore,
        superTimelineStore: superStore,
        forensicGateControlStore: new ForensicGateControlStore(cases),
      },
      runStateExclusive: (caseId, fn) => lock.runExclusive(caseId, fn),
    });
    const state = await stateStore.load("c1");
    await stateStore.save({
      ...state,
      forensicTimeline: [ev("a", "Info"), ev("b", "Info"), ev("c", "High")],
    });

    expect(await demote.demoteForensic("c1")).toEqual([]);
    const ids = (await stateStore.load("c1")).forensicTimeline.map((e) => e.id).sort();
    expect(ids).toEqual(["a", "b", "c"]);

    const hits = messages().filter((m) => m.includes("super-timeline"));
    expect(hits).toHaveLength(1);
    expect(hits[0]).toContain("c1");
    expect(hits[0]).toContain("2 row(s)");
    expect(hits[0]).toContain("disk full");
    expect(hits[0]).not.toContain("secret-content");
    const call = warn.mock.calls.find(([m]: unknown[]) => String(m).includes("super-timeline"));
    expect(call?.[1]).toEqual({ caseId: "c1" });
  });
});

describe("paged settle append failure (#3183)", () => {
  function deps(total: number, append: () => Promise<number>, tagged: string[][]): DualWriteDeps {
    const rows = new Map(Array.from({ length: total }, (_, i) => [`r${i}`, ev(`r${i}`, "Info")]));
    const stateStore = {
      forensicRowsById: async (_caseId: string, ids: readonly string[]) =>
        ids.map((id, rowId) => ({ rowId, event: rows.get(id)! })),
    } as unknown as ForensicRowStore;
    return {
      stateStore,
      runStateExclusive: (_caseId, fn) => fn(),
      superTimelineStore: { append },
      autoTagImported: async (_caseId, added) => {
        tagged.push(added.map((e) => e.id));
      },
    };
  }

  it("warns once per settle with the failed row and page counts, and still tags every page", async () => {
    const total = SCAN_PAGE_ROWS + 3;
    const tagged: string[][] = [];
    const d = deps(total, () => Promise.reject(new Error("SQLITE_BUSY: database is locked")), tagged);
    const ids = Array.from({ length: total }, (_, i) => `r${i}`);

    const result = await dualWriteAndTagPaged(d, "c1", ids);
    expect(result.retained).toBe(0);
    expect(tagged.map((p) => p.length)).toEqual([SCAN_PAGE_ROWS, 3]);

    const hits = messages().filter((m) => m.includes("super-timeline"));
    expect(hits).toHaveLength(1);
    expect(hits[0]).toContain("c1");
    expect(hits[0]).toContain(`${total} row(s)`);
    expect(hits[0]).toContain("2 page(s)");
    expect(hits[0]).toContain("SQLITE_BUSY");
    expect(hits[0]).not.toContain("secret-content");
  });

  it("does not warn when every append succeeds", async () => {
    const d = deps(3, async () => 3, []);
    await dualWriteAndTagPaged(d, "c1", ["r0", "r1", "r2"]);
    expect(messages().filter((m) => m.includes("super-timeline"))).toEqual([]);
  });
});
