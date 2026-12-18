// #3778: a failed record-ledger write after the merge saved left the rows in the case with no ledger
// entries and said so only on the import's debug record, so the same file imported again doubled the
// rows with no word to anyone. It is now retried once, then reported in the case log.
import { describe, it, expect, afterEach, vi } from "vitest";
import { settleCloudRecords, type CloudRecordPlan } from "../../src/analysis/ingest/cloudRecordIngest.js";
import type { ImportContext } from "../../src/analysis/ingest/importContext.js";
import type { ImportDebugRecorder } from "../../src/analysis/importDebug.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";

const GROUP = "log-3:0123456789abcdef01234567";
const plan: CloudRecordPlan = {
  identities: [{ key: "log:k1", payloadHash: "h1", hashIdentified: false }],
  verdicts: { verdicts: ["new"], duplicates: 0, conflicts: 0 },
  members: [{ group: GROUP, ref: "log:k1", payloadHash: "h1" }],
};
const events = [{ sourceRecords: { group: GROUP, count: 1, refs: [] } }] as unknown as SiemEvent[];
const opts = { idPrefix: "3", label: "0003_alerts.json" };

function harness(commit: () => Promise<number>) {
  const store = { commit: vi.fn(commit), recordMembers: vi.fn(async () => 1) };
  const ctx = { opts: { cloudRecordStore: store } } as unknown as ImportContext;
  const observed = vi.fn();
  const debug = { observed, skipped: vi.fn() } as unknown as ImportDebugRecorder;
  const warn = vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
  return { store, ctx, debug, observed, warn };
}

afterEach(() => vi.restoreAllMocks());

describe("settleCloudRecords: a failed ledger write (#3778)", () => {
  it("is retried once and, when it still fails, warns in the case log", async () => {
    const h = harness(() => Promise.reject(new Error("SQLITE_BUSY")));
    await settleCloudRecords(h.ctx, "c1", plan, opts, events, h.debug);
    expect(h.store.commit).toHaveBeenCalledTimes(2);
    expect(h.observed).toHaveBeenCalledWith("record_ledger_write_failed");
    const [message, meta] = h.warn.mock.calls[0] ?? [];
    expect(String(message)).toMatch(/0003_alerts\.json.*SQLITE_BUSY.*add its rows twice/);
    expect(meta).toEqual({ caseId: "c1" });
  });

  it("a write that succeeds on the retry is not reported", async () => {
    let calls = 0;
    const h = harness(() => (calls++ ? Promise.resolve(1) : Promise.reject(new Error("SQLITE_BUSY"))));
    await settleCloudRecords(h.ctx, "c1", plan, opts, events, h.debug);
    expect(h.store.commit).toHaveBeenCalledTimes(2);
    expect(h.store.recordMembers).toHaveBeenCalledTimes(1);
    expect(h.observed).not.toHaveBeenCalled();
    expect(h.warn).not.toHaveBeenCalled();
  });
});
