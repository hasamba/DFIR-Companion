import { describe, it, expect, vi } from "vitest";
import { settleFailedWrite, type MergeCommitHooks } from "../../src/analysis/mergeCommitCheck.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";

// #3583: a merge write that threw is checked against the case only for a caller that passed hooks.
// The receipt is the merge's own timeline note, stored in the same write.

const ctx = { windowSequence: -1, timestamp: "2026-09-20T07:00:00.000Z", sourceScreenshots: ["f.json"] };
const note = {
  timestamp: ctx.timestamp,
  windowSequence: -1,
  description: "import note",
  sourceScreenshots: [],
};
const delta = { timelineNote: "import note" };
const merged = { timeline: [note] } as unknown as InvestigationState;
const boom = new Error("worker reply lost");

const reader = (timeline: unknown[]) => ({
  loadOverviewWithoutIocs: async () => ({ timeline }) as unknown as InvestigationState,
});
const hooks = (): MergeCommitHooks => ({ onSaved: vi.fn(), onUnknown: vi.fn() });

describe("settleFailedWrite (#3583)", () => {
  it("without hooks: rethrows and never reads the case — every other merge is unchanged", async () => {
    const store = { loadOverviewWithoutIocs: vi.fn() };
    await expect(settleFailedWrite(store, "c1", merged, delta, ctx, undefined, boom)).rejects.toBe(boom);
    expect(store.loadOverviewWithoutIocs).not.toHaveBeenCalled();
  });

  it("the case holds the write's note: committed, onSaved is told and nothing is thrown", async () => {
    const h = hooks();
    await settleFailedWrite(reader([note]), "c1", merged, delta, ctx, h, boom);
    expect(h.onSaved).toHaveBeenCalledWith(merged);
    expect(h.onUnknown).not.toHaveBeenCalled();
  });

  it("the case does not hold it: rethrows, nothing was written", async () => {
    const h = hooks();
    await expect(settleFailedWrite(reader([]), "c1", merged, delta, ctx, h, boom)).rejects.toBe(boom);
    expect(h.onSaved).not.toHaveBeenCalled();
    expect(h.onUnknown).not.toHaveBeenCalled();
  });

  it("an earlier copy of the same note (a retried import) does not count as this write's", async () => {
    const h = hooks();
    const twice = { timeline: [note, note] } as unknown as InvestigationState;
    await expect(settleFailedWrite(reader([note]), "c1", twice, delta, ctx, h, boom)).rejects.toBe(boom);
    expect(h.onSaved).not.toHaveBeenCalled();
  });

  it("the case cannot be read: onUnknown, then rethrows", async () => {
    const h = hooks();
    const broken = {
      loadOverviewWithoutIocs: async () => {
        throw new Error("database is locked");
      },
    };
    await expect(settleFailedWrite(broken, "c1", merged, delta, ctx, h, boom)).rejects.toBe(boom);
    expect(h.onUnknown).toHaveBeenCalledWith(merged, expect.any(Error));
  });

  it("a merge with no note has nothing to check against: unknown", async () => {
    const h = hooks();
    await expect(
      settleFailedWrite(reader([]), "c1", merged, { timelineNote: "  " }, ctx, h, boom),
    ).rejects.toBe(boom);
    expect(h.onUnknown).toHaveBeenCalled();
  });
});
