import { describe, expect, it, vi } from "vitest";
import { flushMergeSession, mergeIntoCase } from "../../src/analysis/caseMerge.js";
import {
  MergeFlushError,
  MergeSession,
  currentMergeSession,
  runInMergeSession,
  serializeInMergeHold,
} from "../../src/analysis/mergeSession.js";
import { runMergeHold } from "../../src/analysis/pipelineMergeSession.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { emptyState, type InvestigationState } from "../../src/analysis/stateTypes.js";
import type { StateStore } from "../../src/analysis/stateStore.js";
import type { AnalysisDelta } from "../../src/analysis/responseSchema.js";
import type { WindowContext } from "../../src/analysis/stateMerge.js";

// #3676 — a merge session: the merges of a drop batch's hold are applied to one state held in
// memory and saved once; nothing else may read the stale stored case meanwhile.

/** A whole-state store without the incremental merge (so every merge takes the full path). */
function fakeStore(initial: InvestigationState) {
  let stored = initial;
  const store = {
    load: vi.fn(async () => stored),
    save: vi.fn(async (s: InvestigationState) => {
      stored = s;
    }),
    loadOverviewWithoutIocs: vi.fn(async () => stored),
    current: () => stored,
  };
  return store;
}

const ctx = (label: string): WindowContext => ({
  windowSequence: -1,
  timestamp: "2026-01-01T00:00:00Z",
  sourceScreenshots: [label],
});
const delta = (note: string) => ({ timelineNote: note }) as AnalysisDelta;
/** A full merge that appends a timeline note (so a stored case can be checked for it). */
const addNote = (label: string) => (s: InvestigationState) => ({
  ...s,
  timeline: [
    ...s.timeline,
    { timestamp: "2026-01-01T00:00:00Z", windowSequence: -1, description: label, sourceScreenshots: [label] },
  ],
});

describe("merge session (#3676)", () => {
  it("holds every merge after the first load in memory, and saves once at the flush", async () => {
    const store = fakeStore(emptyState("c1"));
    const s = new MergeSession("c1");
    for (const label of ["a", "b", "c"]) {
      const out = await mergeIntoCase(
        store as unknown as StateStore,
        "c1",
        delta(label),
        ctx(label),
        addNote(label),
        undefined,
        s,
      );
      expect(out.deferred).toBe(true);
    }
    expect(store.load).toHaveBeenCalledTimes(1);
    expect(store.save).not.toHaveBeenCalled();
    expect(s.heldLabels).toEqual(["a", "b", "c"]);
    const saved = await flushMergeSession(store as unknown as StateStore, s);
    expect(store.save).toHaveBeenCalledTimes(1);
    expect(saved?.timeline.map((t) => t.description)).toEqual(["a", "b", "c"]);
    expect(store.current().timeline).toHaveLength(3);
    expect(s.holding()).toBe(false);
  });

  it("never takes the incremental merge once a state is held", async () => {
    const store = { ...fakeStore(emptyState("c1")), mergeSnapshot: vi.fn() };
    const s = new MergeSession("c1");
    s.hold(emptyState("c1"), { delta: delta("x"), ctx: ctx("x"), stamp: "s" }, "x");
    await mergeIntoCase(
      store as unknown as StateStore,
      "c1",
      delta("y"),
      ctx("y"),
      addNote("y"),
      undefined,
      s,
    );
    expect(store.mergeSnapshot).not.toHaveBeenCalled();
    expect(store.load).not.toHaveBeenCalled();
  });

  it("a merge that throws leaves the held state as it was", async () => {
    const store = fakeStore(emptyState("c1"));
    const s = new MergeSession("c1");
    await mergeIntoCase(
      store as unknown as StateStore,
      "c1",
      delta("a"),
      ctx("a"),
      addNote("a"),
      undefined,
      s,
    );
    const boom = () => {
      throw new Error("parser exploded");
    };
    await expect(
      mergeIntoCase(store as unknown as StateStore, "c1", delta("b"), ctx("b"), boom, undefined, s),
    ).rejects.toThrow("parser exploded");
    expect(s.state?.timeline.map((t) => t.description)).toEqual(["a"]);
    expect(s.heldLabels).toEqual(["a"]);
  });

  it("a save that did not land drops the held merges and their queued steps", async () => {
    const store = fakeStore(emptyState("c1"));
    store.save.mockRejectedValueOnce(new Error("disk full"));
    const s = new MergeSession("c1");
    await mergeIntoCase(
      store as unknown as StateStore,
      "c1",
      delta("a"),
      ctx("a"),
      addNote("a"),
      undefined,
      s,
    );
    const queued = vi.fn(async () => {});
    await s.afterSave("a", queued);
    const err = await flushMergeSession(store as unknown as StateStore, s).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(MergeFlushError);
    expect((err as MergeFlushError).labels).toEqual(["a"]);
    expect(queued).not.toHaveBeenCalled();
    expect(s.holding()).toBe(false);
  });

  it("a save that threw but committed counts as saved, and runs the queued steps", async () => {
    const store = fakeStore(emptyState("c1"));
    store.save.mockImplementationOnce(async (st: InvestigationState) => {
      await store.save(st); // it landed…
      throw new Error("worker reply lost"); // …and the reply did not
    });
    const s = new MergeSession("c1");
    await mergeIntoCase(
      store as unknown as StateStore,
      "c1",
      delta("a"),
      ctx("a"),
      addNote("a"),
      undefined,
      s,
    );
    const queued = vi.fn(async () => {});
    await s.afterSave("a", queued);
    await expect(flushMergeSession(store as unknown as StateStore, s)).resolves.toBeDefined();
    expect(queued).toHaveBeenCalledTimes(1);
  });

  it("a save that threw with an outcome that cannot be checked is a failed flush marked unknown", async () => {
    const store = fakeStore(emptyState("c1"));
    store.save.mockRejectedValueOnce(new Error("worker gone"));
    store.loadOverviewWithoutIocs.mockRejectedValueOnce(new Error("case unreadable"));
    const s = new MergeSession("c1");
    await mergeIntoCase(
      store as unknown as StateStore,
      "c1",
      delta("a"),
      ctx("a"),
      addNote("a"),
      undefined,
      s,
    );
    const err = await flushMergeSession(store as unknown as StateStore, s).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(MergeFlushError);
    expect((err as MergeFlushError).unknown).toBe(true);
  });

  it("afterSave runs at once when nothing is held", async () => {
    const s = new MergeSession("c1");
    const fn = vi.fn(async () => {});
    await s.afterSave("x", fn);
    expect(fn).toHaveBeenCalledTimes(1);
  });

  it("the session is seen only on its own call chain, for its own case, while active", async () => {
    const s = new MergeSession("c1");
    expect(currentMergeSession("c1")).toBeUndefined();
    await runInMergeSession(s, async () => {
      expect(currentMergeSession("c1")).toBe(s);
      expect(currentMergeSession("c2")).toBeUndefined();
      expect(serializeInMergeHold("c2", async () => 1)).toBeUndefined();
      s.active = false;
      expect(currentMergeSession("c1")).toBeUndefined();
    });
  });

  it("a hold owns the state lock: another writer waits for its save; inside it, sections serialize", async () => {
    const store = fakeStore(emptyState("c1"));
    const lock = new StateLock();
    const withStateLock = <T>(c: string, f: () => Promise<T>) => lock.runExclusive(c, f);
    const order: string[] = [];
    let other: Promise<void> | undefined;
    const announce = vi.fn(async () => {});
    await runMergeHold(
      { stateStore: store as unknown as StateStore, withStateLock, announce },
      "c1",
      async (s) => {
        other = withStateLock("c1", async () => {
          order.push("other writer");
        });
        for (const label of ["a", "b"])
          await serializeInMergeHold("c1", async () => {
            order.push(`merge ${label}`);
            await mergeIntoCase(
              store as unknown as StateStore,
              "c1",
              delta(label),
              ctx(label),
              addNote(label),
              undefined,
              s,
            );
          });
        order.push("body done");
      },
    );
    order.push("hold saved");
    await other;
    expect(order).toEqual(["merge a", "merge b", "body done", "hold saved", "other writer"]);
    expect(store.save).toHaveBeenCalledTimes(1);
    expect(announce).toHaveBeenCalledTimes(1);
  });

  it("a hold whose body throws saves nothing", async () => {
    const store = fakeStore(emptyState("c1"));
    const deps = {
      stateStore: store as unknown as StateStore,
      withStateLock: <T>(_c: string, f: () => Promise<T>) => f(),
      announce: vi.fn(async () => {}),
    };
    await expect(
      runMergeHold(deps, "c1", async (s) => {
        await mergeIntoCase(
          store as unknown as StateStore,
          "c1",
          delta("a"),
          ctx("a"),
          addNote("a"),
          undefined,
          s,
        );
        throw new Error("unexpected");
      }),
    ).rejects.toThrow("unexpected");
    expect(store.save).not.toHaveBeenCalled();
  });
});
