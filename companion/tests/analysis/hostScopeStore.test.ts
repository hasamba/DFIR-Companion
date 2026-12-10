import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  HostScopeStore,
  HostScopeSubmissionConflict,
  type HostScopeDecision,
} from "../../src/analysis/hostScopeStore.js";

let dir = "";
const cases = { stateDir: () => dir } as unknown as ConstructorParameters<typeof HostScopeStore>[0];

function decision(over: Partial<HostScopeDecision> = {}): HostScopeDecision {
  return {
    host: "ws-042.corp.local",
    from: "suspected",
    to: "cleared",
    reason: "EDR and event logs cover the window",
    analyst: "a.analyst@example.invalid",
    at: "2026-08-13T09:41:00Z",
    basis: {
      sources: ["Microsoft Defender"],
      windowCovered: true,
      tacticsCovered: ["Credential Access"],
      evidenceFingerprint: "abc123",
    },
    ...over,
  };
}

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "host-scope-"));
});

describe("HostScopeStore", () => {
  it("returns an empty list when the file does not exist", async () => {
    expect(await new HostScopeStore(cases).load("c1")).toEqual([]);
  });

  it("appends decisions in order and never overwrites earlier ones", async () => {
    const store = new HostScopeStore(cases);
    await store.append("c1", decision());
    const all = await store.append("c1", decision({ to: "confirmed", at: "2026-08-13T10:00:00Z" }));
    expect(all).toHaveLength(2);
    expect(all[0].to).toBe("cleared");
    expect(all[1].to).toBe("confirmed");
    expect(await store.load("c1")).toHaveLength(2);
  });

  it("keeps every decision when two analysts append concurrently", async () => {
    const store = new HostScopeStore(cases);
    // Both calls start before either finishes — the read-modify-write that used to race.
    await Promise.all([
      store.append("c1", decision({ host: "ws-1", at: "2026-08-13T09:00:00Z" })),
      store.append("c1", decision({ host: "ws-2", at: "2026-08-13T09:00:01Z" })),
      store.append("c1", decision({ host: "ws-3", at: "2026-08-13T09:00:02Z" })),
    ]);
    const all = await store.load("c1");
    expect(all).toHaveLength(3);
    expect(all.map((d) => d.host).sort()).toEqual(["ws-1", "ws-2", "ws-3"]);
  });

  it("does not let one failed append poison the queue for the next writer", async () => {
    const store = new HostScopeStore(cases);
    await expect(
      // `to` is not a valid status — this rejects before it ever reaches the queue.
      store.append("c1", decision({ to: "nonsense" as never })),
    ).rejects.toBeTruthy();
    await store.append("c1", decision({ host: "ws-9" }));
    expect(await store.load("c1")).toHaveLength(1);
  });

  it("throws on a corrupt file and leaves it untouched", async () => {
    await writeFile(join(dir, "host-scope.json"), "{ not json", "utf8");
    await expect(new HostScopeStore(cases).load("c1")).rejects.toThrow(/host-scope\.json/);
  });

  it("throws when the file parses but does not match the schema", async () => {
    await writeFile(join(dir, "host-scope.json"), JSON.stringify({ version: 1 }), "utf8");
    await expect(new HostScopeStore(cases).load("c1")).rejects.toThrow(/host-scope\.json/);
  });

  describe("a retried submission (#3449)", () => {
    it("records concurrent appends with the same submission id once", async () => {
      const store = new HostScopeStore(cases);
      const results = await Promise.all([
        store.append("c1", decision({ submissionId: "sub-0001-aaaa" })),
        store.append("c1", decision({ submissionId: "sub-0001-aaaa", reason: "retyped reason" })),
      ]);
      const all = await store.load("c1");
      expect(all).toHaveLength(1);
      expect(all[0].submissionId).toBe("sub-0001-aaaa");
      expect(all[0].reason).toBe("EDR and event logs cover the window");
      expect(results[1]).toHaveLength(1);
    });

    it("refuses the same submission id for a different decision and leaves the file unchanged", async () => {
      const store = new HostScopeStore(cases);
      await store.append("c1", decision({ submissionId: "sub-0002-bbbb" }));
      const before = await readFile(join(dir, "host-scope.json"), "utf8");
      await expect(
        store.append("c1", decision({ submissionId: "sub-0002-bbbb", to: "confirmed" })),
      ).rejects.toBeInstanceOf(HostScopeSubmissionConflict);
      await expect(
        store.append("c1", decision({ submissionId: "sub-0002-bbbb", host: "ws-other" })),
      ).rejects.toBeInstanceOf(HostScopeSubmissionConflict);
      expect(await readFile(join(dir, "host-scope.json"), "utf8")).toBe(before);
    });

    it("records a repeated id again once a newer decision for that host came in between", async () => {
      const store = new HostScopeStore(cases);
      // A's clearance lands but its answer is lost; B reopens the host; A presses Clear again.
      await store.append("c1", decision({ submissionId: "sub-0003-cccc" }));
      await store.append("c1", decision({ from: "cleared", to: "unknown", reason: "", analyst: "b" }));
      await store.append("c1", decision({ submissionId: "sub-0003-cccc", reason: "second look" }));
      const all = await store.load("c1");
      expect(all.map((d) => d.to)).toEqual(["cleared", "unknown", "cleared"]);
      expect(all[2].reason).toBe("second look");
      expect(all[2].submissionId).toBe("sub-0003-cccc");
      // A lost answer on that second press, retried, is still recorded once.
      await store.append("c1", decision({ submissionId: "sub-0003-cccc", reason: "retyped" }));
      expect(await store.load("c1")).toHaveLength(3);
    });

    it("dedupes against the latest decision for that host, not another host's", async () => {
      const store = new HostScopeStore(cases);
      await store.append("c1", decision({ submissionId: "sub-0004-dddd" }));
      await store.append("c1", decision({ host: "ws-other", to: "suspected" }));
      await store.append("c1", decision({ submissionId: "sub-0004-dddd" }));
      expect(await store.load("c1")).toHaveLength(2);
    });

    it("still records every append that carries no submission id", async () => {
      const store = new HostScopeStore(cases);
      await Promise.all([store.append("c1", decision()), store.append("c1", decision())]);
      expect(await store.load("c1")).toHaveLength(2);
    });

    it("loads an existing file whose decisions carry no submission id", async () => {
      await writeFile(
        join(dir, "host-scope.json"),
        JSON.stringify({ version: 1, decisions: [decision()] }),
        "utf8",
      );
      const all = await new HostScopeStore(cases).load("c1");
      expect(all).toHaveLength(1);
      expect(all[0].submissionId).toBeUndefined();
    });
  });
});
