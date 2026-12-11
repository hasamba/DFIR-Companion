import { describe, it, expect } from "vitest";
import { commitBulkSuperCap } from "../../src/analysis/ingest/bulkSuperHold.js";

// #3576: the commit cap pass runs after the run has committed. A failed refresh notice must not
// discard what the pass evicted, nor report the pass itself as failed.
describe("commitBulkSuperCap", () => {
  const evicted = { count: 3, setAside: 1, from: "2026-01-01T00:00:01Z", to: "2026-01-01T00:00:03Z" };

  it("keeps the eviction count when the refresh notice throws", async () => {
    const logs: string[] = [];
    const out = await commitBulkSuperCap(
      {
        commitSuperCap: async () => evicted,
        onSuperTimeline: () => {
          throw new Error("notice failed");
        },
        log: (m) => logs.push(m),
      },
      "c1",
      "0021_velo-flow_Windows.NTFS.MFT.json",
    );
    expect(out).toEqual(evicted);
    expect(logs).toHaveLength(1);
    expect(logs[0]).toMatch(
      /the import is committed; the super-timeline refresh notice FAILED: notice failed/,
    );
    expect(logs[0]).not.toMatch(/cap pass FAILED/);
  });

  it("still reports a failed pass as before", async () => {
    const logs: string[] = [];
    const out = await commitBulkSuperCap(
      {
        commitSuperCap: async () => {
          throw new Error("pass failed");
        },
        log: (m) => logs.push(m),
      },
      "c1",
      "x.json",
    );
    expect(out).toBeUndefined();
    expect(logs[0]).toMatch(/super-timeline cap pass FAILED: pass failed/);
  });

  it("does not throw when a failed pass meets a logger that throws too", async () => {
    const out = await commitBulkSuperCap(
      {
        commitSuperCap: async () => {
          throw new Error("pass failed");
        },
        log: () => {
          throw new Error("log write failed");
        },
      },
      "c1",
      "x.json",
    );
    expect(out).toBeUndefined();
  });
});
