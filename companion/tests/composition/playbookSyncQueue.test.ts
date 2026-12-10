import { describe, it, expect } from "vitest";
import { createPlaybookSyncQueue } from "../../src/composition/playbookSyncQueue.js";

// #3494: playbook rebuilds run one per case, in order, and a request that arrives while another is
// still waiting joins it instead of costing a second whole-case load.
function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}

describe("createPlaybookSyncQueue", () => {
  it("runs one rebuild per case at a time and joins requests that are still waiting", async () => {
    const gate = deferred();
    const starts: string[] = [];
    let n = 0;
    const sync = createPlaybookSyncQueue(async (caseId: string) => {
      starts.push(caseId);
      const mine = ++n;
      if (mine === 1) await gate.promise;
      return mine;
    });
    const first = sync("c1");
    await Promise.resolve();
    await Promise.resolve();
    const second = sync("c1"); // waits behind the first
    const third = sync("c1"); // joins the second
    expect(third).toBe(second);
    expect(starts).toEqual(["c1"]);
    gate.resolve();
    expect(await first).toBe(1);
    expect(await second).toBe(2);
    expect(starts).toEqual(["c1", "c1"]);
  });

  it("keeps cases independent and survives a failed rebuild", async () => {
    let fail = true;
    const sync = createPlaybookSyncQueue(async (caseId: string) => {
      if (caseId === "c1" && fail) {
        fail = false;
        throw new Error("boom");
      }
      return caseId;
    });
    const bad = sync("c1");
    const other = sync("c2");
    await expect(bad).rejects.toThrow("boom");
    expect(await other).toBe("c2");
    expect(await sync("c1")).toBe("c1");
  });
});
