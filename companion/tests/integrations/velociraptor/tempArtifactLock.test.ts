// #3334: the per-name read/write lock that keeps a cleanup's delete from landing between another
// operation's check and its read, or between a launch's register and its schedule.
import { describe, expect, it } from "vitest";
import { createKeyMutex, createNameLocks } from "../../../src/integrations/velociraptor/tempArtifactLock.js";

function gate() {
  let open!: () => void;
  const opened = new Promise<void>((r) => (open = r));
  return { open, opened };
}
const tick = () => new Promise((r) => setTimeout(r, 0));

describe("name read/write lock", () => {
  it("lets two shared holders of one name run at the same time", async () => {
    const locks = createNameLocks();
    const g = gate();
    const order: string[] = [];
    const a = locks.shared("X", async () => {
      order.push("a-in");
      await g.opened;
      order.push("a-out");
    });
    const b = locks.shared("X", async () => {
      order.push("b-in");
    });
    await tick();
    expect(order).toEqual(["a-in", "b-in"]);
    g.open();
    await Promise.all([a, b]);
  });

  it("makes an exclusive holder wait until every shared holder is done", async () => {
    const locks = createNameLocks();
    const g = gate();
    const order: string[] = [];
    const read = locks.shared("X", async () => {
      await g.opened;
      order.push("read-done");
    });
    const del = locks.exclusive("X", async () => {
      order.push("delete");
    });
    await tick();
    expect(order).toEqual([]);
    g.open();
    await Promise.all([read, del]);
    expect(order).toEqual(["read-done", "delete"]);
  });

  it("makes a shared holder wait for an exclusive one, and queued readers do not overtake a writer", async () => {
    const locks = createNameLocks();
    const g = gate();
    const order: string[] = [];
    const first = locks.shared("X", async () => {
      await g.opened;
      order.push("r1");
    });
    const del = locks.exclusive("X", async () => {
      order.push("delete");
    });
    const later = locks.shared("X", async () => {
      order.push("r2");
    });
    await tick();
    g.open();
    await Promise.all([first, del, later]);
    expect(order).toEqual(["r1", "delete", "r2"]);
  });

  it("keeps names apart, releases on a throw, and forgets idle names", async () => {
    const locks = createNameLocks();
    await expect(locks.exclusive("X", async () => Promise.reject(new Error("boom")))).rejects.toThrow("boom");
    const ran: string[] = [];
    await Promise.all([
      locks.exclusive("X", async () => void ran.push("x")),
      locks.exclusive("Y", async () => void ran.push("y")),
    ]);
    expect(ran.sort()).toEqual(["x", "y"]);
    expect(locks.size()).toBe(0);
  });

  it("holds several names in sorted order", async () => {
    const locks = createNameLocks();
    const out = await locks.sharedAll(["B", "A", "B"], async () => "done");
    expect(out).toBe("done");
    expect(locks.size()).toBe(0);
  });
});

describe("key mutex", () => {
  it("runs one holder of a key at a time", async () => {
    const mutex = createKeyMutex();
    const g = gate();
    const order: string[] = [];
    const a = mutex.run("k", async () => {
      await g.opened;
      order.push("a");
    });
    const b = mutex.run("k", async () => void order.push("b"));
    await tick();
    g.open();
    await Promise.all([a, b]);
    expect(order).toEqual(["a", "b"]);
  });
});
