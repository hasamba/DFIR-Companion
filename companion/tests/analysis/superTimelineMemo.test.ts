import { describe, it, expect } from "vitest";
import { SuperScanMemo } from "../../src/analysis/superTimelineMemo.js";

// #3531: the Duplicate hosts panel now asks for its blocking pairs and its full list at once, and the
// import-time hold check asks too. At one row version they must share one super-timeline scan, not
// start one each.

function deferred<T>() {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("SuperScanMemo — concurrent misses share one scan (#3531)", () => {
  it("two callers at the same version run the scan once and get the same answer", async () => {
    const memo = new SuperScanMemo(() => "/tmp/cases-root");
    const scan = deferred<string>();
    let runs = 0;
    const compute = () => {
      runs++;
      return scan.promise;
    };
    const a = memo.get("c1", "host", async () => "v1", compute);
    const b = memo.get("c1", "host", async () => "v1", compute);
    await new Promise((r) => setTimeout(r, 0));
    scan.resolve("hosts");
    expect(await a).toBe("hosts");
    expect(await b).toBe("hosts");
    expect(runs).toBe(1);
    // And it is stored: a later caller at the same version is a hit.
    expect(
      await memo.get(
        "c1",
        "host",
        async () => "v1",
        async () => "fresh",
      ),
    ).toBe("hosts");
  });

  it("a caller at a newer version does not join the older scan", async () => {
    const memo = new SuperScanMemo(() => "/tmp/cases-root");
    const old = deferred<string>();
    let version = "v1";
    const a = memo.get(
      "c1",
      "host",
      async () => version,
      () => old.promise,
    );
    await new Promise((r) => setTimeout(r, 0));
    version = "v2";
    const b = memo.get(
      "c1",
      "host",
      async () => version,
      async () => "new",
    );
    expect(await b).toBe("new");
    old.resolve("old");
    expect(await a).toBe("old");
  });

  it("different names never share", async () => {
    const memo = new SuperScanMemo(() => "/tmp/cases-root");
    let runs = 0;
    const compute = async () => `run-${++runs}`;
    const [a, b] = await Promise.all([
      memo.get("c1", "host", async () => "v1", compute),
      memo.get("c1", "tls", async () => "v1", compute),
    ]);
    expect(new Set([a, b]).size).toBe(2);
  });

  it("a failed scan fails every joiner, and the next call scans again", async () => {
    const memo = new SuperScanMemo(() => "/tmp/cases-root");
    const scan = deferred<string>();
    let runs = 0;
    const compute = () => {
      runs++;
      return scan.promise;
    };
    const a = memo.get("c1", "host", async () => "v1", compute);
    const b = memo.get("c1", "host", async () => "v1", compute);
    await new Promise((r) => setTimeout(r, 0));
    scan.reject(new Error("disk"));
    await expect(a).rejects.toThrow("disk");
    await expect(b).rejects.toThrow("disk");
    expect(
      await memo.get(
        "c1",
        "host",
        async () => "v1",
        async () => "ok",
      ),
    ).toBe("ok");
    expect(runs).toBe(1);
  });
});
