import { describe, expect, it, vi } from "vitest";
import { installResetGuard, type ResetGuardProcess } from "../../src/composition/cliResetGuard.js";

// #3146: an interrupted `reanalyze --reset` must put the state from before the reset back.

function fakeProcess(): ResetGuardProcess & {
  emit(sig: NodeJS.Signals): void;
  count(sig: NodeJS.Signals): number;
} {
  const listeners = new Map<string, Set<() => void>>();
  return {
    on(sig, fn) {
      const set = listeners.get(sig) ?? new Set();
      set.add(fn);
      listeners.set(sig, set);
    },
    removeListener(sig, fn) {
      listeners.get(sig)?.delete(fn);
    },
    emit(sig) {
      for (const fn of [...(listeners.get(sig) ?? [])]) fn();
    },
    count(sig) {
      return listeners.get(sig)?.size ?? 0;
    },
  };
}

function deferred<T = void>(): { promise: Promise<T>; resolve: (v: T) => void; reject: (e: Error) => void } {
  let resolve!: (v: T) => void;
  let reject!: (e: Error) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const flush = () => new Promise((r) => setImmediate(r));

function setup(platform: NodeJS.Platform = "linux") {
  const proc = fakeProcess();
  const restore = vi.fn(async () => {});
  const exit = vi.fn();
  const log = vi.fn();
  const guard = installResetGuard({ proc, platform, restore, exit, log });
  return { proc, restore, exit, log, guard };
}

describe("installResetGuard (#3146)", () => {
  it.each([
    ["SIGINT", 130],
    ["SIGTERM", 143],
    ["SIGHUP", 129],
  ] as const)("restores the prior state once on %s and exits %i", async (sig, code) => {
    const { proc, restore, exit, log, guard } = setup();
    proc.emit(sig);
    await flush();
    expect(guard.aborting).toBe(true);
    expect(restore).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(code);
    expect(log.mock.calls.flat().join("\n")).toMatch(/restored the state from before --reset/);
  });

  it("a second signal does not start a second restore", async () => {
    const { proc, restore, exit, guard } = setup();
    const inFlight = deferred();
    void guard.run(() => inFlight.promise);
    proc.emit("SIGINT");
    proc.emit("SIGINT");
    proc.emit("SIGTERM");
    inFlight.resolve();
    await flush();
    expect(restore).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(130);
  });

  it("waits for the in-flight run (and its save) before restoring", async () => {
    const { proc, restore, guard } = setup();
    const order: string[] = [];
    const inFlight = deferred();
    void guard.run(async () => {
      await inFlight.promise;
      order.push("window save");
    });
    proc.emit("SIGINT");
    await flush();
    expect(restore).not.toHaveBeenCalled();
    restore.mockImplementation(async () => {
      order.push("restore");
    });
    inFlight.resolve();
    await flush();
    expect(order).toEqual(["window save", "restore"]);
  });

  it("still restores when the in-flight run fails", async () => {
    const { proc, restore, guard } = setup();
    const inFlight = deferred();
    guard.run(() => inFlight.promise).catch(() => {});
    proc.emit("SIGTERM");
    inFlight.reject(new Error("AI call failed"));
    await flush();
    expect(restore).toHaveBeenCalledTimes(1);
  });

  it("does not start new work once aborting", async () => {
    const { proc, guard } = setup();
    proc.emit("SIGINT");
    const work = vi.fn(async () => "x");
    void guard.run(work);
    await flush();
    expect(work).not.toHaveBeenCalled();
  });

  it("reports a failed restore and still exits with the signal code", async () => {
    const { proc, restore, exit, log } = setup();
    restore.mockRejectedValueOnce(new Error("disk full"));
    proc.emit("SIGINT");
    await flush();
    expect(exit).toHaveBeenCalledWith(130);
    expect(log.mock.calls.flat().join("\n")).toMatch(/disk full/);
  });

  it("returns the work's result while not aborting", async () => {
    const { guard } = setup();
    await expect(guard.run(async () => 42)).resolves.toBe(42);
  });

  it("dispose() removes the listeners, so a later signal does nothing", async () => {
    const { proc, restore, exit, guard } = setup();
    guard.dispose();
    expect(proc.count("SIGINT")).toBe(0);
    expect(proc.count("SIGTERM")).toBe(0);
    expect(proc.count("SIGHUP")).toBe(0);
    proc.emit("SIGINT");
    await flush();
    expect(restore).not.toHaveBeenCalled();
    expect(exit).not.toHaveBeenCalled();
  });

  it("does not listen for SIGHUP on win32", () => {
    const { proc } = setup("win32");
    expect(proc.count("SIGINT")).toBe(1);
    expect(proc.count("SIGTERM")).toBe(1);
    expect(proc.count("SIGHUP")).toBe(0);
  });
});
