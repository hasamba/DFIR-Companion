import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { installResetGuard, type ResetGuardProcess } from "../../src/composition/cliResetGuard.js";

// #3146: the signal restore now writes the prior state over a PARTIAL rebuild (not only over an empty
// state), so it must replace everything the rebuild wrote, and must land after an in-flight save.

function ev(id: string): ForensicEvent {
  return {
    id,
    timestamp: "2026-01-01T00:00:00Z",
    description: `row ${id} ran C:\\Windows\\Temp\\${id}.exe`,
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

function stateWith(prefix: string): InvestigationState {
  return {
    ...emptyState("c1"),
    forensicTimeline: [ev(`${prefix}1`), ev(`${prefix}2`)],
    iocs: [
      {
        id: `${prefix}-ioc`,
        type: "ip",
        value: prefix === "a" ? "203.0.113.10" : "198.51.100.20",
        firstSeen: "2026-01-01T00:00:00Z",
      },
    ],
  };
}

function fakeProcess(): ResetGuardProcess & { emit(sig: NodeJS.Signals): void } {
  const listeners = new Map<string, Array<() => void>>();
  return {
    on(sig, fn) {
      listeners.set(sig, [...(listeners.get(sig) ?? []), fn]);
    },
    removeListener(sig, fn) {
      listeners.set(
        sig,
        (listeners.get(sig) ?? []).filter((l) => l !== fn),
      );
    },
    emit(sig) {
      for (const fn of listeners.get(sig) ?? []) fn();
    },
  };
}

let dir: string;
let store: StateStore;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-reset-guard-"));
  const cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  store = new StateStore(cases);
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

const ids = (s: InvestigationState) => s.forensicTimeline.map((e) => e.id).sort();
const iocValues = (s: InvestigationState) => s.iocs.map((i) => i.value).sort();

describe("reset guard restore against a real StateStore (#3146)", () => {
  it("saving the prior state over a partial rebuild leaves exactly the prior state", async () => {
    const prior = stateWith("a");
    await store.save(prior);
    await store.save(emptyState("c1"));
    await store.save(stateWith("b"));
    await store.save(prior);
    const loaded = await store.load("c1");
    expect(ids(loaded)).toEqual(["a1", "a2"]);
    expect(iocValues(loaded)).toEqual(["203.0.113.10"]);
  });

  it("an in-flight window save settles before the restore, so the prior state wins", async () => {
    const prior = stateWith("a");
    await store.save(prior);
    await store.save(emptyState("c1"));
    const proc = fakeProcess();
    let exited: number | undefined;
    let restored!: () => void;
    const done = new Promise<void>((r) => (restored = r));
    const guard = installResetGuard({
      proc,
      platform: "linux",
      log: () => {},
      restore: () => store.save(prior),
      exit: (code) => {
        exited = code;
        restored();
      },
    });
    void guard.run(() => store.save(stateWith("b"))); // a window's save, not awaited
    proc.emit("SIGINT");
    await done;
    const loaded = await store.load("c1");
    expect(exited).toBe(130);
    expect(ids(loaded)).toEqual(["a1", "a2"]);
    expect(iocValues(loaded)).toEqual(["203.0.113.10"]);
  });
});
