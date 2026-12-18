import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { VeloMonitorStore, type VeloMonitor } from "../../src/analysis/veloMonitorStore.js";
import { createVeloMonitors } from "../../src/composition/veloMonitors.js";
import { veloServerClients } from "../helpers/serverClientsStub.js";
import type { AppOptions } from "../../src/composition/appOptions.js";

// #3804: a live monitor's own timer must not import into a closed or archived case. While the case
// is frozen the tick makes no Velociraptor read, no import and no monitor-row write, and stays armed;
// after a reopen the next tick reads the held window from the unchanged cursor.

const CURSOR = 1_700_000_000;

const MON: VeloMonitor = {
  id: "C.5f2e81a0b3c4d5e6__Windows.Events.ProcessCreation",
  clientId: "C.5f2e81a0b3c4d5e6",
  artifact: "Windows.Events.ProcessCreation",
  hostname: "WS-FIN-07",
  pollSeconds: 30,
  cursor: CURSOR,
  status: "active",
  createdAt: "2026-12-01T00:00:00.000Z",
  addedEvents: 4,
  polls: 2,
};

const ROW = {
  _ts: CURSOR + 120,
  ClientId: "C.5f2e81a0b3c4d5e6",
  EventData: {
    Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    CommandLine: "powershell.exe -nop -w hidden -enc SQBFAFgA",
    ParentImage: "C:\\Windows\\System32\\cmd.exe",
    User: "LAB\\analyst",
  },
};

let store: CaseStore;
let monStore: VeloMonitorStore;
beforeEach(async () => {
  store = new CaseStore(await mkdtemp(join(tmpdir(), "velo-mon-closed-")));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  monStore = new VeloMonitorStore(store);
  await monStore.upsert("c1", MON);
});

function harness(beforeRead?: () => Promise<void>) {
  const calls = { reads: 0, ingests: [] as string[] };
  const client = {
    monitorResults: async () => {
      calls.reads++;
      if (beforeRead) await beforeRead();
      return { rows: [ROW] };
    },
  };
  const options = {
    veloMonitorStore: monStore,
    serverClients: veloServerClients(client),
  } as unknown as AppOptions;
  const m = createVeloMonitors({
    store,
    options,
    ingestStreamed: async (_caseId, _kind, text) => {
      calls.ingests.push(text);
      return { storedName: "x", addedEvents: 1, addedIocs: 0, analyzed: false };
    },
  });
  return { m, calls };
}

async function expectUntouched(): Promise<void> {
  const after = await monStore.get("c1", MON.id);
  expect(after?.cursor).toBe(CURSOR);
  expect(after?.polls).toBe(MON.polls);
  expect(after?.addedEvents).toBe(MON.addedEvents);
  expect(after?.lastPolledAt).toBeUndefined();
  expect(after?.status).toBe("active");
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("live monitor tick on a closed case (#3804)", () => {
  it("a closed case: no read, no import, no monitor write, and the timer stays armed", async () => {
    await store.setCaseStatus("c1", "closed");
    const { m, calls } = harness();
    m.scheduleVeloMonitor("c1", MON);
    const armed = vi.spyOn(globalThis, "setTimeout");
    await m.pollVeloMonitor("c1", MON.id);
    expect(calls.reads).toBe(0);
    expect(calls.ingests).toHaveLength(0);
    await expectUntouched();
    // The held tick re-arms itself for the next poll interval, so a reopen is picked up on its own.
    expect(armed.mock.calls.some(([, ms]) => ms === MON.pollSeconds * 1000)).toBe(true);
    m.stopVeloMonitorTimer("c1", MON.id);
  });

  it("an archived case is held the same way", async () => {
    await store.updateCaseMeta("c1", { status: "archived" });
    const { m, calls } = harness();
    await m.pollVeloMonitor("c1", MON.id);
    expect(calls.reads).toBe(0);
    expect(calls.ingests).toHaveLength(0);
    await expectUntouched();
  });

  it("after a reopen the next tick reads the held window and advances the cursor", async () => {
    await store.setCaseStatus("c1", "closed");
    const { m, calls } = harness();
    await m.pollVeloMonitor("c1", MON.id);
    expect(calls.ingests).toHaveLength(0);
    await store.setCaseStatus("c1", "open");
    await m.pollVeloMonitor("c1", MON.id);
    expect(calls.reads).toBe(1);
    expect(calls.ingests).toHaveLength(1);
    expect(calls.ingests[0]).toContain("powershell.exe -nop -w hidden");
    const after = await monStore.get("c1", MON.id);
    expect(after!.cursor).toBeGreaterThan(CURSOR);
    expect(after?.polls).toBe((MON.polls ?? 0) + 1);
  });

  it("a close that lands while the read is in flight imports nothing and keeps the cursor", async () => {
    const { m, calls } = harness(async () => {
      await store.setCaseStatus("c1", "closed");
    });
    await m.pollVeloMonitor("c1", MON.id);
    expect(calls.reads).toBe(1);
    expect(calls.ingests).toHaveLength(0);
    await expectUntouched();
  });

  it("an open case polls as before: one read, one import, cursor advances", async () => {
    const { m, calls } = harness();
    await m.pollVeloMonitor("c1", MON.id);
    expect(calls.reads).toBe(1);
    expect(calls.ingests).toHaveLength(1);
    const after = await monStore.get("c1", MON.id);
    expect(after!.cursor).toBeGreaterThan(CURSOR);
    expect(after?.polls).toBe((MON.polls ?? 0) + 1);
    expect(after?.addedEvents).toBe((MON.addedEvents ?? 0) + 1);
  });
});
