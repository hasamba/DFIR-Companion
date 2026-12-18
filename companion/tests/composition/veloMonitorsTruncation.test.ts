import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { VeloMonitorStore, type VeloMonitor } from "../../src/analysis/veloMonitorStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { createVeloMonitors } from "../../src/composition/veloMonitors.js";
import { veloServerClients } from "../helpers/serverClientsStub.js";
import type { AppOptions } from "../../src/composition/appOptions.js";
import { VeloOutputLimitError } from "../../src/integrations/velociraptor/velociraptorApi.js";

// #3819: a live monitor read over the row limit is split, not skipped. A poll that read only part of
// its window polls again at the short catch-up delay; a one-second window still over the limit is
// imported cut, and the monitor row and the activity log say so.

const NOW = 1_700_000_000;
const LIMIT = 3;

const MON: VeloMonitor = {
  id: "C.5f2e81a0b3c4d5e6__Windows.Events.ProcessCreation",
  clientId: "C.5f2e81a0b3c4d5e6",
  artifact: "Windows.Events.ProcessCreation",
  hostname: "WS-FIN-07",
  pollSeconds: 600,
  cursor: NOW - 1000,
  status: "active",
  createdAt: "2026-12-01T00:00:00.000Z",
  addedEvents: 0,
  polls: 0,
};

const row = (ts: number, n: number) => ({
  _ts: ts,
  ClientId: MON.clientId,
  EventData: { Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: `cmd.exe /c whoami #${n}` },
});

let store: CaseStore;
let monStore: VeloMonitorStore;
let activity: ActivityLogStore;
beforeEach(async () => {
  vi.spyOn(Date, "now").mockReturnValue(NOW * 1000);
  store = new CaseStore(await mkdtemp(join(tmpdir(), "velo-mon-trunc-")));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  monStore = new VeloMonitorStore(store);
  activity = new ActivityLogStore(store);
});

afterEach(() => {
  vi.restoreAllMocks();
});

function harness(source: ReturnType<typeof row>[]) {
  const client = {
    monitorResults: async (_c: string, _a: string, start: number, end: number) => {
      const hit = source.filter((r) => r._ts >= start && r._ts <= end);
      return { rows: hit.slice(0, LIMIT), total: hit.length, truncated: hit.length > LIMIT };
    },
  };
  const options = {
    veloMonitorStore: monStore,
    activityLogStore: activity,
    serverClients: veloServerClients(client),
  } as unknown as AppOptions;
  return createVeloMonitors({
    store,
    options,
    ingestStreamed: async () => ({ storedName: "x", addedEvents: 1, addedIocs: 0, analyzed: false }),
  });
}

describe("live monitor over the row limit (#3819)", () => {
  it("a poll that read part of its window re-arms at the catch-up delay, not the poll interval", async () => {
    await monStore.upsert("c1", MON);
    const source = Array.from({ length: 8 }, (_, i) => row(NOW - 1000 + i * 100, i));
    const m = harness(source);
    m.scheduleVeloMonitor("c1", MON);
    const armed = vi.spyOn(globalThis, "setTimeout");
    await m.pollVeloMonitor("c1", MON.id);
    const after = await monStore.get("c1", MON.id);
    expect(after!.cursor).toBeLessThan(NOW);
    expect(after!.cursor).toBeGreaterThan(MON.cursor);
    expect(after!.truncatedWarning).toBeUndefined();
    expect(armed.mock.calls.some(([, ms]) => ms === 5000)).toBe(true);
    expect(armed.mock.calls.some(([, ms]) => ms === MON.pollSeconds * 1000)).toBe(false);
    m.stopVeloMonitorTimer("c1", MON.id);
  });

  it("a one-second window still over the limit is imported cut, warned on the row and logged once", async () => {
    const atFloor = { ...MON, cursor: NOW - 1 };
    await monStore.upsert("c1", atFloor);
    const burst = Array.from({ length: 10 }, (_, i) => row(NOW - 1, i));
    const m = harness(burst);
    await m.pollVeloMonitor("c1", MON.id);
    const after = await monStore.get("c1", MON.id);
    expect(after!.status).toBe("active");
    expect(after!.cursor).toBe(NOW);
    expect(after!.truncatedWarning).toMatchObject({ windowStart: NOW - 1, windowEnd: NOW, limit: LIMIT });
    await vi.waitFor(async () => expect(await activity.load("c1")).toHaveLength(1));
    const [entry] = await activity.load("c1");
    expect(entry.action).toBe("velo-monitor-row-limit");
    expect(entry.detail).toContain("Windows.Events.ProcessCreation");
    expect(entry.detail).toContain("DFIR_VELOCIRAPTOR_MAX_ROWS");
  });
});

// #3821: a read over the output BYTE limit rejects with VeloOutputLimitError. The monitor narrows the
// window instead of failing and retrying the same window forever; any other error still holds the
// cursor in status "error".
describe("live monitor over the byte limit (#3821)", () => {
  const LIMIT_BYTES = 4096;

  function byteHarness(source: ReturnType<typeof row>[], fail?: Error) {
    const client = {
      monitorResults: async (_c: string, _a: string, start: number, end: number) => {
        if (fail) throw fail;
        const hit = source.filter((r) => r._ts >= start && r._ts <= end);
        if (hit.length > LIMIT) throw new VeloOutputLimitError(LIMIT_BYTES);
        return { rows: hit, total: hit.length, truncated: false };
      },
    };
    const options = {
      veloMonitorStore: monStore,
      activityLogStore: activity,
      serverClients: veloServerClients(client),
    } as unknown as AppOptions;
    return createVeloMonitors({
      store,
      options,
      ingestStreamed: async () => ({ storedName: "x", addedEvents: 1, addedIocs: 0, analyzed: false }),
    });
  }

  it("narrows the window and imports instead of erroring", async () => {
    await monStore.upsert("c1", MON);
    const source = Array.from({ length: 8 }, (_, i) => row(NOW - 1000 + i * 100, i));
    const m = byteHarness(source);
    await m.pollVeloMonitor("c1", MON.id);
    m.stopVeloMonitorTimer("c1", MON.id);
    const after = await monStore.get("c1", MON.id);
    expect(after!.status).toBe("active");
    expect(after!.lastError).toBeUndefined();
    expect(after!.cursor).toBeGreaterThan(MON.cursor);
    expect(after!.cursor).toBeLessThan(NOW);
    expect(after!.addedEvents).toBeGreaterThan(0);
    expect(after!.truncatedWarning).toBeUndefined();
  });

  it("a one-second window over the byte limit is skipped with a byte-limit warning", async () => {
    await monStore.upsert("c1", { ...MON, cursor: NOW - 1 });
    const burst = Array.from({ length: 10 }, (_, i) => row(NOW - 1, i));
    const m = byteHarness(burst);
    await m.pollVeloMonitor("c1", MON.id);
    m.stopVeloMonitorTimer("c1", MON.id);
    const after = await monStore.get("c1", MON.id);
    expect(after!.status).toBe("active");
    expect(after!.cursor).toBe(NOW);
    expect(after!.truncatedWarning).toMatchObject({ limit: LIMIT_BYTES, reason: "bytes" });
    await vi.waitFor(async () => expect(await activity.load("c1")).toHaveLength(1));
    const [entry] = await activity.load("c1");
    expect(entry.action).toBe("velo-monitor-byte-limit");
    expect(entry.detail).toContain("DFIR_VELOCIRAPTOR_COLLECT_MAX_OUTPUT");
    expect(entry.detail).not.toContain("DFIR_VELOCIRAPTOR_MAX_ROWS");
  });

  it("any other read error still holds the cursor in error", async () => {
    await monStore.upsert("c1", MON);
    const m = byteHarness([], new Error("unknown client"));
    await m.pollVeloMonitor("c1", MON.id);
    m.stopVeloMonitorTimer("c1", MON.id);
    const after = await monStore.get("c1", MON.id);
    expect(after!.status).toBe("error");
    expect(after!.cursor).toBe(MON.cursor);
    expect(after!.lastError).toContain("unknown client");
  });
});

// Review of #3821: the mid-poll close check ran only in the ingest step. A one-second slice skipped at
// the byte limit has zero rows, so ingest never ran and the advanced cursor, the warning and the
// activity line were written while the case was closed. That poll is now held like any other.
describe("byte-limit skip on a case closed during the read (review of #3821)", () => {
  it("keeps the cursor, writes no warning or activity line, and re-reads the slice after reopen", async () => {
    await monStore.upsert("c1", { ...MON, cursor: NOW - 1 });
    let closeOnRead = true;
    let reads = 0;
    const client = {
      monitorResults: async () => {
        reads++;
        if (closeOnRead) await store.setCaseStatus("c1", "closed");
        throw new VeloOutputLimitError(4096);
      },
    };
    const options = {
      veloMonitorStore: monStore,
      activityLogStore: activity,
      serverClients: veloServerClients(client),
    } as unknown as AppOptions;
    const m = createVeloMonitors({
      store,
      options,
      ingestStreamed: async () => ({ storedName: "x", addedEvents: 1, addedIocs: 0, analyzed: false }),
    });
    await m.pollVeloMonitor("c1", MON.id);
    const held = await monStore.get("c1", MON.id);
    expect(held!.cursor).toBe(NOW - 1);
    expect(held!.truncatedWarning).toBeUndefined();
    expect(held!.polls).toBe(MON.polls);
    expect(await activity.load("c1")).toHaveLength(0);

    closeOnRead = false;
    await store.setCaseStatus("c1", "open");
    await m.pollVeloMonitor("c1", MON.id);
    m.stopVeloMonitorTimer("c1", MON.id);
    expect(reads).toBe(2);
    const after = await monStore.get("c1", MON.id);
    expect(after!.cursor).toBe(NOW);
    expect(after!.truncatedWarning).toMatchObject({ reason: "bytes" });
  });
});
