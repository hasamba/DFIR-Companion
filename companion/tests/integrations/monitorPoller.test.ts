import { describe, it, expect } from "vitest";
import {
  toEpochSeconds,
  extractRowTime,
  computeWindow,
  nextCursor,
  monitorArtifactMap,
  pollMonitorOnce,
  mergePolledMonitor,
  isBehindNow,
  type PollDeps,
} from "../../src/integrations/velociraptor/monitorPoller.js";
import type { VeloMonitor } from "../../src/analysis/veloMonitorStore.js";

function mon(over: Partial<VeloMonitor> = {}): VeloMonitor {
  return {
    id: "C.1__Windows.Events.ProcessCreation",
    clientId: "C.1",
    artifact: "Windows.Events.ProcessCreation",
    pollSeconds: 30,
    cursor: 1000,
    status: "active",
    createdAt: "2026-06-13T00:00:00.000Z",
    ...over,
  };
}

describe("monitorPoller pure helpers", () => {
  it("toEpochSeconds normalizes seconds, millis, and ISO strings", () => {
    expect(toEpochSeconds(1_700_000_000)).toBe(1_700_000_000);
    expect(toEpochSeconds(1_700_000_000_000)).toBe(1_700_000_000); // millis → seconds
    expect(toEpochSeconds("2021-11-14T22:13:20.000Z")).toBe(1_636_928_000);
    expect(toEpochSeconds("not a date")).toBeNull();
    expect(toEpochSeconds(null)).toBeNull();
  });

  it("extractRowTime reads common Velociraptor time fields (prefers _ts)", () => {
    expect(extractRowTime({ _ts: 1500, Timestamp: 9999 })).toBe(1500);
    expect(extractRowTime({ Timestamp: "2021-11-14T22:13:20Z" })).toBe(1_636_928_000);
    expect(extractRowTime({ nope: 1 })).toBeNull();
    expect(extractRowTime("scalar")).toBeNull();
  });

  it("computeWindow uses the cursor as start, now as end", () => {
    expect(computeWindow(mon({ cursor: 1000 }), 2000, 30)).toEqual({ start: 1000, end: 2000 });
  });

  it("computeWindow falls back to now−lookback when there is no cursor", () => {
    expect(computeWindow(mon({ cursor: 0 }), 2000, 30)).toEqual({ start: 1970, end: 2000 });
  });

  it("computeWindow never inverts the window", () => {
    expect(computeWindow(mon({ cursor: 5000 }), 2000, 30)).toEqual({ start: 5000, end: 5000 });
  });

  it("nextCursor never goes backwards", () => {
    expect(nextCursor(1000, 2000)).toBe(2000);
    expect(nextCursor(3000, 2000)).toBe(3000);
  });

  it("monitorArtifactMap wraps rows as an artifact-map", () => {
    expect(JSON.parse(monitorArtifactMap("A.B", [{ x: 1 }]))).toEqual({ "A.B": [{ x: 1 }] });
  });
});

describe("pollMonitorOnce", () => {
  const baseDeps = (over: Partial<PollDeps> = {}): PollDeps => ({
    read: async () => ({ rows: [], truncated: false }),
    ingest: async () => 0,
    now: () => 2000,
    ...over,
  });

  it("advances the cursor + records stats on a successful poll with rows", async () => {
    let ingested: unknown[] = [];
    const deps = baseDeps({
      read: async (_c, _a, start, end) => {
        expect(start).toBe(1000);
        expect(end).toBe(2000);
        return { rows: [{ _ts: 1500 }, { _ts: 1900 }], truncated: false };
      },
      ingest: async (_m, rows) => {
        ingested = rows;
        return rows.length;
      },
    });
    const out = await pollMonitorOnce(mon({ cursor: 1000, addedEvents: 3, polls: 2 }), deps);
    expect(ingested).toHaveLength(2);
    expect(out.status).toBe("active");
    expect(out.cursor).toBe(2000); // advanced to window end
    expect(out.addedEvents).toBe(5); // 3 + 2
    expect(out.polls).toBe(3);
    expect(out.lastEventAt).toBe(new Date(2000 * 1000).toISOString());
    expect(out.lastError).toBeUndefined();
  });

  it("does NOT call ingest when there are no rows, but still advances the cursor", async () => {
    let ingestCalls = 0;
    const out = await pollMonitorOnce(
      mon({ cursor: 1000 }),
      baseDeps({
        ingest: async () => {
          ingestCalls++;
          return 0;
        },
      }),
    );
    expect(ingestCalls).toBe(0);
    expect(out.cursor).toBe(2000);
    expect(out.lastEventAt).toBeUndefined();
    expect(out.polls).toBe(1);
  });

  it("captures a read error WITHOUT advancing the cursor (retries next tick)", async () => {
    const out = await pollMonitorOnce(
      mon({ cursor: 1000 }),
      baseDeps({
        read: async () => {
          throw new Error("velo down");
        },
      }),
    );
    expect(out.status).toBe("error");
    expect(out.lastError).toBe("velo down");
    expect(out.cursor).toBe(1000); // unchanged
  });

  it("captures an ingest error WITHOUT advancing the cursor", async () => {
    const out = await pollMonitorOnce(
      mon({ cursor: 1000 }),
      baseDeps({
        read: async () => ({ rows: [{ _ts: 1500 }], truncated: false }),
        ingest: async () => {
          throw new Error("import failed");
        },
      }),
    );
    expect(out.status).toBe("error");
    expect(out.lastError).toBe("import failed");
    expect(out.cursor).toBe(1000);
  });

  it("leaves a stopped monitor untouched", async () => {
    const m = mon({ status: "stopped" });
    expect(await pollMonitorOnce(m, baseDeps())).toEqual(m);
  });
});

describe("mergePolledMonitor (#2403)", () => {
  const before = mon({ cursor: 100, addedEvents: 5, polls: 2, status: "active" });
  const polled = {
    ...before,
    cursor: 200,
    addedEvents: 8,
    polls: 3,
    lastPolledAt: "2026-11-08T00:00:00.000Z",
  };

  it("keeps a stop pressed during the poll, but records the poll's progress", () => {
    const out = mergePolledMonitor({ ...before, status: "stopped" }, before, polled);
    expect(out).toMatchObject({ status: "stopped", cursor: 200, addedEvents: 8, polls: 3 });
  });

  it("never moves the cursor back, and adds only this poll's counts", () => {
    const stored = { ...before, cursor: 300, addedEvents: 10, polls: 4 };
    expect(mergePolledMonitor(stored, before, polled)).toMatchObject({
      cursor: 300,
      addedEvents: 13,
      polls: 5,
    });
  });

  it("takes the poll's status and error when nothing changed meanwhile", () => {
    const failed = { ...before, status: "error" as const, polls: 3, lastError: "boom" };
    expect(mergePolledMonitor(before, before, failed)).toMatchObject({
      status: "error",
      lastError: "boom",
      cursor: 100,
    });
  });
});

// #3819: a read over the row limit must not be skipped. The poll splits the window until a read comes
// back complete, ingests that slice only, and moves the cursor to the slice's end.
describe("pollMonitorOnce over the row limit (#3819)", () => {
  type Row = { _ts: number; ClientId: string; EventData: { Image: string; CommandLine: string } };

  function processRow(ts: number, client: string, n: number): Row {
    return {
      _ts: ts,
      ClientId: client,
      EventData: {
        Image: "C:\\Windows\\System32\\cmd.exe",
        CommandLine: `cmd.exe /c whoami #${client}-${n}`,
      },
    };
  }

  // A fake Velociraptor source that honours [start, end] (inclusive, like source(start_time, end_time))
  // and the row limit, returning rows in the given order (time order or grouped by client).
  function fakeSource(rows: Row[], limit: number) {
    const reads: Array<[number, number]> = [];
    const read: PollDeps["read"] = async (_c, _a, start, end) => {
      reads.push([start, end]);
      const inWindow = rows.filter((r) => r._ts >= start && r._ts <= end);
      return { rows: inWindow.slice(0, limit), truncated: inWindow.length > limit };
    };
    return { read, reads };
  }

  it("a truncated read is split, not skipped", async () => {
    const ingested: unknown[][] = [];
    const deps: PollDeps = {
      read: async (_c, _a, start, end) =>
        end - start > 500
          ? { rows: [{ _ts: 1100 }], truncated: true }
          : { rows: [{ _ts: 1100 }, { _ts: 1400 }], truncated: false },
      ingest: async (_m, rows) => {
        ingested.push(rows);
        return rows.length;
      },
      now: () => 2000,
    };
    const out = await pollMonitorOnce(mon({ cursor: 1000 }), deps);
    expect(ingested).toEqual([[{ _ts: 1100 }, { _ts: 1400 }]]);
    expect(out.cursor).toBe(1500);
    expect(out.status).toBe("active");
    expect(out.truncatedWarning).toBeUndefined();
  });

  async function drain(source: Row[], limit: number, now: number) {
    const { read } = fakeSource(source, limit);
    const seen = new Set<string>();
    let m = mon({ cursor: 1000 });
    for (let tick = 0; tick < 200 && m.cursor < now; tick++) {
      m = await pollMonitorOnce(m, {
        read,
        ingest: async (_m, rows) => {
          for (const r of rows as Row[]) seen.add(r.EventData.CommandLine);
          return rows.length;
        },
        now: () => now,
      });
    }
    return { m, seen };
  }

  it("a backlog denser than the row limit drains over ticks with no row lost", async () => {
    const source: Row[] = [];
    for (let i = 0; i < 400; i++) source.push(processRow(1000 + Math.floor(i * 2.5), "C.1", i));
    const { m, seen } = await drain(source, 50, 2000);
    expect(m.cursor).toBe(2000);
    expect(m.truncatedWarning).toBeUndefined();
    expect(seen.size).toBe(source.length);
  });

  it("all-clients rows grouped by client, not by time, lose no client", async () => {
    const source: Row[] = [];
    for (const client of ["C.aaa", "C.bbb", "C.ccc"])
      for (let i = 0; i < 60; i++) source.push(processRow(1000 + i * 15, client, i));
    const { m, seen } = await drain(source, 40, 2000);
    expect(m.cursor).toBe(2000);
    expect(seen.size).toBe(source.length);
    for (const client of ["C.aaa", "C.bbb", "C.ccc"])
      expect([...seen].filter((c) => c.includes(client))).toHaveLength(60);
  });

  it("floor: one second still over the limit imports the capped rows, moves on, and warns", async () => {
    const burst = Array.from({ length: 30 }, (_, i) => processRow(1000, "C.1", i));
    const { read } = fakeSource(burst, 10);
    let ingested = 0;
    const out = await pollMonitorOnce(mon({ cursor: 1000 }), {
      read,
      ingest: async (_m, rows) => {
        ingested += rows.length;
        return rows.length;
      },
      now: () => 1001,
    });
    expect(ingested).toBe(10);
    expect(out.cursor).toBe(1001);
    expect(out.status).toBe("active");
    expect(out.lastError).toBeUndefined();
    expect(out.truncatedWarning).toMatchObject({ windowStart: 1000, windowEnd: 1001, limit: 10 });
  });

  it("the warning clears on the next poll that is not truncated", async () => {
    const warned = mon({
      cursor: 1001,
      truncatedWarning: { windowStart: 1000, windowEnd: 1001, limit: 10, at: "2026-12-18T00:00:00.000Z" },
    });
    const out = await pollMonitorOnce(warned, {
      read: async () => ({ rows: [], truncated: false }),
      ingest: async () => 0,
      now: () => 2000,
    });
    expect(out.truncatedWarning).toBeUndefined();
  });

  it("isBehindNow says when the poll stopped short of now", async () => {
    expect(isBehindNow(mon({ cursor: 1500 }), 2000)).toBe(true);
    expect(isBehindNow(mon({ cursor: 2000 }), 2000)).toBe(false);
    expect(isBehindNow(mon({ cursor: 1500, status: "error" }), 2000)).toBe(false);
  });

  it("mergePolledMonitor keeps the poll's truncation warning", () => {
    const before = mon({ cursor: 1000 });
    const warning = { windowStart: 1000, windowEnd: 1001, limit: 10, at: "2026-12-18T00:00:00.000Z" };
    const polled = { ...before, cursor: 1001, polls: 1, truncatedWarning: warning };
    expect(mergePolledMonitor(before, before, polled).truncatedWarning).toEqual(warning);
  });
});

// #3821: a read over the OUTPUT BYTE limit used to fail the poll and retry the same (growing) window
// forever. The reader now reports it as `overBytes`, and the poll splits the window exactly as it does
// for the row limit.
describe("pollMonitorOnce over the byte limit (#3821)", () => {
  const LIMIT_BYTES = 4096;

  it("a byte-limit read is split, not retried whole", async () => {
    const ingested: unknown[][] = [];
    const out = await pollMonitorOnce(mon({ cursor: 1000 }), {
      read: async (_c, _a, start, end) =>
        end - start > 500
          ? { rows: [], truncated: true, overBytes: true, limitBytes: LIMIT_BYTES }
          : { rows: [{ _ts: 1100 }, { _ts: 1400 }], truncated: false },
      ingest: async (_m, rows) => {
        ingested.push(rows);
        return rows.length;
      },
      now: () => 2000,
    });
    expect(ingested).toEqual([[{ _ts: 1100 }, { _ts: 1400 }]]);
    expect(out.cursor).toBe(1500);
    expect(out.status).toBe("active");
    expect(out.lastError).toBeUndefined();
    expect(out.truncatedWarning).toBeUndefined();
  });

  it("byte limit at the one-second floor warns and moves on", async () => {
    let ingestCalls = 0;
    const out = await pollMonitorOnce(mon({ cursor: 1000 }), {
      read: async () => ({ rows: [], truncated: true, overBytes: true, limitBytes: LIMIT_BYTES }),
      ingest: async () => {
        ingestCalls++;
        return 0;
      },
      now: () => 1001,
    });
    expect(ingestCalls).toBe(0);
    expect(out.status).toBe("active");
    expect(out.cursor).toBe(1001);
    expect(out.lastError).toBeUndefined();
    expect(out.truncatedWarning).toMatchObject({
      windowStart: 1000,
      windowEnd: 1001,
      limit: LIMIT_BYTES,
      reason: "bytes",
    });
  });
});
