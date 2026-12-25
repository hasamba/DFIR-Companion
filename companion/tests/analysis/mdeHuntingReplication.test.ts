import { describe, expect, it } from "vitest";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import {
  REPLICATION_BURST_MIN,
  STEADY_REPLICATION_MARKER,
  STEADY_REPLICATION_MIN,
  STEADY_REPLICATION_SPAN_MS,
} from "../../src/analysis/mdeHuntingReplication.js";

// #4140: a directory sync server asks the domain controller for replication every few minutes, all day.
// Those requests are one High row with a count. Synthetic rows only.

type Raw = Record<string, unknown>;
const START = Date.parse("2026-03-01T08:00:00.000Z");
const MINUTE = 60_000;

const request = (at: number, over: Raw = {}): Raw => ({
  Timestamp: new Date(at).toISOString(),
  ActionType: "Directory Services replication",
  Application: "Active Directory",
  AccountName: "",
  IPAddress: "192.0.2.15",
  DeviceName: "sync01.example.test",
  DestinationDeviceName: "dc01.example.test",
  Protocol: "Drsr",
  ...over,
});
/** `count` requests spread evenly over `span`, both ends included. */
const run = (count: number, span: number, over: Raw = {}): Raw[] =>
  Array.from({ length: count }, (_, i) => request(START + Math.round((i * span) / (count - 1)), over));
const parse = (rows: Raw[]) => parseMdeHunting(JSON.stringify(rows)).events;
const DAY = 24 * 60 * MINUTE;

describe("steady replication requests of one server (#4140)", () => {
  it("are one High row with the count and the time range", () => {
    const events = parse(run(300, DAY));
    expect(events).toHaveLength(1);
    const [row] = events;
    expect(row).toMatchObject({
      severity: "High",
      count: 300,
      asset: "sync01.example.test",
      timestamp: "2026-03-01T08:00:00.000Z",
      endTimestamp: "2026-03-02T08:00:00.000Z",
      mitreTechniques: ["T1003.006"],
    });
    expect(row.description).toContain("dc01.example.test");
    expect(row.description.split(STEADY_REPLICATION_MARKER)).toHaveLength(2);
  });

  it("do not depend on an even pace or on the order in the file", () => {
    const rows = [
      ...run(STEADY_REPLICATION_MIN, DAY),
      ...run(12, 40 * MINUTE).slice(1),
      request(START + 2 * DAY),
    ];
    const forward = parse(rows);
    expect(forward).toHaveLength(1);
    expect(parse([...rows].reverse())).toEqual(forward);
  });

  it("start at the exact number of requests and the exact time", () => {
    expect(parse(run(STEADY_REPLICATION_MIN, STEADY_REPLICATION_SPAN_MS))).toHaveLength(1);
    expect(parse(run(STEADY_REPLICATION_MIN - 1, STEADY_REPLICATION_SPAN_MS))).toHaveLength(
      STEADY_REPLICATION_MIN - 1,
    );
    expect(parse(run(STEADY_REPLICATION_MIN, STEADY_REPLICATION_SPAN_MS - 1000))).toHaveLength(
      STEADY_REPLICATION_MIN,
    );
  });

  it("leave a burst of requests in the middle on their own, with their times", () => {
    const burst = Array.from({ length: REPLICATION_BURST_MIN }, (_, i) =>
      request(START + 7 * 60 * MINUTE + 90_000 + i * 2_000),
    );
    const events = parse([...run(289, DAY), ...burst]);
    const summary = events.filter((e) => e.description.includes(STEADY_REPLICATION_MARKER));
    expect(summary).toHaveLength(1);
    const own = events.filter((e) => !summary.includes(e));
    expect(own.map((e) => e.timestamp)).toEqual(expect.arrayContaining(burst.map((b) => b.Timestamp)));
    expect(own.every((e) => e.severity === "High" && e.count === undefined)).toBe(true);
    expect(events.reduce((n, e) => n + (e.count ?? 1), 0)).toBe(289 + burst.length);
  });

  it("one more request hours later does not hide a burst", () => {
    const events = parse([...run(20, 5 * MINUTE), request(START + 3 * 60 * MINUTE)]);
    expect(events).toHaveLength(21);
    expect(events.some((e) => e.description.includes(STEADY_REPLICATION_MARKER))).toBe(false);
  });

  it("copies of one request do not make a run", () => {
    const twice = [request(START), request(START + DAY)].flatMap((r) =>
      Array.from({ length: STEADY_REPLICATION_MIN }, () => r),
    );
    expect(parse(twice).map((e) => e.count)).toEqual([STEADY_REPLICATION_MIN, STEADY_REPLICATION_MIN]);
  });

  it("leave the requests of another server, account, address or domain controller on their own", () => {
    const others = [
      request(START + 61 * MINUTE, { DeviceName: "web01.example.test", IPAddress: "192.0.2.20" }),
      request(START + 62 * MINUTE, { DeviceName: "web01.example.test", IPAddress: "192.0.2.20" }),
      request(START + 63 * MINUTE, { AccountName: "svc-app" }),
      request(START + 64 * MINUTE, { IPAddress: "192.0.2.99" }),
      request(START + 65 * MINUTE, { DestinationDeviceName: "dc02.example.test" }),
    ];
    const events = parse([...run(300, DAY), ...others]);
    expect(events).toHaveLength(1 + others.length);
    const single = events.filter((e) => !e.description.includes(STEADY_REPLICATION_MARKER));
    expect(single.map((e) => e.timestamp).sort()).toEqual(others.map((o) => o.Timestamp));
    expect(single.every((e) => e.severity === "High" && e.count === undefined)).toBe(true);
  });

  it("touch only rows that the DCSync rule graded", () => {
    const dc = run(30, DAY, { DeviceName: "dc01.example.test" });
    const extended = run(30, DAY, { ActionType: "Directory Services replication Extended" });
    const undated = Array.from({ length: 30 }, () => request(START, { Timestamp: "not a time" }));
    expect(parse(dc)).toHaveLength(30);
    expect(parse(extended)).toHaveLength(30);
    expect(parse(undated).some((e) => e.description.includes(STEADY_REPLICATION_MARKER))).toBe(false);
  });
});
