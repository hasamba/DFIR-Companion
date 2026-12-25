import { describe, expect, it } from "vitest";
import { allEvents, importLog, logLedgerApp, type LogLedgerApp } from "../helpers/logLedgerApp.js";

// #4140 through the generic import route: importing the export again, or a longer one after a part.

const START = Date.parse("2026-03-01T08:00:00.000Z");
const exportOf = (from: number, to: number): string =>
  Array.from({ length: to - from }, (_, k) =>
    JSON.stringify({
      Timestamp: new Date(START + (from + k) * 5 * 60_000).toISOString(),
      ActionType: "Directory Services replication",
      Application: "Active Directory",
      AccountName: "",
      IPAddress: "192.0.2.15",
      DeviceName: "sync01.example.test",
      DestinationDeviceName: "dc01.example.test",
      ReportId: `r-${from + k}`,
      Protocol: "Drsr",
    }),
  ).join("\n");
const rowsOf = async (h: LogLedgerApp) =>
  (await allEvents(h))
    .filter((e) => e.description.startsWith("Directory Services replication"))
    .map((e) => ({ at: e.timestamp, end: e.endTimestamp, count: e.count ?? 1, severity: e.severity }));

const END = "2026-03-01T16:15:00.000Z";

describe("steady replication imported twice (#4140)", () => {
  it("the same export again adds no row and doubles no count", async () => {
    const h = await logLedgerApp();
    await importLog(h, exportOf(0, 100), "a.jsonl");
    const once = await rowsOf(h);
    expect(once).toEqual([{ at: "2026-03-01T08:00:00.000Z", end: END, count: 100, severity: "High" }]);
    await importLog(h, exportOf(0, 100), "b.jsonl");
    expect(await rowsOf(h)).toEqual(once);
  }, 60_000);

  // A merge keeps the first row's count on purpose (correlate.ts), so only the time range grows.
  it("a longer export after its first part stays one row with the longer range", async () => {
    const h = await logLedgerApp();
    await importLog(h, exportOf(0, 60), "a.jsonl");
    await importLog(h, exportOf(0, 100), "b.jsonl");
    const rows = await rowsOf(h);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ end: END, severity: "High" });
  }, 60_000);
});
