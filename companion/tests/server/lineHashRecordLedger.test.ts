import { describe, it, expect } from "vitest";
import request from "supertest";
import { allEvents, importLog, logLedgerApp, undoStep, type LogLedgerApp } from "../helpers/logLedgerApp.js";
import {
  SRUM_HEADER,
  accessExport,
  falcoExport,
  snortExport,
  snortLine,
  srumExport,
  srumRow,
} from "../helpers/lineHashLogFixtures.js";

// #3361 part C: Snort alert_fast, combined access logs, sysdig/Falco and SRUM network usage go through
// the case's record ledger. An overlapping export B adds only its new records: the grouped count is the
// union, and the import note says how many were skipped.

const countOf = async (h: LogLedgerApp, text: string) =>
  (await allEvents(h)).filter((e) => e.description.includes(text)).reduce((n, e) => n + (e.count ?? 1), 0);

const forensicCountOf = async (h: LogLedgerApp, text: string) =>
  (await h.stateStore.load("c1")).forensicTimeline
    .filter((e) => e.description.includes(text))
    .reduce((n, e) => n + (e.count ?? 1), 0);

describe("Snort alert_fast: overlapping exports (#3361)", () => {
  it("the grouped count is the union, not the sum", async () => {
    const h = await logLedgerApp();
    expect(await importLog(h, snortExport(0, 20), "alert-a")).not.toContain("duplicate");
    const noteB = await importLog(h, snortExport(10, 30), "alert-b");
    expect(noteB).toContain("10 duplicate record(s) skipped");
    expect(await countOf(h, "Snort IDS: ET SCAN Potential SSH Scan")).toBe(30);
  });

  it("two identical lines in one file stay two records", async () => {
    const h = await logLedgerApp();
    const twin = snortLine(3);
    await importLog(h, [twin, twin].join("\n"), "twins-a");
    const note = await importLog(h, [twin, twin, twin].join("\n"), "twins-b");
    expect(note).toContain("2 duplicate record(s) skipped");
    expect(await countOf(h, "Snort IDS:")).toBe(3);
  });

  it("undo of B forgets its records, so importing B again adds them back", async () => {
    const h = await logLedgerApp();
    await importLog(h, snortExport(0, 20), "alert-a");
    await importLog(h, snortExport(10, 30), "alert-b");
    await undoStep(h, "undo");
    expect(await forensicCountOf(h, "Snort IDS:")).toBe(20);
    const again = await importLog(h, snortExport(10, 30), "alert-b2");
    expect(again).toContain("10 duplicate record(s) skipped");
    expect(await forensicCountOf(h, "Snort IDS:")).toBe(30);
  });
});

describe("combined access log: overlapping exports (#3361)", () => {
  it("the grouped count is the union, not the sum", async () => {
    const h = await logLedgerApp();
    await importLog(h, accessExport(0, 20), "a-access.log");
    const noteB = await importLog(h, accessExport(10, 30), "b-access.log");
    expect(noteB).toContain("10 duplicate record(s) skipped");
    expect(await countOf(h, "/login")).toBe(30);
  });
});

describe("sysdig / Falco: overlapping exports (#3361)", () => {
  it("the grouped count is the union, not the sum", async () => {
    const h = await logLedgerApp();
    await importLog(h, falcoExport(0, 20), "falco-a.json");
    const noteB = await importLog(h, falcoExport(10, 30), "falco-b.json");
    expect(noteB).toContain("10 duplicate record(s) skipped");
    expect(await countOf(h, "Falco: Terminal shell in container")).toBe(30);
  });
});

describe("SRUM network usage (KAPE): overlapping exports (#3361)", () => {
  it("the event count is the union and the bytes that left stay the union", async () => {
    const h = await logLedgerApp();
    const sent = 1_000_000;
    await importLog(h, srumExport(0, 20, sent), "SrumECmd_NetworkUsages_a.csv");
    const noteB = await importLog(h, srumExport(10, 30, sent), "SrumECmd_NetworkUsages_b.csv");
    expect(noteB).toContain("10 duplicate record(s) skipped");
    expect(await countOf(h, "SRUM network: curl.exe")).toBe(30);
    // SRUM has no destination, so its volume is listed apart from totalOut ("undirected").
    const body = (await request(h.app).get("/cases/c1/data-leaving")).body as {
      undirected: { bytes: number; intervals: number }[];
    };
    expect(body.undirected.reduce((n, r) => n + r.bytes, 0)).toBe(30 * sent);
    expect(body.undirected.reduce((n, r) => n + r.intervals, 0)).toBe(30);
  });

  it("the first import's SRUM total is a summary, not an import made before duplicate tracking", async () => {
    const h = await logLedgerApp();
    // 10 MiB an hour, so export A's 20 rows make a "SRUM total" row (at A's last hour, 29). Export B
    // fills A's gap (hours 10-19), so B's new rows span that total row's time.
    const sent = 10 * 1024 * 1024;
    const hours = [
      ...Array.from({ length: 10 }, (_, k) => k),
      ...Array.from({ length: 10 }, (_, k) => 20 + k),
    ];
    const exportA = [SRUM_HEADER, ...hours.map((hour) => srumRow(hour, sent))].join("\n");
    await importLog(h, exportA, "SrumECmd_NetworkUsages_a.csv");
    expect((await allEvents(h)).some((e) => e.description.startsWith("SRUM total:"))).toBe(true);
    const noteB = await importLog(h, srumExport(5, 35, sent), "SrumECmd_NetworkUsages_b.csv");
    expect(noteB).toContain("15 duplicate record(s) skipped");
    expect(noteB).not.toContain("before duplicate tracking");
    expect(await countOf(h, "SRUM network: curl.exe")).toBe(35);
  });
});
