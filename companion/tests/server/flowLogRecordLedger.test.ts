import { describe, it, expect } from "vitest";
import request from "supertest";
import { allEvents, importLog, logLedgerApp, undoStep, type LogLedgerApp } from "../helpers/logLedgerApp.js";
import { awsFlowLine, azureFlowBlob, azureMeasuredTuple, azureTuple } from "../helpers/flowLogFixtures.js";

// #3361 part A: AWS VPC and Azure VNet flow logs go through the case's record ledger like the #3294
// line importers. An overlapping export B adds only its new records: the grouped count is the union
// and, for AWS, so are the bytes the Data Leaving panel adds up.

const MB = 1_000_000;
const awsExport = (from: number, to: number) =>
  Array.from({ length: to - from }, (_, k) => awsFlowLine(from + k, MB)).join("\n");

const countOf = async (h: LogLedgerApp, text: string) =>
  (await allEvents(h)).filter((e) => e.description.includes(text)).reduce((n, e) => n + (e.count ?? 1), 0);

// The forensic timeline alone: Undo restores it, while the super-timeline is the append-only raw
// record and keeps its copy of an undone row (as for every importer).
const forensicCountOf = async (h: LogLedgerApp, text: string) =>
  (await h.stateStore.load("c1")).forensicTimeline
    .filter((e) => e.description.includes(text))
    .reduce((n, e) => n + (e.count ?? 1), 0);

describe("AWS VPC flow logs: overlapping exports (#3361)", () => {
  it("the grouped count and the bytes that left are the union, not the sum", async () => {
    const h = await logLedgerApp();
    const noteA = await importLog(h, awsExport(0, 20), "vpc-a.log");
    expect(noteA).not.toContain("duplicate");
    const noteB = await importLog(h, awsExport(10, 30), "vpc-b.log");
    expect(noteB).toContain("10 duplicate record(s) skipped");
    expect(await countOf(h, "AWS VPC flow: 10.0.1.5:49152 -> 203.0.113.10:443")).toBe(30);
    const body = (await request(h.app).get("/cases/c1/data-leaving")).body;
    expect(body.totalOut).toBe(30 * MB); // 30 distinct records of 1 MB, not 40 MB
  });

  it("two identical lines in one file stay two records", async () => {
    const h = await logLedgerApp();
    const twin = awsFlowLine(3, MB);
    await importLog(h, [twin, twin].join("\n"), "twins.log");
    const note = await importLog(h, [twin, twin, twin].join("\n"), "twins-3.log");
    expect(note).toContain("2 duplicate record(s) skipped");
    expect(await countOf(h, "AWS VPC flow:")).toBe(3);
  });

  it("undo of B forgets its records, so importing B again adds them back", async () => {
    const h = await logLedgerApp();
    await importLog(h, awsExport(0, 20), "vpc-a.log");
    await importLog(h, awsExport(10, 30), "vpc-b.log");
    await undoStep(h, "undo");
    expect(await forensicCountOf(h, "AWS VPC flow:")).toBe(20);
    const again = await importLog(h, awsExport(10, 30), "vpc-b2.log");
    expect(again).toContain("10 duplicate record(s) skipped");
    expect(await forensicCountOf(h, "AWS VPC flow:")).toBe(30);
  });
});

describe("Azure VNet flow logs: overlapping exports (#3361)", () => {
  // Begin (B) and denied (D) rows carry no counters and fold by hour, so a shared tuple used to be
  // counted twice.
  const blob = (from: number, to: number) =>
    azureFlowBlob(
      Array.from({ length: to - from }, (_, k) => [
        azureTuple(from + k, "B", "10.0.0.6", "198.51.100.7"),
        azureTuple(from + k, "D", "203.0.113.4", "10.0.0.6"),
      ]).flat(),
    );

  it("the grouped B and D counts are the union", async () => {
    const h = await logLedgerApp();
    await importLog(h, blob(0, 20), "vnet-a.json");
    const noteB = await importLog(h, blob(10, 30), "vnet-b.json");
    expect(noteB).toContain("20 duplicate record(s) skipped");
    expect(await countOf(h, ", begin,")).toBe(30);
    expect(await countOf(h, ", denied,")).toBe(30);
  });

  it("measured (C) rows: counts and the bytes that left stay the union", async () => {
    const h = await logLedgerApp();
    const measured = (from: number, to: number) =>
      azureFlowBlob(Array.from({ length: to - from }, (_, k) => azureMeasuredTuple(from + k, MB)));
    await importLog(h, measured(0, 20), "vnet-c-a.json");
    const noteB = await importLog(h, measured(10, 30), "vnet-c-b.json");
    expect(noteB).toContain("10 duplicate record(s) skipped");
    expect(await countOf(h, ", continuing,")).toBe(30);
    const body = (await request(h.app).get("/cases/c1/data-leaving")).body;
    expect(body.totalOut).toBe(30 * MB);
  });
});
