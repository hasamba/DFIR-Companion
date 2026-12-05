import { describe, it, expect } from "vitest";
import { allEvents, importLog, logLedgerApp, undoStep, type LogLedgerApp } from "../helpers/logLedgerApp.js";
import {
  auditdExport,
  chainsawExport,
  hayabusaExport,
  journaldExport,
  securityOnionExport,
  wazuhApiExport,
  wazuhExport,
} from "../helpers/siemLogFixtures.js";

// #3361 part B2: Wazuh, Security Onion, journald, auditd, Hayabusa and Chainsaw go through the case's
// record ledger. An overlapping export B adds only its new records, so the grouped count is the union
// (records 0–29), not the sum, and B's import note names the 10 records it skipped.

const countOf = async (h: LogLedgerApp, source: string) =>
  (await allEvents(h)).filter((e) => e.sources?.includes(source)).reduce((n, e) => n + (e.count ?? 1), 0);

const forensicCountOf = async (h: LogLedgerApp, source: string) =>
  (await h.stateStore.load("c1")).forensicTimeline
    .filter((e) => e.sources?.includes(source))
    .reduce((n, e) => n + (e.count ?? 1), 0);

const CASES: Array<{ source: string; file: string; build: (from: number, to: number) => string }> = [
  { source: "Wazuh", file: "alerts.json", build: wazuhExport },
  { source: "Security Onion", file: "so-alerts.json", build: securityOnionExport },
  { source: "journald", file: "journal.json", build: journaldExport },
  { source: "auditd", file: "audit.log", build: auditdExport },
  { source: "Hayabusa", file: "hayabusa-results.jsonl", build: hayabusaExport },
  { source: "Chainsaw", file: "chainsaw-hunt.json", build: chainsawExport },
];

describe.each(CASES)("$source: overlapping exports (#3361)", ({ source, file, build }) => {
  it("the grouped count is the union, and B's note reports the skipped duplicates", async () => {
    const h = await logLedgerApp();
    const noteA = await importLog(h, build(0, 20), `a-${file}`);
    expect(noteA).not.toContain("duplicate");
    expect(await countOf(h, source)).toBe(20);
    const noteB = await importLog(h, build(10, 30), `b-${file}`);
    expect(noteB).toContain("10 duplicate record(s) skipped");
    expect(noteB).not.toContain("before duplicate tracking"); // A was a tracked import
    expect(await countOf(h, source)).toBe(30);
  });

  it("a wholly contained export adds nothing and still says so", async () => {
    const h = await logLedgerApp();
    await importLog(h, build(0, 20), `a-${file}`);
    const note = await importLog(h, build(5, 15), `c-${file}`);
    expect(note).toContain("10 duplicate record(s) skipped");
    expect(await countOf(h, source)).toBe(20);
  });
});

describe("Wazuh: the same alert in alerts.json and an API export (#3361)", () => {
  it("is one record: the export envelope is not part of its content", async () => {
    const h = await logLedgerApp();
    await importLog(h, wazuhExport(0, 20), "alerts.json");
    const note = await importLog(h, wazuhApiExport(10, 30), "wazuh-api.json");
    expect(note).toContain("10 duplicate record(s) skipped");
    expect(note).not.toContain("conflicting");
    expect(await countOf(h, "Wazuh")).toBe(30);
  });
});

describe("Hayabusa and Chainsaw on one Windows record (#3361, #688)", () => {
  it("still merge into one row with the record ledger wired", async () => {
    const h = await logLedgerApp();
    await importLog(h, hayabusaExport(0, 1), "hayabusa-results.jsonl");
    await importLog(h, chainsawExport(0, 1), "chainsaw-hunt.json");
    const rows = (await h.stateStore.load("c1")).forensicTimeline.filter(
      (e) => e.sourceRecordId === "evtx:security:7000",
    );
    expect(rows).toHaveLength(1);
  });
});

describe("journald: undo (#3361)", () => {
  it("undo of B forgets its records, so importing B again adds them back", async () => {
    const h = await logLedgerApp();
    await importLog(h, journaldExport(0, 20), "a-journal.json");
    await importLog(h, journaldExport(10, 30), "b-journal.json");
    await undoStep(h, "undo");
    const afterUndo = await forensicCountOf(h, "journald");
    const again = await importLog(h, journaldExport(10, 30), "b2-journal.json");
    expect(again).toContain("10 duplicate record(s) skipped");
    expect(await forensicCountOf(h, "journald")).toBe(afterUndo + 10);
  });
});
