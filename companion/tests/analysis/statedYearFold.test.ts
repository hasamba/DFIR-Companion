// #4440: once a source states a row's year, the merged row is not marked "year assumed", whichever
// import came first, and the year-clamp leaves it. "Says nothing" stays distinct from "stated".
//
// Through a server, two log imports keep two rows (#3294: each import's records are their own group).
// A yearless row and its dated twin fold only when the stored row carries no group, as a row imported
// before the record ledger does. The tests take the group off the stored row to get that case.
import { describe, it, expect } from "vitest";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { deltaSchema } from "../../src/analysis/responseSchema.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { logLedgerApp, importLog, undoStep, type LogLedgerApp } from "../helpers/logLedgerApp.js";

// A server reads a yearless line in an empty case as this year, so the dated copies state it too.
const YEAR = new Date().getUTCFullYear();
const DAY = `${YEAR}-05-14`;
const ACCESS = 'by access-group "outside_in"';
const asa = (header: string, dst = "192.0.2.200"): string =>
  `${header}%ASA-4-106023: Deny tcp src outside:203.0.113.7/51542 dst inside:${dst}/22 ${ACCESS}`;
const syslogDated = `<36>1 ${DAY}T12:05:00Z web01 sshd - - - Failed password for alice from 203.0.113.7`;
const syslogYearless = "<36>May 14 12:05:00 web01 sshd: Failed password for alice from 203.0.113.7";
const datedAsa = asa(`May 14 ${YEAR} 12:05:00 fw01 : `);
const yearlessAsa = asa("May 14 12:05:00 fw01 ");

// 200 rows of another year: enough for the year-clamp to move every assumed year onto it.
const otherYear = Array.from({ length: 200 }, (_, i) =>
  asa(`May 14 ${YEAR - 2} 13:${String(i % 60).padStart(2, "0")}:00 fw01 : `, `198.51.100.${i + 1}`),
).join("\n");

const OWN = /192\.0\.2\.200|Failed password/;
const rows = async (h: LogLedgerApp) =>
  (await h.stateStore.load("c1")).forensicTimeline
    .filter((e) => OWN.test(e.description))
    .map((e) => [e.timestamp.slice(0, 10), e.yearInferred ?? null]);

// The stored rows as an import before the record ledger left them.
async function forgetGroups(h: LogLedgerApp, drop: readonly (keyof ForensicEvent)[] = []): Promise<void> {
  const state = await h.stateStore.load("c1");
  const forensicTimeline = state.forensicTimeline.map((e) => {
    const copy = { ...e };
    for (const key of ["sourceRecords" as const, ...drop]) delete copy[key];
    return copy;
  });
  await h.stateStore.save({ ...state, forensicTimeline });
}

describe("a year stated by a later import (#4440)", () => {
  it.each([
    ["Cisco ASA", yearlessAsa, datedAsa],
    ["syslog", syslogYearless, syslogDated],
  ])(
    "clears the mark and survives the year-clamp, %s",
    async (_name, yearless, dated) => {
      const h = await logLedgerApp();
      await importLog(h, yearless, "a.log");
      await forgetGroups(h);
      await importLog(h, dated, "b.log");
      expect(await rows(h)).toEqual([[DAY, false]]);
      await importLog(h, otherYear, "c.log");
      expect(await rows(h)).toEqual([[DAY, false]]);
    },
    120_000,
  );

  // A Sentinel export's rows carry no record group, so this one folds on a server as it is. The yearless
  // line's PRI grades it above the Sentinel row, which makes it the shown member of the fold.
  it("clears the mark when a Sentinel Syslog export states the year", async () => {
    const h = await logLedgerApp();
    await importLog(h, "<34>May 14 12:05:00 web01 sshd: Server restarted by alice", "a.log");
    const sentinel = {
      TimeGenerated: `${DAY}T12:05:00Z`,
      Computer: "web01",
      Facility: "auth",
      SeverityLevel: "info",
      ProcessName: "sshd",
      SyslogMessage: "Server restarted by alice",
      Type: "Syslog",
    };
    await importLog(h, JSON.stringify([sentinel]), "b.json");
    await importLog(h, otherYear, "c.log");
    const restarted = (await h.stateStore.load("c1")).forensicTimeline.filter((e) =>
      e.description.includes("restarted"),
    );
    expect(restarted.map((e) => [e.timestamp.slice(0, 10), e.yearInferred])).toEqual([[DAY, false]]);
  }, 120_000);

  it("puts the mark back when the dated import is undone", async () => {
    const h = await logLedgerApp();
    await importLog(h, yearlessAsa, "a.log");
    await forgetGroups(h);
    await importLog(h, datedAsa, "b.log");
    await undoStep(h, "undo");
    expect(await rows(h)).toEqual([[DAY, true]]);
  }, 120_000);

  it("stays unmarked when the dated copy came first", async () => {
    const h = await logLedgerApp();
    await importLog(h, datedAsa, "a.log");
    await forgetGroups(h);
    await importLog(h, yearlessAsa, "b.log");
    await importLog(h, otherYear, "c.log");
    expect(await rows(h)).toEqual([[DAY, false]]);
  }, 120_000);

  it("leaves an old row with no mark as it is when a yearless copy arrives", async () => {
    const h = await logLedgerApp();
    await importLog(h, yearlessAsa, "a.log");
    await forgetGroups(h, ["yearInferred"]);
    await importLog(h, yearlessAsa.replace("fw01 ", "fw01  "), "b.log");
    expect(await rows(h)).toEqual([[DAY, null]]);
  }, 120_000);
});

const row = (id: string, timestamp: string, extra: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp,
  description: "ASA: Denied TCP connection @ fw01",
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...extra,
});

describe("the stated year through the merge (#4440)", () => {
  const at = "2027-05-14T12:05:00.000Z";
  const ctx = { windowSequence: -1, timestamp: "2027-06-01T00:00:00.000Z", sourceScreenshots: [] };

  it("keeps an explicit statement on a new row, and on the same id updated", () => {
    const delta = (e: ForensicEvent) =>
      deltaSchema.parse({
        findings: [],
        iocs: [],
        mitreTechniques: [],
        forensicEvents: [e],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
        summary: "",
      });
    const first = mergeDelta(emptyState("c1"), delta(row("e1", at, { yearInferred: false })), ctx);
    expect(first.forensicTimeline[0].yearInferred).toBe(false);
    const second = mergeDelta(first, delta(row("e1", at)), ctx);
    expect(second.forensicTimeline[0].yearInferred).toBe(false);
  });

  it("lets the same id mark a row that had no mark (#739)", () => {
    const delta = (e: ForensicEvent) =>
      deltaSchema.parse({
        findings: [],
        iocs: [],
        mitreTechniques: [],
        forensicEvents: [e],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
        summary: "",
      });
    const first = mergeDelta(emptyState("c1"), delta(row("e1", at)), ctx);
    const second = mergeDelta(first, delta(row("e1", at, { yearInferred: true })), ctx);
    expect(second.forensicTimeline[0].yearInferred).toBe(true);
  });

  it.each([
    ["the marked row first", [true, false]],
    ["the stated row first", [false, true]],
  ])("folds to stated, %s", (_name, [a, b]) => {
    const out = correlateEvents([row("a", at, { yearInferred: a }), row("b", at, { yearInferred: b })]);
    expect(out).toHaveLength(1);
    expect(out[0].yearInferred).toBe(false);
  });

  it("does not let a row that says nothing, or one at another time, clear a mark", () => {
    const silent = correlateEvents([row("a", at, { yearInferred: true }), row("b", at)]);
    expect(silent[0].yearInferred).toBe(true);
    // Two parsers' reading of one record, two seconds apart: the kept time is the marked row's.
    const record = { sourceRecordId: "evtx:security:7000", asset: "fw01" };
    const later = correlateEvents([
      row("a", at, { ...record, yearInferred: true, sources: ["Hayabusa"] }),
      row("b", "2027-05-14T12:05:01.000Z", { ...record, yearInferred: false, sources: ["Chainsaw"] }),
    ]);
    expect(later).toHaveLength(1);
    expect(later[0].timestamp).toBe(at);
    expect(later[0].yearInferred).toBe(true);
  });
});
