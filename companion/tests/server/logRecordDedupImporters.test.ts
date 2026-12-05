import { describe, it, expect } from "vitest";
import request from "supertest";
import { allEvents, importLog, logLedgerApp, type LogLedgerApp } from "../helpers/logLedgerApp.js";
import {
  asaDeny,
  everyMinutes,
  fortiFail,
  panosGp,
  syslogFail,
  syslogInfo,
  zeekConn,
} from "../helpers/logLedgerFixtures.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3294 AC2, AC5 and AC9 through the generic import route (import section, settle and demote): the
// other gated importers behave like FortiGate, Zeek bytes count once, and the old-import notice.

const span = (e: ForensicEvent) => [
  e.timestamp.slice(11, 16),
  (e.endTimestamp ?? e.timestamp).slice(11, 16),
  e.count ?? 1,
];
const groupsOf = async (h: LogLedgerApp, text: string) =>
  (await allEvents(h))
    .filter((e) => e.description.includes(text))
    .sort((a, b) => a.timestamp.localeCompare(b.timestamp))
    .map(span);

describe.each([
  {
    name: "PAN-OS",
    line: (h: number, m: number) => panosGp(h, m),
    text: "Failed login for alice@example.test",
  },
  { name: "Cisco ASA", line: (h: number, m: number) => asaDeny(h, m), text: "ASA: Denied" },
  { name: "syslog", line: (h: number, m: number) => syslogFail(h, m), text: "Failed password for alice" },
])("AC2 $name: overlapping exports make two adjacent groups (#3294)", ({ line, text }) => {
  it("A unchanged, B only its new hour, the shared records reported as duplicates", async () => {
    const h = await logLedgerApp();
    await importLog(h, everyMinutes(10, 12, 10, line).join("\n"), "a.log");
    const noteB = await importLog(h, everyMinutes(11, 13, 10, line).join("\n"), "b.log");
    expect(noteB).toContain("6 duplicate record(s) skipped");
    expect(await groupsOf(h, text)).toEqual([
      ["10:00", "11:50", 12],
      ["12:00", "12:50", 6],
    ]);
  });
});

describe("AC5: Zeek conn bytes count once across overlapping files (#3294)", () => {
  const conns = (from: number, to: number) =>
    Array.from({ length: to - from }, (_, k) =>
      zeekConn(`C${from + k}`, 1772362800 + (from + k) * 60, 1_000_000),
    );

  it("the panel total is the sum over distinct connections; a conflict is kept and flagged", async () => {
    const h = await logLedgerApp();
    await importLog(h, conns(0, 10).join("\n"), "conn-a.log");
    // Shares C5..C9 with A (same uid, ts and counters), adds C10..C14, and restates C0 with other counters.
    const conflict = zeekConn("C0", 1772362800, 1_000_000, { resp_pkts: 99 });
    const noteB = await importLog(h, [...conns(5, 15), conflict].join("\n"), "conn-b.log");
    expect(noteB).toContain("5 duplicate record(s) skipped");
    expect(noteB).toContain("1 conflicting record(s) kept and flagged");
    const body = (await request(h.app).get("/cases/c1/data-leaving")).body;
    // 15 distinct connections, plus the conflicting record, which is kept and counted.
    expect(body.totalOut).toBe(16_000_000);
    const flagged = (await allEvents(h)).filter((e) => e.sourceRecords?.conflict);
    expect(flagged).toHaveLength(1);
  });
});

describe("AC9: the old-import overlap notice (#3294)", () => {
  // A FortiGate event with no ledger provenance, as an import made before this release left it.
  const legacy = (id: string, from: string, to: string): ForensicEvent => ({
    id,
    timestamp: from,
    endTimestamp: to,
    count: 12,
    description: "FortiGate ssl-web: Failed login for alice@example.test from 198.51.100.7 @ FGT-EDGE-01",
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: ["0001_old.log"],
    asset: "FGT-EDGE-01",
    sources: ["FortiGate"],
  });
  const seedLegacy = async (h: LogLedgerApp) => {
    const state = await h.stateStore.load("c1");
    await h.stateStore.save({
      ...state,
      forensicTimeline: [legacy("old1", "2026-03-01T10:00:00.000Z", "2026-03-01T11:50:00.000Z")],
    });
    // A legacy row that lives only in the super-timeline.
    await h.superTimelineStore.append("c1", [
      legacy("old2", "2026-03-01T12:30:00.000Z", "2026-03-01T12:40:00.000Z"),
    ]);
  };

  it("an overlapping import names the windows it shares with the legacy rows", async () => {
    const h = await logLedgerApp();
    await seedLegacy(h);
    const note = await importLog(
      h,
      everyMinutes(11, 13, 10, (hh, m) => fortiFail(hh, m)).join("\n"),
      "b.log",
    );
    expect(note).toContain(
      "overlaps an import made before duplicate tracking (2026-03-01 11:00–11:50 UTC, 2026-03-01 12:30–12:40 UTC); counts in that window may be doubled",
    );
  });

  it("a non-overlapping import carries no notice", async () => {
    const h = await logLedgerApp();
    await seedLegacy(h);
    const note = await importLog(
      h,
      everyMinutes(14, 15, 10, (hh, m) => fortiFail(hh, m)).join("\n"),
      "c.log",
    );
    expect(note).not.toContain("overlaps an import made before duplicate tracking");
  });

  it("two ledgered imports with Info rows in the super-timeline carry no notice", async () => {
    const h = await logLedgerApp();
    await importLog(h, everyMinutes(10, 12, 10, (hh, m) => syslogInfo(hh, m)).join("\n"), "a.log");
    const raw = await h.superTimelineStore.collect("c1", (e) => e);
    expect(raw.length).toBeGreaterThan(0);
    expect(raw.every((e) => e.sourceRecords?.group.startsWith("log-"))).toBe(true);
    const note = await importLog(
      h,
      everyMinutes(11, 13, 10, (hh, m) => syslogInfo(hh, m)).join("\n"),
      "b.log",
    );
    expect(note).not.toContain("overlaps an import made before duplicate tracking");
  });
});

describe("AC4 at Info: identical lines in the super-timeline (#3294)", () => {
  it("a third copy of two identical Info lines is added as its own row", async () => {
    const h = await logLedgerApp();
    const twin = syslogInfo(11, 5, 7);
    await importLog(h, [twin, twin].join("\n"), "twins.log");
    const note = await importLog(h, [twin, twin, twin].join("\n"), "twins-3.log");
    expect(note).toContain("2 duplicate record(s) skipped");
    const rows = (await allEvents(h)).filter((e) => e.description.includes("session opened for user root"));
    expect(rows.reduce((n, e) => n + (e.count ?? 1), 0)).toBe(3);
    // The raw record keeps both groups too: same time, text and host, two different record sets.
    const raw = await h.superTimelineStore.collect("c1", (e) =>
      e.description.includes("session opened for user root") ? (e.count ?? 1) : undefined,
    );
    expect(raw.reduce((n, c) => n + c, 0)).toBe(3);
  });

  it("re-importing a pre-release file does not double the legacy super-timeline rows", async () => {
    const h = await logLedgerApp();
    const line = syslogInfo(11, 5, 7);
    // The same row as a pre-release import stored it: no ledger provenance.
    await h.superTimelineStore.append("c1", [
      {
        id: "old1",
        timestamp: "2026-03-01T11:05:07.000Z",
        description: "syslog cron: session opened for user root",
        severity: "Info",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: ["0001_old.log"],
        asset: "host-a",
        sources: ["Syslog"],
      },
    ]);
    await importLog(h, line, "again.log");
    const raw = await h.superTimelineStore.collect("c1", (e) =>
      e.description.includes("session opened for user root") ? e.id : undefined,
    );
    expect(raw).toHaveLength(1); // the stored row stands for both (the relink may re-point its id)
  });
});
