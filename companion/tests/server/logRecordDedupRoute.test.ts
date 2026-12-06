import { describe, it, expect } from "vitest";
import {
  allEvents,
  importLog,
  importNote,
  importsIdle,
  logLedgerApp,
  postLog,
  undoStep,
  type LogLedgerApp,
} from "../helpers/logLedgerApp.js";
import request from "supertest";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3294 end to end through the generic import route: overlapping FortiGate exports add only the
// records the case does not already hold. Synthetic: example.test user, RFC 5737 addresses.

const DEV = 'devname="FGT-EDGE-01" devid="FG100FTK00000001" vd="root"';
const at = (h: number, m: number, s = 0, ns = "000000") => {
  const d = new Date(Date.UTC(2026, 2, 1, h, m, s));
  const iso = d.toISOString();
  return `date=${iso.slice(0, 10)} time=${iso.slice(11, 19)} ${DEV} eventtime=${d.getTime()}${ns} tz="+0000"`;
};
// `ns`: the sub-millisecond digits of eventtime — a different record in the same second.
const fail = (h: number, m: number, s = 0, ip = "198.51.100.7", ns = "000000") =>
  `${at(h, m, s, ns)} logid="0101039426" type="event" subtype="vpn" level="alert" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" tunnelid=0 remip=${ip} user="alice@example.test" group="N/A" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"`;

// Every 10 minutes from h1:00 up to (not including) h2:00.
const failures = (h1: number, h2: number): string[] => {
  const out: string[] = [];
  for (let t = h1 * 60; t < h2 * 60; t += 10) out.push(fail(Math.floor(t / 60), t % 60));
  return out;
};
const FILE_A = failures(10, 12).join("\n"); // 10:00–11:50, 12 records
const FILE_B = failures(11, 13).join("\n"); // 11:00–12:50, 12 records, 6 shared with A
const DAY = "2026-03-01T";

const aliceGroups = async (h: LogLedgerApp): Promise<ForensicEvent[]> =>
  (await allEvents(h))
    .filter((e) => e.description.includes("Failed login for alice@example.test"))
    .sort((a, b) => a.timestamp.localeCompare(b.timestamp));
const span = (e: ForensicEvent) => [e.timestamp, e.endTimestamp ?? e.timestamp, e.count ?? 1];
// The forensic timeline alone: Undo restores it, while the super-timeline is the append-only raw
// record and keeps its copy of an undone row (as for every importer).
const forensicAliceGroups = async (h: LogLedgerApp): Promise<ForensicEvent[]> =>
  (await h.stateStore.load("c1")).forensicTimeline
    .filter((e) => e.description.includes("Failed login for alice@example.test"))
    .sort((a, b) => a.timestamp.localeCompare(b.timestamp));
const topUndo = async (h: LogLedgerApp) => {
  const body = (await request(h.app).get("/cases/c1/import/undo-stack")).body;
  return body.nextUndo?.label as string | undefined;
};

describe("overlapping FortiGate exports (#3294)", () => {
  it("AC1: two adjacent groups — A unchanged, B only its new hour — and the duplicates are reported", async () => {
    const h = await logLedgerApp();
    await importLog(h, FILE_A, "fw-a.log");
    const [a] = await aliceGroups(h);
    expect(span(a)).toEqual(["2026-03-01T10:00:00.000Z", "2026-03-01T11:50:00.000Z", 12]);

    const noteB = await importLog(h, FILE_B, "fw-b.log");
    expect(noteB).toContain("6 duplicate record(s) skipped");
    const groups = await aliceGroups(h);
    expect(groups.map(span)).toEqual([
      ["2026-03-01T10:00:00.000Z", "2026-03-01T11:50:00.000Z", 12],
      ["2026-03-01T12:00:00.000Z", "2026-03-01T12:50:00.000Z", 6],
    ]);
    // 18 distinct failure records across both files.
    expect(groups.reduce((n, e) => n + (e.count ?? 1), 0)).toBe(18);
  });

  it("AC3: the same file twice adds nothing and reports every kept record as a duplicate", async () => {
    const h = await logLedgerApp();
    await importLog(h, FILE_A, "fw-a.log");
    const before = (await allEvents(h)).length;
    const again = await importLog(h, FILE_A, "fw-a-again.log");
    expect(again).toContain("12 duplicate record(s) skipped");
    expect((await allEvents(h)).length).toBe(before);
  });

  it("AC4: identical lines in one file count per occurrence; an overlapping file adds only the extra copy", async () => {
    const h = await logLedgerApp();
    const twin = fail(11, 5, 7);
    await importLog(h, [twin, twin].join("\n"), "twins.log");
    expect((await aliceGroups(h)).map((e) => e.count ?? 1)).toEqual([2]);
    const same = await importLog(h, [twin, twin].join("\n"), "twins-2.log");
    expect(same).toContain("2 duplicate record(s) skipped");
    expect((await aliceGroups(h)).map((e) => e.count ?? 1)).toEqual([2]);
    const three = await importLog(h, [twin, twin, twin].join("\n"), "twins-3.log");
    expect(three).toContain("2 duplicate record(s) skipped");
    const counts = (await aliceGroups(h)).map((e) => e.count ?? 1);
    expect(counts.reduce((n, c) => n + c, 0)).toBe(3);
  });

  it("AC6a: undo of B removes its group and forgets its batch; importing B again adds it back", async () => {
    const h = await logLedgerApp();
    await importLog(h, FILE_A, "fw-a.log");
    await importLog(h, FILE_B, "fw-b.log");
    expect(await topUndo(h)).toMatch(/fw-b\.log\)$/);
    expect(await h.records.claimBatches("c1", (await topUndo(h))!)).toHaveLength(1);
    await undoStep(h, "undo");
    expect((await forensicAliceGroups(h)).map(span)).toEqual([
      ["2026-03-01T10:00:00.000Z", "2026-03-01T11:50:00.000Z", 12],
    ]);
    const again = await importLog(h, FILE_B, "fw-b-again.log");
    expect(again).toContain("6 duplicate record(s) skipped");
    expect((await forensicAliceGroups(h)).map(span)).toEqual([
      ["2026-03-01T10:00:00.000Z", "2026-03-01T11:50:00.000Z", 12],
      ["2026-03-01T12:00:00.000Z", "2026-03-01T12:50:00.000Z", 6],
    ]);
  });

  it("AC6b: undo then redo of B restores its group and batch; a further import of B adds nothing", async () => {
    const h = await logLedgerApp();
    await importLog(h, FILE_A, "fw-a.log");
    await importLog(h, FILE_B, "fw-b.log");
    await undoStep(h, "undo");
    expect((await forensicAliceGroups(h)).map(span)).toEqual([
      ["2026-03-01T10:00:00.000Z", "2026-03-01T11:50:00.000Z", 12],
    ]);
    await undoStep(h, "redo");
    expect((await forensicAliceGroups(h)).map(span)).toEqual([
      ["2026-03-01T10:00:00.000Z", "2026-03-01T11:50:00.000Z", 12],
      ["2026-03-01T12:00:00.000Z", "2026-03-01T12:50:00.000Z", 6],
    ]);
    const before = (await allEvents(h)).length;
    const again = await importLog(h, FILE_B, "fw-b-again.log");
    expect(again).toContain("12 duplicate record(s) skipped");
    expect((await allEvents(h)).length).toBe(before);
  });

  // #3370: an import whose only new forensic row reads like an existing one (same time, same text,
  // its own ledger group) still gets its own undo step, so Undo takes back that import, not the one before.
  it("a relay-header copy of the same window leaves its own undo step", async () => {
    const h = await logLedgerApp();
    const lines = [fail(10, 0), fail(10, 10), fail(10, 20)];
    await importLog(h, lines.join("\n"), "fw-a.log");
    // The copy a syslog relay kept: every line carries a relay header, so each is a different record.
    await importLog(h, lines.map((l) => `<189>Mar  1 10:00:00 fw01 ${l}`).join("\n"), "fw-b.log");
    expect(await topUndo(h)).toMatch(/fw-b\.log\)$/);
    expect(await h.records.claimBatches("c1", (await topUndo(h))!)).toHaveLength(1);
    await undoStep(h, "undo");
    expect((await forensicAliceGroups(h)).map(span)).toEqual([
      ["2026-03-01T10:00:00.000Z", "2026-03-01T10:20:00.000Z", 3],
    ]);
    expect(await topUndo(h)).toMatch(/fw-a\.log\)$/);
    // A's batch is still remembered: importing A again adds nothing.
    expect(await importLog(h, lines.join("\n"), "fw-a-again.log")).toContain("3 duplicate record(s) skipped");
  });

  it("a later export whose grouped row starts in the same second still gets an undo step", async () => {
    const h = await logLedgerApp();
    await importLog(h, [fail(10, 0), fail(10, 10)].join("\n"), "fw-a.log");
    // A different record in A's first second, then a genuinely new failure at 11:30.
    const fileB = [fail(10, 0, 0, "198.51.100.7", "000123"), fail(11, 30)].join("\n");
    await importLog(h, fileB, "fw-b.log");
    expect(await topUndo(h)).toMatch(/fw-b\.log\)$/);
    await undoStep(h, "undo");
    expect((await forensicAliceGroups(h)).map(span)).toEqual([
      ["2026-03-01T10:00:00.000Z", "2026-03-01T10:10:00.000Z", 2],
    ]);
  });

  // #3373: both imports start together, so the import lock may run either one first. Each serial
  // order has its own correct grouping; the concurrent result must match one of them exactly.
  const dupes = (note: string) => Number(/(\d+) duplicate record\(s\) skipped/.exec(note)?.[1] ?? 0);
  const serialRun = async (first: [string, string], second: [string, string]) => {
    const h = await logLedgerApp();
    const notes = [await importLog(h, ...first), await importLog(h, ...second)];
    return { spans: (await aliceGroups(h)).map(span), dupes: notes.map(dupes) };
  };

  it("each serial order of two overlapping exports holds the union and reports the overlap once", async () => {
    const aThenB = await serialRun([FILE_A, "fw-a.log"], [FILE_B, "fw-b.log"]);
    const bThenA = await serialRun([FILE_B, "fw-b.log"], [FILE_A, "fw-a.log"]);
    expect(aThenB).toEqual({
      spans: [
        [`${DAY}10:00:00.000Z`, `${DAY}11:50:00.000Z`, 12],
        [`${DAY}12:00:00.000Z`, `${DAY}12:50:00.000Z`, 6],
      ],
      dupes: [0, 6],
    });
    expect(bThenA).toEqual({
      spans: [
        [`${DAY}10:00:00.000Z`, `${DAY}10:50:00.000Z`, 6],
        [`${DAY}11:00:00.000Z`, `${DAY}12:50:00.000Z`, 12],
      ],
      dupes: [0, 6],
    });
  });

  it("two overlapping imports started together give the same groups as one serial order", async () => {
    const together = await logLedgerApp();
    await Promise.all([postLog(together, FILE_A, "fw-a.log"), postLog(together, FILE_B, "fw-b.log")]);
    await importLog(together, fail(9, 0), "fw-last.log"); // queued behind both: they are done
    await importsIdle(together);
    const groups = (await aliceGroups(together)).filter((e) => e.timestamp >= "2026-03-01T10");
    // The union: 18 distinct failure records whichever import ran first.
    expect(groups.reduce((n, e) => n + (e.count ?? 1), 0)).toBe(18);
    const noteA = dupes(await importNote(together, "fw-a.log"));
    const noteB = dupes(await importNote(together, "fw-b.log"));
    // The 6 shared records are skipped exactly once, by whichever import ran second.
    expect(noteA + noteB).toBe(6);
    expect([noteA, noteB].sort((x, y) => x - y)).toEqual([0, 6]);
    const aFirst = noteB === 6;
    const expected = aFirst
      ? await serialRun([FILE_A, "fw-a.log"], [FILE_B, "fw-b.log"])
      : await serialRun([FILE_B, "fw-b.log"], [FILE_A, "fw-a.log"]);
    expect(groups.map(span)).toEqual(expected.spans);
  });
});
