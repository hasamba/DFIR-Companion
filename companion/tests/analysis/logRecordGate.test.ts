import { describe, it, expect } from "vitest";
import { parseFortigateLogProgress } from "../../src/analysis/fortigateImport.js";
import { parsePanosLogProgress } from "../../src/analysis/panosImport.js";
import { parseCiscoAsaLog, parseCiscoAsaLogGated } from "../../src/analysis/ciscoAsaImport.js";
import { parseSyslog, parseSyslogProgress } from "../../src/analysis/syslogImport.js";
import { parseNetworkLogs } from "../../src/analysis/networkImport.js";
import { createLineGate, stampLineRow, LINE_GATE_BATCH } from "../../src/analysis/lineRecordGate.js";
import { RECORD_CONFLICT_NOTE } from "../../src/analysis/cloudRecordGate.js";
import { createLineIdentifier, zeekConnIdentity } from "../../src/analysis/logRecordIdentity.js";
import type { ConnVerdict } from "../../src/analysis/zeekConnFlows.js";
import type { SiemEvent, SiemParseResult } from "../../src/analysis/siemImport.js";
import {
  asaDeny,
  everyMinutes,
  fakeLedger,
  fortiFail,
  fortiSuccess,
  panosGp,
  syslogAccept,
  syslogFail,
  zeekConn,
} from "../helpers/logLedgerFixtures.js";

// #3294 §2: inside each of the five importers a record the case already holds (a ledger duplicate)
// is not folded into any group's count, time range, bytes or IOCs.

type GatedParse = (
  text: string,
  ledger?: ReturnType<typeof fakeLedger>["ledger"],
) => Promise<SiemParseResult>;

const PARSERS: Record<string, { parse: GatedParse; line: (h: number, m: number, ip?: string) => string }> = {
  fortigate: {
    parse: (text, recordLedger) => parseFortigateLogProgress(text, recordLedger ? { recordLedger } : {}),
    line: (h, m, ip) => fortiFail(h, m, 0, ip),
  },
  panos: {
    parse: (text, recordLedger) => parsePanosLogProgress(text, recordLedger ? { recordLedger } : {}),
    line: (h, m, ip) => panosGp(h, m, "failure", ip),
  },
  asa: {
    parse: (text, recordLedger) =>
      parseCiscoAsaLogGated(text, { assumeYear: 2026, ...(recordLedger ? { recordLedger } : {}) }),
    line: (h, m, ip) => asaDeny(h, m, ip),
  },
  syslog: {
    parse: (text, recordLedger) => parseSyslogProgress(text, recordLedger ? { recordLedger } : {}),
    line: (h, m, ip) => syslogFail(h, m, 0, ip),
  },
};

const counted = (events: readonly SiemEvent[]) => events.reduce((n, e) => n + (e.count ?? 1), 0);

describe.each(Object.entries(PARSERS))(
  "%s: ledger duplicates are not folded (#3294)",
  (_name, { parse, line }) => {
    it("folds only B's new records into its group: count, time range and IOCs", async () => {
      const a = fakeLedger();
      const fileA = [...everyMinutes(10, 12, 10, (h, m) => line(h, m)), line(11, 15, "203.0.113.9")];
      await parse(fileA.join("\n"), a.ledger);
      const b = fakeLedger(a.keys());
      const fileB = [...everyMinutes(11, 13, 10, (h, m) => line(h, m)), line(11, 15, "203.0.113.9")];
      const result = await parse(fileB.join("\n"), b.ledger);
      expect(counted(result.events)).toBe(6); // 12:00–12:50 only
      const [group] = result.events;
      expect(group.timestamp.slice(11, 16)).toBe("12:00");
      expect((group.endTimestamp ?? "").slice(11, 16)).toBe("12:50");
      // The address seen only on a duplicate line is not one of B's IOCs.
      expect(result.iocs.map((i) => i.value)).not.toContain("203.0.113.9");
      expect(result.total).toBe(fileB.length);
      expect(result.dropped).toBe(0);
      // Every kept row carries its record identity into the group's provenance.
      expect(group.sourceRecords?.count).toBe(6);
      expect(group.sourceRecords?.group.startsWith("log-t:")).toBe(true);
    });

    it("without a ledger the result has no provenance and folds every line", async () => {
      const result = await parse(everyMinutes(10, 11, 10, (h, m) => line(h, m)).join("\n"));
      expect(counted(result.events)).toBe(6);
      expect(result.events.every((e) => e.sourceRecords === undefined)).toBe(true);
    });
  },
);

describe("the sync parse helpers stay ungated and unchanged (#3294)", () => {
  it("ASA and syslog parse without a ledger exactly as the gated parse does without one", async () => {
    const asa = everyMinutes(10, 11, 10, (h, m) => asaDeny(h, m)).join("\n");
    expect(parseCiscoAsaLog(asa, { assumeYear: 2026 })).toEqual(
      await parseCiscoAsaLogGated(asa, { assumeYear: 2026 }),
    );
    const sys = everyMinutes(10, 11, 10, (h, m) => syslogFail(h, m)).join("\n");
    expect(parseSyslog(sys)).toEqual(await parseSyslogProgress(sys));
  });
});

describe("brute force still sees duplicate failures (#3294 AC8)", () => {
  const twentyFailures = (fail: (h: number, m: number) => string) =>
    Array.from({ length: 20 }, (_, i) => fail(11, i));

  it("VPN: a success in file B after failures known only from file A is promoted Medium + T1110.001", async () => {
    const a = fakeLedger();
    await parseFortigateLogProgress(twentyFailures((h, m) => fortiFail(h, m)).join("\n"), {
      recordLedger: a.ledger,
    });
    const b = fakeLedger(a.keys());
    const fileB = [...twentyFailures((h, m) => fortiFail(h, m)), fortiSuccess(11, 25)].join("\n");
    const result = await parseFortigateLogProgress(fileB, { recordLedger: b.ledger });
    const success = result.events.find((e) => e.description.includes("Successful login"));
    expect(success?.severity).toBe("Medium");
    expect(success?.mitreTechniques).toContain("T1110.001");
    expect(result.events.some((e) => e.description.includes("Failed login"))).toBe(false);
  });

  it("VPN: a promoted success that is itself a duplicate is not emitted again", async () => {
    const file = [...twentyFailures((h, m) => fortiFail(h, m)), fortiSuccess(11, 25)].join("\n");
    const a = fakeLedger();
    await parseFortigateLogProgress(file, { recordLedger: a.ledger });
    const result = await parseFortigateLogProgress(file, { recordLedger: fakeLedger(a.keys()).ledger });
    expect(result.events).toEqual([]);
  });

  it("syslog: a success in file B after failures known only from file A is promoted", async () => {
    const a = fakeLedger();
    await parseSyslogProgress(twentyFailures((h, m) => syslogFail(h, m)).join("\n"), {
      recordLedger: a.ledger,
    });
    const b = fakeLedger(a.keys());
    const fileB = [...twentyFailures((h, m) => syslogFail(h, m)), syslogAccept(11, 25)].join("\n");
    const result = await parseSyslogProgress(fileB, { recordLedger: b.ledger });
    const success = result.events.find((e) => e.description.includes("Accepted password"));
    expect(success?.severity).toBe("Medium");
    expect(success?.mitreTechniques).toContain("T1110.001");
    expect(result.events.some((e) => e.description.includes("Failed password"))).toBe(false);
  });
});

describe("syslog sign-ins kept apart by address (#4204)", () => {
  const fileA = [syslogFail(10, 0, 0, "203.0.113.10"), syslogFail(10, 1, 0, "198.51.100.20")];

  it("the same file again adds nothing, and an overlap adds only its new address", async () => {
    const a = fakeLedger();
    expect((await parseSyslogProgress(fileA.join("\n"), { recordLedger: a.ledger })).events).toHaveLength(2);
    const again = await parseSyslogProgress(fileA.join("\n"), { recordLedger: fakeLedger(a.keys()).ledger });
    expect(again.events).toEqual([]);
    const overlap = [...fileA, syslogFail(10, 2, 0, "203.0.113.30")].join("\n");
    const more = await parseSyslogProgress(overlap, { recordLedger: fakeLedger(a.keys()).ledger });
    expect(more.events.map((e) => e.labelAddresses)).toEqual([[{ address: "203.0.113.30", role: "source" }]]);
  });

  it("an overlap adds only its new account (#4223)", async () => {
    const by = (account: string, minute: number) =>
      syslogFail(10, minute, 0, "203.0.113.10").replace("alice", account);
    const file = [by("ops1", 0), by("ops2", 1)];
    const a = fakeLedger();
    expect((await parseSyslogProgress(file.join("\n"), { recordLedger: a.ledger })).events).toHaveLength(2);
    const parseAgain = (lines: string[]) =>
      parseSyslogProgress(lines.join("\n"), { recordLedger: fakeLedger(a.keys()).ledger });
    expect((await parseAgain(file)).events).toEqual([]);
    const { events } = await parseAgain([...file, by("ops3", 2)]);
    expect(events).toHaveLength(1);
    expect(events[0].description).toContain("ops3");
  });

  it("the same new accounts again add nothing (#4239)", async () => {
    const created = (name: string, minute: number) =>
      syslogFail(10, minute).replace(/sshd.*/, `useradd 900 - - new user: name=${name}, UID=1001, GID=1001`);
    const file = [created("ops1", 0), created("ops2", 1)].join("\n");
    const a = fakeLedger();
    expect((await parseSyslogProgress(file, { recordLedger: a.ledger })).events).toHaveLength(2);
    const again = await parseSyslogProgress(file, { recordLedger: fakeLedger(a.keys()).ledger });
    expect(again.events).toEqual([]);
  });

  it("a conflicting record stays a row of its own", async () => {
    let n = 0;
    const { ledger } = fakeLedger(new Set(), () => (n++ === 0 ? "conflict" : "new"));
    const lines = [syslogFail(10, 0), syslogFail(10, 1)];
    const r = await parseSyslogProgress(lines.join("\n"), { recordLedger: ledger });
    expect(r.events).toHaveLength(2);
    expect(r.events.filter((e) => e.sourceRecords?.conflict)).toHaveLength(1);
  });
});

describe("Zeek conn: the gate inside the flow fold (#3294)", () => {
  const conns = (uids: string[], sent = 1000) => uids.map((u, i) => zeekConn(u, 1772362800 + i * 60, sent));
  const gateFor = (lines: string[], verdict: (i: number) => ConnVerdict["verdict"]) => {
    const identify = createLineIdentifier("zeek-conn");
    return new Map(
      lines.map(
        (l, i) =>
          [i, { identity: zeekConnIdentity(JSON.parse(l), "", identify), verdict: verdict(i) }] as const,
      ),
    );
  };

  it("a duplicate connection adds no bytes and no count to its flow", () => {
    const lines = conns(["C1", "C2", "C3", "C4", "C5", "C6", "C7"]);
    const connGate = gateFor(lines, (i) => (i < 5 ? "duplicate" : "new"));
    const result = parseNetworkLogs(lines.join("\n"), { filename: "conn.log", connGate });
    const [flow] = result.events;
    expect(flow.transfer?.sent).toBe(2000);
    expect(flow.description).toContain("2 connections");
  });

  it("a conflict (same uid and ts, other counters) is kept, counted and flagged", () => {
    const lines = [zeekConn("C1", 1772362800, 1000), zeekConn("C1", 1772362800, 1000, { resp_pkts: 9 })];
    const connGate = gateFor(lines, (i) => (i === 1 ? "conflict" : "new"));
    const members: unknown[] = [];
    const result = parseNetworkLogs(lines.join("\n"), {
      filename: "conn.log",
      connGate,
      provenance: {
        groupOf: () => "log-t:000000000000000000000000",
        onMember: (...m) => void members.push(m),
      },
    });
    const [flow] = result.events;
    expect(flow.transfer?.sent).toBe(2000);
    expect(flow.sourceRecords?.conflict).toBe(true);
    expect(members).toHaveLength(2);
  });

  it("without a ledger the in-file check keeps a same-uid row whose packet counts differ", () => {
    const lines = [zeekConn("C1", 1772362800, 1000), zeekConn("C1", 1772362800, 1000, { orig_pkts: 11 })];
    const [flow] = parseNetworkLogs(lines.join("\n"), { filename: "conn.log" }).events;
    expect(flow.transfer?.sent).toBe(2000);
    // The exact same record read twice still adds nothing.
    const same = parseNetworkLogs([lines[0], lines[0]].join("\n"), { filename: "conn.log" }).events[0];
    expect(same.transfer?.sent).toBe(1000);
  });
});

describe("lineRecordGate", () => {
  it("buffers a full batch, classifies it once and folds in line order", async () => {
    const calls: number[] = [];
    const folded: number[] = [];
    const gate = createLineGate<number>(
      {
        provenance: { groupOf: (k) => k, onMember: () => undefined },
        classify: async (ids) => (calls.push(ids.length), ids.map(() => "new" as const)),
      },
      (n) => void folded.push(n),
    );
    const identify = createLineIdentifier("syslog");
    for (let i = 0; i < LINE_GATE_BATCH; i++) gate.push(i, () => identify(`line ${i}`, ""));
    expect(gate.full).toBe(true);
    expect(folded).toEqual([]);
    await gate.drain();
    expect(calls).toEqual([LINE_GATE_BATCH]);
    expect(folded.slice(0, 3)).toEqual([0, 1, 2]);
  });

  it("stamps a conflicting row apart and flagged; leaves an ungated row untouched", () => {
    const row = { timestamp: "", description: "d", severity: "Low" as const, mitre: [], aggKey: "k" };
    const id = createLineIdentifier("syslog")("d", "");
    const stamped = stampLineRow(row, "conflict", id);
    expect(stamped.aggKey).toBe("k|record-conflict");
    expect(stamped.description).toBe(`d${RECORD_CONFLICT_NOTE}`);
    expect(stampLineRow(row, undefined, undefined)).toBe(row);
  });
});
