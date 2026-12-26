import { describe, it, expect } from "vitest";
import { parseWazuhAlerts, parseWazuhAlertsGated } from "../../src/analysis/wazuhImport.js";
import { parseSecurityOnion, parseSecurityOnionGated } from "../../src/analysis/securityOnionImport.js";
import { createLineIdentifier } from "../../src/analysis/logRecordIdentity.js";
import { securityOnionRecordIdentity } from "../../src/analysis/siemRecordIdentity.js";
import { parseJournald, parseJournaldGated } from "../../src/analysis/journaldImport.js";
import { parseAuditdLog, parseAuditdLogGated } from "../../src/analysis/auditdImport.js";
import { parseHayabusaTimelineYielding } from "../../src/analysis/hayabusaImport.js";
import { parseChainsawReport, parseChainsawReportGated } from "../../src/analysis/chainsawImport.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { fakeLedger } from "../helpers/logLedgerFixtures.js";
import {
  auditdExport,
  chainsawDetection,
  chainsawExport,
  hayabusaExport,
  hayabusaRow,
  journaldEntry,
  journaldExport,
  securityOnionDoc,
  securityOnionExport,
  wazuhAlert,
  wazuhExport,
} from "../helpers/siemLogFixtures.js";

// #3361 part B2, inside the parsers: a record the case already holds is folded into no group's count,
// is not reported as dropped, and without a ledger the gated parse equals the plain one.

const counted = (events: readonly SiemEvent[]) => events.reduce((n, e) => n + (e.count ?? 1), 0);
type Gated = (
  text: string,
  opts: { recordLedger?: ReturnType<typeof fakeLedger>["ledger"] },
) => Promise<{
  events: SiemEvent[];
  dropped: number;
}>;

const GATED: Array<{ name: string; build: (a: number, b: number) => string; gated: Gated }> = [
  { name: "Wazuh", build: wazuhExport, gated: parseWazuhAlertsGated },
  { name: "Security Onion", build: securityOnionExport, gated: parseSecurityOnionGated },
  { name: "journald", build: journaldExport, gated: parseJournaldGated },
  { name: "auditd", build: auditdExport, gated: parseAuditdLogGated },
  { name: "Hayabusa", build: hayabusaExport, gated: parseHayabusaTimelineYielding },
  { name: "Chainsaw", build: chainsawExport, gated: parseChainsawReportGated },
];

describe.each(GATED)("$name: the gated parse (#3361)", ({ build, gated }) => {
  it("folds only B's new records into the group, and does not call the skipped ones dropped", async () => {
    const a = fakeLedger();
    await gated(build(0, 20), { recordLedger: a.ledger });
    const b = fakeLedger(a.keys());
    const r = await gated(build(10, 30), { recordLedger: b.ledger });
    expect(counted(r.events)).toBe(10);
    expect(r.dropped).toBe(0);
    expect(r.events[0].sourceRecords?.group).toBeTruthy();
  });

  it("identifies each record by its own id, never by a content hash", async () => {
    const a = fakeLedger();
    await gated(build(0, 3), { recordLedger: a.ledger });
    expect(a.seen).toHaveLength(3);
    expect(a.seen.every((id) => !id.hashIdentified)).toBe(true);
  });
});

describe("journald sign-ins kept apart by address (#4204)", () => {
  it("the same file again adds nothing, and an overlap adds only its new address", async () => {
    const from = (k: number, ip: string) =>
      JSON.stringify({ ...journaldEntry(k), MESSAGE: `Failed password for root from ${ip} port 4${k} ssh2` });
    const file = [from(0, "203.0.113.10"), from(1, "198.51.100.20")];
    const a = fakeLedger();
    expect((await parseJournaldGated(file.join("\n"), { recordLedger: a.ledger })).events).toHaveLength(2);
    const parseAgain = (lines: string[]) =>
      parseJournaldGated(lines.join("\n"), { recordLedger: fakeLedger(a.keys()).ledger });
    expect((await parseAgain(file)).events).toEqual([]);
    const { events } = await parseAgain([...file, from(2, "203.0.113.30")]);
    expect(events.map((e) => e.labelAddresses)).toEqual([[{ address: "203.0.113.30", role: "source" }]]);
  });
});

describe("journald sign-ins kept apart by account (#4223)", () => {
  it("the same file again adds nothing, and an overlap adds only its new account", async () => {
    const by = (k: number, account: string) =>
      JSON.stringify({
        ...journaldEntry(k),
        MESSAGE: `Failed password for ${account} from 203.0.113.10 port 4${k} ssh2`,
      });
    const file = [by(0, "svc-01"), by(1, "svc-02")];
    const a = fakeLedger();
    expect((await parseJournaldGated(file.join("\n"), { recordLedger: a.ledger })).events).toHaveLength(2);
    const parseAgain = (lines: string[]) =>
      parseJournaldGated(lines.join("\n"), { recordLedger: fakeLedger(a.keys()).ledger });
    expect((await parseAgain(file)).events).toEqual([]);
    const { events } = await parseAgain([...file, by(2, "svc-03")]);
    expect(events).toHaveLength(1);
    expect(events[0].description).toContain("svc-03");
  });
});

describe("without a ledger the gated parse is the plain one (#3361)", () => {
  it("Wazuh", async () => {
    const text = [wazuhExport(0, 4), JSON.stringify({ ...wazuhAlert(9), rule: { level: 1 } })].join("\n");
    expect(await parseWazuhAlertsGated(text)).toEqual(parseWazuhAlerts(text));
  });
  it("Security Onion", async () => {
    const text = securityOnionExport(0, 4);
    expect(await parseSecurityOnionGated(text)).toEqual(parseSecurityOnion(text));
  });
  it("journald", async () => {
    const text = journaldExport(0, 4);
    expect(await parseJournaldGated(text)).toEqual(parseJournald(text));
  });
  it("auditd", async () => {
    const text = [
      auditdExport(0, 4),
      "  1. 03/01/2026 11:05:00 root 198.51.100.7 sshd /usr/sbin/sshd no",
    ].join("\n");
    expect(await parseAuditdLogGated(text)).toEqual(parseAuditdLog(text));
  });
  it("Chainsaw", async () => {
    const text = chainsawExport(0, 4);
    expect(await parseChainsawReportGated(text)).toEqual(parseChainsawReport(text));
  });
});

describe("record identities (#3361)", () => {
  const keysOf = async (gated: Gated, text: string) => {
    const a = fakeLedger();
    await gated(text, { recordLedger: a.ledger });
    return a.seen;
  };

  it("Wazuh: the manager-qualified alert id; envelope-free payload", async () => {
    const [id] = await keysOf(parseWazuhAlertsGated, wazuhExport(0, 1));
    expect(id.key).toBe("log:wazuh|wazuh-manager|1772362800.1000");
  });

  it("Security Onion: _index + _id, and the forwarded _Source stamp is not content", async () => {
    const [x] = await keysOf(parseSecurityOnionGated, JSON.stringify(securityOnionDoc(0)));
    const [y] = await keysOf(
      parseSecurityOnionGated,
      JSON.stringify({ ...securityOnionDoc(0), _Source: "Security Onion Hunt" }),
    );
    expect(x.key).toBe("log:security-onion|so-ids-2026.03.01|soDoc0000");
    expect(y.payloadHash).toBe(x.payloadHash);
  });

  it("Security Onion: a Sigma alert is told apart by its own id or time, not the matched event's (#4188)", async () => {
    const alert = (written: string) => ({
      "@timestamp": written,
      "event.module": "sigma",
      "rule.name": "Invented Encoded Rule",
      "event_data.@timestamp": "2026-03-01T11:03:10Z",
      "event_data.host.name": "PC-ALFA",
      "event_data.process.command_line": "invented.exe -run one",
    });
    const first = "2026-03-01T11:05:00Z";
    const withId = { ...alert(first), _id: "soSigma0001", _index: "so-detection-2026.03.01" };
    const text = [withId, alert(first)].map((d) => JSON.stringify(d)).join("\n");
    const a = fakeLedger();
    expect(counted((await parseSecurityOnionGated(text, { recordLedger: a.ledger })).events)).toBe(2);
    const b = fakeLedger(a.keys());
    expect((await parseSecurityOnionGated(text, { recordLedger: b.ledger })).events).toEqual([]);

    const [id] = await keysOf(parseSecurityOnionGated, JSON.stringify(alert(first)));
    const identify = createLineIdentifier("security-onion");
    expect(id.key).toBe(securityOnionRecordIdentity(alert(first), "2026-03-01T11:05:00.000Z", identify).key);
  });

  it("journald: the entry's cursor", async () => {
    const [id] = await keysOf(parseJournaldGated, JSON.stringify(journaldEntry(0)));
    expect(id.key).toBe(`log:journald|${journaldEntry(0).__CURSOR}`);
  });

  describe("journald without a __CURSOR: the fallback keeps the entry's host, boot, process and time", () => {
    const { __CURSOR: _c, ...cursorless } = journaldEntry(0);
    const hourLater = String(Number(cursorless.__REALTIME_TIMESTAMP) + 3_600_000_000);
    const jsonl = (...recs: object[]) => recs.map((r) => JSON.stringify(r)).join("\n");

    it("the same message on two hosts, exported separately, is two records", async () => {
      const [x] = await keysOf(parseJournaldGated, jsonl(cursorless));
      const other = { ...cursorless, _HOSTNAME: "web02", _BOOT_ID: "0a1b2c3d4e5f60718293a4b5c6d7e8f9" };
      const [y] = await keysOf(parseJournaldGated, jsonl(other));
      expect(y.key).not.toBe(x.key);
    });

    it("the same message an hour apart is two records", async () => {
      const at = (us: string) => ({ ...cursorless, __REALTIME_TIMESTAMP: us });
      const [x] = await keysOf(parseJournaldGated, jsonl(at(cursorless.__REALTIME_TIMESTAMP)));
      const [y] = await keysOf(parseJournaldGated, jsonl(at(hourLater)));
      expect(x.key).not.toBe(y.key);
      const [z] = await keysOf(
        parseJournaldGated,
        jsonl({ ...cursorless, _SOURCE_REALTIME_TIMESTAMP: hourLater }),
      );
      expect(z.key).not.toBe(x.key);
    });

    it("a shipper's lower-cased field names still keep host and time in the identity", async () => {
      const lower = (r: Record<string, string>) =>
        Object.fromEntries(Object.entries(r).map(([k, v]) => [k.toLowerCase(), v]));
      const [x] = await keysOf(parseJournaldGated, jsonl(lower(cursorless)));
      const [y] = await keysOf(parseJournaldGated, jsonl(lower({ ...cursorless, _HOSTNAME: "web02" })));
      const [z] = await keysOf(
        parseJournaldGated,
        jsonl(lower({ ...cursorless, __REALTIME_TIMESTAMP: hourLater })),
      );
      expect(new Set([x.key, y.key, z.key]).size).toBe(3);
    });

    it("an overlapping export of the same entry is a duplicate, whatever wrapper its exporter added", async () => {
      const a = fakeLedger();
      await parseJournaldGated(jsonl(cursorless), { recordLedger: a.ledger });
      const b = fakeLedger(a.keys());
      const pulled = { ...cursorless, _Source: "Linux.Forensics.Journal", _FlowId: "F.EXAMPLE1" };
      const r = await parseJournaldGated(jsonl(pulled), { recordLedger: b.ledger });
      expect(b.seen[0].key).toBe(a.seen[0].key);
      expect(b.seen[0].payloadHash).toBe(a.seen[0].payloadHash);
      expect(counted(r.events)).toBe(0);
    });
  });

  it("journald: an exporter's wrapper keys are not part of a cursor-identified entry's payload", async () => {
    const [x] = await keysOf(parseJournaldGated, JSON.stringify(journaldEntry(0)));
    const pulled = { ...journaldEntry(0), _Source: "Linux.Forensics.Journal", _FlowId: "F.EXAMPLE1" };
    const [y] = await keysOf(parseJournaldGated, JSON.stringify(pulled));
    expect(y.key).toBe(x.key);
    expect(y.payloadHash).toBe(x.payloadHash);
  });

  it("auditd: one identity per logical event, keyed on its audit(time:serial) stamp", async () => {
    const ids = await keysOf(parseAuditdLogGated, auditdExport(0, 2));
    expect(ids.map((i) => i.key)).toEqual(["log:auditd||1772362800123:500", "log:auditd||1772362860123:501"]);
  });

  it("auditd: a leading node= is part of the identity, so two hosts on one stamp stay apart (#3369)", async () => {
    const line = (node: string, comm: string) =>
      `node=${node} type=SYSCALL msg=audit(1764928800.123:4567): syscall=59 success=yes pid=10 uid=0 comm="${comm}" exe="/usr/bin/${comm}"`;
    const ids = await keysOf(
      parseAuditdLogGated,
      [line("web-01.example.test", "curl"), line("db-02.example.test", "wget")].join("\n"),
    );
    expect(ids.map((i) => i.key)).toEqual([
      "log:auditd|web-01.example.test|1764928800123:4567",
      "log:auditd|db-02.example.test|1764928800123:4567",
    ]);
  });

  it("auditd: sign-ins from many addresses add nothing the second time, and a conflict stays apart (#4190)", async () => {
    const signIn = (k: number, acct = "dana") =>
      `node=web01 type=USER_AUTH msg=audit(${1772362800 + k}.000:${9000 + k}): pid=80 uid=0 msg='op=password ` +
      `acct="${acct}" exe="/usr/sbin/sshd" hostname=203.0.113.${k + 1} addr=203.0.113.${k + 1} terminal=ssh res=failed'`;
    const text = Array.from({ length: 12 }, (_, k) => signIn(k)).join("\n");
    const a = fakeLedger();
    const first = await parseAuditdLogGated(text, { recordLedger: a.ledger });
    expect(first.events.map((e) => e.count)).toEqual([12]);
    const b = fakeLedger(a.keys());
    expect((await parseAuditdLogGated(text, { recordLedger: b.ledger })).events).toEqual([]);

    const c = fakeLedger(new Set(), (id) => (id.key.endsWith(":9001") ? "conflict" : "new"));
    const { events } = await parseAuditdLogGated(text, { recordLedger: c.ledger });
    expect(events.map((e) => e.count ?? 1)).toEqual([11, 1]);
    expect(events[0].description).toContain("from 11 different addresses");
    expect(events[1].description).toContain("addr=203.0.113.2 (from 203.0.113.2)");
    expect(events[1].sourceRecords?.conflict).toBe(true);
  });

  it("auditd: an enriched record adds nothing the second time (#4231)", async () => {
    const stamp = "msg=audit(1772362800.123:500):";
    const text = [
      `node=web01 type=SYSCALL ${stamp} syscall=42 success=yes pid=80 uid=1001 exe="/opt/agent" key="net"\u001dUID="dana"`,
      `node=web01 type=SOCKADDR ${stamp} saddr=020001BBCB00710A0000000000000000\u001dSADDR={ saddr_fam=inet laddr=203.0.113.10 lport=443 }`,
    ].join("\n");
    const a = fakeLedger();
    const { events } = await parseAuditdLogGated(text, { recordLedger: a.ledger });
    expect(events.map((e) => e.dstIp)).toEqual(["203.0.113.10"]);
    const b = fakeLedger(a.keys());
    expect((await parseAuditdLogGated(text, { recordLedger: b.ledger })).events).toEqual([]);
  });

  it("auditd: an aureport row falls back to its line", async () => {
    const row = "  1. 03/01/2026 11:05:00 root 198.51.100.7 sshd /usr/sbin/sshd no";
    const [id] = await keysOf(parseAuditdLogGated, row);
    expect(id.hashIdentified).toBe(true);
  });

  it("Hayabusa: two rules on one record are two records", async () => {
    const other = { ...hayabusaRow(0), RuleTitle: "Logon Failure (Wrong Password)" };
    const ids = await keysOf(
      parseHayabusaTimelineYielding,
      [JSON.stringify(hayabusaRow(0)), JSON.stringify(other)].join("\n"),
    );
    expect(ids.map((i) => i.key)).toEqual([
      "log:hayabusa|ws01.example.test|evtx:security:7000|failed logon - incorrect password",
      "log:hayabusa|ws01.example.test|evtx:security:7000|logon failure (wrong password)",
    ]);
  });

  it("Hayabusa: a row with no record number falls back to its content", async () => {
    const { RecordID: _r, ...noId } = hayabusaRow(0);
    const [id] = await keysOf(parseHayabusaTimelineYielding, JSON.stringify(noId));
    expect(id.hashIdentified).toBe(true);
  });

  it("Hayabusa: two hosts' rows with no record number, exported separately, stay two records", async () => {
    const { RecordID: _r, ...noId } = hayabusaRow(0);
    const [x] = await keysOf(parseHayabusaTimelineYielding, JSON.stringify(noId));
    const [y] = await keysOf(
      parseHayabusaTimelineYielding,
      JSON.stringify({ ...noId, Computer: "WS02.example.test" }),
    );
    expect(y.key).not.toBe(x.key);
  });

  it("Chainsaw: one identity per embedded event of an aggregate detection", async () => {
    const one = chainsawDetection(0);
    const agg = {
      ...one,
      kind: "aggregate",
      document: undefined,
      documents: [one.document, chainsawDetection(1).document],
    };
    const ids = await keysOf(parseChainsawReportGated, JSON.stringify([agg]));
    expect(ids.map((i) => i.key)).toEqual([
      "log:chainsaw|ws01.example.test|evtx:security:7000|failed logon from public ip",
      "log:chainsaw|ws01.example.test|evtx:security:7001|failed logon from public ip",
    ]);
  });
});
