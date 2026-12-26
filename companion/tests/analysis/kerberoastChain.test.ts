import { describe, expect, it } from "vitest";
import {
  kerberoastChain,
  splitAccount,
  realmCompatible,
  normaliseAddress,
  TICKET_ROWS_PER_ACCOUNT_MAX,
  USE_ROWS_PER_ACCOUNT_MAX,
  ACCOUNTS_MAX,
} from "../../src/analysis/kerberoastChain.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { kerberoastChainSection } from "../../src/reports/kerberoastChainSection.js";

// #930 item 6: a ticket request names a service account; a later row where that exact account
// acts is a use; the baseline is what the case holds before the request; nothing says "cracked".

const T = "2026-06-01T00:00:00.000Z";
const at = (h: number) => new Date(Date.parse(T) + h * 3_600_000).toISOString();
const NOW = at(1000);

const ev = (over: Partial<ForensicEvent>): ForensicEvent => ({
  id: "e",
  timestamp: at(1),
  description: "d",
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "WS01",
  ...over,
});
const canon = (c: object) => ({ canonical: c as never });

/** A 4769 on the DC: requester R from client C for service S, enc type E. */
const tgs = (
  service: string,
  ts: string,
  over: {
    id?: string;
    enc?: string;
    requester?: string;
    client?: string;
    dc?: string;
    outcome?: string;
  } = {},
): ForensicEvent =>
  ev({
    id: over.id ?? `t-${service}-${ts}`,
    timestamp: ts,
    asset: over.dc ?? "DC01.corp.local",
    severity: "Medium",
    mitreTechniques: ["T1558.003"],
    ...canon({
      event: { category: "authentication", type: "ticket-request", outcome: over.outcome ?? "success" },
      actor: { kind: "account", name: over.requester ?? "attacker@CORP.LOCAL", domain: "CORP.LOCAL" },
      object: { kind: "account", name: service },
      authentication: { protocol: "kerberos", mechanism: over.enc ?? "0x17" },
      ...(over.client === "" ? {} : { network: { source: { address: over.client ?? "10.0.0.66" } } }),
    }),
  });
const logon = (
  account: string,
  host: string,
  ts: string,
  over: { id?: string; type?: number; src?: string; sid?: string; outcome?: string; domain?: string } = {},
): ForensicEvent =>
  ev({
    id: over.id ?? `l-${account}-${host}-${ts}`,
    timestamp: ts,
    asset: host,
    ...canon({
      event: { category: "authentication", type: "logon", outcome: over.outcome ?? "success" },
      actor: {
        kind: "account",
        name: account,
        ...(over.domain
          ? { domain: over.domain }
          : account.includes("\\")
            ? { domain: account.split("\\")[0] }
            : {}),
      },
      account: { name: account, ...(over.sid ? { id: over.sid } : {}) },
      authentication: { logonType: over.type ?? 3 },
      ...(over.src ? { network: { source: { address: over.src } } } : {}),
    }),
  });
const proc = (
  account: string,
  host: string,
  ts: string,
  exe = "C:\\Windows\\System32\\cmd.exe",
  id?: string,
): ForensicEvent =>
  ev({
    id: id ?? `p-${host}-${ts}`,
    timestamp: ts,
    asset: host,
    ...canon({
      event: { category: "process", type: "start" },
      actor: {
        kind: "account",
        name: account,
        ...(account.includes("\\") ? { domain: account.split("\\")[0] } : {}),
      },
      process: { executable: exe },
    }),
  });
/** A host's reach into the past, per telemetry family: another account's logon and process start. */
const anyRow = (host: string, ts: string, id?: string): ForensicEvent[] => [
  logon("CORP\\other", host, ts, { id: `${id ?? `x-${host}-${ts}`}-a` }),
  proc("CORP\\other", host, ts, "C:\\Windows\\explorer.exe", `${id ?? `x-${host}-${ts}`}-p`),
];
const tool = (host: string, account: string, ts: string, id = "tool"): ForensicEvent =>
  ev({
    id,
    timestamp: ts,
    asset: host,
    severity: "High",
    mitreTechniques: ["T1558.003"],
    ...canon({
      event: { category: "process", type: "start" },
      actor: { kind: "account", name: account, domain: account.split("\\")[0] },
      process: { executable: "C:\\Users\\a\\Rubeus.exe", commandLine: "Rubeus.exe kerberoast" },
    }),
  });
const stateOf = (events: ForensicEvent[]) => ({ ...emptyState("c1"), forensicTimeline: events });

describe("identity helpers", () => {
  it("splits DOMAIN\\user, user@realm and a bare name; realms are compatible only when both exist and match by label", () => {
    expect(splitAccount("CORP\\svc_sql")).toEqual({ name: "svc_sql", realm: "CORP" });
    expect(splitAccount("svc_sql@corp.local")).toEqual({ name: "svc_sql", realm: "corp.local" });
    expect(splitAccount("svc_sql")).toEqual({ name: "svc_sql" });
    expect(realmCompatible("CORP", "corp.local")).toBe(true);
    expect(realmCompatible("corp.local", "CORP")).toBe(true);
    expect(realmCompatible("CORP", "corp")).toBe(true);
    expect(realmCompatible("CORP", "other.local")).toBe(false);
    expect(realmCompatible("CORP", "corp.local.example")).toBe(true);
    expect(realmCompatible(undefined, "CORP")).toBe(false);
    expect(realmCompatible("CORP", undefined)).toBe(false);
  });
  it("normalises IPv4-mapped IPv6 and refuses placeholders", () => {
    expect(normaliseAddress("::ffff:10.0.0.66")).toBe("10.0.0.66");
    expect(normaliseAddress("2001:DB8::0001")).toBe("2001:db8:0:0:0:0:0:1");
    expect(normaliseAddress("2001:db8:0:0:0:0:0:1")).toBe("2001:db8:0:0:0:0:0:1");
    expect(normaliseAddress("not an ip")).toBeNull();
    expect(normaliseAddress("10.0.0.66 ")).toBe("10.0.0.66");
    for (const ll of ["fe80::1", "FEBF::1", "fe9a::2"]) expect(normaliseAddress(ll)).toBeNull();
    expect(normaliseAddress("10.0.0.66")).toBe("10.0.0.66");
    for (const bad of ["-", "", "::1", "127.0.0.1", "0.0.0.0", "::", "fe80::1", "169.254.1.1"])
      expect(normaliseAddress(bad)).toBeNull();
  });
});

describe("kerberoastChain — stages over exact identity", () => {
  it("RC4 request → later type-3 logon of CORP\\svc_sql on a host not seen before from the same address: every stage; nothing says cracked", () => {
    const rows = [
      ...anyRow("FS01", at(0)),
      tgs("svc_sql", at(10), { id: "t1" }),
      logon("CORP\\svc_sql", "FS01", at(12), { id: "u1", src: "::ffff:10.0.0.66", sid: "S-1-5-21-1" }),
      proc("CORP\\svc_sql", "FS01", at(13), "C:\\Windows\\System32\\cmd.exe", "u2"),
    ];
    const c = kerberoastChain(stateOf(rows), NOW);
    expect(c.accounts).toHaveLength(1);
    const a = c.accounts[0];
    expect(a).toMatchObject({
      service: "svc_sql",
      realm: "corp.local",
      realmSource: "dc-fqdn",
      t0: at(10),
      t0Anchors: true,
      stage: "first-seen-host-use",
    });
    expect(a.requests[0]).toMatchObject({
      eventId: "t1",
      rc4: true,
      outcome: "success",
      clientAddress: "10.0.0.66",
      dc: "DC01.corp.local",
      requester: "attacker@CORP.LOCAL",
    });
    expect(a.uses.map((u) => [u.eventId, u.kind, u.placement, u.firstSeenHost, u.hostBaseline])).toEqual([
      ["u1", "logon", "after", true, "available"],
      ["u2", "process-start", "after", true, "available"],
    ]);
    expect(a.uses[0].sameObservedAddress).toEqual({
      requestEventId: "t1",
      requestObserver: "DC01.corp.local",
      requestAddress: "10.0.0.66",
      useAddress: "::ffff:10.0.0.66",
      normalised: "10.0.0.66",
    });
    expect(a.uses[1].sameObservedAddress).toBeUndefined();
    expect(a.evidence["ticket-requested"]).toEqual(["t1"]);
    expect(a.evidence["account-used-after"]).toEqual(["u1", "u2"]);
    expect(a.evidence["first-seen-host-use"]).toEqual(["u1", "u2"]);
    expect(a.sameObservedAddressCount).toBe(1);
    expect(a.acquisition).toContain("not observable in any row");
    expect(JSON.stringify(c)).not.toMatch(/password was cracked|cracking succeeded|attacker used/i);
    expect(a.baseline.hostsBefore).toEqual([]);
    expect(a.baseline.note).toContain("no prior use of this account observed in the case");
  });
  it("use on a host the account was already seen on before T0 is continuing operation: account-used-after only, the baseline said", () => {
    const rows = [
      logon("CORP\\svc_sql", "SQL01", at(1), { id: "b1", type: 5 }),
      logon("CORP\\svc_sql", "SQL01", at(2), { id: "b2", type: 5 }),
      tgs("svc_sql", at(10), { id: "t1" }),
      logon("CORP\\svc_sql", "SQL01", at(12), { id: "u1", type: 5 }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.stage).toBe("account-used-after");
    expect(a.baseline.hostsBefore).toEqual([{ host: "SQL01", count: 2, first: at(1), last: at(2) }]);
    expect(a.uses[0]).toMatchObject({ eventId: "u1", firstSeenHost: false, placement: "after" });
    expect(a.stageReason).toContain(
      "every use after the request is on a host the account was seen on before it (a complete read)",
    );
  });
  it("a host with no rows before T0 has no baseline: first-seen is suppressed for it and the host is named", () => {
    const rows = [
      tgs("svc_sql", at(10), { id: "t1" }),
      logon("CORP\\svc_sql", "NEW01", at(12), { id: "u1" }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.uses[0]).toMatchObject({ firstSeenHost: false, hostBaseline: "unavailable" });
    expect(a.hostsWithoutBaseline).toEqual(["NEW01"]);
    expect(a.stage).toBe("account-used-after");
    expect(a.stageReason).toContain("baseline unavailable");
  });
  it("uses before T0 only → ticket-requested with 'no use after'; a failed logon is not a use but is counted", () => {
    const rows = [
      ...anyRow("FS01", at(0)),
      logon("CORP\\svc_sql", "FS01", at(5), { id: "b1" }),
      tgs("svc_sql", at(10), { id: "t1" }),
      logon("CORP\\svc_sql", "FS01", at(12), { id: "f1", outcome: "failed" }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.stage).toBe("ticket-requested");
    expect(a.stageReason).toContain("no row after the request shows this account acting (a complete read)");
    expect(a.failedLogonsAfter).toBe(1);
    expect(a.uses).toEqual([]);
  });
  it("identity: svc_sql2, OTHER\\svc_sql and a use with no realm never join; a bare-name use is a candidate that advances nothing", () => {
    const rows = [
      ...anyRow("FS01", at(0)),
      tgs("svc_sql", at(10), { id: "t1" }),
      logon("CORP\\svc_sql2", "FS01", at(12), { id: "x1" }),
      logon("OTHER\\svc_sql", "FS01", at(12), { id: "x2" }),
      logon("svc_sql", "FS01", at(12), { id: "c1" }),
      logon("SVC_SQL@corp.local", "FS01", at(13), { id: "u1" }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.uses.map((u) => u.eventId)).toEqual(["u1"]);
    expect(a.candidates.map((u) => [u.eventId, u.realmState])).toEqual([["c1", "not-established"]]);
    expect(a.stage).toBe("first-seen-host-use");
  });
  it("the service account's realm comes from the DC's FQDN; a DC named without a domain leaves it not established and every use a candidate", () => {
    const rows = [
      ...anyRow("FS01", at(0)),
      tgs("svc_sql", at(10), { id: "t1", dc: "DC01" }),
      logon("CORP\\svc_sql", "FS01", at(12), { id: "u1" }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.realm).toBeUndefined();
    expect(a).toMatchObject({ realmSource: "not-established", stage: "ticket-requested" });
    expect(a.candidates.map((u) => u.eventId)).toEqual(["u1"]);
    expect(a.stageReason).toContain("realm not established");
  });
  it("a machine account, krbtgt, an SPN-form and a UPN-form service name are excluded or unjoined, each by reason; an AES-only account is listed only next to an RC4 request by the same requester", () => {
    const rows = [
      tgs("DC01$", at(1), { id: "m" }),
      tgs("krbtgt", at(1), { id: "k" }),
      tgs("MSSQLSvc/db01.corp.local:1433", at(1), { id: "spn" }),
      tgs("svc_web@corp.local", at(1), { id: "upn" }),
      tgs("svc_sql", at(2), { id: "rc4" }),
      tgs("svc_aes", at(2), { id: "aes", enc: "0x12" }),
      tgs("svc_lonely", at(2), { id: "aes2", enc: "0x12", requester: "someone@CORP.LOCAL" }),
      logon("CORP\\svc_aes", "FS01", at(3), { id: "ua" }),
    ];
    const c = kerberoastChain(stateOf(rows), NOW);
    expect(c.accounts.map((a) => [a.service, a.listedBecause])).toEqual([
      ["svc_sql", "rc4-request"],
      ["svc_aes", "aes-request-by-an-rc4-requester"],
    ]);
    expect(c.excluded).toEqual({
      "machine account": 1,
      "krbtgt (TGT service)": 1,
      "SPN form — owner not established from the record": 1,
      "UPN form — owner not established from the record": 1,
      "AES only": 1,
    });
    const aes = c.accounts[1];
    expect(aes.t0).toBeUndefined();
    expect(aes.uses[0].placement).toBe("undetermined");
    expect(aes.stage).toBe("ticket-requested");
    expect(aes.stageReason).toContain("no RC4 request anchors a before / after split");
  });
  it("a refused request (Status ≠ 0) is said as refused and anchors nothing; the RC4 wording names the KDC, not the requester's intent", () => {
    const rows = [
      tgs("svc_sql", at(5), { id: "r", outcome: "failed" }),
      tgs("svc_sql", at(10), { id: "t1" }),
      logon("CORP\\svc_sql", "FS01", at(12), { id: "u1" }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.refusedCount).toBe(1);
    expect(a.t0).toBe(at(10));
    expect(a.rc4Words).toBe(
      "the KDC issued a ticket encrypted with RC4 (0x17 / 0x18), an offline-cracking-compatible type; the record does not say who chose the type",
    );
  });
  it("tool evidence attaches to an account only through the requester's identity; alone it is a lead with the gap said", () => {
    const withTicket = [
      ...anyRow("FS01", at(0)),
      tool("WS09", "CORP\\attacker", at(9)),
      tgs("svc_sql", at(10), { id: "t1", requester: "CORP\\attacker" }),
    ];
    const c1 = kerberoastChain(stateOf(withTicket), NOW);
    expect(c1.accounts[0].toolEvidence).toEqual(["tool"]);
    expect(c1.toolLeads).toEqual([]);
    const adjacent = [tool("WS09", "CORP\\someone", at(9)), tgs("svc_sql", at(10), { id: "t1" })];
    const c2 = kerberoastChain(stateOf(adjacent), NOW);
    expect(c2.accounts[0].toolEvidence).toEqual([]);
    expect(c2.toolLeads).toEqual([
      {
        eventId: "tool",
        host: "WS09",
        account: "CORP\\someone",
        at: at(9),
        detail: "C:\\Users\\a\\Rubeus.exe",
      },
    ]);
    const alone = kerberoastChain(stateOf([tool("WS09", "CORP\\someone", at(9))]), NOW);
    expect(alone.accounts).toEqual([]);
    expect(alone.gaps).toContain(
      "no ticket-request rows (4769) in the case — the account → use join cannot start; the tool rows are leads",
    );
  });
  it("bounds: past the ticket read bound T0 anchors nothing and every use is undetermined; unread counts are said", () => {
    const many = Array.from({ length: TICKET_ROWS_PER_ACCOUNT_MAX + 2 }, (_, i) =>
      tgs("svc_sql", at(50 + i / 1000), { id: `t${i}` }),
    );
    const rows = [
      ...anyRow("FS01", at(0)),
      ...many,
      tgs("svc_sql", at(1), { id: "early" }),
      logon("CORP\\svc_sql", "FS01", at(60), { id: "u1" }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.requestsTotal).toBe(TICKET_ROWS_PER_ACCOUNT_MAX + 3);
    expect(a.read.ticketRowsUnread).toBe(3);
    expect(a.t0Anchors).toBe(false);
    expect(a.uses[0].placement).toBe("undetermined");
    expect(a.stage).toBe("ticket-requested");
    expect(a.stageReason).toContain("unknown: 3 ticket row(s) unread");
    expect(a.requests).toHaveLength(20);
  });

  it("Codex code round 1: same-named accounts in two realms are two chains; the realm is per request and never borrowed", () => {
    const rows = [
      ...anyRow("FS01", at(0)),
      tgs("svc_sql", at(10), { id: "t-corp", dc: "DC01.corp.local" }),
      tgs("svc_sql", at(11), { id: "t-other", dc: "DC02.other.local" }),
      logon("CORP\\svc_sql", "FS01", at(12), { id: "u-corp" }),
      logon("OTHER\\svc_sql", "FS01", at(13), { id: "u-other" }),
    ];
    const c = kerberoastChain(stateOf(rows), NOW);
    expect(
      c.accounts.map((a) => [
        a.service,
        a.realm,
        a.evidence["ticket-requested"],
        a.uses.map((u) => u.eventId),
      ]),
    ).toEqual([
      ["svc_sql", "corp.local", ["t-corp"], ["u-corp"]],
      ["svc_sql", "other.local", ["t-other"], ["u-other"]],
    ]);
    // A DC named by address carries no realm: its own realm-less account.
    const byIp = kerberoastChain(stateOf([tgs("svc_sql", at(10), { id: "ip", dc: "10.0.0.1" })]), NOW)
      .accounts[0];
    expect(byIp.realmSource).toBe("not-established");
  });
  it("Codex code round 1: refused-only RC4 requests issue nothing — listed as refused, no issuance or acquisition words, no anchor", () => {
    const rows = [
      ...anyRow("FS01", at(0)),
      tgs("svc_sql", at(5), { id: "r", outcome: "failed" }),
      logon("CORP\\svc_sql", "FS01", at(12), { id: "u1" }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.listedBecause).toBe("rc4-refused-only");
    expect(a.rc4Count).toBe(0);
    expect(a.refusedCount).toBe(1);
    expect(a.t0).toBeUndefined();
    expect(a.rc4Words).toBe("the KDC refused the request(s); no ticket was issued");
    expect(a.acquisition).not.toContain("was issued to the requester");
    expect(a.stage).toBe("ticket-requested");
    expect(a.stageReason).toContain("no ticket was issued");
    expect(a.uses[0].placement).toBe("undetermined");
  });
  it("#3922: an issued AES ticket for an RC4 requester reads as issued (AES), never as refused; refused AES still reads as refused", () => {
    const dc = "DC01.corp.example.com";
    const requester = "alice@CORP.EXAMPLE.COM";
    const rows = [
      tgs("svc_sql", at(5), { id: "rc4", requester, dc, client: "192.0.2.10" }),
      tgs("svc_web", at(6), { id: "aes", enc: "0x12", requester, dc, client: "192.0.2.10" }),
      tgs("svc_app", at(7), {
        id: "aesno",
        enc: "0x12",
        requester,
        dc,
        client: "192.0.2.10",
        outcome: "failed",
      }),
    ];
    const accounts = kerberoastChain(stateOf(rows), NOW).accounts;
    const web = accounts.find((a) => a.service === "svc_web")!;
    expect(web.listedBecause).toBe("aes-request-by-an-rc4-requester");
    expect(web.refusedCount).toBe(0);
    expect(web.rc4Words).not.toContain("refused");
    expect(web.rc4Words).toContain("issued a ticket encrypted with AES");
    expect(web.rc4Words).toContain("no RC4 ticket was issued");
    expect(web.acquisition).not.toContain("refused");
    expect(web.acquisition).toContain("was issued to the requester");
    const app = accounts.find((a) => a.service === "svc_app")!;
    expect(app.refusedCount).toBe(1);
    expect(app.rc4Words).toBe("the KDC refused the request(s); no ticket was issued");
    expect(app.acquisition).toBe("the KDC refused the request(s); no ticket was issued");
  });
  it("#3922: a refused RC4 request beside an issued AES one says the RC4 refusal and the AES issue, not 'no ticket was issued'", () => {
    const rows = [
      tgs("svc_sql", at(5), { id: "rc4no", requester: "bob@CORP.EXAMPLE.COM", outcome: "failed" }),
      tgs("svc_sql", at(6), { id: "aes", enc: "0x12", requester: "bob@CORP.EXAMPLE.COM" }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.listedBecause).toBe("rc4-refused-only");
    expect(a.t0).toBeUndefined();
    expect(a.rc4Words).toContain("issued a ticket encrypted with AES");
    expect(a.acquisition).toContain("was issued to the requester");
    expect(a.stageReason).toContain("the KDC refused the RC4 request(s)");
    expect(a.stageReason).not.toContain("no ticket was issued");
  });
  it("Codex code round 1: a use at exactly T0 is contemporaneous and advances nothing", () => {
    const rows = [
      ...anyRow("FS01", at(0)),
      tgs("svc_sql", at(10), { id: "t1" }),
      logon("CORP\\svc_sql", "FS01", at(10), { id: "same" }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.uses[0]).toMatchObject({ placement: "contemporaneous", firstSeenHost: false });
    expect(a.stage).toBe("ticket-requested");
  });
  it("Codex code round 1: two SIDs under one realm-qualified name are an identity conflict — said, every SID shown, no stage past ticket-requested", () => {
    const rows = [
      ...anyRow("FS01", at(0)),
      tgs("svc_sql", at(10), { id: "t1" }),
      logon("CORP\\svc_sql", "FS01", at(12), { id: "u1", sid: "S-1-5-21-1-2-3-1105" }),
      logon("CORP\\svc_sql", "FS01", at(13), { id: "u2", sid: "S-1-5-21-1-2-3-2200" }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.sids).toEqual(["S-1-5-21-1-2-3-1105", "S-1-5-21-1-2-3-2200"]);
    expect(a.identityConflict).toContain("2 distinct SIDs");
    expect(a.stage).toBe("ticket-requested");
    expect(a.evidence["account-used-after"]).toEqual([]);
    expect(a.uses).toHaveLength(2);
  });
  it("Codex code round 1: the host baseline is per telemetry family — an old process row does not make a logon's absence a 'first seen'", () => {
    const rows = [
      proc("CORP\\other", "FS01", at(0), "C:\\Windows\\explorer.exe", "old-proc"),
      tgs("svc_sql", at(10), { id: "t1" }),
      logon("CORP\\svc_sql", "FS01", at(12), { id: "u1" }),
      proc("CORP\\svc_sql", "FS01", at(13), "C:\\Windows\\System32\\cmd.exe", "u2"),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.uses.map((u) => [u.eventId, u.hostBaseline, u.firstSeenHost])).toEqual([
      ["u1", "unavailable", false],
      ["u2", "available", true],
    ]);
  });
  it("#4152, #4174: a refused share access after the request is still a use, marked refused, and no failed logon", () => {
    const share = (id: string, outcome: string) =>
      ev({
        id,
        timestamp: at(12),
        asset: "FS01",
        ...canon({
          event: { category: "network", type: "share-access", outcome },
          actor: { kind: "account", name: "CORP\\svc_sql", domain: "CORP" },
        }),
      });
    const state = stateOf([
      tgs("svc_sql", at(10), { id: "t1" }),
      share("u1", "failed"),
      share("u2", "success"),
    ]);
    const a = kerberoastChain(state, NOW).accounts[0];
    expect(a.uses.map((u) => [u.eventId, u.kind, u.refused])).toEqual([
      ["u1", "share-access", true],
      ["u2", "share-access", undefined],
    ]);
    expect(a.uses[1]).not.toHaveProperty("refused");
    expect(a.failedLogonsAfter).toBe(0);
    const lines: string[] = [];
    kerberoastChainSection(state, lines);
    expect(lines.find((l) => l.startsWith("| u1 |"))).toContain("| share-access (refused) |");
    expect(lines.find((l) => l.startsWith("| u2 |"))).toContain("| share-access |");
  });
  it("Codex code round 1: identity is checked before the quota — thousands of OTHER\\svc_sql rows never hide the CORP\\svc_sql use; account cap applied before analysis", () => {
    const noise = Array.from({ length: USE_ROWS_PER_ACCOUNT_MAX + 5 }, (_, i) =>
      logon("OTHER\\svc_sql", "FS01", at(12 + i / 100000), { id: `n${i}` }),
    );
    const rows = [
      ...anyRow("FS01", at(0)),
      tgs("svc_sql", at(10), { id: "t1" }),
      ...noise,
      logon("CORP\\svc_sql", "FS01", at(20), { id: "u1" }),
    ];
    const a = kerberoastChain(stateOf(rows), NOW).accounts[0];
    expect(a.uses.map((u) => u.eventId)).toEqual(["u1"]);
    expect(a.read.useRowsUnread).toBe(0);
    const many = Array.from({ length: ACCOUNTS_MAX + 3 }, (_, i) => tgs(`svc_${i}`, at(1), { id: `a${i}` }));
    const c = kerberoastChain(stateOf(many), NOW);
    expect(c.accounts).toHaveLength(ACCOUNTS_MAX);
    expect(c.accountsNotShown).toBe(3);
    expect(c.gaps).toContain("3 further service account(s) past the bound, not analysed");
  });
});
