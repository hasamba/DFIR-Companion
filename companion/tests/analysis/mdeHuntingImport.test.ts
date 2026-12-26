import { describe, it, expect } from "vitest";
import {
  parseMdeHunting,
  looksLikeMdeHunting,
  parseAdditionalFields,
} from "../../src/analysis/mdeHuntingImport.js";
import { detectImportKindEx } from "../../src/analysis/importDetect.js";

// #2097: Microsoft 365 Defender / Defender XDR advanced-hunting exports. Synthetic rows modelled on
// the three table shapes an AH export mixes in one NDJSON file: DeviceEvents (LdapSearch),
// IdentityDirectoryEvents (Directory Services replication) and CloudAppEvents.

const DKM_DN = "CN=0000-guid,CN=ADFS,CN=Microsoft,CN=Program Data,DC=example,DC=test";

const ldapDkm = {
  Timestamp: "2026-01-02T13:11:39.7724491Z",
  DeviceName: "adfs01.example.test",
  ActionType: "LdapSearch",
  InitiatingProcessFileName: "powershell.exe",
  InitiatingProcessSHA256: "a".repeat(64),
  InitiatingProcessAccountDomain: "example",
  InitiatingProcessAccountName: "analyst1",
  InitiatingProcessAccountUpn: "analyst1@example.test",
  ReportId_long: 1001,
  AdditionalFields_string: JSON.stringify({
    AttributeList: ["thumbnailphoto"],
    DistinguishedName: DKM_DN,
    ScopeOfSearch: "SubTree",
    SearchFilter: "(&(objectclass=contact)(!name=CryptoPolicy)(ThumbnailPhoto=*))",
  }),
};

const ldapDkm2 = {
  ...ldapDkm,
  Timestamp: "2026-01-02T13:11:53.5836949Z",
  ReportId_long: 1002,
  AdditionalFields_string: JSON.stringify({ DistinguishedName: DKM_DN, SearchFilter: "(name=CryptoPolicy)" }),
};

const ldapDomainAdmins = {
  ...ldapDkm,
  Timestamp: "2026-01-02T13:15:30.513652Z",
  ReportId_long: 1003,
  AdditionalFields_string: JSON.stringify({
    DistinguishedName: "DC=example,DC=test",
    SearchFilter: "(&(objectCategory=user)(memberOf=CN=Domain Admins,CN=Users,DC=example,DC=test))",
  }),
};

const replication = {
  Timestamp: "2026-01-02T13:13:02.057Z",
  ActionType: "Directory Services replication",
  Application: "Active Directory",
  AccountObjectId: "11111111-1111-1111-1111-111111111111",
  AccountDisplayName: "User Two",
  AccountName: "user2",
  AccountDomain: "example.test",
  AccountUpn: "user2@example.test",
  IPAddress: "10.0.0.5",
  ReportId: "r-1",
  AdditionalFields: "{'FROM.DEVICE': 'ADFS01', 'TO.DEVICE': 'DC01', 'IsSomething': False, 'Other': None}",
  DestinationDeviceName: "dc01.example.test",
  DeviceName: "adfs01.example.test",
  Protocol: "Drsr",
};

const mailAccess = {
  Timestamp: "2026-01-02T13:32:07Z",
  ActionType: "MailItemsAccessed",
  Application: "Microsoft Exchange Online",
  AccountObjectId: "22222222-2222-2222-2222-222222222222",
  AccountDisplayName: "SomeApp",
  IPAddress: "203.0.113.9",
  ObjectName: "MailItemsAccessed",
  ReportId: "r-2",
  AdditionalFields: { IsSatelliteProvider: false },
  RawEventData: { Operation: "MailItemsAccessed", UserId: "user2@example.test" },
};

const grant = {
  Timestamp: "2026-01-02T13:27:20Z",
  ActionType: "Add delegated permission grant.",
  Application: "Office 365",
  AccountObjectId: "11111111-1111-1111-1111-111111111111",
  AccountDisplayName: "User Two",
  ReportId: "r-3",
};

const ALL = [ldapDkm, ldapDkm2, ldapDomainAdmins, replication, mailAccess, grant];
const ndjson = (rows: object[]) => rows.map((r) => JSON.stringify(r)).join("\n");

describe("MDE advanced-hunting detection (#2097)", () => {
  for (const [name, first] of [
    ["DeviceEvents", ldapDkm],
    ["IdentityDirectoryEvents", replication],
    ["CloudAppEvents", mailAccess],
  ] as const) {
    it(`claims the file when a ${name} row comes first`, () => {
      const rows = [first, ...ALL.filter((r) => r !== first)];
      expect(detectImportKindEx("Microsoft365DefenderEvents.json", ndjson(rows))).toEqual({
        kind: "mdehunting",
        confident: true,
      });
    });
  }

  it("does not claim a bare Timestamp + ActionType row", () => {
    expect(looksLikeMdeHunting({ Timestamp: "2026-01-02T00:00:00Z", ActionType: "X" })).toBe(false);
    expect(
      detectImportKindEx("x.json", ndjson([{ Timestamp: "2026-01-02T00:00:00Z", ActionType: "X" }])).kind,
    ).not.toBe("mdehunting");
  });

  it("leaves an M365 unified audit log row with m365", () => {
    const ual = { CreationTime: "2026-01-02T00:00:00", Operation: "MailItemsAccessed", AuditData: "{}" };
    expect(detectImportKindEx("ual.json", ndjson([ual])).kind).toBe("m365");
  });

  it("accepts TimeGenerated (Sentinel copy) in place of Timestamp", () => {
    const { Timestamp: _t, ...rest } = ldapDkm;
    expect(looksLikeMdeHunting({ ...rest, TimeGenerated: "2026-01-02T00:00:00Z" })).toBe(true);
  });
});

describe("parseMdeHunting (#2097)", () => {
  const parsed = parseMdeHunting(ndjson(ALL), { aggregate: false });
  const find = (re: RegExp) => parsed.events.find((e) => re.test(e.description));

  it("maps every row to its own event with a timestamp", () => {
    expect(parsed.total).toBe(6);
    expect(parsed.events).toHaveLength(6);
    expect(parsed.format).toBe("mde-advanced-hunting");
    for (const e of parsed.events) expect(e.timestamp).toMatch(/^2026-01-02T/);
  });

  it("keeps distinct LDAP filters apart even with aggregation on", () => {
    const agg = parseMdeHunting(ndjson(ALL));
    expect(agg.events.filter((e) => /LdapSearch/.test(e.description))).toHaveLength(3);
  });

  it("keeps two replication requests at different times as two events, collapses exact duplicates", () => {
    const later = { ...replication, Timestamp: "2026-01-02T13:08:18.374Z" };
    expect(parseMdeHunting(ndjson([replication, later])).events).toHaveLength(2);
    const dup = parseMdeHunting(ndjson([replication, replication]));
    expect(dup.events).toHaveLength(1);
    expect(dup.events[0].count).toBe(2);
  });

  it("sets asset from DeviceName on device rows and none on cloud rows", () => {
    expect(find(/Directory Services replication/)?.asset).toBe("adfs01.example.test");
    expect(find(/ThumbnailPhoto/)?.asset).toBe("adfs01.example.test");
    expect(find(/MailItemsAccessed/)?.asset).toBeUndefined();
  });

  it("names the actor by the documented precedence", () => {
    expect(find(/Directory Services replication/)?.description).toContain("user2@example.test");
    expect(find(/ThumbnailPhoto/)?.description).toContain("analyst1@example.test");
    expect(find(/MailItemsAccessed/)?.description).toContain("SomeApp");
  });

  it("grades replication from a non-destination device High, T1003.006", () => {
    const e = find(/Directory Services replication/);
    expect(e?.severity).toBe("High");
    expect(e?.mitreTechniques).toContain("T1003.006");
    expect(e?.description).toContain("dc01.example.test");
  });

  it("does not grade a replication between the same device up", () => {
    const same = parseMdeHunting(ndjson([{ ...replication, DestinationDeviceName: replication.DeviceName }]));
    expect(same.events[0].severity).toBe("Low");
  });

  it("grades an LDAP read of the ADFS DKM container High, T1552.004, with the filter", () => {
    const e = find(/\(name=CryptoPolicy\)/);
    expect(e?.severity).toBe("High");
    expect(e?.mitreTechniques).toContain("T1552.004");
    expect(e?.description).toContain("(name=CryptoPolicy)");
  });

  it("grades a Domain Admins membership enumeration Medium, T1087.002", () => {
    const e = find(/Domain Admins/);
    expect(e?.severity).toBe("Medium");
    expect(e?.mitreTechniques).toContain("T1087.002");
  });

  it("grades a delegated permission grant Medium (T1098.003) and MailItemsAccessed Low", () => {
    const g = find(/delegated permission grant/);
    expect(g?.severity).toBe("Medium");
    expect(g?.mitreTechniques).toContain("T1098.003");
    expect(find(/MailItemsAccessed/)?.severity).toBe("Low");
  });

  it("collects IP and SHA256 IOCs", () => {
    const values = parsed.iocs.map((i) => i.value);
    expect(values).toContain("10.0.0.5");
    expect(values).toContain("203.0.113.9");
    expect(values).toContain("a".repeat(64));
  });

  it("does not crash on an adversary CSV-formula string in a search filter", () => {
    const evil = {
      ...ldapDkm,
      AdditionalFields_string: JSON.stringify({ SearchFilter: "=cmd|' /C calc'!A0" }),
    };
    const out = parseMdeHunting(ndjson([evil]));
    expect(out.events[0].description).toContain("=cmd|");
  });

  it("returns empty for empty input and skips non-AH rows", () => {
    expect(parseMdeHunting("").format).toBe("empty");
    expect(parseMdeHunting(ndjson([{ foo: 1 }])).events).toHaveLength(0);
  });
});

describe("parseAdditionalFields (#2097)", () => {
  it("accepts an object, a JSON string and a Python-repr string", () => {
    expect(parseAdditionalFields({ a: 1 })).toEqual({ a: 1 });
    expect(parseAdditionalFields('{"a":1}')).toEqual({ a: 1 });
    expect(parseAdditionalFields("{'a': 'x', 'b': False, 'c': None, 'd': True}")).toEqual({
      a: "x",
      b: false,
      c: null,
      d: true,
    });
  });
  it("returns an empty object for malformed input without throwing", () => {
    expect(parseAdditionalFields("{not json")).toEqual({});
    expect(parseAdditionalFields(undefined)).toEqual({});
    expect(parseAdditionalFields(42)).toEqual({});
  });
  it("keeps apostrophes in a double-quoted repr value", () => {
    expect(parseAdditionalFields(`{'SearchFilter': "(cn=O'Connor)"}`)).toEqual({
      SearchFilter: "(cn=O'Connor)",
    });
  });
  it("keeps double quotes inside a single-quoted repr value", () => {
    expect(parseAdditionalFields(`{'a': 'say "hi"'}`)).toEqual({ a: 'say "hi"' });
  });
  it("maps True/False/None only outside strings", () => {
    expect(parseAdditionalFields("{'a': 'None of it, True story', 'b': None}")).toEqual({
      a: "None of it, True story",
      b: null,
    });
  });
  it("handles escaped quotes, nested containers and numbers", () => {
    expect(
      parseAdditionalFields(
        "{'a': 'it\\'s', 'n': [True, {'f': False}], 'x': -1.5e3, 'u': '\\x41\\u0042\\n'}",
      ),
    ).toEqual({ a: "it's", n: [true, { f: false }], x: -1500, u: "AB\n" });
  });
  it("decodes non-BMP \\U escapes and keeps unknown escapes verbatim", () => {
    // Codex review: \U was decoded as a literal "U…", merging distinct LDAP filters into one event.
    expect(parseAdditionalFields("{'f': '(cn=case\\U000e0001)'}")).toEqual({
      f: "(cn=case\u{e0001})",
    });
    expect(parseAdditionalFields("{'f': 'C:\\q'}")).toEqual({ f: "C:\\q" });
    expect(parseAdditionalFields("{'f': '\\U00110000'}")).toEqual({});
  });
  it("returns an empty object for unterminated or garbled repr", () => {
    expect(parseAdditionalFields("{'a': 'oops")).toEqual({});
    expect(parseAdditionalFields("{'a': Nope}")).toEqual({});
    expect(parseAdditionalFields("{'a': 'x'} trailing")).toEqual({});
  });
  it("still grades rows whose repr AdditionalFields hold apostrophes", () => {
    const dkm = {
      ...ldapDkm,
      AdditionalFields_string: `{'DistinguishedName': "CN=O'Neil,CN=ADFS,CN=Microsoft,CN=Program Data,DC=example,DC=test", 'SearchFilter': '(name=x)'}`,
    };
    const admins = {
      ...ldapDomainAdmins,
      AdditionalFields_string: `{'DistinguishedName': 'DC=example,DC=test', 'SearchFilter': "(&(sAMAccountName=O'Brien)(memberOf=CN=Domain Admins,CN=Users,DC=example,DC=test))"}`,
    };
    const out = parseMdeHunting(ndjson([dkm, admins]));
    expect(out.events[0].severity).toBe("High");
    expect(out.events[1].severity).toBe("Medium");
  });
});

describe("a record time that is not a time (#3783)", () => {
  it("keeps the row undated and counts it; an ISO row keeps its time", () => {
    const bad = { ...ldapDkm, Timestamp: "yesterday-ish" };
    const out = parseMdeHunting(ndjson([bad, ldapDomainAdmins]));
    const undated = out.events.find((e) => /CryptoPolicy|thumbnail|DKM|ADFS/i.test(e.description ?? ""));
    expect(out.events.map((e) => e.timestamp)).not.toContain("yesterday-ish");
    expect(undated?.timestamp).toBe("");
    expect(out.undatedTimes).toBe(1);
    expect(out.events.some((e) => e.timestamp === ldapDomainAdmins.Timestamp)).toBe(true);
  });

  it("counts nothing for an export whose times all read", () => {
    expect(parseMdeHunting(ndjson([ldapDkm, ldapDomainAdmins])).undatedTimes).toBe(0);
  });
});

describe("a record whose time column is blank (#3865)", () => {
  const proc = (n: number, over: Record<string, unknown> = {}) => ({
    Timestamp: `2026-01-02T13:0${n}:00Z`,
    ActionType: "ProcessCreated",
    DeviceName: `ws0${n}.example.test`,
    FileName: "cmd.exe",
    ReportId: `rp-${n}`,
    ...over,
  });

  for (const [label, blank] of [
    ["an empty string", ""],
    ["null", null],
  ] as const) {
    it(`keeps a row whose Timestamp is ${label}, undated and counted`, () => {
      const out = parseMdeHunting(ndjson([proc(1), proc(2), proc(3, { Timestamp: blank })]));
      expect(out.events).toHaveLength(3);
      expect(out.events.filter((e) => e.timestamp === "")).toHaveLength(1);
      expect(out.dropped).toBe(0);
      expect(out.undatedTimes).toBe(1);
    });
  }

  it("claims the file when the first row's Timestamp is blank", () => {
    const text = ndjson([proc(1, { Timestamp: "" }), proc(2), proc(3)]);
    expect(detectImportKindEx("ah.json", text).kind).toBe("mdehunting");
    const out = parseMdeHunting(text);
    expect(out.events).toHaveLength(3);
    expect(out.undatedTimes).toBe(1);
  });

  it("still does not claim a row with no time column at all", () => {
    const { Timestamp: _t, ...noTime } = proc(1);
    expect(looksLikeMdeHunting(noTime)).toBe(false);
    expect(parseMdeHunting(ndjson([noTime])).events).toHaveLength(0);
  });
});

describe("the remote port of a connection row (#4156)", () => {
  const conn = (over: Record<string, unknown> = {}) => ({
    Timestamp: "2026-01-02T13:01:00Z",
    ActionType: "ConnectionSuccess",
    DeviceName: "ws01.example.test",
    RemoteIP: "192.0.2.5",
    RemotePort: 445,
    InitiatingProcessFileName: "agent.exe",
    ReportId: "rc-1",
    ...over,
  });
  const only = (row: Record<string, unknown>) => parseMdeHunting(ndjson([row])).events[0];

  it.each(["ConnectionRequest", "ConnectionSuccess", "ConnectionFailed"])("is kept on %s", (ActionType) => {
    const event = only(conn({ ActionType }));
    expect(event.port).toBe(445);
    // The address stays a labelled one, not the stated peer (#4029), and the text is as it was.
    expect(event.dstIp).toBeUndefined();
    expect(event.description).toBe(`${ActionType} on ws01.example.test via agent.exe from 192.0.2.5`);
  });

  it.each([
    "InboundConnectionAccepted",
    "ListeningConnectionCreated",
    "ConnectionAttempt",
    "DnsConnectionInspected",
  ])("is not kept on %s", (ActionType) => {
    expect(only(conn({ ActionType })).port).toBeUndefined();
  });

  it.each([0, 65536, -1, 1.5, "http", "", null])("is not kept when it reads %s", (RemotePort) => {
    expect(only(conn({ RemotePort })).port).toBeUndefined();
  });

  it("is read from a column with a type suffix", () => {
    const { RemotePort: _p, ...rest } = conn();
    expect(only({ ...rest, RemotePort_long: 8443 }).port).toBe(8443);
  });
});
