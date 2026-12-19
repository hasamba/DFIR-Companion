import { describe, it, expect } from "vitest";
import {
  parseMdeHunting,
  looksLikeMdeHunting,
  mdeSignInIdentities,
} from "../../src/analysis/mdeHuntingImport.js";
import { ahTableOf } from "../../src/analysis/mdeHuntingTables.js";
import { detectImportKindEx } from "../../src/analysis/importDetect.js";
import { verdictsFor } from "../../src/analysis/cloudRecordStore.js";

// #3688: Defender XDR advanced-hunting tables with no ActionType. Synthetic rows shaped like a real
// Graph / Log Analytics export of each table (column names and value forms only; every value is made up).

const T = "2026-03-01T10:00:00.1234567Z";
const TENANT = "00000000-0000-0000-0000-00000000aaaa";

function userSignIn(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    Timestamp: T,
    TimeGenerated: T,
    Type: "EntraIdSignInEvents",
    TenantId: TENANT,
    ReportId: "11111111-0000-0000-0000-000000000001",
    RequestId: "req-1",
    AccountUpn: "alice@example.test",
    AccountDisplayName: "Alice Example",
    AccountObjectId: "22222222-0000-0000-0000-000000000001",
    Application: "Example Portal",
    ApplicationId: "app-1",
    ErrorCode: 0,
    IPAddress: "203.0.113.10",
    City: "Exampleville",
    Country: "XX",
    LogonType: '["interactiveUser"]',
    EndpointCall: "Login:login",
    ConditionalAccessStatus: 2,
    RiskLevelDuringSignIn: {},
    RiskLevelAggregated: 0,
    RiskState: 0,
    UserAgent: "Mozilla/5.0",
    AuthenticationRequirement: "singleFactorAuthentication",
    ...over,
  };
}

const spnSignIn = {
  Timestamp: T,
  Type: "AADSpnSignInEventsBeta",
  TenantId: TENANT,
  ReportId: "33333333-0000-0000-0000-000000000001",
  ServicePrincipalId: "44444444-0000-0000-0000-000000000001",
  ServicePrincipalName: "build-agent",
  Application: "build-agent",
  ApplicationId: "app-2",
  ResourceDisplayName: "Example Graph",
  ResourceId: "res-1",
  ErrorCode: 0,
  IPAddress: "198.51.100.7",
  IsManagedIdentity: 1,
};

function emailEvent(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    Timestamp: "2026-03-01T09:00:00Z",
    Type: "EmailEvents",
    NetworkMessageId: "msg-0001",
    SenderFromAddress: "billing@lookalike.test",
    RecipientEmailAddress: "bob@example.test",
    Subject: "Invoice [urgent]",
    DeliveryAction: "Delivered",
    DeliveryLocation: "Inbox/folder",
    LatestDeliveryAction: "Delivered",
    EmailDirection: "Inbound",
    ThreatTypes: "",
    DetectionMethods: "",
    ReportId: "r-e1",
    ...over,
  };
}

const urlRow = (nmid: string, url: string) => ({
  Timestamp: "2026-03-01T09:00:01Z",
  Type: "EmailUrlInfo",
  NetworkMessageId: nmid,
  Url: url,
  UrlDomain: new URL(url).hostname,
  UrlLocation: "Body",
  ReportId: `r-u-${url}`,
});

const attachmentRow = (nmid: string, over: Record<string, unknown> = {}) => ({
  Timestamp: "2026-03-01T09:00:01Z",
  Type: "EmailAttachmentInfo",
  NetworkMessageId: nmid,
  FileName: "invoice.docm",
  FileType: "docm",
  SHA256: "b".repeat(64),
  SenderFromAddress: "billing@lookalike.test",
  RecipientEmailAddress: "bob@example.test",
  ThreatTypes: "",
  ReportId: "r-a1",
  ...over,
});

const ndjson = (rows: unknown[]) => rows.map((r) => JSON.stringify(r)).join("\n");

describe("ahTableOf — tables without ActionType (#3688)", () => {
  it("classifies each table by its Type column", () => {
    expect(ahTableOf(userSignIn())).toBe("signin");
    expect(ahTableOf(userSignIn({ Type: "AADSignInEventsBeta" }))).toBe("signin");
    expect(ahTableOf(spnSignIn)).toBe("spnsignin");
    expect(ahTableOf(emailEvent())).toBe("email");
    expect(ahTableOf(urlRow("m", "https://x.example.test/a"))).toBe("emailurl");
    expect(ahTableOf(attachmentRow("m"))).toBe("emailattachment");
  });

  it("classifies by column set when Type is absent or names something else", () => {
    const { Type: _t, ...noType } = userSignIn();
    expect(ahTableOf(noType)).toBe("signin");
    const identity = {
      Timestamp: T,
      Type: "User",
      AccountUpn: "alice@example.test",
      AccountObjectId: "22222222-0000-0000-0000-000000000001",
      IdentityId: "id-1",
      IsAccountEnabled: 1,
      Department: "IT",
      SourceProvider: "AzureActiveDirectory",
    };
    expect(ahTableOf(identity)).toBe("IdentityInfo");
    const account = {
      Timestamp: T,
      Type: "User",
      AccountUpn: "alice@example.test",
      AccountId: "acc-1",
      IdentityId: "id-1",
      SourceProvider: "AzureActiveDirectory",
      AccountStatus: "Enabled",
    };
    expect(ahTableOf(account)).toBe("IdentityAccountInfo");
  });

  it("a Type naming an object prototype member falls through safely", () => {
    for (const type of ["constructor", "__proto__", "toString", "hasOwnProperty"]) {
      const row = { Timestamp: T, Type: type, message: "x" };
      expect(ahTableOf(row)).toBeNull();
      expect(() => detectImportKindEx("x.jsonl", ndjson([row]))).not.toThrow();
    }
  });

  it("needs a time column and a table column; a bare Type word is not enough", () => {
    const { Timestamp: _a, TimeGenerated: _b, ...untimed } = userSignIn();
    expect(ahTableOf(untimed)).toBeNull();
    expect(ahTableOf({ Timestamp: T, Type: "DeviceInfo", message: "x" })).toBeNull();
  });

  it("routes every table to the mdehunting importer", () => {
    for (const row of [userSignIn(), spnSignIn, emailEvent(), attachmentRow("m")]) {
      expect(looksLikeMdeHunting(row)).toBe(true);
      expect(detectImportKindEx("export.jsonl", ndjson([row])).kind).toBe("mdehunting");
    }
  });

  it("leaves a Graph sign-in to the M365 importer", () => {
    const graph = {
      id: "g-1",
      createdDateTime: T,
      userPrincipalName: "alice@example.test",
      appDisplayName: "Example Portal",
      ipAddress: "203.0.113.10",
      status: { errorCode: 0 },
    };
    expect(detectImportKindEx("signins.json", JSON.stringify([graph])).kind).toBe("m365");
  });
});

describe("sign-in tables map like Entra sign-ins (#3688)", () => {
  it("a success is Info with the Entra wording, category and the AH source", () => {
    const r = parseMdeHunting(ndjson([userSignIn()]), { aggregate: false });
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.severity).toBe("Info");
    expect(e.description).toMatch(/^Entra sign-in: \[interactive\] alice@example\.test from 203\.0\.113\.10/);
    expect(e.description).toContain("via Example Portal");
    expect(e.sources).toEqual(["Microsoft Defender XDR (advanced hunting)"]);
    expect(e.canonical?.producer.importer).toBe("mdehunting");
    expect(r.iocs).toContainEqual({ type: "ip", value: "203.0.113.10" });
  });

  it("a credential failure is Medium with T1110; a blocked sign-in is Low with its code", () => {
    const r = parseMdeHunting(
      ndjson([
        userSignIn({ ErrorCode: 50126, ReportId: "f-1" }),
        userSignIn({ ErrorCode: 530035, ReportId: "f-2", IPAddress: "203.0.113.11" }),
      ]),
      { aggregate: false },
    );
    const cred = r.events.find((e) => e.description.includes("50126"))!;
    expect(cred.severity).toBe("Medium");
    expect(cred.mitreTechniques).toContain("T1110");
    const blocked = r.events.find((e) => e.description.includes("530035"))!;
    expect(blocked.severity).toBe("Low");
  });

  it("the worst of the three risk columns grades; a 'none' never masks it", () => {
    const high = parseMdeHunting(
      ndjson([userSignIn({ RiskLevelAggregated: 1, RiskLevelDuringSignIn: 100 })]),
    );
    expect(high.events[0].severity).toBe("High");
    expect(high.events[0].description).toContain("[risk: high]");
    const compromised = parseMdeHunting(ndjson([userSignIn({ RiskLevelAggregated: 10, RiskState: 5 })]));
    expect(compromised.events[0].severity).toBe("High");
    const medium = parseMdeHunting(ndjson([userSignIn({ RiskLevelAggregated: 50 })]));
    expect(medium.events[0].severity).toBe("Medium");
  });

  it("an undocumented risk code is shown raw and not graded", () => {
    const r = parseMdeHunting(ndjson([userSignIn({ RiskLevelAggregated: 7 })]));
    expect(r.events[0].severity).toBe("Info");
    expect(r.events[0].description).toContain("risk level 7");
  });

  it("shows conditional access when it was applied or failed, never when not applied", () => {
    const r = parseMdeHunting(
      ndjson([
        userSignIn({ ConditionalAccessStatus: 1, ReportId: "c-1" }),
        userSignIn({ ConditionalAccessStatus: 0, ReportId: "c-2", ErrorCode: 53003 }),
      ]),
    );
    const texts = r.events.map((e) => e.description);
    expect(texts.some((d) => d.endsWith("[conditional access: failed]"))).toBe(true);
    expect(texts.some((d) => d.endsWith("[conditional access: applied]"))).toBe(true);
    const none = parseMdeHunting(ndjson([userSignIn()]));
    expect(none.events[0].description).not.toContain("conditional access");
  });

  it("an unreadable ErrorCode is not a success", () => {
    const r = parseMdeHunting(ndjson([userSignIn({ ErrorCode: {} })]));
    expect(r.events[0].description).toContain("[outcome unknown");
    expect(r.events[0].severity).toBe("Low");
  });

  it("a row with only an object id still names an account", () => {
    const r = parseMdeHunting(ndjson([userSignIn({ AccountUpn: "", AccountDisplayName: "" })]));
    expect(r.events[0].description).toContain("22222222-0000-0000-0000-000000000001");
  });

  it("maps a service-principal sign-in through the Entra SP mapper", () => {
    const r = parseMdeHunting(ndjson([spnSignIn]));
    expect(r.events[0].description).toMatch(/^Entra sign-in: application build-agent/);
    expect(r.events[0].description).toContain("→ Example Graph");
    expect(r.events[0].severity).toBe("Info");
  });
});

describe("twin sign-in tables merge (#3688)", () => {
  const aad = userSignIn({ Type: "AADSignInEventsBeta", AadDeviceId: "dev-x" });
  const entra = userSignIn({
    Type: "EntraIdSignInEvents",
    GatewayJA4: "t13d000000_000000000000_000000000000",
  });

  it("the old and new table rows of one sign-in share one ledger identity and payload", () => {
    const a = mdeSignInIdentities([aad]).identities[0];
    const b = mdeSignInIdentities([entra]).identities[0];
    expect(a.key).toBe(b.key);
    expect(a.payloadHash).toBe(b.payloadHash);
    expect(a.key).toMatch(/^mde-signin\|/);
  });

  it("the second twin is a duplicate against the first — in one upload or a later one", () => {
    const both = mdeSignInIdentities([aad, entra]);
    expect(verdictsFor(both.identities, new Map()).verdicts).toEqual(["new", "duplicate"]);
    const first = mdeSignInIdentities([aad]).identities[0];
    const later = mdeSignInIdentities([entra]).identities;
    const known = new Map([[first.key, new Set([first.payloadHash])]]);
    expect(verdictsFor(later, known).verdicts).toEqual(["duplicate"]);
  });

  it("a gated duplicate maps to no row", () => {
    const both = mdeSignInIdentities([aad, entra]);
    const gate = { identities: both.identities, verdicts: verdictsFor(both.identities, new Map()).verdicts };
    const r = parseMdeHunting(ndjson([aad, entra]), {
      aggregate: false,
      recordGate: gate,
      signInPositions: both.positions,
    });
    expect(r.events).toHaveLength(1);
  });

  it("identifies only sign-in rows; other rows get no slot", () => {
    const ids = mdeSignInIdentities([emailEvent(), aad, spnSignIn]);
    expect(ids.identities).toHaveLength(2);
    expect([...ids.positions.keys()]).toEqual([1, 2]);
    expect(ids.identities[1].key).toMatch(/^mde-spnsignin\|/);
  });
});

describe("email tables (#3688)", () => {
  it("a clean inbound message is Low and names sender, recipient, subject and the message id", () => {
    const r = parseMdeHunting(ndjson([emailEvent()]));
    const d = r.events[0].description;
    expect(r.events[0].severity).toBe("Low");
    expect(d).toContain("Email Delivered (Inbound): billing@lookalike.test → bob@example.test");
    // The adversary-chosen subject cannot forge a "[…]" marker.
    expect(d).toContain('"Invoice (urgent)"');
    expect(d).toContain("[location: Inbox/folder]");
    expect(d).toContain("[message: msg-0001]");
  });

  it("a delivered phish is High (T1566); a blocked one Medium; clean outbound Info", () => {
    const r = parseMdeHunting(
      ndjson([
        emailEvent({ ThreatTypes: "Phish", NetworkMessageId: "m-1" }),
        emailEvent({
          ThreatTypes: "Phish",
          DeliveryAction: "Blocked",
          LatestDeliveryAction: "Blocked",
          NetworkMessageId: "m-2",
        }),
        emailEvent({ EmailDirection: "Outbound", NetworkMessageId: "m-3" }),
      ]),
    );
    const by = (id: string) => r.events.find((e) => e.description.includes(`[message: ${id}]`))!;
    expect(by("m-1").severity).toBe("High");
    expect(by("m-1").mitreTechniques).toContain("T1566");
    expect(by("m-2").severity).toBe("Medium");
    expect(by("m-3").severity).toBe("Info");
  });

  it("a message later moved by ZAP grades on the latest action and says so", () => {
    const r = parseMdeHunting(
      ndjson([
        emailEvent({ ThreatTypes: "Phish", DeliveryAction: "Delivered", LatestDeliveryAction: "Blocked" }),
      ]),
    );
    expect(r.events[0].severity).toBe("Medium");
    expect(r.events[0].description).toContain("[latest: Blocked]");
  });

  it("folds URLs and the recipient's attachment into the parent message present in the upload", () => {
    const r = parseMdeHunting(
      ndjson([
        emailEvent(),
        urlRow("msg-0001", "https://login.lookalike.test/a"),
        urlRow("msg-0001", "https://login.lookalike.test/b"),
        attachmentRow("msg-0001"),
      ]),
    );
    expect(r.events).toHaveLength(1);
    const d = r.events[0].description;
    expect(d).toContain("[attachments: invoice.docm sha256 " + "b".repeat(64) + "]");
    expect(d).toContain("[urls: https://login.lookalike.test/a, https://login.lookalike.test/b]");
    expect(r.events[0].sha256).toBe("b".repeat(64));
    expect(r.iocs).toEqual(
      expect.arrayContaining([
        { type: "url", value: "https://login.lookalike.test/a" },
        { type: "hash", value: "b".repeat(64) },
      ]),
    );
  });

  it("a flagged attachment folded into a clean parent keeps its verdict on the joined row", () => {
    const flagged = attachmentRow("msg-0001", { ThreatTypes: "Malware" });
    const outbound = emailEvent({ EmailDirection: "Outbound" });
    const joined = parseMdeHunting(ndjson([outbound, flagged]));
    expect(joined.events).toHaveLength(1);
    expect(joined.events[0].severity).toBe("High"); // delivered, with a malicious attachment
    expect(joined.events[0].mitreTechniques).toContain("T1566.001");
    const blocked = parseMdeHunting(
      ndjson([emailEvent({ DeliveryAction: "Blocked", LatestDeliveryAction: "Blocked" }), flagged]),
    );
    expect(blocked.events[0].severity).toBe("Medium");
  });

  it("an attachment of another recipient stays its own row", () => {
    const r = parseMdeHunting(
      ndjson([emailEvent(), attachmentRow("msg-0001", { RecipientEmailAddress: "carol@example.test" })]),
    );
    expect(r.events).toHaveLength(2);
    expect(r.events.some((e) => e.description.startsWith("Email attachment invoice.docm"))).toBe(true);
  });

  it("child rows without their parent stand alone: attachment Low (Medium when flagged), URLs one Info row per message", () => {
    const r = parseMdeHunting(
      ndjson([
        attachmentRow("msg-9", { ThreatTypes: "Malware", SHA256: "" }),
        urlRow("msg-9", "https://a.example.test/1"),
        urlRow("msg-9", "https://a.example.test/2"),
      ]),
    );
    const att = r.events.find((e) => e.description.startsWith("Email attachment"))!;
    expect(att.severity).toBe("Medium");
    expect(att.description).toContain("[message: msg-9]");
    expect(att.sha256).toBeUndefined();
    const urls = r.events.find((e) => e.description.startsWith("Email URLs in message msg-9"))!;
    expect(urls.severity).toBe("Info");
    expect(r.events).toHaveLength(2);
  });
});

describe("inventory tables are Info reference rows, not Low events (#3688)", () => {
  const deviceInfo = (t: string) => ({
    Timestamp: t,
    Type: "DeviceInfo",
    DeviceId: "dev-1",
    DeviceName: "ws01.example.test",
    OSPlatform: "Windows11",
    OSVersion: "10.0",
    DeviceType: "Workstation",
    OnboardingStatus: "Onboarded",
    PublicIP: "192.0.2.50",
    LoggedOnUsers: '[{"UserName":"alice","DomainName":"EXAMPLE","Sid":"S-1-5-21-1-2-3-1001"}]',
    IsInternetFacing: {},
  });

  it("repeated snapshots collapse into one counted Info row with the host as asset and no IOCs", () => {
    const r = parseMdeHunting(
      ndjson([deviceInfo("2026-03-01T01:00:00Z"), deviceInfo("2026-03-01T02:00:00Z")]),
    );
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.severity).toBe("Info");
    expect(e.count).toBe(2);
    expect(e.asset).toBe("ws01.example.test");
    expect(e.description).toContain("Device inventory: ws01.example.test");
    expect(e.description).toContain("logged-on users: EXAMPLE\\alice");
    expect(e.description).not.toContain("object Object");
    expect(r.iocs).toEqual([]);
  });

  it("trusted signatures group by signer; an untrusted file keeps its own row with its SHA1", () => {
    const cert = (sha1: string, trusted: number) => ({
      Timestamp: T,
      Type: "DeviceFileCertificateInfo",
      DeviceId: "dev-1",
      DeviceName: "ws01.example.test",
      SHA1: sha1,
      Signer: "Example Signer",
      Issuer: "Example CA",
      IsSigned: 1,
      IsTrusted: trusted,
      IssuerHash: "ih",
      SignerHash: "sh",
    });
    const r = parseMdeHunting(
      ndjson([
        cert("a".repeat(40), 1),
        cert("c".repeat(40), 1),
        cert("d".repeat(40), 0),
        cert("e".repeat(40), 0),
      ]),
    );
    expect(r.events).toHaveLength(3);
    expect(r.events.every((e) => e.severity === "Info")).toBe(true);
    expect(r.events.filter((e) => e.description.includes("sha1: "))).toHaveLength(2);
  });

  it("identity tables read as identity inventory", () => {
    const r = parseMdeHunting(
      ndjson([
        {
          Timestamp: T,
          Type: "User",
          AccountUpn: "alice@example.test",
          AccountObjectId: "22222222-0000-0000-0000-000000000001",
          AccountDisplayName: "Alice Example",
          IdentityId: "id-1",
          IsAccountEnabled: 1,
          JobTitle: "Engineer",
          AssignedRoles: ["Global Administrator"],
          SourceProvider: "AzureActiveDirectory",
        },
      ]),
    );
    expect(r.events[0].severity).toBe("Info");
    expect(r.events[0].description).toContain("Identity inventory: alice@example.test");
    expect(r.events[0].description).toContain("roles: Global Administrator");
    expect(r.events[0].description).toContain("enabled: yes");
  });
});

describe("mixed files keep the event tables unchanged (#3688)", () => {
  it("an ActionType row still maps as before beside the new tables", () => {
    const action = {
      Timestamp: T,
      ActionType: "LdapSearch",
      DeviceName: "dc01.example.test",
      ReportId: 9,
    };
    const r = parseMdeHunting(ndjson([action, userSignIn(), emailEvent()]));
    expect(r.events.some((e) => e.description.startsWith("LdapSearch on dc01.example.test"))).toBe(true);
    expect(r.events).toHaveLength(3);
    expect(r.format).toBe("mde-advanced-hunting");
  });
});

describe("a sign-in, inventory or email time that is not a time (#3806)", () => {
  const deviceInfo = (t: string, name: string) => ({
    Timestamp: t,
    Type: "DeviceInfo",
    DeviceId: `dev-${name}`,
    DeviceName: `${name}.example.test`,
    OSPlatform: "Windows11",
    DeviceType: "Workstation",
  });

  it("a user sign-in keeps the row undated and counted; an ISO sign-in keeps its time", () => {
    const r = parseMdeHunting(
      ndjson([
        userSignIn({ Timestamp: "yesterday-ish", TimeGenerated: "yesterday-ish" }),
        userSignIn({ ReportId: "r-2", AccountUpn: "carol@example.test" }),
      ]),
    );
    const bad = r.events.find((e) => /alice@example\.test/.test(e.description))!;
    const good = r.events.find((e) => /carol@example\.test/.test(e.description))!;
    expect(bad.timestamp).toBe("");
    expect(bad.canonical?.time?.observed).toBe("yesterday-ish");
    expect(good.timestamp).not.toBe("");
    expect(r.undatedTimes).toBe(1);
  });

  it("a service-principal sign-in is kept undated and counted", () => {
    const r = parseMdeHunting(ndjson([{ ...spnSignIn, Timestamp: "yesterday-ish" }]));
    expect(r.events[0].timestamp).toBe("");
    expect(r.undatedTimes).toBe(1);
  });

  it("a DeviceInfo row is kept undated and counted; an ISO row keeps its time", () => {
    const r = parseMdeHunting(ndjson([deviceInfo("yesterday-ish", "ws01"), deviceInfo(T, "ws02")]));
    expect(r.events.find((e) => /ws01/.test(e.description))?.timestamp).toBe("");
    expect(r.events.find((e) => /ws02/.test(e.description))?.timestamp).not.toBe("");
    expect(r.undatedTimes).toBe(1);
  });

  it("an undated EmailUrlInfo row never undates its message's URL group", () => {
    const r = parseMdeHunting(
      ndjson([
        { ...urlRow("msg-7", "https://a.example.test/x"), Timestamp: "yesterday-ish" },
        urlRow("msg-7", "https://b.example.test/y"),
      ]),
    );
    const urls = r.events.find((e) => e.description.startsWith("Email URLs in message msg-7"))!;
    expect(urls.timestamp).not.toBe("");
    expect(r.undatedTimes).toBe(1);
  });

  it("a sign-in whose time columns are blank is read as a sign-in, kept undated and counted (#3865)", () => {
    const blank = userSignIn({ Type: "AADSignInEventsBeta", Timestamp: "", TimeGenerated: null });
    expect(ahTableOf(blank)).toBe("signin");
    const r = parseMdeHunting(ndjson([blank]));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].timestamp).toBe("");
    expect(r.undatedTimes).toBe(1);
  });

  it("a DeviceInfo row with a blank Timestamp is kept undated and counted (#3865)", () => {
    const r = parseMdeHunting(ndjson([deviceInfo("", "ws01"), deviceInfo(T, "ws02")]));
    expect(r.events.find((e) => /ws01/.test(e.description))?.timestamp).toBe("");
    expect(r.undatedTimes).toBe(1);
  });

  it("an EmailEvents row with an unreadable time is kept undated and counted", () => {
    const r = parseMdeHunting(ndjson([emailEvent({ Timestamp: "yesterday-ish" })]));
    expect(r.events.length).toBeGreaterThan(0);
    expect(r.events.every((e) => e.timestamp === "")).toBe(true);
    expect(r.undatedTimes).toBe(1);
  });
});
