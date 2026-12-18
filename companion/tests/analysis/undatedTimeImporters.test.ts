import { describe, expect, it } from "vitest";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { parseCloudTrail } from "../../src/analysis/awsImport.js";
import { parseGuardDuty, guardDutyNoteDetail } from "../../src/analysis/guardDutyImport.js";
import { parseGoogleWorkspaceReport } from "../../src/analysis/googleWorkspaceParse.js";
import { parseSecurityOnion } from "../../src/analysis/securityOnionImport.js";
import { parseTheHive } from "../../src/analysis/theHiveImport.js";
import { parseIrisCase } from "../../src/analysis/irisImport.js";
import { parsePlasoCsv } from "../../src/analysis/plasoImport.js";
import { gdExport, gdFinding } from "../helpers/guardDutyFixtures.js";

// #3806: the #3783 contract (an unreadable record time leaves the row undated, the raw text stays as
// observed, the import note counts it) for the importers that still kept free text as the time.
// Every test puts one "yesterday-ish" record beside a readable one. Synthetic values only.

const BAD = "yesterday-ish";
type Row = Record<string, unknown>;

describe("Microsoft 365 (#3806)", () => {
  const ual = (time: string, op: string): Row => ({
    CreationTime: time,
    Operation: op,
    Workload: "Exchange",
    UserId: "alice@example.test",
    ClientIP: "203.0.113.7",
    ResultStatus: "True",
    RecordType: 1,
  });

  it("a UAL record keeps its row undated with the raw text as observed, and is counted", () => {
    const r = parseM365Audit(
      JSON.stringify([ual(BAD, "New-InboxRule"), ual("2026-05-01T10:00:00Z", "Set-Mailbox")]),
      { aggregate: false },
    );
    const bad = r.events.find((e) => /New-InboxRule/.test(e.description))!;
    expect(bad.timestamp).toBe("");
    expect(bad.canonical?.time?.observed).toBe(BAD);
    expect(r.events.find((e) => /Set-Mailbox/.test(e.description))?.timestamp).toBe("2026-05-01T10:00:00Z");
    expect(r.undatedTimes).toBe(1);
  });

  it("a UAL record with the SQL zero date is undated, keeps observed and is counted (#3844)", () => {
    const zero = "0000-00-00T00:00:00Z";
    const r = parseM365Audit(
      JSON.stringify([ual(zero, "New-InboxRule"), ual("2026-05-01T10:00:00Z", "Set-Mailbox")]),
      { aggregate: false },
    );
    const bad = r.events.find((e) => /New-InboxRule/.test(e.description))!;
    expect(bad.timestamp).toBe("");
    expect(bad.canonical?.time?.observed).toBe(zero);
    expect(r.undatedTimes).toBe(1);
  });

  it("an Entra sign-in keeps its row undated and is counted", () => {
    const signIn = (time: string, upn: string): Row => ({
      createdDateTime: time,
      userPrincipalName: upn,
      appDisplayName: "Example App",
      ipAddress: "198.51.100.9",
      status: { errorCode: 50126 },
    });
    const r = parseM365Audit(
      JSON.stringify([signIn(BAD, "alice@example.test"), signIn("2026-05-01T10:00:00Z", "bob@example.test")]),
    );
    expect(r.events.find((e) => /alice@/.test(e.description))?.timestamp).toBe("");
    expect(r.events.find((e) => /bob@/.test(e.description))?.timestamp).toBe("2026-05-01T10:00:00Z");
    expect(r.undatedTimes).toBe(1);
  });

  it("an Export-Csv local time is the day/month clause's to count, never this one", () => {
    const text = [
      '"Operation","LogonType","MailboxOwnerUPN","ClientIPAddress","LastAccessed"',
      '"HardDelete","Owner","user1@example.test","203.0.113.10","1/2/2026 1:05:00 PM"',
      '"HardDelete","Owner","user1@example.test","203.0.113.10","3/4/2026 10:00:00 AM"',
    ].join("\n");
    const r = parseM365Audit(text, { aggregate: false });
    expect(r.events.map((e) => e.timestamp)).toEqual(["", ""]);
    expect(r.undatedRows?.rows).toBe(2);
    expect(r.undatedTimes).toBe(0);
  });

  it("a record time that is a readable time is never counted", () => {
    expect(parseM365Audit(JSON.stringify([ual("2026-05-01T10:00:00Z", "Set-Mailbox")])).undatedTimes).toBe(0);
  });
});

describe("cloud activity, CloudTrail and GuardDuty (#3806)", () => {
  it("Azure Activity: undated, observed kept, counted", () => {
    const azure = (time: string, op: string): Row => ({
      eventTimestamp: time,
      operationName: { value: op },
      category: { value: "Administrative" },
      status: { value: "Succeeded" },
      caller: "admin@example.test",
      resourceId: "/subscriptions/abc/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1",
    });
    const r = parseCloudActivity(
      JSON.stringify([
        azure(BAD, "Microsoft.Compute/virtualMachines/delete"),
        azure("2026-05-01T11:00:00Z", "Microsoft.Compute/virtualMachines/write"),
      ]),
    );
    const bad = r.events.find((e) => /delete/.test(e.description))!;
    expect(bad.timestamp).toBe("");
    expect(bad.canonical?.time?.observed).toBe(BAD);
    expect(r.events.find((e) => /write/.test(e.description))?.timestamp).not.toBe("");
    expect(r.undatedTimes).toBe(1);
  });

  it("CloudTrail: undated, observed kept, counted", () => {
    const record = (time: string, name: string): Row => ({
      eventTime: time,
      eventSource: "iam.amazonaws.com",
      eventName: name,
      awsRegion: "us-east-1",
      sourceIPAddress: "203.0.113.10",
      readOnly: false,
      eventType: "AwsApiCall",
      userIdentity: { type: "IAMUser", userName: "bob", arn: "arn:aws:iam::123:user/bob", accountId: "123" },
    });
    const r = parseCloudTrail(
      JSON.stringify({
        Records: [record(BAD, "CreateAccessKey"), record("2026-05-01T10:00:00Z", "CreateUser")],
      }),
    );
    const bad = r.events.find((e) => /CreateAccessKey/.test(e.description))!;
    expect(bad.timestamp).toBe("");
    expect(bad.canonical?.time?.observed).toBe(BAD);
    expect(r.events.find((e) => /CreateUser/.test(e.description))?.timestamp).toBe("2026-05-01T10:00:00Z");
    expect(r.undatedTimes).toBe(1);
  });

  it("GuardDuty: undated, counted, and named in the note detail", () => {
    const r = parseGuardDuty(
      gdExport([gdFinding(1, { CreatedAt: BAD }, { EventFirstSeen: BAD }), gdFinding(2)]),
      { aggregate: false },
    );
    const times = r.events.map((e) => e.timestamp).sort();
    expect(times[0]).toBe("");
    expect(times[1]).not.toBe("");
    expect(r.undatedTimes).toBe(1);
    expect(guardDutyNoteDetail(r)).toContain("1 record(s) with an unreadable time, kept undated");
  });
});

describe("Google Workspace (#3806)", () => {
  const act = (time: string, name: string): Row => ({
    kind: "admin#reports#activity",
    id: { time, uniqueQualifier: name, applicationName: "login", customerId: "C01abc" },
    actor: { email: "jdoe@example.invalid", profileId: "1234" },
    ipAddress: "203.0.113.10",
    events: [{ type: "login", name, parameters: [] }],
  });

  it("an activity record with an unreadable id.time is undated, keeps observed and is counted once", () => {
    const r = parseGoogleWorkspaceReport(
      JSON.stringify([act(BAD, "login_failure"), act("2026-05-02T10:00:00.000Z", "login_success")]),
    );
    const bad = r.events.find((e) => /login_failure/.test(e.description))!;
    expect(bad.timestamp).toBe("");
    expect(bad.canonical?.time?.observed).toBe(BAD);
    expect(r.events.find((e) => /login_success/.test(e.description))?.timestamp).toBe(
      "2026-05-02T10:00:00.000Z",
    );
    expect(r.undatedTimes).toBe(1);
  });
});

describe("Security Onion, TheHive, IRIS and Plaso (#3806)", () => {
  const so = (id: string, time: unknown, rule: string): Row => ({
    _id: id,
    _index: "so:.ds-logs-suricata-so-2026.06.19-000001",
    "@timestamp": time,
    "event.module": "suricata",
    "event.severity_label": "high",
    "rule.name": rule,
    "source.ip": "10.0.0.5",
    "destination.ip": "203.0.113.9",
  });

  it("Security Onion: an unreadable @timestamp is undated and counted", () => {
    const r = parseSecurityOnion(
      JSON.stringify([so("a1", BAD, "Rule A"), so("a2", "2026-06-19T20:08:15.970Z", "Rule B")]),
    );
    expect(r.events.find((e) => /Rule A/.test(e.description))?.timestamp).toBe("");
    expect(r.events.find((e) => /Rule B/.test(e.description))?.timestamp).toBe("2026-06-19T20:08:15.970Z");
    expect(r.undatedTimes).toBe(1);
  });

  it("Security Onion: an epoch written as a string is read as epoch milliseconds, not emptied", () => {
    const r = parseSecurityOnion(JSON.stringify([so("a3", "1734529243000", "Rule C")]));
    expect(r.events[0].timestamp).toBe(new Date(1734529243000).toISOString());
    expect(r.undatedTimes).toBe(0);
  });

  it("TheHive: an unreadable startDate is undated and counted", () => {
    const alert = (startDate: unknown, title: string): Row => ({
      _type: "alert",
      startDate,
      title,
      severity: 2,
      tags: [],
    });
    const r = parseTheHive(JSON.stringify([alert(BAD, "Alert A"), alert(1706403600000, "Alert B")]));
    expect(r.events.find((e) => /Alert A/.test(e.description))?.timestamp).toBe("");
    expect(r.events.find((e) => /Alert B/.test(e.description))?.timestamp).toBe(
      new Date(1706403600000).toISOString(),
    );
    expect(r.undatedTimes).toBe(1);
  });

  it("IRIS: an unreadable event_date is undated and counted", () => {
    const row = (id: number, date: string, title: string): Row => ({
      event_id: id,
      event_title: title,
      event_content: title,
      event_date: date,
      event_tz: "+00:00",
      event_tags: "",
    });
    const r = parseIrisCase({
      assets: [],
      iocs: [],
      timeline: [row(1, BAD, "Event A"), row(2, "2026-06-04T13:00:00.123456", "Event B")],
    });
    expect(r.events.find((e) => /Event A/.test(e.description))?.timestamp).toBe("");
    expect(r.events.find((e) => /Event B/.test(e.description))?.timestamp).not.toBe("");
    expect(r.undatedTimes).toBe(1);
  });

  it("Plaso dynamic: an unreadable datetime is undated and counted", () => {
    const text = [
      "datetime,timestamp_desc,source,source_long,message,parser,display_name,tag",
      "Not a time,Creation Time,FILE,File stat,first message,filestat,TSK:/a.txt,-",
      "2023-08-01T10:00:00.123456+00:00,Creation Time,FILE,File stat,second message,filestat,TSK:/b.txt,-",
    ].join("\n");
    const r = parsePlasoCsv(text);
    expect(r.events.find((e) => /first message/.test(e.description))?.timestamp).toBe("");
    expect(r.events.find((e) => /second message/.test(e.description))?.timestamp).toBe(
      "2023-08-01T10:00:00.123Z",
    );
    expect(r.undatedTimes).toBe(1);
  });
});
