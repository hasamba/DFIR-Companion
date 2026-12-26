import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { matchAttackerAddress } from "../../src/analysis/attackerAddressRaise.js";
import { parseChainsawReport } from "../../src/analysis/chainsawImport.js";
import { parseEvtxXml } from "../../src/analysis/evtxXmlImport.js";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { applyToForensicEvent, runTagger } from "../../src/analysis/tagger.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import { refusedShareLabel } from "../../src/analysis/windowsShareAccess.js";

// #4152: Security 5140 / 5145 have one event id for an allowed and a refused share access. Only the audit
// mark tells them apart, so a refusal read as an access. Synthetic host, account, share and addresses.

const FAILURE = "0x8010000000000000";
const SUCCESS = "0x8020000000000000";
const NEITHER = "0x8000000000000000";
const AT = "2099-01-02T03:04:05Z";
const HOST = "HOST-A.example.com";
const SOURCE = "192.0.2.10";

const share = (shareName = String.raw`\\*\Projects`) => ({
  SubjectUserName: "alice",
  SubjectDomainName: "EXAMPLE",
  SubjectLogonId: "0x3e7a21",
  ShareName: shareName,
  ShareLocalPath: String.raw`\??\C:\Projects`,
  RelativeTargetName: "plan.docx",
  AccessMask: "0x1",
  IpAddress: SOURCE,
});

const record = (eid: number, extra: object = {}, eventData: object = share()) => ({
  "@timestamp": AT,
  channel: "Security",
  computer_name: HOST,
  event_id: eid,
  event_data: eventData,
  ...extra,
});

const parse = (...rows: object[]): SiemEvent[] => parseSiemExport(JSON.stringify(rows)).events;
const outcomeOf = (e: SiemEvent) => e.canonical?.event.outcome;

describe("a refused Windows share access says so (#4152)", () => {
  it("5145 with the failure mark is a denied check, still Low", () => {
    const [e] = parse(record(5145, { Keywords: FAILURE }));
    expect(e.description).toContain("Network share access check denied (EID 5145) - ");
    expect(outcomeOf(e)).toBe("failed");
    expect(e.severity).toBe("Low");
  });

  it("5140 with the failure mark is a refused access, still Low", () => {
    const [e] = parse(record(5140, { Keywords: FAILURE }));
    expect(e.description).toContain("Network share access refused (EID 5140) - ");
    expect(outcomeOf(e)).toBe("failed");
    expect(e.severity).toBe("Low");
  });

  it.each([
    [5140, "Network share connection allowed"],
    [5145, "Network share object checked"],
  ])("%i with the success mark reads '%s'", (eid, label) => {
    const [e] = parse(record(eid, { Keywords: SUCCESS }));
    expect(e.description).toContain(`${label} (EID ${eid})`);
    expect(outcomeOf(e)).toBe("success");
  });

  it.each([5140, 5145])("%i: a refusal and a success for the same share are two rows", (eid) => {
    const events = parse(record(eid, { Keywords: FAILURE }), record(eid, { Keywords: SUCCESS }));
    expect(events.map(outcomeOf).sort()).toEqual(["failed", "success"]);
  });

  it("identical refusals still fold into one counted row", () => {
    const events = parse(record(5145, { Keywords: FAILURE }), record(5145, { Keywords: FAILURE }));
    expect(events.map((e) => e.count)).toEqual([2]);
  });

  it.each([
    ["no mark", {}],
    ["a mask with neither audit bit", { Keywords: NEITHER }],
    ["an unknown word", { Keywords: "Classic" }],
    ["an empty value", { Keywords: "" }],
    ["an unknown ECS outcome", { event: { outcome: "unknown" } }],
  ])("%s keeps the neutral text", (_name, extra) => {
    const [connect, check] = [parse(record(5140, extra))[0], parse(record(5145, extra))[0]];
    expect(connect.description).toContain("Network share accessed (EID 5140)");
    expect(check.description).toContain("Network share object checked (EID 5145)");
    expect([outcomeOf(connect), outcomeOf(check)]).toEqual([undefined, undefined]);
  });

  // The numbers stand as raw JSON text: a 64-bit mask does not survive every way of writing it in JS.
  it.each([
    ["hex text", `"${FAILURE}"`, `"${SUCCESS}"`],
    ["unsigned number", "9227875636482146304", "9232379236109516800"],
    ["signed number", "-9218868437227405312", "-9214364837600034816"],
    ["decimal text", '"-9218868437227405312"', '"-9214364837600034816"'],
    ["rendered text", '"Audit Failure"', '"Audit Success"'],
    ["a list of names", '["Classic","Audit Failure"]', '["Classic","Audit Success"]'],
  ])("reads the mark as %s", (_name, failure, success) => {
    const row = (mark: string) =>
      JSON.stringify(record(5145, { Keywords: "@mark@" })).replace('"@mark@"', mark);
    const events = parseSiemExport(`[${row(failure)},${row(success)}]`).events;
    expect(events.map(outcomeOf).sort()).toEqual(["failed", "success"]);
  });

  it("reads the mark of a Winlogbeat record, from its keywords or its ECS outcome", () => {
    const beat = (winlog: object, event: object) => ({
      "@timestamp": AT,
      event: { code: "5145", ...event },
      winlog: { channel: "Security", event_id: "5145", computer_name: HOST, event_data: share(), ...winlog },
    });
    expect(parse(beat({ keywords: ["Audit Failure"] }, {})).map(outcomeOf)).toEqual(["failed"]);
    expect(parse(beat({}, { outcome: "failure" })).map(outcomeOf)).toEqual(["failed"]);
    expect(parse(beat({}, { outcome: "success" })).map(outcomeOf)).toEqual(["success"]);
  });

  it("leaves another event with the same mark, and another log's 5145, alone", () => {
    const [object] = parse(record(4663, { Keywords: FAILURE }));
    expect(object.description).toContain("Object access attempt (EID 4663)");
    const [other] = parse(record(5145, { Keywords: FAILURE, channel: "Application" }));
    expect(other.description).not.toContain("Network share");
  });
});

describe("the mark survives every reader of a Windows record (#4152)", () => {
  const DENIED = "Network share access check denied (EID 5145)";
  const CHECKED = "Network share object checked (EID 5145)";
  const expectBoth = (events: { description: string }[]) => {
    expect(events).toHaveLength(2);
    expect(events.filter((e) => e.description.includes(DENIED))).toHaveLength(1);
    expect(events.filter((e) => e.description.includes(CHECKED))).toHaveLength(1);
  };
  const system = (mark: unknown, id: number) => ({
    Provider: { "#attributes": { Name: "Microsoft-Windows-Security-Auditing" } },
    EventID: 5145,
    Channel: "Security",
    Computer: HOST,
    EventRecordID: id,
    Keywords: mark,
    TimeCreated: { "#attributes": { SystemTime: AT } },
  });

  it("Windows event XML", () => {
    const data = Object.entries(share())
      .map(([name, value]) => `<Data Name="${name}">${value}</Data>`)
      .join("");
    const event = (mark: string, id: number) =>
      `<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>5145</EventID>` +
      `<Level>0</Level><Keywords>${mark}</Keywords><TimeCreated SystemTime="${AT}"/>` +
      `<EventRecordID>${id}</EventRecordID><Channel>Security</Channel><Computer>${HOST}</Computer></System>` +
      `<EventData>${data}</EventData></Event>`;
    expectBoth(parseEvtxXml(`<Events>${event(FAILURE, 1)}${event(SUCCESS, 2)}</Events>`).events);
  });

  it("Chainsaw", () => {
    const row = (mark: string, id: number) => ({ Event: { System: system(mark, id), EventData: share() } });
    expectBoth(parseChainsawReport(JSON.stringify([row(FAILURE, 1), row(SUCCESS, 2)])).events);
  });

  it("Velociraptor, event nested under System with the mask as a number", () => {
    const row = (mark: string, id: number) =>
      JSON.stringify({
        System: {
          ...system("@mark@", id),
          EventID: { Value: 5145 },
          TimeCreated: { SystemTime: 4070991845 },
        },
        EventData: share(),
      }).replace('"@mark@"', mark);
    const text = [row("9227875636482146304", 1), row("9232379236109516800", 2)].join("\n");
    expectBoth(parseVelociraptorJson(text).events);
  });

  it("Velociraptor, flat columns", () => {
    const row = (mark: string) => ({
      EventTime: AT,
      Computer: HOST,
      Channel: "Security",
      EventID: 5145,
      Keywords: mark,
      EventData: share(),
    });
    expectBoth(
      parseVelociraptorJson([row(FAILURE), row(SUCCESS)].map((r) => JSON.stringify(r)).join("\n")).events,
    );
  });
});

describe("a refusal keeps every grade an access has (#4152)", () => {
  const stored = (e: SiemEvent): ForensicEvent => ({
    ...e,
    id: "e1",
    relatedFindingIds: [],
    sourceScreenshots: [],
  });

  it("a refused ADMIN$ connection is still Medium after the tagger", () => {
    const rules = compileText(
      readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
    );
    const event = stored(parse(record(5140, { Keywords: FAILURE }, share(String.raw`\\*\ADMIN$`)))[0]);
    const proposal = runTagger([event], rules).perEvent[0];
    expect(proposal.ruleIds).toContain("win_smb_admin_share");
    expect(applyToForensicEvent(event, proposal).severity).toBe("Medium");
  });

  it("a refusal from an address labelled attacker still matches the label", () => {
    const event = stored(parse(record(5140, { Keywords: FAILURE }))[0]);
    expect(matchAttackerAddress(event, new Set([SOURCE]))).toMatchObject({ address: SOURCE });
  });
});

describe("refusedShareLabel, for imports that print a tool's own rule title (#4174)", () => {
  it.each([
    [5140, "Network share access refused"],
    [5145, "Network share access check denied"],
  ])("%i with the failure mark gives the label, and only then", (eid, label) => {
    expect(refusedShareLabel("Security", eid, { Keywords: FAILURE })).toBe(label);
    expect(refusedShareLabel("Security", eid, { event: { outcome: "failure" } })).toBe(label);
    expect(refusedShareLabel("Security", eid, { Keywords: SUCCESS })).toBe("");
    expect(refusedShareLabel("Security", eid, {})).toBe("");
  });

  it("gives nothing for another event, another log or no event id", () => {
    expect(refusedShareLabel("Security", 4663, { Keywords: FAILURE })).toBe("");
    expect(refusedShareLabel("Security", 4625, { Keywords: FAILURE })).toBe("");
    expect(refusedShareLabel("Application", 5145, { Keywords: FAILURE })).toBe("");
    expect(refusedShareLabel("Security", Number.NaN, { Keywords: FAILURE })).toBe("");
  });
});
