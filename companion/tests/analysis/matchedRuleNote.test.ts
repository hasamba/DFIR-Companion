import { describe, it, expect } from "vitest";
import { hiddenRuleNotes, isMatchedRuleNote, shownRuleName } from "../../src/analysis/matchedRuleNote.js";
import { parseChainsawReport } from "../../src/analysis/chainsawImport.js";
import { parseHayabusaTimeline } from "../../src/analysis/hayabusaImport.js";
import { parseSecurityOnion } from "../../src/analysis/securityOnionImport.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4196: a joined row shows one member's text, so the rule names of the others go into notes. The
// descriptions come from the real importers over synthetic records, never typed by hand.

const HOST = "WS01.example.test";
const TIME = "2026-03-01T11:00:00Z";
const SYSMON = "Microsoft-Windows-Sysmon/Operational";
const START = { Image: "C:\\Tools\\invented.exe", CommandLine: "invented.exe -run one", ProcessId: 4321 };

const chainsaw = (name: string, eid = 1, channel = SYSMON, data: object = START) =>
  parseChainsawReport(
    JSON.stringify([
      {
        group: "Sigma",
        kind: "individual",
        name,
        level: "high",
        timestamp: TIME,
        document: {
          kind: "evtx",
          data: {
            Event: {
              System: {
                EventID: eid,
                EventRecordID: 7000,
                Channel: channel,
                Computer: HOST,
                TimeCreated: { "#attributes": { SystemTime: TIME } },
              },
              EventData: data,
            },
          },
        },
      },
    ]),
  ).events[0].description;

const hayabusa = (title: string) =>
  parseHayabusaTimeline(
    JSON.stringify({
      Timestamp: "2026-03-01 11:00:00.000 +00:00",
      RuleTitle: title,
      Level: "high",
      Computer: HOST,
      Channel: "Sysmon",
      EventID: 1,
      Details: { Cmdline: "invented.exe -run one", Proc: "C:\\Tools\\invented.exe", PID: 4321 },
    }),
  ).events[0].description;

const velociraptor = (row: object, artifact: string) =>
  parseVelociraptorJson(JSON.stringify([{ ...row, _Source: artifact }]), { artifact }).events[0].description;

const sigmaRow = (title: string) => ({
  Rule: { Title: title, Level: "high" },
  System: {
    EventID: { Value: 1 },
    Channel: SYSMON,
    Computer: HOST,
    TimeCreated: { SystemTime: 1772362800 },
  },
  EventData: START,
});

const securityOnion = (rule: string, module = "sigma") =>
  parseSecurityOnion(
    JSON.stringify([
      {
        "@timestamp": TIME,
        "event.module": module,
        "rule.name": rule,
        "event.severity_label": "high",
        "event_data.host.name": "WS01",
        "source.ip": "203.0.113.5",
      },
    ]),
  ).events[0].description;

describe("shownRuleName: the name in the text each importer writes (#4196)", () => {
  it.each([
    ["Chainsaw", chainsaw("Invented Rule One"), "Invented Rule One"],
    ["Chainsaw, a dash in the name", chainsaw("HackTool - Invented Dumper"), "HackTool - Invented Dumper"],
    [
      "Chainsaw, a dash in the name on a Defender record",
      chainsaw("Antivirus - Invented Alert", 1116, "Microsoft-Windows-Windows Defender/Operational", {
        "Threat Name": "HackTool:Win32/Invented",
        Path: "file:_C:\\Tools\\invented.exe",
      }),
      "Antivirus - Invented Alert",
    ],
    ["Hayabusa", hayabusa("Invented Rule One"), "Invented Rule One"],
    ["Hayabusa, a dash in the name", hayabusa("PUA - Invented Tool"), "PUA — Invented Tool"],
    [
      "Velociraptor Sigma",
      velociraptor(sigmaRow("HackTool - Invented Dumper"), "Windows.Sigma.Base"),
      "HackTool — Invented Dumper",
    ],
    [
      "Chainsaw rows collected by Velociraptor",
      velociraptor(
        {
          "Rule Group": "Sigma",
          Detection: "HackTool - Invented Dumper",
          Severity: "high",
          EventTime: TIME,
          Computer: HOST,
          Channel: SYSMON,
          EventID: 1,
          EventData: START,
        },
        "Windows.EventLogs.Chainsaw",
      ),
      "HackTool - Invented Dumper",
    ],
    ["Security Onion Sigma", securityOnion("Invented Rule One"), "Invented Rule One"],
  ])("%s", (_tool, description, name) => {
    expect(description).toContain(name);
    expect(shownRuleName(description)).toBe(name);
  });

  it("reads the head of a Hayabusa row collected by Velociraptor", () => {
    expect(
      shownRuleName("Velociraptor [Windows.Hayabusa.Rules] Hayabusa: Invented Rule (EID 1 Sysmon) — a=b"),
    ).toBe("Invented Rule");
  });

  it("leaves a later note on the row out of the name", () => {
    expect(
      shownRuleName("Velociraptor [Windows.Sigma.Base] Sigma: Invented Rule [unexpected parent: a - b]"),
    ).toBe("Invented Rule");
  });

  it.each([
    ["a plain Sysmon row", "Sysmon Process created (EID 1) - Image=C:\\Tools\\invented.exe"],
    ["a rule head that is not at the start", "note: Chainsaw/Sigma: Invented Rule - Sysmon (EID 1)"],
    ["a Hayabusa row without a rule title", hayabusa("")],
    ["a Chainsaw row without a rule name", chainsaw("")],
    ["a Suricata alert in Security Onion", securityOnion("ET INVENTED Scan", "suricata")],
    ["an empty text", ""],
  ])("gives no name for %s", (_what, description) => {
    expect(shownRuleName(description)).toBe("");
  });
});

describe("hiddenRuleNotes (#4196)", () => {
  const row = (description: string): ForensicEvent => ({
    id: description,
    timestamp: TIME,
    description,
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  });
  const falcon = row("CrowdStrike Falcon: Process started - invented.exe");
  const one = row(chainsaw("Invented Rule One"));

  it("names each hidden rule once, and none the row shows", () => {
    const two = row(chainsaw("Invented Rule Two"));
    expect(hiddenRuleNotes(one, [one, two, falcon, two], [])).toEqual([
      "[also matched rule: Invented Rule Two]",
    ]);
    expect(hiddenRuleNotes(falcon, [falcon, one, two], [])).toEqual([
      "[also matched rule: Invented Rule One]",
      "[also matched rule: Invented Rule Two]",
    ]);
  });

  it("reads the same name in other case, or with the other dash, as one rule", () => {
    const shown = row(chainsaw("HackTool - Invented Dumper"));
    expect(hiddenRuleNotes(shown, [shown, row(hayabusa("hacktool - invented dumper"))], [])).toEqual([]);
  });

  // The dashboard cuts a row's title at the first " - ".
  it("writes a dash inside a name as the other importers do", () => {
    const dashed = row(chainsaw("HackTool - Invented Dumper"));
    const notes = ["[also matched rule: HackTool — Invented Dumper]"];
    expect(hiddenRuleNotes(falcon, [falcon, dashed], [])).toEqual(notes);
    expect(hiddenRuleNotes(falcon, [falcon, dashed], notes)).toEqual(notes);
  });

  it("does not repeat the rule a SOCRATES text shows", () => {
    const shown = row("Sigma: Invented Rule One - Sysmon Process created (EID 1)");
    expect(hiddenRuleNotes(shown, [shown, one], [])).toEqual([]);
  });

  it("keeps a carried name, without a repeat, and drops it once the row shows it", () => {
    const carried = ["[also matched rule: Invented Rule One]"];
    expect(hiddenRuleNotes(falcon, [falcon, one], carried)).toEqual(carried);
    expect(hiddenRuleNotes(one, [one, falcon], carried)).toEqual([]);
  });

  it("takes brackets out of a name and bounds its length", () => {
    const odd = row(chainsaw("Invented [Part 2] Rule"));
    expect(hiddenRuleNotes(falcon, [falcon, odd], [])).toEqual(["[also matched rule: Invented Part 2 Rule]"]);
    const long = row(chainsaw(`Invented ${"y".repeat(400)}`));
    const [note] = hiddenRuleNotes(falcon, [falcon, long], []);
    expect(note.length).toBeLessThanOrEqual("[also matched rule: ]".length + 200);
    expect(hiddenRuleNotes(falcon, [falcon, long], [note])).toEqual([note]);
    expect(isMatchedRuleNote(note)).toBe(true);
  });
});
