import { describe, it, expect } from "vitest";
import { hiddenRuleNotes, isMatchedRuleNote, shownRuleNames } from "../../src/analysis/matchedRuleNote.js";
import { parseChainsawReport } from "../../src/analysis/chainsawImport.js";
import { parseHayabusaTimeline } from "../../src/analysis/hayabusaImport.js";
import { parseSecurityOnion } from "../../src/analysis/securityOnionImport.js";
import { parseSocrates } from "../../src/analysis/socratesImport.js";
import { parseThorReport } from "../../src/analysis/thorImport.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import { parseYaraOutput } from "../../src/analysis/yaraImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { bundledRow } from "../helpers/bundledSigmaRow.js";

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

const HASH = "ab".repeat(32);

const socratesYara = (rule: string) =>
  parseSocrates(
    JSON.stringify([
      {
        event_type: "filealerts",
        timestamp: TIME,
        filealerts: { rule_name: rule, sha256: HASH, meta: { filename: "invented.exe" } },
      },
    ]),
  ).events[0];

const socratesSigma = (title: string, original?: object) =>
  parseSocrates(
    JSON.stringify([
      {
        timestamp: TIME,
        rule_title: title,
        rule_id: "invented-1",
        level: "high",
        severity: "high",
        logsource: original ? "windows/process_creation" : "linux/process_creation",
        ...(original ? { original_log: JSON.stringify(original) } : {}),
      },
    ]),
  ).events[0];
const WIN_START = { ...START, EventID: 1, Channel: SYSMON, Computer: HOST, SystemTime: TIME };

const thorRow = (reasons: object) => ({
  time: TIME,
  hostname: HOST,
  scanid: "S-invented",
  level: "Warning",
  module: "Filescan",
  message: "Possibly Dangerous file found",
  file: "C:\\Tools\\invented.exe",
  sha256: HASH,
  ...reasons,
});
const thor = (reasons: object) => parseThorReport(JSON.stringify(thorRow(reasons))).events[0];
const collected = (row: object, artifact: string) =>
  parseVelociraptorJson(JSON.stringify([{ ...row, _Source: artifact }]), { artifact }).events[0];
const thorCollected = (reasons: object) =>
  collected(thorRow(reasons), "Generic.Scanner.ThorZIP/ThorResultsJson");
const veloYara = (rule: string | undefined) =>
  collected(
    {
      ...(rule ? { Rule: rule } : {}),
      Strings: ["$a"],
      Meta: { author: "x" },
      OSPath: "C:\\Tools\\invented.exe",
      HashSHA256: HASH,
    },
    "Windows.Detection.Yara.Glob",
  );
const pack = (name: string, artifact: string) =>
  collected({ Detection: { Name: name }, OSPath: "C:\\Tools\\invented.exe", EventTime: TIME }, artifact);

describe("shownRuleNames: the name in the text each importer writes (#4196)", () => {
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
    expect(shownRuleNames({ description })).toEqual([name]);
  });

  it("reads the head of a Hayabusa row collected by Velociraptor", () => {
    expect(
      shownRuleNames({
        description: "Velociraptor [Windows.Hayabusa.Rules] Hayabusa: Invented Rule (EID 1 Sysmon) — a=b",
      }),
    ).toEqual(["Invented Rule"]);
  });

  it("leaves a later note on the row out of the name", () => {
    expect(
      shownRuleNames({
        description: "Velociraptor [Windows.Sigma.Base] Sigma: Invented Rule [unexpected parent: a - b]",
      }),
    ).toEqual(["Invented Rule"]);
  });

  it.each([
    ["a plain Sysmon row", "Sysmon Process created (EID 1) - Image=C:\\Tools\\invented.exe"],
    ["a rule head that is not at the start", "note: Chainsaw/Sigma: Invented Rule - Sysmon (EID 1)"],
    ["a Hayabusa row without a rule title", hayabusa("")],
    ["a Chainsaw row without a rule name", chainsaw("")],
    ["a Suricata alert in Security Onion", securityOnion("ET INVENTED Scan", "suricata")],
    ["an empty text", ""],
  ])("gives no name for %s", (_what, description) => {
    expect(shownRuleNames({ description })).toEqual([]);
  });
});

describe("shownRuleNames: SO-CRATES, THOR, YARA and DetectRaptor (#4249)", () => {
  const two = {
    reason_1: "YARA rule Invented_One / Finds the invented tool",
    reason_2: "Sigma rule Invented Rule Two / Finds an invented command",
  };

  it.each([
    ["SO-CRATES YARA", socratesYara("Invented_One"), ["Invented_One"]],
    [
      "a YARA command-line file",
      parseYaraOutput("Invented_One [tag] C:\\Tools\\invented.exe\n").events[0],
      ["Invented_One"],
    ],
    ["Velociraptor YARA", veloYara("Invented_One"), ["Invented_One"]],
    ["THOR, two reasons", thor(two), ["Invented_One", "Invented Rule Two"]],
    [
      "THOR, a reason that names no rule",
      thor({ reason_1: "Filename IOC invented.exe", reason_2: two.reason_1 }),
      ["Invented_One"],
    ],
    ["THOR collected by Velociraptor", thorCollected(two), ["Invented_One", "Invented Rule Two"]],
    [
      "SO-CRATES Sigma on Windows, a dash in the name",
      socratesSigma("HackTool - Invented Dumper", WIN_START),
      ["HackTool - Invented Dumper"],
    ],
    [
      "SO-CRATES Sigma on another system",
      socratesSigma("HackTool - Invented Dumper"),
      ["HackTool - Invented Dumper"],
    ],
    [
      "a DetectRaptor file rule",
      pack("HackTool - Invented", "DetectRaptor.Windows.Detection.MFT"),
      ["HackTool — Invented — invented.exe"],
    ],
    [
      "another Velociraptor pack",
      pack("Invented Finding", "Custom.Windows.Detection.Invented"),
      ["Invented Finding — invented.exe"],
    ],
  ])("%s", (_tool, event, names) => {
    expect(shownRuleNames(event)).toEqual(names);
  });

  it.each([
    ["SO-CRATES YARA without a rule", socratesYara("")],
    ["Velociraptor YARA without a rule", veloYara(undefined)],
    ["SO-CRATES Sigma without a title", socratesSigma("", WIN_START)],
    ["THOR without a named rule", thor({ reason_1: "Filename IOC invented.exe" })],
    ["a memory YARA row", { description: "MemProcFS YARA: invented.exe (PID 5)" }],
    [
      "a rule named in a THOR log entry, not in a reason",
      thorCollected({ entry: "text YARA rule Planted_Name / x", reason_1: "Keyword IOC match" }),
    ],
    [
      "another tool's text beside THOR details",
      { description: "CrowdStrike Falcon: started", message: "reason 1: YARA rule Invented_One / x" },
    ],
  ])("gives no name for %s", (_what, event) => {
    expect(shownRuleNames(event)).toEqual([]);
  });

  // The product's own bundled rules write the same bare "Sigma: " head, and count the others.
  it("does not read a bundled Sigma head as a SO-CRATES one", () => {
    const description = "Sigma: Invented Rule (+2 more) - an invented request";
    expect(shownRuleNames({ description, sources: ["AWS CloudTrail"] })).toEqual([]);
    const match = { id: "r", title: "Invented Rule", level: "high", cves: [], graded: true };
    const others = ["r2", "r3"].map((id) => ({ ...match, id }));
    const producer = { name: "x", version: "1", source: "s", sigmaMatches: [match, ...others] };
    const event = { description, sources: ["SO-CRATES"], canonical: { producer } };
    expect(shownRuleNames(event)).toEqual([]);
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

  it("compares with every name the shown row has (#4249)", () => {
    const shown = thor({ reason_1: "YARA rule Invented_One / a", reason_2: "YARA rule Invented_Two / b" });
    const members = ["Invented_Two", "Invented_One", "Invented_Three"].map(socratesYara);
    expect(
      hiddenRuleNotes(
        row(shown.description),
        members.map((e) => ({ ...falcon, ...e })),
        [],
      ),
    ).toEqual(["[also matched rule: Invented_Three]"]);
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

// #4264: a bundled Sigma rule's name is in the row's head and in its match record.
describe("hiddenRuleNotes: rows graded by the bundled rules (#4264)", () => {
  const event = (id: string, over: Partial<ForensicEvent>): ForensicEvent => ({
    id,
    timestamp: TIME,
    description: "THOR Filescan: invented.exe",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...over,
  });
  const bundled = (id: string, titles: string[], opts?: { hunting?: boolean }) =>
    event(id, bundledRow(titles, opts));
  const plain = event("p", {});

  it("names every rule of a hidden row once, with the other dash", () => {
    const hidden = bundled("h", ["PUA - Invented Scanner", "Invented Second"]);
    const notes = ["[also matched rule: PUA — Invented Scanner]", "[also matched rule: Invented Second]"];
    expect(hiddenRuleNotes(plain, [plain, hidden], [])).toEqual(notes);
    expect(hiddenRuleNotes(plain, [plain, hidden], notes)).toEqual(notes);
  });

  it("writes no note for a rule the shown row matched itself", () => {
    const shown = bundled("s", ["PUA - Invented Scanner", "Invented Second"]);
    const again = bundled("h", ["Invented Second"]);
    expect(hiddenRuleNotes(shown, [shown, again], ["[also matched rule: PUA — Invented Scanner]"])).toEqual(
      [],
    );
  });

  it("writes no note for a hidden row that no rule graded", () => {
    const tagged = bundled("h", ["Invented Hunt"], { hunting: true });
    expect(hiddenRuleNotes(plain, [plain, tagged], [])).toEqual([]);
  });
});
