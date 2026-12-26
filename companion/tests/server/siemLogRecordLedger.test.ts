import { describe, it, expect } from "vitest";
import { allEvents, importLog, logLedgerApp, undoStep, type LogLedgerApp } from "../helpers/logLedgerApp.js";
import {
  auditdExport,
  chainsawDetection,
  chainsawExport,
  hayabusaExport,
  hayabusaRow,
  journaldExport,
  securityOnionExport,
  wazuhApiExport,
  wazuhExport,
} from "../helpers/siemLogFixtures.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3361 part B2: Wazuh, Security Onion, journald, auditd, Hayabusa and Chainsaw go through the case's
// record ledger. An overlapping export B adds only its new records, so the grouped count is the union
// (records 0–29), not the sum, and B's import note names the 10 records it skipped.

const countOf = async (h: LogLedgerApp, source: string) =>
  (await allEvents(h)).filter((e) => e.sources?.includes(source)).reduce((n, e) => n + (e.count ?? 1), 0);

const forensicCountOf = async (h: LogLedgerApp, source: string) =>
  (await h.stateStore.load("c1")).forensicTimeline
    .filter((e) => e.sources?.includes(source))
    .reduce((n, e) => n + (e.count ?? 1), 0);

const CASES: Array<{ source: string; file: string; build: (from: number, to: number) => string }> = [
  { source: "Wazuh", file: "alerts.json", build: wazuhExport },
  { source: "Security Onion", file: "so-alerts.json", build: securityOnionExport },
  { source: "journald", file: "journal.json", build: journaldExport },
  { source: "auditd", file: "audit.log", build: auditdExport },
  { source: "Hayabusa", file: "hayabusa-results.jsonl", build: hayabusaExport },
  { source: "Chainsaw", file: "chainsaw-hunt.json", build: chainsawExport },
];

describe.each(CASES)("$source: overlapping exports (#3361)", ({ source, file, build }) => {
  it("the grouped count is the union, and B's note reports the skipped duplicates", async () => {
    const h = await logLedgerApp();
    const noteA = await importLog(h, build(0, 20), `a-${file}`);
    expect(noteA).not.toContain("duplicate");
    expect(await countOf(h, source)).toBe(20);
    const noteB = await importLog(h, build(10, 30), `b-${file}`);
    expect(noteB).toContain("10 duplicate record(s) skipped");
    expect(noteB).not.toContain("before duplicate tracking"); // A was a tracked import
    expect(await countOf(h, source)).toBe(30);
  });

  it("a wholly contained export adds nothing and still says so", async () => {
    const h = await logLedgerApp();
    await importLog(h, build(0, 20), `a-${file}`);
    const note = await importLog(h, build(5, 15), `c-${file}`);
    expect(note).toContain("10 duplicate record(s) skipped");
    expect(await countOf(h, source)).toBe(20);
  });
});

describe("Wazuh: the same alert in alerts.json and an API export (#3361)", () => {
  it("is one record: the export envelope is not part of its content", async () => {
    const h = await logLedgerApp();
    await importLog(h, wazuhExport(0, 20), "alerts.json");
    const note = await importLog(h, wazuhApiExport(10, 30), "wazuh-api.json");
    expect(note).toContain("10 duplicate record(s) skipped");
    expect(note).not.toContain("conflicting");
    expect(await countOf(h, "Wazuh")).toBe(30);
  });
});

describe("Hayabusa and Chainsaw on one Windows record (#3361, #688)", () => {
  it("still merge into one row with the record ledger wired", async () => {
    const h = await logLedgerApp();
    await importLog(h, hayabusaExport(0, 1), "hayabusa-results.jsonl");
    await importLog(h, chainsawExport(0, 1), "chainsaw-hunt.json");
    const rows = (await h.stateStore.load("c1")).forensicTimeline.filter(
      (e) => e.sourceRecordId === "evtx:security:7000",
    );
    expect(rows).toHaveLength(1);
  });

  // #4269: Chainsaw reads NewProcessId in hex; the one record must not split on the spelling of its ID.
  it("still merge one 4688 process start into one row", async () => {
    const h = await logLedgerApp();
    const image = "C:\\Tools\\invented.exe";
    const command = "invented.exe -run one";
    const chainsaw = chainsawDetection(0);
    const System = { ...chainsaw.document.data.Event.System, EventID: 4688, EventRecordID: 8000 };
    const EventData = { NewProcessName: image, CommandLine: command, NewProcessId: "0x1a2b" };
    const hayabusa = {
      ...hayabusaRow(0),
      RuleTitle: "Invented Rule One",
      EventID: 4688,
      RecordID: 8000,
      Timestamp: hayabusaRow(0).Timestamp, // the same second as the Chainsaw record
      Details: { Proc: image, Cmdline: command, PID: "0x1a2b" },
    };
    await importLog(h, JSON.stringify(hayabusa), "hayabusa-results.jsonl");
    await importLog(
      h,
      JSON.stringify([{ ...chainsaw, document: { kind: "evtx", data: { Event: { System, EventData } } } }]),
      "chainsaw-hunt.json",
    );
    const rows = (await h.stateStore.load("c1")).forensicTimeline.filter(
      (e) => e.sourceRecordId === "evtx:security:8000",
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].pid).toBe(6699);
  });
});

// Two exports whose kept records are DIFFERENT Windows records of the same rule, host and minute: each
// export folds its two records into one multi-record row (no record id), so the two rows read the same.
// Their ledger groups must keep them two rows, or the second export's records are marked seen while the
// saved count never took them in. B also carries one detection of another rule, so its import changes
// what the timeline reads and leaves an undo step (an import that only adds same-reading rows leaves
// none: the undo checkpoint is pushed on a time + text diff).
type Rec = { k: number; recordId: number; otherRule?: boolean };
const SAME_TIMES: { a: Rec[]; b: Rec[] } = {
  a: [
    { k: 0, recordId: 7000 },
    { k: 1, recordId: 7001 },
  ],
  b: [
    { k: 0, recordId: 7500 },
    { k: 1, recordId: 7501 },
    { k: 2, recordId: 7502, otherRule: true },
  ],
};
const OTHER_RULE = "Logon Failure - Unknown Username";
const hayabusaOf = (recs: Rec[]) =>
  recs
    .map(({ k, recordId, otherRule }) =>
      JSON.stringify({
        ...hayabusaRow(k),
        RecordID: recordId,
        ...(otherRule ? { RuleTitle: OTHER_RULE } : {}),
      }),
    )
    .join("\n");
const chainsawOf = (recs: Rec[]) =>
  JSON.stringify(
    recs.map(({ k, recordId, otherRule }) => {
      const d = chainsawDetection(k);
      const event = d.document.data.Event;
      const System = { ...event.System, EventRecordID: recordId };
      const name = otherRule ? OTHER_RULE : d.name;
      return { ...d, name, document: { ...d.document, data: { Event: { ...event, System } } } };
    }),
  );

describe.each([
  { source: "Hayabusa", file: "hayabusa-results.jsonl", build: hayabusaOf },
  { source: "Chainsaw", file: "chainsaw-hunt.json", build: chainsawOf },
])("$source: two exports whose grouped rows read the same (#3361)", ({ source, file, build }) => {
  it("keep the union through import, undo and retry", async () => {
    const h = await logLedgerApp();
    await importLog(h, build(SAME_TIMES.a), `a-${file}`);
    await importLog(h, build(SAME_TIMES.b), `b-${file}`);
    expect(await countOf(h, source)).toBe(5);
    // Undo restores the forensic timeline (the journald test below reads it the same way).
    expect(await forensicCountOf(h, source)).toBe(5);
    await undoStep(h, "undo"); // B
    expect(await forensicCountOf(h, source)).toBe(2);
    const again = await importLog(h, build(SAME_TIMES.b), `b2-${file}`);
    expect(again).not.toContain("duplicate");
    expect(await forensicCountOf(h, source)).toBe(5);
    const retry = await importLog(h, build(SAME_TIMES.b), `b3-${file}`);
    expect(retry).toContain("3 duplicate record(s) skipped");
    expect(await forensicCountOf(h, source)).toBe(5);
  });
});

describe("journald: undo (#3361)", () => {
  it("undo of B forgets its records, so importing B again adds them back", async () => {
    const h = await logLedgerApp();
    await importLog(h, journaldExport(0, 20), "a-journal.json");
    await importLog(h, journaldExport(10, 30), "b-journal.json");
    await undoStep(h, "undo");
    const afterUndo = await forensicCountOf(h, "journald");
    const again = await importLog(h, journaldExport(10, 30), "b2-journal.json");
    expect(again).toContain("10 duplicate record(s) skipped");
    expect(await forensicCountOf(h, "journald")).toBe(afterUndo + 10);
  });
});

// #4196: two Chainsaw rules on one process start, and another tool's record of the same start. The
// Falcon text is the one shown at equal grade, so the rule names must be on the row as notes.
describe("Chainsaw: every rule name of one process stays in the timeline (#4196)", () => {
  const COMMAND = "powershell.exe -nop -enc SQBFAFgAIAAoAE4AZQB3AA==";
  const IMAGE = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
  const START = "2026-03-01T11:30:00.000Z";
  const SYSMON = "Microsoft-Windows-Sysmon/Operational";
  const data = { Image: IMAGE, CommandLine: COMMAND, ProcessId: 4321 };
  const twoRules = JSON.stringify(
    ["Invented Rule One", "Invented Rule Two"].map((name) => ({
      group: "Sigma",
      kind: "individual",
      name,
      level: "medium",
      timestamp: START,
      document: {
        kind: "evtx",
        data: {
          Event: {
            System: {
              EventID: 1,
              EventRecordID: 9100,
              Channel: SYSMON,
              Computer: "WS01",
              TimeCreated: { "#attributes": { SystemTime: START } },
            },
            EventData: data,
          },
        },
      },
    })),
  );
  // The rows of a CQL table() that does not select ImageFileName.
  const falcon = JSON.stringify({
    "#event_simpleName": "ProcessRollup2",
    aid: "0123456789abcdef0123456789abcdef",
    ComputerName: "WS01",
    ContextTimeStamp: String(Date.parse(START) / 1000),
    CommandLine: COMMAND,
    RawProcessId: "4321",
  });
  const sysmon = JSON.stringify([
    {
      event_id: 1,
      log_name: SYSMON,
      computer_name: "WS01",
      "@timestamp": START,
      event_data: data,
    },
  ]);
  const processRows = async (h: LogLedgerApp) =>
    (await h.stateStore.load("c1")).forensicTimeline.filter((e) => e.pid === 4321);
  const named = (rows: ForensicEvent[], name: string) =>
    rows.reduce((n, e) => n + e.description.split(name).length - 1, 0);

  it("after a CrowdStrike import and then an unrelated one", async () => {
    const h = await logLedgerApp();
    await importLog(h, twoRules, "chainsaw-hunt.json");
    await importLog(h, falcon, "falcon.ndjson");
    await importLog(h, journaldExport(0, 2), "journal.json");
    const rows = await processRows(h);
    expect(
      rows.some((e) => e.sources?.includes("CrowdStrike Falcon") && e.sources.includes("Chainsaw")),
    ).toBe(true);
    expect(rows.some((e) => e.description.startsWith("CrowdStrike Falcon: "))).toBe(true);
    expect(named(rows, "Invented Rule One")).toBe(1);
    expect(named(rows, "Invented Rule Two")).toBe(1);
  });

  it("beside a Sysmon row they stay two rows, with no note", async () => {
    const h = await logLedgerApp();
    await importLog(h, twoRules, "chainsaw-hunt.json");
    await importLog(h, sysmon, "sysmon.json");
    const rows = await processRows(h);
    expect(rows).toHaveLength(2);
    expect(named(rows, "Invented Rule One")).toBe(1);
    expect(named(rows, "Invented Rule Two")).toBe(1);
    expect(named(rows, "also matched rule")).toBe(0);
  });
});

// #4248: a Falcon process record names its program on a disk volume (`\Device\HarddiskVolumeN\…`),
// Sysmon and Chainsaw with a drive letter. One process start is one row with both tools.
describe("CrowdStrike Falcon with a device path joins the other tools' process rows (#4248)", () => {
  const REST = "Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
  const IMAGE = `C:\\${REST}`;
  const COMMAND = "powershell.exe -nop -enc SQBFAFgAIAAoAE4AZQB3AA==";
  const SYSMON = "Microsoft-Windows-Sysmon/Operational";
  const FIRST = "2026-03-01T11:30:00.000Z";
  const SECOND = "2026-03-01T11:30:10.000Z";
  type Launch = { time: string; pid: number; volume?: number; command?: string };
  const ONE: Launch[] = [{ time: FIRST, pid: 4321 }];
  const TWO: Launch[] = [...ONE, { time: SECOND, pid: 5432 }];
  const falcon = (launches: Launch[]) =>
    launches
      .map(({ time, pid, volume = 3, command = COMMAND }) =>
        JSON.stringify({
          "#event_simpleName": "ProcessRollup2",
          aid: "0123456789abcdef0123456789abcdef",
          ComputerName: "WS01",
          ContextTimeStamp: String(Date.parse(time) / 1000),
          ImageFileName: `\\Device\\HarddiskVolume${volume}\\${REST}`,
          CommandLine: command,
          RawProcessId: String(pid),
          TargetProcessId: String(pid * 1000),
        }),
      )
      .join("\n");
  const eventData = ({ pid, command = COMMAND }: Launch) => ({
    Image: IMAGE,
    CommandLine: command,
    ProcessId: pid,
  });
  const sysmon = (launches: Launch[]) =>
    JSON.stringify(
      launches.map((launch) => ({
        event_id: 1,
        log_name: SYSMON,
        computer_name: "WS01",
        "@timestamp": launch.time,
        event_data: eventData(launch),
      })),
    );
  const chainsaw = (launches: Launch[], level = "medium") =>
    JSON.stringify(
      launches.map((launch) => ({
        group: "Sigma",
        kind: "individual",
        name: "Invented Rule One",
        level,
        timestamp: launch.time,
        document: {
          kind: "evtx",
          data: {
            Event: {
              System: {
                EventID: 1,
                EventRecordID: 9000 + launch.pid,
                Channel: SYSMON,
                Computer: "WS01",
                TimeCreated: { "#attributes": { SystemTime: launch.time } },
              },
              EventData: eventData(launch),
            },
          },
        },
      })),
    );
  const chainsawHigh = (launches: Launch[]) => chainsaw(launches, "high");
  const processRows = async (h: LogLedgerApp) =>
    (await h.stateStore.load("c1")).forensicTimeline.filter((e) => e.pid !== undefined);

  const OTHERS = [
    { tool: "Sysmon", file: "sysmon.json", build: sysmon },
    { tool: "Chainsaw", file: "chainsaw-hunt.json", build: chainsaw },
  ];

  // #4269: one tool's record of the first start, two Falcon files. No order may join the second start to it.
  const ORDERS = ["S,F1,F2", "S,F2,F1", "F1,S,F2", "F2,S,F1", "F1,F2,S", "F2,F1,S"];
  describe.each([...OTHERS, { tool: "Chainsaw High", file: "chainsaw-high.json", build: chainsawHigh }])(
    "$tool and two Falcon files (#4269)",
    ({ file, build }) => {
      it.each(ORDERS)("two starts stay two rows, each with its own process ID (%s)", async (order) => {
        const h = await logLedgerApp();
        const files: Record<string, [string, string]> = {
          S: [build(ONE), file],
          F1: [falcon(ONE), "falcon-1.ndjson"],
          F2: [falcon([TWO[1]]), "falcon-2.ndjson"],
        };
        for (const key of order.split(",")) await importLog(h, ...files[key]);
        const rows = [...(await processRows(h))].sort((a, b) => Number(a.pid) - Number(b.pid));
        expect(rows.map((e) => [e.pid, e.sources?.length])).toEqual([
          [4321, 2],
          [5432, 1],
        ]);
      });
    },
  );

  it.each(["S,V5,V3", "V5,S,V3"])(
    "the drive-letter record joins the start with its process ID, not the other volume's (%s)",
    async (order) => {
      const h = await logLedgerApp();
      const plain = "powershell.exe -File invented.ps1";
      const first: Launch = { ...ONE[0], command: plain };
      const files: Record<string, [string, string]> = {
        S: [sysmon([first]), "sysmon.json"],
        V3: [falcon([first]), "falcon-3.ndjson"],
        V5: [falcon([{ time: SECOND, pid: 5432, volume: 5, command: plain }]), "falcon-5.ndjson"],
      };
      for (const key of order.split(",")) await importLog(h, ...files[key]);
      const rows = [...(await processRows(h))].sort((a, b) => Number(a.pid) - Number(b.pid));
      expect(rows.map((e) => [e.pid, e.sources?.length])).toEqual([
        [4321, 2],
        [5432, 1],
      ]);
    },
  );

  describe.each(OTHERS)("$tool", ({ file, build }) => {
    it.each([true, false])("one start is one row with the drive letter (Falcon last: %s)", async (last) => {
      const h = await logLedgerApp();
      if (!last) await importLog(h, falcon(ONE), "falcon.ndjson");
      await importLog(h, build(ONE), file);
      if (last) await importLog(h, falcon(ONE), "falcon.ndjson");
      const rows = await processRows(h);
      expect(rows).toHaveLength(1);
      expect(rows[0].sources).toContain("CrowdStrike Falcon");
      expect(rows[0].sources?.length).toBe(2);
      expect(rows[0].path).toBe(IMAGE);
    });

    it("the same command started twice, 10 s apart, stays two rows", async () => {
      const h = await logLedgerApp();
      await importLog(h, build(TWO), file);
      await importLog(h, falcon(TWO), "falcon.ndjson");
      const rows = await processRows(h);
      expect(rows.map((e) => e.pid).sort()).toEqual([4321, 5432]);
      expect(rows.every((e) => e.sources?.length === 2)).toBe(true);
    });

    // The joined row shows the drive letter, so it carries the volume number for a later merge.
    it.each([true, false])("a start on another volume stays its own row (Falcon last: %s)", async (last) => {
      const h = await logLedgerApp();
      const twoVolumes = falcon([...ONE, { time: SECOND, pid: 5432, volume: 5 }]);
      if (!last) await importLog(h, twoVolumes, "falcon.ndjson");
      await importLog(h, build(ONE), file);
      if (last) await importLog(h, twoVolumes, "falcon.ndjson");
      await importLog(h, journaldExport(0, 2), "a-journal.json");
      await importLog(h, journaldExport(2, 4), "b-journal.json");
      const rows = await processRows(h);
      expect(rows.map((e) => e.pid).sort()).toEqual([4321, 5432]);
    });

    // The joined row is stored between the two Falcon files, so the volume number must be stored with it.
    // A plain command: the other tool's row is then the shown one, and carries no Falcon import group.
    it.each(["tool, Falcon", "Falcon, tool"])(
      "a start on another volume in a LATER Falcon file stays its own row, as in one file (%s first)",
      async (order) => {
        const plain = "powershell.exe -File invented.ps1";
        const first: Launch = { ...ONE[0], command: plain };
        const other: Launch = { time: SECOND, pid: 5432, volume: 5, command: plain };
        const run = async (falconFiles: Launch[][]) => {
          const h = await logLedgerApp();
          const [head, ...later] = falconFiles.map((launches, i) => ({
            text: falcon(launches),
            name: `falcon-${i}.ndjson`,
          }));
          const tool = { text: build([first]), name: file };
          const steps = order === "tool, Falcon" ? [tool, head, ...later] : [head, tool, ...later];
          for (const s of steps) await importLog(h, s.text, s.name);
          return (await processRows(h)).map((e) => ({
            pid: e.pid,
            path: e.path,
            sources: [...(e.sources ?? [])].sort(),
          }));
        };
        const staged = await run([[first], [other]]);
        expect(staged.map((r) => r.pid)).toEqual([4321, 5432]);
        expect(staged).toEqual(await run([[first, other]]));
      },
    );
  });
});
