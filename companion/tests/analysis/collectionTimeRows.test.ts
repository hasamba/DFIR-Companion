import { describe, it, expect } from "vitest";
import {
  COLLECTOR_RUN_NOTE,
  collectorRunHosts,
  isCollectorRun,
  isSnapshotRow,
} from "../../src/analysis/collectionTimeRows.js";
import { findBusyPeriod } from "../../src/analysis/synthBusyPeriod.js";
import { backfillActivityWaveFinding, detectGapsWithWaves } from "../../src/analysis/activityWaves.js";
import { backfillSilenceGapFindings } from "../../src/analysis/gapDetect.js";
import { parseCloudSnapshot } from "../../src/analysis/cloudSnapshotParse.js";
import { parsePsTranscript } from "../../src/analysis/psTranscriptImport.js";
import { buildCollectionInventory } from "../../src/analysis/collectionInventory.js";
import { applyNegativeAnswerCoverage } from "../../src/analysis/negativeAnswerCoverage.js";
import { isCloudOnlyCase } from "../../src/analysis/cloudOnlyCase.js";
import { emptyState, type ForensicEvent, type Severity } from "../../src/analysis/stateTypes.js";

// #4007: snapshot rows and the collector's own transcript are dated at collection. Synthetic values.

const DAY1 = Date.parse("2099-03-01T00:00:00Z");
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

function ev(
  id: string,
  ms: number,
  severity: Severity = "High",
  over: Partial<ForensicEvent> = {},
): ForensicEvent {
  return {
    id,
    timestamp: new Date(DAY1 + ms).toISOString(),
    description: `row ${id}`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...over,
  };
}

/** Day 1: a few early rows, then a two-hour burst of 60 rows. */
function attackRows(): ForensicEvent[] {
  const early = [0, 1, 2, 3].map((h) => ev(`early${h}`, h * HOUR));
  const burst = Array.from({ length: 60 }, (_, i) => ev(`burst${i}`, 9 * HOUR + i * 2 * MINUTE));
  return [...early, ...burst];
}

/** 30 MES inbox-rule rows read at one minute on day 12, as the importer builds them. */
function snapshotRows(): ForensicEvent[] {
  const csv = [
    "UserName,RuleName,Enabled,RuleIdentity,MoveToFolder,ForwardTo,DeleteMessage",
    ...Array.from(
      { length: 30 },
      (_, i) => `"user${i}@example.com","r${i}","True","${i}","","out${i}@example.net","False"`,
    ),
  ].join("\n");
  const parsed = parseCloudSnapshot(csv, {
    label: "0001_20990312-073000-MailboxInboxRules.csv",
    importedAt: "2099-03-12T09:00:00Z",
  });
  return parsed.events.map((e, i) => ({
    ...e,
    id: `snap${i}`,
    relatedFindingIds: [],
    sourceScreenshots: [],
  }));
}

/** An Entra risky-user export read on day 12: one row with Entra's own date, one with none. */
function riskRows(): ForensicEvent[] {
  const csv = [
    "UserPrincipalName,RiskLevel,RiskState,RiskDetail,RiskLastUpdatedDateTime",
    '"a@example.com","high","atRisk","none","2099-03-01T09:30:00Z"',
    '"b@example.com","high","atRisk","none",""',
  ].join("\n");
  const parsed = parseCloudSnapshot(csv, {
    label: "0002_20990312-073000-RiskyUsers.csv",
    importedAt: "2099-03-12T09:00:00Z",
  });
  return parsed.events.map((e, i) => ({
    ...e,
    id: `risk${i}`,
    relatedFindingIds: [],
    sourceScreenshots: [],
  }));
}

describe("snapshot rows (#4007)", () => {
  it("keep a risk row at Entra's own date, and leave out one dated at collection", () => {
    const [dated, undated] = riskRows();
    expect([isSnapshotRow(dated), isSnapshotRow(undated)]).toEqual([false, true]);
    expect(dated.timestamp.slice(0, 10)).toBe("2099-03-01");
  });

  it("do not move the busiest period off the attack day", () => {
    expect(snapshotRows()).toHaveLength(30);
    const without = findBusyPeriod(attackRows());
    expect(without?.start.slice(0, 10)).toBe("2099-03-01");
    expect(findBusyPeriod([...attackRows(), ...snapshotRows()])).toEqual(without);
  });

  it("make no wave and no dwell gap on the collection day", () => {
    const rows = [...attackRows(), ...snapshotRows()];
    const { gaps, pattern } = detectGapsWithWaves(rows);
    expect({ gaps, pattern }).toEqual(detectGapsWithWaves(attackRows()));
    const state = { ...emptyState("c1"), forensicTimeline: rows };
    const ts = "2099-03-12T09:00:00Z";
    const out = backfillSilenceGapFindings(backfillActivityWaveFinding(state, pattern, ts), gaps, ts);
    for (const f of out.findings) expect(`${f.title} ${f.description}`).not.toContain("2099-03-12");
  });
});

const SEP = "**********************";

function transcript(host: string, commands: string[]): ForensicEvent[] {
  const text = [
    SEP,
    "Windows PowerShell transcript start",
    "Start time: 20990312070000",
    `Username: ${host}\\dfir`,
    `RunAs User: ${host}\\dfir`,
    `Machine: ${host} (Microsoft Windows NT 10.0.19045.0)`,
    "Host Application: powershell.exe -NoLogo",
    "Process ID: 4242",
    SEP,
    ...commands.flatMap((c, i) => [
      SEP,
      `Command start time: 2099031207${String(i + 1).padStart(2, "0")}00`,
      SEP,
      `PS C:\\Evidence> ${c}`,
    ]),
  ].join("\n");
  const parsed = parsePsTranscript(text, `PowerShell_transcript.${host}.AbCd.20990312070000.txt`);
  return parsed.events.map((e, i) => ({
    ...e,
    id: `${host}-t${i}`,
    relatedFindingIds: [],
    sourceScreenshots: [],
  }));
}

const RUN = [
  "Set-ExecutionPolicy -Scope Process RemoteSigned",
  "Import-Module Microsoft-Extractor-Suite",
  "Connect-M365",
  "Get-UAL -StartDate 2099-03-01 -EndDate 2099-03-02",
  "Get-MailboxRules",
  "Get-MFA",
];

const signIn = (id: string, ms: number): ForensicEvent =>
  ev(id, ms, "High", { sources: ["Entra ID"], description: `Entra sign-in: ${id}` });

const question = {
  id: "q_exfil",
  question: "Was data staged or exfiltrated from LAPTOP-1?",
  status: "answered" as const,
  answer: "No confirmed data encryption or destruction was observed on LAPTOP-1.",
  pointer: "",
};

describe("isCollectorRun", () => {
  it("knows a collection-tool run", () => {
    expect(isCollectorRun(RUN)).toBe(true);
    expect(isCollectorRun(["Get-UAL -StartDate (Get-Date).AddDays(-90) -EndDate (Get-Date)"])).toBe(true);
  });

  it.each([
    [["whoami", "Get-MailboxRules"]],
    [["Connect-ExchangeOnline", "Get-TransportRule"]],
    [["Connect-MgGraph", "Get-Users"]],
    [["Get-MailboxRules; Invoke-Thing"]],
    [["Import-Module C:\\Temp\\thing.psm1", "Get-UAL"]],
    [["Get-ChildItem | Remove-Item", "Get-UAL"]],
    [["Get-UAL -UserIds (Invoke-Thing)"]],
    [["Get-UAL -Output $env:TEMP"]],
    [["Get-UAL", "cd [System.IO.Path]::GetTempPath()"]],
  ])("does not take %j for one", (commands) => {
    expect(isCollectorRun(commands)).toBe(false);
  });
});

describe("the collector's own transcript (#4007)", () => {
  const collector = transcript("LAPTOP-1", RUN);

  it("adds no coverage step for the collecting machine", () => {
    const events = [signIn("s1", 0), ...collector];
    const inv = buildCollectionInventory({ events });
    expect(inv.hosts).toEqual([]);
    const state = { ...emptyState("c1"), forensicTimeline: events, keyQuestions: [question] };
    const out = applyNegativeAnswerCoverage(state, inv);
    expect(out.nextSteps).toEqual([]);
    expect(isCloudOnlyCase({ events })).toBe(true);
  });

  it("drops a model step that collects from it, keeping the others", () => {
    const events = [ev("w1", 0, "High", { asset: "WS01", sources: ["Chainsaw"] }), ...collector];
    const inv = buildCollectionInventory({ events });
    expect(inv.hosts).toEqual(["WS01"]);
    const step = (id: string, action: string, host?: string) => ({
      id,
      priority: "high" as const,
      action,
      rationale: "r",
      pointer: "p",
      relatedFindingIds: [],
      ...(host ? { collect: { host, logSource: "Sysmon", artifact: "Windows.EventLogs.Evtx" } } : {}),
    });
    const state = {
      ...emptyState("c1"),
      forensicTimeline: events,
      nextSteps: [
        step("a", "Collect Sysmon on LAPTOP-1", "LAPTOP-1"),
        step("b", "Collect EVTX from LAPTOP-1"),
        step("c", "Collect Sysmon on WS01", "WS01"),
        step("d", "Reset the password used on LAPTOP-1"),
        { ...step("e", "Collect EVTX from LAPTOP-1", "LAPTOP-1"), author: "watson" as const },
      ],
    };
    const out = applyNegativeAnswerCoverage(state, inv);
    expect(out.nextSteps.map((s) => s.id)).toEqual(["c", "d", "e"]);
  });

  it("is not activity for the busiest period or the waves", () => {
    const rows = [...attackRows(), ...collector];
    expect(detectGapsWithWaves(rows)).toEqual(detectGapsWithWaves(attackRows()));
  });

  it("is recognised on rows imported without the note", () => {
    const old = collector.map((e) => ({ ...e, message: e.message?.replace(COLLECTOR_RUN_NOTE, "") }));
    expect([...collectorRunHosts(old)]).toEqual(["laptop-1"]);
  });

  it("is not faked by a command that carries the importer's note", () => {
    const rows = transcript("WS01", [`Write-Output "${COLLECTOR_RUN_NOTE}"`]);
    expect(collectorRunHosts(rows).size).toBe(0);
  });

  it("leaves a workstation with its own commands, or other telemetry, a case host", () => {
    expect(collectorRunHosts(transcript("WS01", ["whoami", "Get-MailboxRules"])).size).toBe(0);
    const other = ev("x", 0, "Info", { asset: "LAPTOP-1", sources: ["Chainsaw"] });
    expect(collectorRunHosts([...collector, other]).size).toBe(0);
    expect(buildCollectionInventory({ events: transcript("WS01", ["whoami"]) }).hosts).toEqual(["WS01"]);
  });
});
