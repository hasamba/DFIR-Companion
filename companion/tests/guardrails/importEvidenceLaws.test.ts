// GUARDRAIL: what an imported row says about where it came from is true, for every sample of every
// format and every Windows event id the importer treats specially.
//   file hash    a row with a record envelope names the file it was read from
//   fields       every source field the envelope names exists in the file
//   indicators   an indicator says which rows it came from, and those rows exist
//   same text    a script's own indicators are found whichever importer reads the script
//   empty        a file that gives indicators and no event is not thrown away as empty
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startImportHarness, type ImportHarness, type Parsed } from "./importHarness.js";
import { IMPORT_SAMPLES, sampleId, VARIANT_SAMPLES, type ImportSample, type Row } from "./importSamples.js";
import { SCRIPT_INDICATORS, SCRIPT_TEXT, WINDOWS_EVENTS, winlogbeat } from "./importSamplesWindows.js";

const ROWS: Row[] = ["203.0.113.7", "198.51.100.7"].map((addr, i) => ({
  host: "ACME-WS01",
  addr,
  minute: 10 + i,
}));

interface File {
  id: string;
  kind: string;
  file: string;
  text: string;
}
const files = (): File[] => [
  ...[...IMPORT_SAMPLES, ...VARIANT_SAMPLES].map((s: ImportSample) => ({
    id: sampleId(s),
    kind: s.kind,
    file: s.file,
    text: s.render(ROWS),
  })),
  ...WINDOWS_EVENTS.map((e) => ({
    id: `windows ${e.id}`,
    kind: "siem",
    file: "winlogbeat.json",
    text: winlogbeat([e]),
  })),
  // The same query before and long after its connection: the join splits the rows it folded.
  {
    id: "windows, repeated",
    kind: "siem",
    file: "winlogbeat.json",
    text: winlogbeat(
      [22, 3, 22].map((id) => WINDOWS_EVENTS.find((e) => e.id === id)!),
      3600,
    ),
  },
  { id: "windows, all", kind: "siem", file: "winlogbeat.json", text: winlogbeat(WINDOWS_EVENTS) },
  ...mdeTables().map((type) => ({
    id: `mde ${type}`,
    kind: "mdehunting",
    file: "export.json",
    text: JSON.stringify([{ ...MDE_ROW, Type: type }]),
  })),
];

/** The advanced-hunting table names the importer knows, read from its own `Type` table. */
function mdeTables(): string[] {
  const source = readFileSync(new URL("../../src/analysis/mdeHuntingTables.ts", import.meta.url), "utf8");
  const table = /const BY_TYPE[^{]*\{([^}]*)\}/.exec(source);
  return [...(table?.[1] ?? "").matchAll(/^\s*(\w+):/gm)].map((m) => m[1]);
}

/** The anchor columns of every advanced-hunting table in one row: `Type` says which it is. */
const MDE_ROW = {
  Timestamp: "2026-05-14T12:10:00Z",
  TenantId: "00000000-0000-0000-0000-00000000aaaa",
  ReportId: "r-1",
  ErrorCode: 0,
  AccountUpn: "alice@acme.example",
  AccountObjectId: "22222222-0000-0000-0000-000000000001",
  AccountId: "a-1",
  IdentityId: "i-1",
  IsAccountEnabled: 1,
  ServicePrincipalName: "build-agent",
  ServicePrincipalId: "44444444-0000-0000-0000-000000000001",
  Application: "Portal",
  LogonType: '["interactiveUser"]',
  IPAddress: "203.0.113.7",
  DeviceId: "d-1",
  DeviceName: "ACME-WS01",
  OSPlatform: "Windows11",
  NetworkAdapterName: "Ethernet",
  MacAddress: "00-11-22-33-44-55",
  SHA1: "ab".repeat(20),
  SHA256: "ab".repeat(32),
  IsSigned: 1,
  Signer: "ACME",
  ConfigurationId: "scid-1",
  IsCompliant: 0,
  NetworkMessageId: "msg-1",
  SenderFromAddress: "billing@attacker.example",
  RecipientEmailAddress: "alice@acme.example",
  Subject: "Invoice",
  DeliveryAction: "Delivered",
  Url: "http://files.attacker.example/a",
  UrlDomain: "files.attacker.example",
  FileName: "invoice.docm",
  SourceProvider: "ActiveDirectory",
};

/** What breaks a law today, by law. DEFECT, open unless it says otherwise; it may only shrink. */
const KNOWN: Readonly<Record<string, readonly string[]>> = {
  // By design: an outcome read from the ABSENCE of an error field, and auditd's numbered arguments.
  fields: [
    "auditd | process.commandLine",
    "aws | event.outcome",
    "cloud | event.outcome",
    "m365 | event.outcome",
  ],
  // DEFECT, open: the parser builds an envelope and never stamps the file's hash on it.
  "file hash": [
    "azuretraffic",
    "bulkextractorcarved",
    "bulkextractorurl",
    "caparesult",
    "chainsaw",
    "diskimagelog",
    "exporterflow",
    "flossresult",
    "k8s",
    "leapp",
    "macfsevent",
    "macspotlightusage",
    "mobsfpermission",
    "olevbaresult",
    "pstranscript",
    "sqliterowstate",
  ],
};

let harness: ImportHarness;
let parsed: { f: File; p: Parsed }[];
beforeAll(async () => {
  harness = await startImportHarness();
  parsed = [];
  for (const f of files()) parsed.push({ f, p: await harness.parse(f, f.text) });
}, timeBudget(60_000));
afterAll(async () => {
  await harness?.stop();
});

const holds = (law: string, broke: Record<string, string>): void => {
  const known = KNOWN[law] ?? [];
  const fresh = Object.entries(broke).filter(([id]) => !known.includes(id));
  expect(Object.fromEntries(fresh), law).toEqual({});
  expect(
    known.filter((id) => !(id in broke)),
    `${law}: fixed, take out of KNOWN`,
  ).toEqual([]);
};

describe("import evidence laws", () => {
  it("has a Windows event for every id the event importer names", () => {
    const source = readFileSync(new URL("../../src/analysis/siemImport.ts", import.meta.url), "utf8");
    const named = [...source.matchAll(/\b(?:eid|eventId)\s*===\s*(\d+)/g)].map((m) => Number(m[1]));
    expect(named.length).toBeGreaterThan(5);
    const have = new Set(WINDOWS_EVENTS.map((e) => e.id));
    expect([...new Set(named)].filter((id) => !have.has(id))).toEqual([]);
  });

  it("stamps every row that has an envelope with the hash of its file", () => {
    const broke: Record<string, string> = {};
    for (const { f, p } of parsed) {
      const hash = `sha256:${createHash("sha256").update(f.text).digest("hex")}`;
      // A "legacy-upgrade" envelope is one the store made on load, not one the importer wrote.
      const bad = p.events.find(
        (e) =>
          e.canonical &&
          e.canonical.producer.importer !== "legacy-upgrade" &&
          e.canonical.evidence.sourceArtifactHash !== hash,
      );
      if (bad) broke[f.id] = bad.canonical?.evidence.sourceArtifactHash ?? "none";
    }
    holds("file hash", broke);
  });

  it("names only source fields the file holds", () => {
    const broke: Record<string, string> = {};
    for (const { f, p } of parsed) {
      const text = f.text.toLowerCase();
      for (const e of p.events) {
        if (e.canonical?.producer.importer === "legacy-upgrade") continue;
        for (const [what, from] of Object.entries(e.canonical?.fieldProvenance ?? {})) {
          const names = (from as { rawFields?: string[] }).rawFields ?? [];
          // A list of alternatives is fine as long as one of them is in this file.
          const there = names.some((n) =>
            text.includes(
              n
                .split(/[.[\]]+/)
                .filter(Boolean)
                .at(-1)!
                .toLowerCase(),
            ),
          );
          if (names.length && !there) broke[`${f.id} | ${what}`] = names.join(", ");
        }
      }
    }
    holds("fields", broke);
  });

  it("gives every indicator of a Windows event the rows it came from", () => {
    const broke: Record<string, string> = {};
    for (const { f, p } of parsed) {
      const ids = new Set(p.events.map((e) => e.id));
      for (const ioc of p.iocs) {
        const from = ioc.extractedFrom ?? [];
        if (from.some((id) => !ids.has(id))) broke[`${f.id} | ${ioc.value}`] = `no such row: ${from}`;
        else if (f.id.startsWith("windows") && !from.length) broke[`${f.id} | ${ioc.value}`] = "no row";
        // A domain a row names was read from that row.
        const named = p.events.filter((e) => e.description.includes(`query: ${ioc.value}]`));
        if (f.id.startsWith("windows") && named.some((e) => !from.includes(e.id)))
          broke[`${f.id} | ${ioc.value}`] = "a row that names it is not listed";
      }
    }
    holds("indicators", broke);
  });

  it(
    "finds a script's own indicators whichever importer reads it",
    async () => {
      const ed = { ScriptBlockText: SCRIPT_TEXT };
      const time = "2026-05-14T12:00:00.000Z";
      const channel = "Microsoft-Windows-PowerShell/Operational";
      const quoted = (v: string): string => `"${v.replaceAll('"', '""')}"`;
      const xml = SCRIPT_TEXT.replaceAll("&", "&amp;").replaceAll("<", "&lt;");
      const readers: File[] = [
        {
          id: "siem",
          kind: "siem",
          file: "winlogbeat.json",
          text: winlogbeat(WINDOWS_EVENTS.filter((e) => e.id === 4104)),
        },
        {
          id: "evtxxml",
          kind: "evtxxml",
          file: "events.xml",
          text: `<Events>\n<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-PowerShell"/><EventID>4104</EventID><TimeCreated SystemTime="${time}"/><Channel>${channel}</Channel><Computer>ACME-WS01</Computer></System><EventData><Data Name="ScriptBlockText">${xml}</Data></EventData></Event>\n</Events>\n`,
        },
        {
          id: "chainsaw",
          kind: "chainsaw",
          file: "chainsaw.json",
          text: JSON.stringify({
            EventTime: time,
            Detection: "PowerShell script block",
            Severity: "high",
            "Rule Group": "Sigma",
            Computer: "ACME-WS01",
            Channel: channel,
            EventID: 4104,
            SystemData: { EventID: 4104 },
            EventData: ed,
          }),
        },
        {
          id: "hayabusa",
          kind: "hayabusa",
          file: "hayabusa.csv",
          text: `"Timestamp","RuleTitle","Level","Computer","Channel","EventID","RecordID","Details"\n${[time, "PowerShell script block", "high", "ACME-WS01", "PwSh", "4104", "7", `ScriptBlock: ${SCRIPT_TEXT}`].map(quoted).join(",")}\n`,
        },
        {
          id: "velociraptor",
          kind: "velociraptor",
          file: "evtx.json",
          text: `${JSON.stringify({
            _Source: "Windows.EventLogs.Evtx",
            System: {
              Computer: "ACME-WS01",
              Channel: channel,
              EventID: { Value: 4104 },
              TimeCreated: { SystemTime: time },
            },
            EventData: ed,
          })}\n`,
        },
      ];
      const broke: Record<string, string> = {};
      for (const reader of readers) {
        const found = (await harness.parse(reader, reader.text)).iocs.map((i) => i.value.toLowerCase());
        const lost = SCRIPT_INDICATORS.filter((v) => !found.includes(v));
        if (lost.length) broke[reader.id] = lost.join(" ");
      }
      holds("same text", broke);
    },
    timeBudget(30_000),
  );

  it("never calls a parse empty on its events alone", () => {
    const root = fileURLToPath(new URL("../../src/analysis/ingest", import.meta.url));
    const broke: Record<string, string> = {};
    let seen = 0;
    for (const file of readdirSync(root)) {
      if (!file.endsWith(".ts")) continue;
      const source = ts.createSourceFile(
        file,
        readFileSync(`${root}/${file}`, "utf8"),
        ts.ScriptTarget.Latest,
        true,
      );
      const visit = (node: ts.Node): void => {
        if (ts.isIfStatement(node) && /\.events\.length === 0/.test(node.expression.getText())) {
          seen++;
          if (!/iocs/i.test(node.expression.getText()))
            broke[`${file}:${source.getLineAndCharacterOfPosition(node.pos).line + 1}`] =
              node.expression.getText();
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
    }
    expect(seen).toBeGreaterThan(20);
    // Line numbers move; the count per file is what may only shrink.
    const perFile: Record<string, number> = {};
    for (const key of Object.keys(broke)) perFile[key.split(":")[0]] = (perFile[key.split(":")[0]] ?? 0) + 1;
    expect(perFile, JSON.stringify(broke, null, 1)).toEqual(EMPTY_ON_EVENTS);
  });
});

/** Early returns that look at events alone, by file, each because its parser makes no indicator. */
const EMPTY_ON_EVENTS: Readonly<Record<string, number>> = {
  "logImports.ts": 1,
  "macFileActivityImports.ts": 2,
  "macLoginItemImports.ts": 1,
  "platformImports.ts": 1,
  "recoveryImports.ts": 1,
};
