import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseEvtxXml } from "../../src/analysis/evtxXmlImport.js";
import { WindowsEventBuilder } from "../../src/analysis/siemBuildProgress.js";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import { applyToForensicEvent, runTagger } from "../../src/analysis/tagger.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";

// #4163: a logged PowerShell script (4103/4104) that only NAMES a security setting is not High. It is
// High when the same script also holds a write. Synthetic scripts only.

const PS = "Microsoft-Windows-PowerShell/Operational";
const HOST = "ws01.example.test";
const TIME = "2026-03-01T08:00:00.000Z";
const RULES = compileText(readFileSync(new URL("../../data/tags.yaml", import.meta.url), "utf8"));

const WDIGEST = "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest";
const UAC = "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
const READ = `if ((Get-ItemProperty '${WDIGEST}').UseLogonCredential -eq 1) { 'weak' }`;

type Fields = Record<string, string>;
interface Logged {
  eid?: number;
  host?: string;
  data: Fields;
}

const plain = ({ eid = 4104, host = HOST, data }: Logged) => ({
  "@timestamp": TIME,
  Computer: host,
  Channel: PS,
  EventID: eid,
  EventData: data,
});
const escapeXml = (s: string): string =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const xmlData = (data: Fields): string =>
  `<EventData>${Object.entries(data)
    .map(([k, v]) => `<Data Name="${k}">${escapeXml(v)}</Data>`)
    .join("")}</EventData>`;
const azure = ({ eid = 4104, host = HOST, data }: Logged) => ({
  TimeGenerated: TIME,
  Computer: host,
  EventLog: PS,
  EventID: eid,
  Type: "Event",
  RenderedDescription: "A PowerShell event",
  EventData: `<DataItem Type="System.XmlData" time="${TIME}" sourceHealthServiceId="00000000-0000-0000-0000-000000000001">${xmlData(data)}</DataItem>`,
});
const xmlEvent = ({ eid = 4104, host = HOST, data }: Logged): string =>
  `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-PowerShell"/><EventID>${eid}</EventID><Level>5</Level><TimeCreated SystemTime="${TIME}"/><Channel>${PS}</Channel><Computer>${host}</Computer></System>${xmlData(data)}</Event>`;

const importers: [string, (rows: Logged[]) => SiemEvent[]][] = [
  ["plain JSON", (rows) => parseSiemExport(JSON.stringify(rows.map(plain))).events],
  ["an Azure Event table", (rows) => parseSiemExport(JSON.stringify(rows.map(azure))).events],
  ["Windows XML", (rows) => parseEvtxXml(`<Events>${rows.map(xmlEvent).join("")}</Events>`).events],
  [
    "streamed JSON Lines",
    (rows) => {
      const builder = new WindowsEventBuilder("ndjson", {}, { osBehaviour: false });
      rows.map(plain).forEach((r, i) => builder.add(r, i));
      return builder.finish().events;
    },
  ],
];
const [, viaJson] = importers[0];

const one = (rows: Logged[], read = viaJson): SiemEvent => {
  const events = read(rows);
  expect(events).toHaveLength(1);
  return events[0];
};
const script = (text: string): SiemEvent => one([{ data: { ScriptBlockText: text } }]);
const pipeline = (text: string): SiemEvent => one([{ eid: 4103, data: { Payload: text } }]);
const tagged = (event: SiemEvent): string => {
  const row = { ...event, relatedFindingIds: [], sourceScreenshots: [] };
  const [match] = runTagger([row], RULES).perEvent;
  return match ? applyToForensicEvent(row, match).severity : row.severity;
};

describe("a logged script that only names a security setting is not High", () => {
  it.each([
    ["WDigest compared with 1", READ],
    ["UAC compared with 0", `if ((Get-ItemProperty '${UAC}').EnableLUA -eq 0) { 'UAC is off' }`],
    ["the UAC prompt", `(Get-ItemProperty '${UAC}').ConsentPromptBehaviorAdmin -ne 0`],
    ["restricted admin", "if ($lsa.DisableRestrictedAdmin -eq 0) { 'weak' }"],
    ["LSA protection", "$lsa.RunAsPPL -ne 0"],
    ["Defender's own report", "Get-MpPreference | Select-Object DisableRealtimeMonitoring"],
    [
      "Defender's WMI class, read",
      "(Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference).DisableRealtimeMonitoring",
    ],
    [
      "a table of the values that are expected",
      "$checks = @( @{ Name = 'UseLogonCredential'; Expected = 0; Weak = 1 }, @{ Name = 'EnableLUA'; Expected = 1; Weak = 0 } )",
    ],
    ["the secure value", "$policy = @{ UseLogonCredential = 0; EnableLUA = 1; DisableAntiSpyware = 0 }"],
    [
      "the generated Defender module",
      "param([bool] ${DisableRealtimeMonitoring})\nExport-ModuleMember -Function 'Set-MpPreference' -Alias '*'",
    ],
  ])("%s", (_name, text) => {
    const e = script(text);
    expect(e.severity).toBe("Info");
    expect(e.mitreTechniques).toEqual([]);
    expect(tagged(e)).toBe("Info");
  });

  it("a pipeline record (4103) of a read", () => {
    const e = pipeline(
      'CommandInvocation(Get-ItemProperty): "Get-ItemProperty" ParameterBinding(Get-ItemProperty): name="Name"; value="UseLogonCredential" CommandInvocation(Select-Object): "Select-Object" ParameterBinding(Select-Object): name="First"; value="1"',
    );
    expect(tagged(e)).toBe("Info");
  });

  it("keeps the technique of what else the script did", () => {
    const e = script(`${READ}\nwhoami /all`);
    expect(e.severity).toBe("Info");
    expect(e.mitreTechniques).toContain("T1033");
    expect(e.mitreTechniques).not.toContain("T1003.001");
  });
});

describe("a logged script that writes the setting stays High", () => {
  const name = "'UseLogonCredential'";
  it.each([
    ["Set-ItemProperty", `Set-ItemProperty '${WDIGEST}' -Name UseLogonCredential -Value 1`],
    ["New-ItemProperty", `New-ItemProperty '${WDIGEST}' -Name UseLogonCredential -Value 1`],
    ["Set-Item", `${READ}\nSet-Item $path $value`],
    ["New-Item", `${READ}\nNew-Item $path -Value $value`],
    ["the alias sp", `${READ}; sp $path ${name} $value`],
    ["the alias si in a loop", `${READ}\n$names | % { si $_ $value }`],
    ["the alias ni", `${READ}\nni $path`],
    ["a splat", `$p = @{ Name = ${name}; Value = 1 }\nSet-ItemProperty @p`],
    ["a loop over names", `foreach ($n in ${name},'EnableLUA') { Set-ItemProperty $k $n 0 }`],
    ["Set-MpPreference with an option", "$DisableRealtimeMonitoring = $x\nSet-MpPreference -Force"],
    ["Set-MpPreference with a splat", "$p = @{ DisableRealtimeMonitoring = $x }; Set-MpPreference @p"],
    ["Set-MpPreference on a continued line", "'DisableRealtimeMonitoring'; Set-MpPreference `\n -Force"],
    ["reg add", `reg add HKLM\\x /v UseLogonCredential /t REG_DWORD /d 1 /f`],
    ["reg.exe in Start-Process", `${READ}\nStart-Process reg.exe -ArgumentList @('add', $path)`],
    ["reg import", `${READ}\nreg import C:\\Temp\\a.reg`],
    ["regedit", `${READ}\nregedit /s C:\\Temp\\a.reg`],
    ["a key object", `${READ}\n$key.SetValue($n, $value)`],
    ["the .NET class", `${READ}\n[Microsoft.Win32.Registry]::SetValue($path, $n, $value)`],
    ["the Windows API", `${READ}\n[Native]::RegSetValueEx($h, $n, 0, 4, $b, 4)`],
    ["StdRegProv", `${READ}\n$reg.SetDWORDValue($hklm, $path, $n, $value)`],
    ["a policy cmdlet", `${READ}\nSet-GPRegistryValue -Name P -Key $path`],
    ["a preference cmdlet", `${READ}\nSet-GPPrefRegistryValue -Name P -Key $path`],
    ["Invoke-CimMethod", `${READ}\nInvoke-CimMethod -ClassName StdRegProv`],
    ["Invoke-WmiMethod", `${READ}\nInvoke-WmiMethod -Class StdRegProv`],
    ["the alias iwmi", `${READ}\niwmi -Class StdRegProv`],
    ["Set-CimInstance", `${READ}\nSet-CimInstance $i`],
    ["Set-WmiInstance", `${READ}\nSet-WmiInstance -Class X`],
    ["a WMI class object", `${READ}\n$r = [wmiclass]'root\\default:StdRegProv'`],
    ["wmic", `${READ}\nwmic /namespace:\\\\root\\default class StdRegProv`],
    ["the script's own helper", `${READ}\nSet-RegValue $path $n $value`],
    ["an unknown helper given the value", "Update-It -Name UseLogonCredential -Value 1"],
    ["the weakening value in a table", "$policy = @{ 'EnableLUA' = 0 }"],
    ["the weakening value in a .reg text", '"DisableAntiSpyware"=dword:00000001'],
    ["the weakening value of tamper protection", "$x = @{ TamperProtection = 0 }"],
    ["a Defender switch", "$argument = '-DisableRealtimeMonitoring $true'"],
    ["a cmdlet split by backticks", `${READ}\nSet-It\`emPro\`perty $path $n $value`],
    ["a cmdlet joined from two strings", `${READ}\n& ('Set-Item' + 'Property') $path $n $value`],
    [
      "a split cmdlet in a long script",
      `${READ}\n${"# filler line\n".repeat(900)}Set-It\`emPro\`perty $path $n $value`,
    ],
  ])("%s", (_label, text) => {
    expect(script(text).severity).toBe("High");
  });

  it("a pipeline record (4103) of a write", () => {
    const e = pipeline(
      'CommandInvocation(Set-MpPreference): "Set-MpPreference" ParameterBinding(Set-MpPreference): name="DisableRealtimeMonitoring"; value="True"',
    );
    expect(e.severity).toBe("High");
  });

  it("a read beside another attack", () => {
    const e = script(`${READ}\nInvoke-Mimikatz`);
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1003");
  });

  it("a text too long to be sure it is whole", () => {
    expect(script(`${READ}\n${"#".repeat(30_000)}`).severity).toBe("High");
    expect(pipeline(`UseLogonCredential 1 ${"#".repeat(30_000)}`).severity).toBe("High");
  });

  it("a process command line that only names the setting keeps its grade", () => {
    const [e] = parseSiemExport(
      JSON.stringify([
        {
          "@timestamp": TIME,
          Computer: HOST,
          Channel: "Microsoft-Windows-Sysmon/Operational",
          EventID: 1,
          EventData: { Image: "C:\\Tools\\audit.exe", CommandLine: "audit.exe UseLogonCredential -eq 1" },
        },
      ]),
    ).events;
    expect(e.severity).toBe("High");
  });
});

describe.each(importers)("a script that Windows cut into several records: %s", (_name, read) => {
  const WRITE = "Set-ItemProperty $path $n $value";
  const FILL = "# filler line\n".repeat(20);
  const part = (text: string, n: number, total: number, over: Partial<Logged> = {}, id = "a"): Logged => ({
    ...over,
    data: {
      MessageNumber: String(n),
      MessageTotal: String(total),
      ScriptBlockText: text,
      ScriptBlockId: `00000000-0000-0000-0000-00000000000${id}`,
    },
  });
  // The rows that name the setting: the ones the rules can raise.
  const grades = (rows: Logged[]): string[] =>
    read(rows)
      .filter((e) => /UseLogonCredential/.test(e.description))
      .map((e) => e.severity);
  const head = `${READ}\n${FILL}`;

  it("no write in any part is Info", () => {
    expect(grades([part(head, 1, 2), part(FILL, 2, 2)])).toEqual(["Info"]);
    expect(grades([part(FILL, 2, 2), part(head, 1, 2)])).toEqual(["Info"]);
  });

  it("a write in another part keeps High, in both orders", () => {
    expect(grades([part(head, 1, 2), part(`${FILL}${WRITE}`, 2, 2)])).toEqual(["High"]);
    expect(grades([part(`${FILL}${WRITE}`, 2, 2), part(head, 1, 2)])).toEqual(["High"]);
  });

  it("a missing part keeps High, also when another part is there twice", () => {
    expect(grades([part(head, 1, 3), part(FILL, 2, 3)])).toEqual(["High"]);
    expect(grades([part(head, 1, 3), part(FILL, 2, 3), part(FILL, 2, 3)])).toEqual(["High"]);
  });

  it("a write cut between two parts keeps High", () => {
    expect(grades([part(`${head}Set-Item`, 1, 2), part(`Property $path $n\n${FILL}`, 2, 2)])).toEqual([
      "High",
    ]);
    expect(grades([part(`${head}reg`, 1, 2), part(` add $path\n${FILL}`, 2, 2)])).toEqual(["High"]);
  });

  it("the same id on two computers is two scripts", () => {
    const other = { host: "ws02.example.test" };
    const rows = [part(head, 1, 2), part(FILL, 2, 2, other), part(head, 1, 2, other)];
    expect(grades(rows).sort()).toEqual(["High", "Info"]);
  });

  it("two copies of a part that differ keep High", () => {
    expect(grades([part(head, 1, 2), part(FILL, 2, 2), part("# other text", 2, 2)])).toEqual(["High"]);
  });

  it("parts that disagree about the number of parts, or have no id, keep High", () => {
    expect(grades([part(head, 1, 2), part(FILL, 2, 2), part(FILL, 3, 3)])).toEqual(["High"]);
    const noId = [part(head, 1, 2), part(FILL, 2, 2)].map((r) => ({
      data: { ...r.data, ScriptBlockId: "" },
    }));
    expect(grades(noId)).toEqual(["High"]);
  });

  it("another attack in the part that names the setting keeps its grade", () => {
    const e = read([part(`${READ}\nInvoke-Mimikatz\n${FILL}`, 1, 2), part(FILL, 2, 2)]).find((x) =>
      /UseLogonCredential/.test(x.description),
    )!;
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1003");
    expect(e.mitreTechniques).not.toContain("T1003.001");
  });
});

describe("a script event that Velociraptor collected", () => {
  const FILL = "# filler line\n".repeat(400); // Velociraptor's joined text is cut at 4,000 characters
  const texts = [`${READ}\n${FILL}`, `${FILL}Set-ItemProperty $path $n $value`];
  const row = (text: string, n: number, total: number, fields: Fields) => ({
    System: {
      EventID: { Value: 4104 },
      Channel: PS,
      Computer: HOST,
      TimeCreated: { SystemTime: 1772352000 },
    },
    EventData: { ScriptBlockText: text, ScriptBlockId: "00000000-0000-0000-0000-00000000000c", ...fields },
    Message: `Creating Scriptblock text (${n} of ${total}):\n${text}\n\nScriptBlock ID: 00000000-0000-0000-0000-00000000000c`,
  });
  const severities = (rows: unknown[]): string[] =>
    parseVelociraptorJson(JSON.stringify(rows))
      .events.filter((e) => /UseLogonCredential/.test(e.description))
      .map((e) => e.severity);
  const numbered = (n: number): Fields => ({ MessageNumber: `${n}`, MessageTotal: "2" });

  it("a whole read is Info", () => {
    expect(severities([row(READ, 1, 1, {})])).toEqual(["Info"]);
    expect(severities([row(READ, 1, 1, { MessageNumber: "1", MessageTotal: "1" })])).toEqual(["Info"]);
  });

  it.each([
    ["with part numbers in its fields", numbered],
    ["with part numbers only in its message", () => ({})],
  ])("a cut script keeps High, %s", (_label, fields) => {
    const rows = texts.map((text, i) => row(text, i + 1, 2, fields(i + 1)));
    expect(new Set(severities(rows))).toEqual(new Set(["High"]));
    expect(severities([rows[0]])).toEqual(["High"]);
  });
});

it("the whole-file and the streamed import give the same rows and indicators", () => {
  const id = "00000000-0000-0000-0000-00000000000b";
  const parts = [`${READ}\nInvoke-RestMethod https://update.example.com/a`, "# end", READ].map((text, i) =>
    plain({
      data:
        i === 2
          ? { ScriptBlockText: `${text}\n# whole` }
          : { MessageNumber: `${i + 1}`, MessageTotal: "2", ScriptBlockText: text, ScriptBlockId: id },
    }),
  );
  const whole = parseSiemExport(parts.map((p) => JSON.stringify(p)).join("\n"));
  for (const osBehaviour of [true, false]) {
    const builder = new WindowsEventBuilder("ndjson", {}, { osBehaviour });
    parts.forEach((p, i) => builder.add(p, i));
    const streamed = builder.finish();
    const shape = (e: SiemEvent) => [e.description, e.severity, e.mitreTechniques, e.count];
    expect(streamed.events.map(shape)).toEqual(whole.events.map(shape));
    expect(streamed.iocs).toEqual(whole.iocs);
  }
  expect(whole.events.every((e) => e.severity !== "High")).toBe(true);
});
