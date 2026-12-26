import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { compileText } from "../../src/analysis/taggerStore.js";
import { runTagger, applyToForensicEvent } from "../../src/analysis/tagger.js";
import { parsePsTranscript } from "../../src/analysis/psTranscriptImport.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";

// #3827: a Group Policy Preferences file read from SYSVOL, or its cpassword shown, is High — unless
// the Group Policy client or the DC's own replication reads it. Synthetic domain, hosts, users and a
// made-up cpassword value.
const RULES = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);

function asForensic(e: Partial<ForensicEvent>, i = 0): ForensicEvent {
  return {
    id: `e${i}`,
    timestamp: "2099-01-02T03:04:05Z",
    description: "event",
    severity: "Low",
    relatedFindingIds: [],
    sourceScreenshots: [],
    mitreTechniques: [],
    ...e,
  };
}

function tag(fields: Partial<ForensicEvent>): { severity: string; ruleIds: string[] } {
  const event = asForensic(fields);
  const proposal = runTagger([event], RULES).perEvent[0];
  const after = proposal ? applyToForensicEvent(event, proposal) : event;
  return { severity: after.severity, ruleIds: proposal?.ruleIds ?? [] };
}

const GPP = String.raw`\\corp.example\SYSVOL\corp.example\Policies\{11111111-2222-3333-4444-555555555555}\Machine\Preferences\Groups\Groups.xml`;
const SEP = "**********************";
const FILE = String.raw`C:\Transcripts\20990102\PowerShell_transcript.WS09.AbCdEf12.20990102030405.txt`;

function transcriptRows(lines: string[]): string {
  return lines
    .map((RawData, i) =>
      JSON.stringify({
        TimeGenerated: `2099-01-02T03:04:${String(5 + Math.floor(i / 8)).padStart(2, "0")}Z`,
        Computer: "ws09.corp.example",
        FilePath: FILE,
        RawData,
        Type: "PSTranscript_CL",
      }),
    )
    .join("\n");
}

// Built at runtime so the secret scanner does not read a base64 literal as a leaked key.
const SYNTHETIC_CPASSWORD = Buffer.from("synthetic-not-real-value").toString("base64");

describe("GPP passwords in SYSVOL (#3827)", () => {
  it("a transcript that lists and prints a GPP file gets one High event, without the value", () => {
    const lines = [
      SEP,
      "Windows PowerShell transcript start",
      "Start time: 20990102030405",
      String.raw`Username: CORP\SYSTEM`,
      String.raw`RunAs User: CORP\SYSTEM`,
      "Machine: WS09 (Microsoft Windows NT 10.0.19045.0)",
      "Host Application: powershell.exe -NoProfile",
      "Process ID: 4100",
      SEP,
      SEP,
      "Command start time: 20990102030410",
      SEP,
      String.raw`PS C:\> Get-ChildItem \\corp.example\SYSVOL -Recurse -Include *.xml | % { $_.FullName; Get-Content $_.FullName }`,
      `FILE ${GPP}`,
      `<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><User name="CORP\\svc_synth"><Properties action="U" cpassword="${SYNTHETIC_CPASSWORD}" /></User></Groups>`,
      SEP,
      "Windows PowerShell transcript end",
      "End time: 20990102030450",
      SEP,
    ];
    const parsed = parsePsTranscript(transcriptRows(lines), "0194_PSTranscript_CL.jsonl");
    const events = parsed.events.map((e: SiemEvent, i: number) =>
      asForensic(
        {
          description: e.description,
          message: e.message,
          severity: e.severity,
          sources: e.sources,
          artifactName: e.artifactName,
        },
        i,
      ),
    );
    const result = runTagger(events, RULES);
    const byId = new Map(result.perEvent.map((p) => [p.eventId, p]));
    const after = events.map((e) => {
      const p = byId.get(e.id);
      return p ? applyToForensicEvent(e, p) : e;
    });
    // One event of its own (#4187), with both rules on it; the output rows stay Info.
    const high = after.filter((e) => e.severity === "High");
    expect(high.map((e) => e.description)).toEqual([
      `PowerShell transcript shows a Group Policy password [CORP\\SYSTEM]: ${GPP}`,
    ]);
    expect(byId.get(high[0].id)?.ruleIds).toEqual(
      expect.arrayContaining(["gpp_sysvol_password_file", "gpp_cpassword"]),
    );
    expect(JSON.stringify(high)).not.toContain(SYNTHETIC_CPASSWORD);
  });

  it("an output row that an earlier version stored, without the importer's note, is still High", () => {
    const output = (text: string) =>
      tag({
        severity: "Info",
        description: "PowerShell transcript output [CORP\\alice]: files: (+2 more line(s))",
        message: `Output: files:\n${text}\nHost: ws09.corp.example`,
        sources: ["PowerShell transcript"],
      });
    const value = `<Properties action="U" cpassword="${SYNTHETIC_CPASSWORD}" />`;
    const note = "\nGroup Policy passwords in this transcript have their own event";
    expect(output(GPP)).toEqual({ severity: "High", ruleIds: ["gpp_sysvol_password_file"] });
    expect(output(value)).toEqual({ severity: "High", ruleIds: ["gpp_cpassword"] });
    expect(output(GPP + note)).toEqual({ severity: "Info", ruleIds: [] });
    expect(output(value + note)).toEqual({ severity: "Info", ruleIds: [] });
  });

  it("a search of SYSVOL for cpassword is High", () => {
    expect(
      tag({
        processName: "C:\\Windows\\System32\\findstr.exe",
        commandLine: "findstr /S /I cpassword \\\\corp.example\\sysvol\\*.xml",
      }),
    ).toMatchObject({ severity: "High", ruleIds: expect.arrayContaining(["gpp_cpassword"]) });
  });

  it("the Group Policy client and DC replication reading the same file stay Low", () => {
    expect(
      tag({ processName: "C:\\Windows\\System32\\svchost.exe", description: `FileRead ${GPP}` }).severity,
    ).toBe("Low");
    expect(
      tag({
        processName: "C:\\Windows\\System32\\dfsrs.exe",
        description: String.raw`FileRead C:\Windows\SYSVOL\domain\Policies\{11111111-2222-3333-4444-555555555555}\Machine\Preferences\Groups\Groups.xml`,
      }).severity,
    ).toBe("Low");
  });

  it("an empty cpassword, a file listing, or a GPP file outside SYSVOL is not graded", () => {
    expect(tag({ message: `<Properties action="U" cpassword="" />` }).ruleIds).toEqual([]);
    expect(tag({ artifactName: "Windows.NTFS.MFT", description: `MFT entry ${GPP}` }).ruleIds).toEqual([]);
    expect(tag({ description: String.raw`copied C:\backup\Groups.xml` }).ruleIds).toEqual([]);
  });

  it.each(["Windows.NTFS.MFT", "MFT", "Windows.Forensics.Usn", "Windows.Search.FileFinder"])(
    "a row of the file-listing collection %s is not graded (#4195)",
    (artifactName) => {
      expect(tag({ artifactName, description: `Entry ${GPP}` }).ruleIds).toEqual([]);
    },
  );

  it.each(["Windows.Mounted.Mass.Storage", "Custom.Windows.USBHistory", "windows.removablemedia"])(
    "a row of the USB collection %s is still removable media (#4195)",
    (artifactName) => {
      expect(tag({ artifactName, severity: "Info" })).toEqual({
        severity: "Low",
        ruleIds: ["removable_media_mount"],
      });
    },
  );
  it("a DC's Security log of a member's policy refresh (5145 share check, 4663 object access) stays Low", () => {
    const sec = (event_id: number, event_data: Record<string, string>) => ({
      _source: {
        "@timestamp": "2099-01-02T03:04:05Z",
        log_name: "Security",
        computer_name: "DC-SYN-01.corp.example",
        event_id,
        level: "Information",
        event_data,
      },
    });
    const rel = String.raw`corp.example\Policies\{11111111-2222-3333-4444-555555555555}\Machine\Preferences\Groups\Groups.xml`;
    const parsed = parseSiemExport(
      JSON.stringify({
        data: [
          sec(5145, {
            SubjectUserName: "WS-SYN-07$",
            ShareName: String.raw`\\*\SYSVOL`,
            ShareLocalPath: String.raw`\??\C:\Windows\SYSVOL\sysvol`,
            RelativeTargetName: rel,
            AccessMask: "0x120089",
            SubjectLogonId: "0x5",
          }),
          sec(4663, {
            SubjectUserName: "WS-SYN-07$",
            ObjectType: "File",
            ObjectName: "C:\\Windows\\SYSVOL\\sysvol\\" + rel,
            AccessMask: "0x1",
            ProcessId: "0x4",
            ProcessName: "",
            SubjectLogonId: "0x5",
          }),
        ],
      }),
    );
    expect(parsed.events).toHaveLength(2);
    const events = parsed.events.map((e: SiemEvent, i: number) =>
      asForensic(
        {
          description: e.description,
          message: e.message,
          severity: e.severity,
          processName: e.processName,
          path: e.path,
          commandLine: e.commandLine,
        },
        i,
      ),
    );
    expect(
      runTagger(events, RULES).perEvent.filter((p) => p.ruleIds.some((r) => r.startsWith("gpp_"))),
    ).toEqual([]);
  });
  it("a rendered 4663 is High for a person's process and Low for a computer account's read", () => {
    const path = String.raw`C:\Windows\SYSVOL\sysvol\corp.example\Policies\{11111111-2222-3333-4444-555555555555}\Machine\Preferences\Groups\Groups.xml`;
    const message = (account: string, process: string) =>
      [
        "An attempt was made to access an object.",
        "Subject:",
        `\tAccount Name:\t\t${account}`,
        "\tAccount Domain:\t\tCORP",
        "Object:",
        "\tObject Type:\t\tFile",
        `\tObject Name:\t\t${path}`,
        "Process Information:",
        "\tProcess ID:\t\t0x4",
        `\tProcess Name:\t\t${process}`,
      ].join("\n");
    const desc = (account: string) =>
      `Windows Security Object access attempt (EID 4663) - ${account} @ DC-SYN-01.corp.example`;
    expect(
      tag({
        description: desc("jdoe"),
        message: message("jdoe", String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`),
      }).severity,
    ).toBe("High");
    expect(tag({ description: desc("WS-SYN-07$"), message: message("WS-SYN-07$", "") }).severity).toBe("Low");
    expect(tag({ description: desc("jdoe"), message: message("jdoe", "") }).severity).toBe("Low");
  });
});
