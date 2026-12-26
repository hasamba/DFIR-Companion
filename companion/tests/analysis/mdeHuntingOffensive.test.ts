import { describe, it, expect } from "vitest";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";

// #3707: known offensive tools and Defender antivirus detections in a Defender XDR advanced-hunting
// export reached the forensic timeline as Low — or, for the AV detections, not at all: every row was
// Low, the importer keeps the earliest Low rows under its group cap, and the late attack-window
// detections were evicted before the tagger could see them. Synthetic rows only (example.test hosts,
// RFC 5737 addresses).

const T0 = Date.parse("2026-03-01T08:00:00Z");
const at = (minutes: number): string => new Date(T0 + minutes * 60_000).toISOString();

function row(over: Record<string, unknown>): Record<string, unknown> {
  return {
    Timestamp: at(600),
    DeviceName: "web01.example.test",
    ActionType: "ProcessCreated",
    InitiatingProcessAccountDomain: "iis apppool",
    InitiatingProcessAccountName: "defaultapppool",
    ReportId: 1,
    ...over,
  };
}

function parse(rows: Array<Record<string, unknown>>) {
  return parseMdeHunting(rows.map((r) => JSON.stringify(r)).join("\n"));
}

function one(over: Record<string, unknown>) {
  const r = parse([row(over)]);
  expect(r.events).toHaveLength(1);
  return r.events[0];
}

const mimikatzAv = {
  ActionType: "AntivirusDetectionActionType",
  FileName: "mk.exe",
  FolderPath: "C:\\Users\\Public\\mk.exe",
  InitiatingProcessFileName: "cmd.exe",
  AdditionalFields: JSON.stringify({
    Description: "Defender detected active 'HackTool:Win32/Mimikatz!pz' in process 'mk.exe'",
  }),
};

describe("Defender antivirus detections (#3707)", () => {
  it("grades an AntivirusDetection row High and names the threat and file", () => {
    const e = one({
      ActionType: "AntivirusDetection",
      FileName: "Rubeus.exe",
      FolderPath: "C:\\inetpub\\temp\\Rubeus.exe",
      AdditionalFields: JSON.stringify({ ThreatName: "HackTool:MSIL/Rubeus!MTB", WasRemediated: true }),
    });
    expect(e.severity).toBe("High");
    expect(e.description).toContain("HackTool:MSIL/Rubeus!MTB");
    expect(e.description).toContain("Rubeus.exe");
  });

  it("reads the threat from AdditionalFields.Description and grades it High", () => {
    const e = one(mimikatzAv);
    expect(e.severity).toBe("High");
    expect(e.description).toContain("HackTool:Win32/Mimikatz!pz");
    expect(e.description).toContain("mk.exe");
  });

  it("reads a Log-Analytics suffixed AdditionalFields_string", () => {
    const { AdditionalFields, ...rest } = mimikatzAv;
    const e = one({ ...rest, AdditionalFields_string: AdditionalFields });
    expect(e.severity).toBe("High");
  });

  it("grades a potentially unwanted application detection Medium, not High", () => {
    const e = one({
      ActionType: "AntivirusDetection",
      FileName: "toolbar.exe",
      AdditionalFields: JSON.stringify({ ThreatName: "PUA:Win32/Example" }),
    });
    expect(e.severity).toBe("Medium");
  });

  it("leaves Defender housekeeping rows (scans, definition updates) Low", () => {
    for (const ActionType of ["AntivirusScanCompleted", "AntivirusDefinitionsUpdated"]) {
      expect(one({ ActionType, InitiatingProcessFileName: "MsMpEng.exe" }).severity).toBe("Low");
    }
  });

  it("an AntivirusReport row grades only when it names a threat", () => {
    expect(one({ ActionType: "AntivirusReport", FileName: "a.exe" }).severity).toBe("Low");
    const named = one({
      ActionType: "AntivirusReport",
      FileName: "a.exe",
      AdditionalFields: JSON.stringify({ ThreatName: "Trojan:Win32/Example.A" }),
    });
    expect(named.severity).toBe("High");
  });

  it("an AV detection keeps a stronger shape's MITRE when both match", () => {
    const e = one({
      ActionType: "AntivirusDetection",
      FileName: "Rubeus.exe",
      FolderPath: "C:\\inetpub\\temp\\Rubeus.exe",
      InitiatingProcessFileName: "Rubeus.exe",
      AdditionalFields: JSON.stringify({ ThreatName: "HackTool:MSIL/Rubeus!MTB" }),
    });
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1558");
  });
});

describe("the group cap keeps late detections and tool runs (#3707)", () => {
  it("a late AV detection and a late Rubeus run survive 2001 earlier Low rows", () => {
    const noise = Array.from({ length: 2001 }, (_, i) =>
      row({
        Timestamp: at(i % 500),
        ActionType: "ConnectionSuccess",
        InitiatingProcessFileName: `svc${i}.exe`,
        RemoteIP: "192.0.2.10",
        ReportId: 10_000 + i,
      }),
    );
    const late = [
      row({ ...mimikatzAv, Timestamp: at(900), ReportId: 1 }),
      row({
        Timestamp: at(901),
        FileName: "Rubeus.exe",
        FolderPath: "C:\\inetpub\\temp\\Rubeus.exe",
        ProcessCommandLine: "Rubeus.exe kerberoast /nowrap",
        InitiatingProcessFileName: "w3wp.exe",
        ReportId: 2,
      }),
    ];
    const r = parseMdeHunting([...noise, ...late].map((x) => JSON.stringify(x)).join("\n"), {
      maxEvents: 2000,
    });
    const text = r.events.map((e) => e.description).join("\n");
    expect(text).toContain("Mimikatz");
    expect(text).toContain("Rubeus.exe");
  });
});

describe("offensive tool execution (#3707)", () => {
  it("a Rubeus process creation is High, with process, parent and command line carried", () => {
    const e = one({
      FileName: "Rubeus.exe",
      FolderPath: "C:\\inetpub\\temp\\Rubeus.exe",
      ProcessCommandLine: "Rubeus.exe kerberoast /nowrap",
      InitiatingProcessFileName: "w3wp.exe",
    });
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1558");
    expect(e.processName).toBe("C:\\inetpub\\temp\\Rubeus.exe");
    expect(e.parentName).toBe("w3wp.exe");
    expect(e.commandLine).toBe("Rubeus.exe kerberoast /nowrap");
    expect(e.description).toContain("Rubeus.exe");
  });

  it("a row whose acting process is Rubeus (network, pipe, registry) is High", () => {
    const e = one({
      ActionType: "ConnectionSuccess",
      InitiatingProcessFileName: "Rubeus.exe",
      InitiatingProcessFolderPath: "C:\\inetpub\\temp\\Rubeus.exe",
      RemoteIP: "192.0.2.20",
    });
    expect(e.severity).toBe("High");
  });

  it("a Certify CLR image load is High; the same name from Certify The Web stays Low", () => {
    const load = {
      ActionType: "ImageLoaded",
      FileName: "clr.dll",
      FolderPath: "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll",
      InitiatingProcessFileName: "Certify.exe",
    };
    const ghost = one({ ...load, InitiatingProcessFolderPath: "C:\\inetpub\\temp\\Certify.exe" });
    expect(ghost.severity).toBe("High");
    expect(ghost.mitreTechniques).toContain("T1649");
    const acme = one({
      ...load,
      InitiatingProcessFolderPath: "C:\\Program Files\\CertifyTheWeb\\Certify.exe",
    });
    expect(acme.severity).toBe("Low");
  });

  it("mimikatz, secretsdump and SharpHound images are graded; SharpHound is Medium", () => {
    expect(one({ FileName: "mimikatz.exe" }).severity).toBe("High");
    expect(one({ FileName: "secretsdump.exe" }).severity).toBe("High");
    expect(one({ FileName: "SharpHound.exe" }).severity).toBe("Medium");
  });

  it("a name only mentioned in text, or a look-alike, stays Low", () => {
    // On a non-process row the command line is the initiating process's, which the #3707 grades never
    // read. (A ProcessCreated command line naming a tool is graded by the shared tables — #3744.)
    expect(
      one({
        ActionType: "FileCreated",
        FileName: "notes.txt",
        FolderPath: "C:\\notes\\notes.txt",
        InitiatingProcessFileName: "notepad.exe",
        InitiatingProcessCommandLine: "notepad.exe C:\\notes\\rubeus-howto.txt",
      }).severity,
    ).toBe("Low");
    expect(one({ FileName: "mk.exe" }).severity).toBe("Low");
    expect(one({ FileName: "MyRubeusHelper.exe" }).severity).toBe("Low");
  });
});

describe("esentutl credential copies (#3707)", () => {
  const base = { InitiatingProcessFileName: "esentutl.exe", ActionType: "NamedPipeEvent" };

  it("esentutl copying a registry hive or ntds.dit through a shadow copy is High", () => {
    const sam = one({
      ...base,
      InitiatingProcessCommandLine:
        "esentutl.exe /y /vss C:\\Windows\\System32\\config\\SAM /d C:\\Users\\Public\\s",
    });
    expect(sam.severity).toBe("High");
    expect(sam.mitreTechniques).toContain("T1003.002");
    const ntds = one({
      ...base,
      InitiatingProcessCommandLine: "esentutl.exe /y /vss C:\\Windows\\NTDS\\ntds.dit /d C:\\temp\\n.dit",
    });
    expect(ntds.severity).toBe("High");
    expect(ntds.mitreTechniques).toContain("T1003.003");
  });

  it("esentutl reading a hive registry target is High", () => {
    const e = one({
      ActionType: "RegistryKeyCreated",
      InitiatingProcessFileName: "esentutl.exe",
      RegistryKey: "HKEY_LOCAL_MACHINE\\SECURITY\\Policy",
    });
    expect(e.severity).toBe("High");
  });

  it("esentutl with only a /vss switch is Medium; a plain database check stays Low", () => {
    expect(
      one({
        ...base,
        InitiatingProcessCommandLine: "esentutl.exe /y /vss C:\\data\\app.edb /d C:\\b\\app.edb",
      }).severity,
    ).toBe("Medium");
    expect(
      one({ ...base, InitiatingProcessCommandLine: "esentutl.exe /mh C:\\data\\app.edb" }).severity,
    ).toBe("Low");
  });
});

describe("aggregation keeps distinct evidence apart (#3707)", () => {
  it("two same-time rows that differ only by file are two events", () => {
    const r = parse([
      row({ ActionType: "FileCreated", FileName: "a.txt", FolderPath: "C:\\x\\a.txt", ReportId: 1 }),
      row({
        ActionType: "FileCreated",
        FileName: "Rubeus.exe",
        FolderPath: "C:\\x\\Rubeus.exe",
        ReportId: 2,
      }),
    ]);
    expect(r.events).toHaveLength(2);
  });
});

describe("review follow-ups (#3707)", () => {
  it("a file named like an Object prototype member does not abort the import", () => {
    const r = parse([
      row({ FileName: "constructor", FolderPath: "C:\\x\\constructor", ReportId: 1 }),
      row({ ActionType: "FileCreated", FileName: "toString", FolderPath: "C:\\x\\toString", ReportId: 3 }),
      row({ ...mimikatzAv, ReportId: 2 }),
    ]);
    expect(r.events.map((e) => e.severity).sort()).toEqual(["High", "Low", "Low"]);
  });

  it("a late image load of a tool binary is Medium and survives the cap", () => {
    const noise = Array.from({ length: 2001 }, (_, i) =>
      row({
        Timestamp: at(i % 500),
        ActionType: "ConnectionSuccess",
        InitiatingProcessFileName: `svc${i}.exe`,
        ReportId: 10_000 + i,
      }),
    );
    const load = row({
      Timestamp: at(950),
      ActionType: "ImageLoaded",
      FileName: "Rubeus.exe",
      FolderPath: "C:\\inetpub\\temp\\Rubeus.exe",
      InitiatingProcessFileName: "powershell.exe",
      ReportId: 3,
    });
    const r = parseMdeHunting([...noise, load].map((x) => JSON.stringify(x)).join("\n"), { maxEvents: 2000 });
    const kept = r.events.find((e) => e.path === "C:\\inetpub\\temp\\Rubeus.exe");
    expect(kept?.severity).toBe("Medium");
  });
});

// #3744: a Defender ProcessCreated row carries its command line in its own field, so the
// command-line tag rules (shadow-copy-delete, …) never saw it and recovery inhibition stayed Low.
// The importer now grades the created process's command line with the shared tables Sysmon and
// CrowdStrike rows go through.
describe("Defender process command lines (#3744)", () => {
  const created = (image: string, cmd: string, over: Record<string, unknown> = {}) =>
    one({
      FileName: baseOf(image),
      FolderPath: image,
      ProcessCommandLine: cmd,
      InitiatingProcessFileName: "cmd.exe",
      InitiatingProcessFolderPath: "C:\\Windows\\System32\\cmd.exe",
      ...over,
    });
  function baseOf(p: string): string {
    return p.split("\\").pop() ?? p;
  }

  it("grades shadow-copy deletion High with T1490", () => {
    const e = created("C:\\Windows\\System32\\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet");
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques ?? []).toContain("T1490");
  });

  it("grades a backup-catalog deletion High without stamping credential dumping", () => {
    const e = created("C:\\Windows\\System32\\wbadmin.exe", "wbadmin delete backup -keepVersions:0 -quiet");
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques ?? []).not.toContain("T1003");
  });

  it("grades a backup deletion High with T1490 when the program is written with .exe (#4193)", () => {
    const e = created(
      "C:\\Windows\\System32\\wbadmin.exe",
      "wbadmin.exe delete backup -keepVersions:0 -quiet",
    );
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques ?? []).toContain("T1490");
    expect(e.mitreTechniques ?? []).not.toContain("T1003");
  });

  it("grades an encoded PowerShell command Medium", () => {
    const e = created(
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAA=",
    );
    expect(e.severity).toBe("Medium");
  });

  it("grades a process started from a temp folder Medium, as Sysmon does", () => {
    const e = created("C:\\Users\\alice\\AppData\\Local\\Temp\\upd.exe", "upd.exe /s");
    expect(e.severity).toBe("Medium");
  });

  it("grades an uncommon LOLBin image Medium even with a plain command line", () => {
    const e = created("C:\\Windows\\System32\\mshta.exe", "mshta.exe C:\\Users\\alice\\page.hta");
    expect(e.severity).toBe("Medium");
  });

  it("grades a command line naming a Kerberos attack tool as Sysmon does", () => {
    const e = created("C:\\Windows\\System32\\notepad.exe", "notepad.exe C:\\notes\\rubeus-howto.txt");
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques ?? []).toContain("T1558.003");
  });

  it("leaves an ordinary service host Low", () => {
    const e = created("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\svchost.exe -k netsvcs");
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques ?? []).toEqual([]);
  });

  it("does not grade a file row by the command line of the process that wrote it", () => {
    const e = one({
      ActionType: "FileCreated",
      FileName: "note.txt",
      FolderPath: "C:\\Users\\alice\\Documents\\note.txt",
      InitiatingProcessFileName: "vssadmin.exe",
      InitiatingProcessFolderPath: "C:\\Windows\\System32\\vssadmin.exe",
      InitiatingProcessCommandLine: "vssadmin.exe delete shadows /all /quiet",
    });
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques ?? []).not.toContain("T1490");
  });
});

// #3745: Defender records a process started through WMI (wmic, wmiexec, Invoke-WmiMethod) as a
// DeviceEvents ProcessCreatedUsingWmiQuery row. Per Microsoft's DeviceEvents schema its FileName,
// FolderPath and ProcessCommandLine describe the CREATED process; the Initiating* columns are the
// WMI host. It is graded the same way a ProcessCreated row is.
describe("Defender processes created through WMI (#3745)", () => {
  const viaWmi = (image: string, cmd: string) =>
    one({
      ActionType: "ProcessCreatedUsingWmiQuery",
      FileName: image.split("\\").pop() ?? image,
      FolderPath: image,
      ProcessCommandLine: cmd,
      InitiatingProcessFileName: "WmiPrvSE.exe",
      InitiatingProcessFolderPath: "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe",
      InitiatingProcessCommandLine: "C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding",
    });

  it("grades shadow-copy deletion High with T1490", () => {
    const e = viaWmi("C:\\Windows\\System32\\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet");
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques ?? []).toContain("T1490");
  });

  it("grades an offensive tool launched through WMI High as the running tool", () => {
    const e = viaWmi(
      "C:\\Users\\Public\\mimikatz.exe",
      "mimikatz.exe privilege::debug sekurlsa::logonpasswords exit",
    );
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques ?? []).toContain("T1003");
  });

  it("shows the created process with the WMI host as its parent", () => {
    const e = viaWmi("C:\\Windows\\System32\\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet");
    expect(e.processName).toBe("C:\\Windows\\System32\\vssadmin.exe");
    expect(e.parentName).toBe("C:\\Windows\\System32\\wbem\\WmiPrvSE.exe");
    expect(e.commandLine).toBe("vssadmin.exe delete shadows /all /quiet");
  });

  it("leaves a benign installer launched through WMI Low", () => {
    const e = viaWmi(
      "C:\\Windows\\System32\\msiexec.exe",
      "msiexec.exe /i C:\\Windows\\ccmcache\\1a\\client.msi /qn",
    );
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques ?? []).toEqual([]);
  });
});
