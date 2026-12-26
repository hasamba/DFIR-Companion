import { describe, it, expect } from "vitest";
import {
  isCollectorRow,
  isScriptRecord,
  renderScriptCommandTags,
  scriptCommandFacts,
  scriptCommandMatches,
  scriptCommandTechniques,
  SCRIPT_COMMAND_TAGS_MAX,
} from "../../src/analysis/scriptBlockCommands.js";
import { parseChainsawReport } from "../../src/analysis/chainsawImport.js";
import { mapWindows } from "../../src/analysis/siemImport.js";
import { reconTechniques } from "../../src/analysis/reconTechniques.js";
import { gradeScriptAsCollector, TOOL_TREE_SCRIPT_NOTE } from "../../src/analysis/veloDetectionNoise.js";
import { scriptBlockSignal } from "../../src/analysis/tradecraftRules.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// The real INC-2026-001 Phase-2 block, trimmed to the lines under test. LAB.INVALID is the sim's
// own domain; every host name is example.com-shaped.
const BLOCK = [
  "Creating Scriptblock text (1 of 1):",
  "function Invoke-CobaltSocksCredentialLateral{param($Paths);$t=Get-CobaltSocksTimeline",
  "foreach($cmd in @('nltest /dclist:LAB.INVALID','Get-ADDomain','Get-ADUser -Filter *'," +
    "'Get-ADGroupMember \"Domain Admins\"','Get-Process','Get-GPResultantSetOfPolicy')){Invoke-CobaltSocksDecoy $cmd}",
  "Write-File 'ntdsutil-attempt.json' (@{command='ntdsutil.exe ac in ntds ifm cr fu C:\\Users\\Public\\Music\\1';" +
    "blockedBy='Windows Defender';executed=$false}|ConvertTo-Json)",
  "@{method='Cobalt Strike psexec_psh';namedPipe='\\\\.\\pipe\\fullduplex_84';pipeCreated=$false}",
  "@{method='WinRM';source='file01.example.com';target='dc01.example.com'}",
  "ScriptBlock ID: e643e141-a87c-4947-bd0b-94820a82ad90",
].join("\n");

function ev(p: Partial<ForensicEvent>): ForensicEvent {
  return {
    id: p.id ?? "e1",
    timestamp: p.timestamp ?? "2026-09-22T08:33:05Z",
    description: p.description ?? "Windows PowerShell Script block logged (EID 4104) - ScriptBlockText=x",
    severity: p.severity ?? "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}

describe("scriptCommandMatches", () => {
  it("names the literal commands the real Phase-2 block runs", () => {
    const commands = scriptCommandMatches(BLOCK).map((m) => m.command.toLowerCase());
    expect(commands.some((c) => c.startsWith("nltest /dclist:lab.invalid"))).toBe(true);
    expect(commands).toContain("get-addomain");
    expect(commands.some((c) => c.startsWith("get-adgroupmember"))).toBe(true);
    expect(commands).toContain("get-gpresultantsetofpolicy");
    expect(commands).toContain("get-process");
    expect(commands.some((c) => c.includes("ntdsutil.exe ac in ntds ifm"))).toBe(true);
    expect(commands.some((c) => c.includes("\\pipe\\fullduplex_84"))).toBe(true);
  });

  it("maps the families the existing tables miss", () => {
    const ids = scriptCommandTechniques(BLOCK);
    expect(ids).toEqual(
      expect.arrayContaining(["T1018", "T1482", "T1087.002", "T1069.002", "T1615", "T1057", "T1003.003"]),
    );
  });

  it("claims SMB admin-share execution for a pipe only with psexec-style context", () => {
    const withContext = scriptCommandTechniques("psexec_psh named pipe \\\\.\\pipe\\fullduplex_84");
    expect(withContext).toEqual(expect.arrayContaining(["T1021.002", "T1570"]));
    const bare = scriptCommandMatches(
      "$p = New-Object IO.Pipes.NamedPipeServerStream '\\\\.\\pipe\\myapp_42'",
    );
    expect(bare[0].command).toContain("\\pipe\\myapp_42");
    expect(bare[0].techniques).toEqual([]); // ordinary IPC — evidence, not a technique
  });

  it("claims NTDS dumping for a shadow copy only with credential-store context", () => {
    expect(
      scriptCommandTechniques("vssadmin create shadow /for=C: ; copy \\\\?\\GLOBALROOT\\...\\ntds.dit"),
    ).toContain("T1003.003");
    expect(scriptCommandTechniques("vssadmin create shadow /for=D: for the nightly backup")).toEqual([]);
  });

  describe("PowerShell CIM / WMI shadow-copy creation (#3728)", () => {
    const NTDS =
      " ; Copy-Item \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\\Windows\\NTDS\\ntds.dit C:\\x";
    const creations = [
      "Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{Volume='C:\\'; Context='ClientAccessible'}",
      "Invoke-CimMethod -MethodName Create -ClassName Win32_ShadowCopy -Arguments @{Volume='C:\\'}",
      "invoke-cimmethod -Namespace root/cimv2 -ClassName 'Win32_ShadowCopy' -MethodName 'Create' -Arguments @{Volume='C:\\'}",
      "Get-CimClass -ClassName Win32_ShadowCopy | Invoke-CimMethod -MethodName Create -Arguments @{Volume='C:\\'}",
      "Invoke-WmiMethod -Class Win32_ShadowCopy -Name Create -ArgumentList 'C:\\','ClientAccessible'",
      "Invoke-WmiMethod -Name Create -Class Win32_ShadowCopy -ArgumentList 'C:\\'",
      "Invoke-WmiMethod -Path Win32_ShadowCopy -Name Create -ArgumentList 'C:\\'",
      "Invoke-WmiMethod Win32_ShadowCopy Create -ArgumentList 'C:\\'",
      "([WMIClass]'Win32_ShadowCopy').Create('C:\\','ClientAccessible')",
      '([wmiclass]"root\\cimv2:Win32_ShadowCopy").Create("C:\\", "ClientAccessible")',
      '$class = [WMICLASS]"root\\cimv2:win32_shadowcopy"; $class.create("C:\\", "ClientAccessible")',
      "(Get-WmiObject -List Win32_ShadowCopy).Create('C:\\','ClientAccessible')",
      "wmic.exe shadowcopy call create Volume='C:\\'",
    ];

    it.each(creations)("claims T1003.003 with NTDS context on the line: %s", (cmd) => {
      expect(scriptCommandTechniques(cmd + NTDS)).toContain("T1003.003");
    });

    it.each(creations)("reports the command but claims nothing for a backup-only call: %s", (cmd) => {
      const facts = scriptCommandMatches(cmd + " # nightly backup");
      // The evidence names the call itself (clipped for display), with no technique.
      const head = cmd.slice(0, 12).toLowerCase();
      expect(facts.some((f) => f.command.toLowerCase().startsWith(head))).toBe(true);
      expect(scriptCommandTechniques(cmd + " # nightly backup")).toEqual([]);
    });

    it("follows a [WMIClass] variable to its .Create on the next statement, and no other variable", () => {
      const assign = "$s = [wmiclass]'Win32_ShadowCopy'";
      expect(scriptCommandTechniques(`${assign}\r\n$s.Create('C:\\','ClientAccessible')${NTDS}`)).toContain(
        "T1003.003",
      );
      expect(scriptCommandTechniques(`${assign}\r\n$t.Create('C:\\')${NTDS}`)).toEqual([]);
      expect(scriptCommandTechniques(`${assign}\r\n$s.Create('C:\\') # backup`)).toEqual([]);
    });

    it("keeps the context on the same line, as for vssadmin", () => {
      expect(scriptCommandTechniques(creations[0] + "\r\ncopy ntds.dit C:\\x")).toEqual([]);
      expect(scriptCommandTechniques(creations[0] + "\ncopy ntds.dit C:\\x")).toEqual([]);
    });

    it.each([
      "Get-CimInstance Win32_ShadowCopy | Remove-CimInstance",
      "Get-WmiObject Win32_ShadowCopy | Select-Object ID, InstallDate, CreationTime",
      "Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Revert -Arguments @{Note='Create'}",
      "Invoke-WmiMethod -Class Win32_ShadowCopy -Name Revert # Create later",
      "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='Win32_ShadowCopy'}",
      "Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create-Other",
      "$c = [wmiclass]'Win32_ShadowCopy'; $other.Create('C:\\')",
      // Shadow-copy parameter text inside another call's quoted argument is not this call's (Codex review).
      "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='echo -ClassName Win32_ShadowCopy -MethodName Create'}",
      'Invoke-CimMethod -MethodName Create -ClassName Win32_Process -Arguments @{CommandLine="x -ClassName Win32_ShadowCopy"}',
      'Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList "cmd /c echo -Class Win32_ShadowCopy -Name Create"',
    ])("does not read other operations as creation: %s", (cmd) => {
      const facts = scriptCommandMatches(cmd + NTDS);
      expect(facts.some((f) => f.techniques.includes("T1003.003"))).toBe(false);
    });

    it("a backup-only call earlier in the text does not hide a later one with NTDS context", () => {
      const cmd = "Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create";
      expect(scriptCommandTechniques(`${cmd} # backup\n${cmd}${NTDS}`)).toContain("T1003.003");
      expect(scriptCommandTechniques(`${cmd}${NTDS}\n${cmd} # backup`)).toContain("T1003.003");
      expect(
        scriptCommandTechniques("vssadmin create shadow # backup\nvssadmin create shadow" + NTDS),
      ).toContain("T1003.003");
    });
  });

  it("reads nltest /dclist as remote-system discovery, not domain trust discovery", () => {
    expect(scriptCommandTechniques("nltest /dclist:LAB.INVALID")).toEqual(["T1018"]);
    expect(scriptCommandTechniques("nltest /domain_trusts /all_trusts")).toEqual(["T1482"]);
  });

  it("needs a target before calling Enter-PSSession remoting (Codex review)", () => {
    expect(scriptCommandTechniques("Enter-PSSession dc01.example.com")).toContain("T1021.006");
    expect(scriptCommandTechniques("Enter-PSSession -ComputerName dc01.example.com")).toContain("T1021.006");
    expect(scriptCommandTechniques("Enter-PSSession")).toEqual([]);
    expect(scriptCommandTechniques("Enter-PSSession | Out-Null")).toEqual([]);
    expect(scriptCommandTechniques("Enter-PSSession -Credential $c")).toEqual([]);
  });

  it("keeps detecting past the evidence cap, so a later high-specificity command still counts", () => {
    const noisy = [
      "Get-Process; tasklist; gpresult /r; Get-GPO -All; Get-ADUser -Filter *; Get-ADGroupMember ops;",
      "Get-ADDomain; Get-ADForest; Get-ADTrust; nltest /dclist:LAB.INVALID; dsquery user;",
      "ntdsutil.exe ac in ntds ifm cr fu C:\\Users\\Public\\Music\\1",
    ].join("\n");
    expect(scriptCommandTechniques(noisy)).toContain("T1003.003");
  });

  it("needs an explicit remote target before calling Invoke-Command remoting", () => {
    expect(scriptCommandTechniques("Invoke-Command -ComputerName dc01.example.com { whoami }")).toContain(
      "T1021.006",
    );
    expect(scriptCommandTechniques("Invoke-Command -ScriptBlock { Get-Date }")).toEqual([]);
  });

  it("agrees with reconTechniques on the families both tables carry", () => {
    for (const cmd of ["Get-ADUser -Filter *", "dsquery user", "net user bob /domain", "nltest /dclist:x"]) {
      for (const id of scriptCommandTechniques(cmd)) {
        expect(reconTechniques("", cmd), `${cmd} -> ${id}`).toContain(id);
      }
    }
  });

  it.each([
    ["user /domain", "T1087.002"],
    ['group "Domain Admins" /domain', "T1069.002"],
    ["localgroup /domain", "T1069.002"],
  ])("reads `net %s` however net is named, and shows it without a stray quote (#4213)", (args, id) => {
    const SYS = "C:\\Windows\\System32\\";
    for (const prog of ["net", "net1"])
      for (const [cmd, shown] of [
        [`${prog} ${args}`, `${prog} ${args}`],
        [`${prog}.exe ${args}`, `${prog}.exe ${args}`],
        [`"${SYS}${prog}.exe" ${args}`, `${prog}.exe ${args}`],
        [`& '${SYS}${prog}.exe' ${args}`, `${prog}.exe ${args}`],
      ]) {
        const [match, ...rest] = scriptCommandMatches(cmd);
        expect(rest, cmd).toEqual([]);
        expect(match, cmd).toEqual({ command: shown, techniques: [id], specificity: "low" });
        expect(reconTechniques("", cmd), cmd).toContain(id);
      }
  });

  it("finds nothing in a routine administrative script", () => {
    expect(scriptCommandMatches("Copy-Item C:\\a\\b.txt D:\\backup ; Start-Service Spooler")).toEqual([]);
  });
});

describe("scriptBlockSignal", () => {
  it("stamps the new techniques on the row at import without changing its weight", () => {
    const sig = scriptBlockSignal("Get-ADGroupMember 'Domain Admins'; Get-GPResultantSetOfPolicy");
    expect(sig?.mitre).toEqual(expect.arrayContaining(["T1069.002", "T1615"]));
    expect(sig?.weight).toBeNull(); // discovery is tagged, never promoted
  });
});

describe("the guards", () => {
  it("refuses a row the case's own collector produced, by origin and by the footprint note", () => {
    const byOrigin = ev({ message: BLOCK, origin: "collector" });
    const byNote = ev({
      severity: "Critical",
      asset: "ws01.example.com",
      message: BLOCK,
      description:
        "Sigma: Potential WinAPI Calls Via PowerShell (EID 4104) [DFIR collector footprint — script the Velociraptor client ran from its tool tree]",
    });
    expect(isCollectorRow(byOrigin)).toBe(true);
    expect(isCollectorRow(byNote)).toBe(true);
    expect(scriptCommandFacts(byOrigin)).toEqual([]);
    expect(scriptCommandFacts(byNote)).toEqual([]);
    expect(renderScriptCommandTags(byNote)).toEqual([]);
  });

  // The seam the note guard rests on. gradeScriptAsCollector keeps a Critical row's grade and leaves
  // its origin unset (the #1477 bound), so before #1531 a Critical tool-tree script carried NO mark
  // at all and this module could not tell it from an intruder's.
  it("a Critical collector script still carries the footprint note the guard reads", () => {
    const m = {
      severity: "Critical",
      description: "Sigma: Potential WinAPI Calls Via PowerShell (EID 4104)",
    } as Parameters<typeof gradeScriptAsCollector>[0] & { severity: string; description: string };
    gradeScriptAsCollector(m, TOOL_TREE_SCRIPT_NOTE);
    expect(m.severity).toBe("Critical");
    expect(m.origin).toBeUndefined();
    expect(
      isCollectorRow({ description: m.description, severity: "Critical", asset: "ws01.example.com" }),
    ).toBe(true);
  });

  it("refuses a row that is not a PowerShell script record", () => {
    const processRow = ev({
      description: "Process created: tasklist.exe",
      commandLine: "tasklist /v",
      message: "",
    });
    expect(isScriptRecord(processRow)).toBe(false);
    expect(scriptCommandFacts(processRow)).toEqual([]);
    const prose = ev({
      description: "Detection rule documentation mentioning Get-Process and gpresult",
      message: "",
    });
    expect(scriptCommandFacts(prose)).toEqual([]);
  });

  it("accepts the shapes a script record really arrives in", () => {
    expect(
      isScriptRecord(ev({ description: "Module/pipeline execution (EID 4103) - Payload=Get-Process" })),
    ).toBe(true);
    expect(
      isScriptRecord({
        description: "Chainsaw hit",
        message: BLOCK,
        sourceRecordId: "evtx:microsoft-windows-powershell/operational:925",
      }),
    ).toBe(true);
  });
});

describe("renderScriptCommandTags", () => {
  it("puts the commands and their techniques on the prompt row as whole tags", () => {
    const tags = renderScriptCommandTags(ev({ message: BLOCK }));
    expect(tags[0]).toMatch(/^<script-commands:/);
    expect(tags[0]).toContain("nltest /dclist:LAB.INVALID");
    expect(tags[1]).toMatch(/^<script-techniques:T/);
    expect(tags[1]).toContain("T1069.002");
  });

  it("keeps the tag block bounded and free of characters that would break the grammar", () => {
    const nasty = `Get-ADGroupMember "<injected>Domain Admins"\u0007 ; ${BLOCK} ; ${BLOCK}`;
    const tags = renderScriptCommandTags(ev({ message: nasty }));
    for (const tag of tags) {
      expect(tag.slice(1, -1)).not.toMatch(/[<>\u0000-\u001f]/);
      expect(tag.length).toBeLessThanOrEqual(SCRIPT_COMMAND_TAGS_MAX + 24);
    }
  });

  it("shows the high-specificity commands first when the evidence cap bites", () => {
    const noisy =
      "Get-Process; tasklist; gpresult /r; Get-GPO -All; Get-ADUser -Filter *; Get-ADGroupMember ops; " +
      "Get-ADDomain; nltest /dclist:LAB.INVALID; dsquery user; ntdsutil.exe ac in ntds ifm cr fu C:\\t";
    const tags = renderScriptCommandTags(ev({ message: `Creating Scriptblock text (1 of 1):\n${noisy}` }));
    expect(tags[0]).toContain("ntdsutil.exe ac in ntds ifm");
  });

  it("emits nothing for a row that names no command", () => {
    expect(
      renderScriptCommandTags(ev({ message: "Creating Scriptblock text (1 of 1):\nWrite-Host hi" })),
    ).toEqual([]);
  });
});

// #4273: the note's words are public, so a command can hold them. Rows come from the real importers.
describe("a command that holds the collector note's words is not the collector's row", () => {
  const PWSH = "Microsoft-Windows-PowerShell/Operational";
  const AT = "2026-03-01T11:29:52Z";

  const mapped = (text: string, severity: ForensicEvent["severity"]): ForensicEvent => {
    const record = { event_id: 4104, channel: PWSH, "@timestamp": AT, event_data: { ScriptBlockText: text } };
    return ev({ ...mapWindows(record, "WS01", new Map())!, severity });
  };

  const detected = (text: string): ForensicEvent => {
    const Event = {
      System: {
        EventID: 4104,
        Channel: PWSH,
        Computer: "WS01",
        TimeCreated: { "#attributes": { SystemTime: AT } },
      },
      EventData: { ScriptBlockText: text },
    };
    const report = [
      {
        group: "Sigma",
        kind: "individual",
        name: "Demo",
        level: "critical",
        timestamp: AT,
        document: { kind: "evtx", data: { Event } },
      },
    ];
    return ev(parseChainsawReport(JSON.stringify(report)).events[0]);
  };

  const WORDS = "Get-Process # DFIR collector footprint";
  const LITERAL = `Get-Process #${TOOL_TREE_SCRIPT_NOTE}`;
  // An opening bracket after the copied note, so a later bracket note would close it.
  const OPEN = `${LITERAL} [y`;

  it.each([WORDS, LITERAL, OPEN])("keeps the facts of High and Critical rows: %s", (text) => {
    const rows = [mapped(text, "High"), mapped(text, "Critical"), detected(text)];
    const renamed = rows.map((e) => ({
      ...e,
      description: `${e.description} [logged under former hostname OLD01]`,
    }));
    for (const e of [...rows, ...renamed]) {
      expect(isCollectorRow(e)).toBe(false);
      expect(scriptCommandFacts(e)).not.toEqual([]);
      expect(renderScriptCommandTags(e)).not.toEqual([]);
    }
  });

  it("does not take a Critical row with no host, where the command ends the row", () => {
    const e = ev({ severity: "Critical", description: `Script block logged (EID 4104) - ${LITERAL}` });
    expect(isCollectorRow(e)).toBe(false);
  });

  it("still takes a genuine Critical collector row, also behind a former hostname", () => {
    for (const renamed of ["", " [logged under former hostname OLD01]"]) {
      const row = detected("Get-Process");
      const m = { ...row, description: `${row.description}${renamed}` };
      gradeScriptAsCollector(
        m as unknown as Parameters<typeof gradeScriptAsCollector>[0],
        TOOL_TREE_SCRIPT_NOTE,
      );
      expect(m.severity).toBe("Critical");
      expect(m.origin).toBeUndefined();
      expect(isCollectorRow(m)).toBe(true);
      expect(isCollectorRow({ ...m, description: `${m.description} [also matched rule: Demo]` })).toBe(true);
    }
  });
});
