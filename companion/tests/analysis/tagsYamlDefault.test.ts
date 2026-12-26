import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { compileText } from "../../src/analysis/taggerStore.js";
import { runTagger, applyToForensicEvent } from "../../src/analysis/tagger.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// Guards the shipped default ruleset: a YAML typo, an unknown field, or a bad regex here would ship
// a broken default. This compiles data/tags.yaml exactly as the app does.
describe("bundled data/tags.yaml", () => {
  it("compiles cleanly and defines multiple rules", () => {
    const path = fileURLToPath(new URL("../../data/tags.yaml", import.meta.url));
    const text = readFileSync(path, "utf8");
    const rs = compileText(text);
    expect(rs.rules.length).toBeGreaterThan(5);
    // every rule carries at least one action
    for (const r of rs.rules) {
      const hasAction =
        r.tags.length > 0 || r.mitre.length > 0 || r.severity !== undefined || r.view !== undefined;
      expect(hasAction, `rule ${r.id} has no action`).toBe(true);
    }
  });
});

// Removable media is why this rule exists: a mass-storage mount arrives from Velociraptor ungraded,
// and anything left at Info never reaches the forensic timeline, so the AI cannot reason about it.
// The rule lifts it to Low — present in the record, without shouting.
describe("bundled data/tags.yaml — removable media", () => {
  const RULESET = compileText(
    readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
  );

  function ev(p: Partial<ForensicEvent> & { id: string }): ForensicEvent {
    return {
      timestamp: "2026-06-01T00:00:00Z",
      description: "d",
      severity: "Info",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      ...p,
    };
  }

  it("raises a mass-storage mount above Info and tags it", () => {
    const res = runTagger([ev({ id: "e1", artifactName: "Windows.Mounted.Mass.Storage" })], RULESET);
    const hit = res.perEvent.find((e) => e.eventId === "e1");
    expect(hit?.severity).toBe("Low");
    expect(hit?.tags).toContain("removable-media");
    expect(hit?.mitre).toContain("T1091");
  });

  it("matches USB registry evidence in a message, whatever the artifact is called", () => {
    const res = runTagger(
      [ev({ id: "e2", message: "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\Disk&Ven_SanDisk" })],
      RULESET,
    );
    expect(res.perEvent.find((e) => e.eventId === "e2")?.severity).toBe("Low");
  });

  it("leaves an unrelated event alone", () => {
    const res = runTagger([ev({ id: "e3", description: "user opened a document" })], RULESET);
    expect(res.perEvent.find((e) => e.eventId === "e3")).toBeUndefined();
  });
});

// PersistenceSniper's grading (LOLBin -> High, non-valid signature -> Medium) is done directly in
// analysis/persistenceSniperImport.ts, from the module's own structured columns — see that file's
// tests. A tagger rule re-deriving the same verdict from the rendered description was tried first
// and reverted: it was spoofable via a crafted Value/Path (a file literally named "evil.exe
// [lolbin]" faked a High grade the module never gave) and lossy (the description's 600-char cap
// could truncate a genuine marker, leaving a real LOLBin at Info). No tags.yaml rule grades a
// PersistenceSniper row: win_run_key excludes it, and win_run_key_enumerated only tags it (#1666,
// tagsYamlRunKey.test.ts).

// End to end over the REAL importer: map a Windows record, then run the shipped ruleset over the
// event it produced. These rules key on `message`, which mapWindows did not populate — so twelve of
// them matched nothing on the very events they name, and the ruleset read as live while being dead.
// Populating it wakes them all at once, which is why the benign half of this table matters as much
// as the malicious half: three rules were broad enough to grade routine activity High the moment
// they could see anything.
describe("bundled data/tags.yaml — over real mapped Windows events", () => {
  const RULES = compileText(
    readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
  );

  // Map one Windows record the way an import does, then apply the ruleset to the result.
  function tagged(rec: Record<string, unknown>): { severity: string; ruleIds: string[] } {
    const mapped = parseSiemExport(JSON.stringify([{ "@timestamp": "2026-01-02T03:04:05Z", ...rec }]));
    const event = {
      ...mapped.events[0],
      id: "e1",
      relatedFindingIds: [],
      sourceScreenshots: [],
      mitreTechniques: mapped.events[0].mitreTechniques ?? [],
    } as unknown as ForensicEvent;
    const res = runTagger([event], RULES);
    const proposal = res.perEvent[0];
    const after = proposal ? applyToForensicEvent(event, proposal) : event;
    return { severity: after.severity, ruleIds: proposal?.ruleIds ?? [] };
  }

  const sysmon = (eid: number, data: Record<string, string>, message: string) => ({
    channel: "Microsoft-Windows-Sysmon/Operational",
    computer_name: "H1",
    event_id: eid,
    message,
    event_data: data,
  });

  it("fires the service-install rule on a real 7045 (it never could before)", () => {
    const r = tagged({
      channel: "System",
      computer_name: "H1",
      event_id: 7045,
      message: "A new service was installed in the system.\n\nService Name: PSEXESVC",
      event_data: { ServiceName: "PSEXESVC", ImagePath: "%SystemRoot%\\PSEXESVC.exe" },
    });
    expect(r.ruleIds).toContain("win_service_install");
  });

  it("fires the remote-logon rule on a 4624 type 10", () => {
    const r = tagged({
      channel: "Security",
      computer_name: "H1",
      event_id: 4624,
      message: "An account was successfully logged on.",
      event_data: {
        TargetUserName: "admin",
        TargetDomainName: "CORP",
        LogonType: "10",
        IpAddress: "10.0.0.9",
      },
    });
    expect(r.ruleIds).toContain("win_remote_logon");
  });

  it("grades a written lsass dump file High", () => {
    const r = tagged(
      sysmon(
        11,
        { TargetFilename: "C:\\Windows\\Temp\\lsass.dmp" },
        "File created: C:\\Windows\\Temp\\lsass.dmp",
      ),
    );
    expect(r.ruleIds).toContain("win_lsass_access");
    expect(r.severity).toBe("High");
  });

  // ── the benign half: each of these was graded High the moment `message` arrived ──────────────
  it("leaves Defender's own LSASS access at Low — the tagger must not overrule the source check", () => {
    const r = tagged(
      sysmon(
        10,
        {
          SourceImage: "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe",
          TargetImage: "C:\\Windows\\System32\\lsass.exe",
          GrantedAccess: "0x1410",
        },
        "Process accessed:\nTargetImage: C:\\Windows\\System32\\lsass.exe\nGrantedAccess: 0x1410",
      ),
    );
    expect(r.ruleIds).not.toContain("win_lsass_access");
    expect(r.severity).toBe("Low");
  });

  it("leaves an ordinary `bcdedit /enum` alone — recovery inhibition names the actual flags", () => {
    const r = tagged(
      sysmon(
        1,
        { Image: "C:\\Windows\\System32\\bcdedit.exe", CommandLine: "bcdedit /enum" },
        "Process Create:\nCommandLine: bcdedit /enum",
      ),
    );
    expect(r.ruleIds).not.toContain("win_shadow_copy_delete");
  });

  it("leaves a routine VSS snapshot alone — a shadow copy is not credential-store theft", () => {
    const r = tagged({
      channel: "Application",
      computer_name: "H1",
      event_id: 12289,
      message:
        "Volume Shadow Copy Service: snapshot \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy12 created for volume C:.",
      event_data: {},
    });
    expect(r.ruleIds).not.toContain("win_ntds_shadow");
    expect(r.severity).toBe("Info");
  });

  it("still catches a shadow copy used to STEAL the hive", () => {
    const r = tagged(
      sysmon(
        1,
        {
          Image: "C:\\Windows\\System32\\cmd.exe",
          CommandLine:
            "cmd /c copy \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\\Windows\\NTDS\\ntds.dit C:\\temp\\",
        },
        "Process Create: copy ...\\NTDS\\ntds.dit",
      ),
    );
    expect(r.ruleIds).toContain("win_ntds_shadow");
    expect(r.severity).toBe("High");
  });
});

// The two privilege-escalation rules added for WinPwn / RogueWinRM. The command-line grader already
// covers these when a 4688/Sysmon 1 carries the arguments; these rules cover the shapes that do not
// — a script-block or detection verdict naming the framework, and a tool found sitting on disk.
describe("bundled data/tags.yaml — privilege escalation", () => {
  const RULES = compileText(
    readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
  );

  function tag(p: Partial<ForensicEvent>): { severity: string; ruleIds: string[]; mitre: string[] } {
    const event = {
      id: "e1",
      timestamp: "2026-07-02T12:00:00Z",
      description: "d",
      severity: "Info",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      ...p,
    } as unknown as ForensicEvent;
    const proposal = runTagger([event], RULES).perEvent[0];
    const after = proposal ? applyToForensicEvent(event, proposal) : event;
    return {
      severity: after.severity,
      ruleIds: proposal?.ruleIds ?? [],
      mitre: after.mitreTechniques ?? [],
    };
  }

  it("grades WinPwn's Add-Type AdjPriv token helper High with T1134.001", () => {
    const r = tag({
      description:
        "PowerShell script block: Add-Type -MemberDefinition $signature -Name AdjPriv -Namespace AdjPri",
    });
    expect(r.ruleIds).toContain("privesc_token_manipulation");
    expect(r.severity).toBe("High");
    expect(r.mitre).toContain("T1134.001");
  });

  it("grades RogueWinRM found on disk High with T1068", () => {
    const r = tag({
      description: "File present: C:\\Users\\IEUser\\Tools\\PrivEsc\\RogueWinRM.exe",
      path: "C:\\Users\\IEUser\\Tools\\PrivEsc\\RogueWinRM.exe",
    });
    expect(r.ruleIds).toContain("privesc_coercion_tooling");
    expect(r.severity).toBe("High");
    expect(r.mitre).toContain("T1068");
  });

  it("does NOT fire on a 4672 admin logon, which names the same privileges", () => {
    const r = tag({
      description:
        "Special privileges assigned to new logon (EID 4672) - CORP\\admin - SeDebugPrivilege SeImpersonatePrivilege SeTcbPrivilege",
      message:
        "Special privileges assigned to new logon.\n\nPrivileges: SeDebugPrivilege\n SeImpersonatePrivilege\n SeTcbPrivilege",
    });
    expect(r.ruleIds).not.toContain("privesc_token_manipulation");
    expect(r.severity).toBe("Info");
  });

  it("does NOT fire on ordinary WinRM configuration or a plain Add-Type", () => {
    for (const description of [
      "Process create: winrm.cmd quickconfig -q",
      "PowerShell script block: Add-Type -AssemblyName System.Windows.Forms",
      "File present: C:\\Program Files\\PotatoTracker\\tracker.exe",
    ]) {
      const r = tag({ description });
      expect(r.ruleIds, description).not.toContain("privesc_token_manipulation");
      expect(r.ruleIds, description).not.toContain("privesc_coercion_tooling");
    }
  });
});

// A web-server process spawning a shell is the textbook web-app exploitation signal (#1501). Scenario
// 017 had seven such rows in the forensic timeline at Medium and the synthesis still wrote "no
// initial-access vector": Medium rows are not anchors and earn no backfill finding. Two rules grade
// the chain High with T1190 before the AI sees it. Both are Windows-only (`.exe` on both names): on
// Linux, httpd/php spawning `sh` or perl is ordinary CGI. The lab's shape is the RENAMED one — the
// image is `tomcat9.exe` (really cmd.exe) running `/c <discovery>` under a PowerShell parent — so the
// parent-name rule alone would have missed the very case that motivated it.
describe("bundled data/tags.yaml — web-server spawned shells (#1501)", () => {
  const RULES = compileText(
    readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
  );

  function tagged(rec: Record<string, unknown>): { severity: string; ruleIds: string[]; mitre: string[] } {
    const mapped = parseSiemExport(JSON.stringify([{ "@timestamp": "2026-09-21T15:00:56Z", ...rec }]));
    const event = {
      ...mapped.events[0],
      id: "e1",
      relatedFindingIds: [],
      sourceScreenshots: [],
      mitreTechniques: mapped.events[0].mitreTechniques ?? [],
    } as unknown as ForensicEvent;
    const proposal = runTagger([event], RULES).perEvent[0];
    const after = proposal ? applyToForensicEvent(event, proposal) : event;
    return { severity: after.severity, ruleIds: proposal?.ruleIds ?? [], mitre: after.mitreTechniques };
  }

  const create = (data: Record<string, string>) => ({
    channel: "Microsoft-Windows-Sysmon/Operational",
    computer_name: "CONFLUENCE01",
    event_id: 1,
    message: `Process Create:\nImage: ${data.Image}\nCommandLine: ${data.CommandLine}`,
    event_data: { ProcessId: "6928", ParentProcessId: "5892", ...data },
  });

  const TOMCAT = "C:\\Program Files\\Atlassian\\Confluence\\tomcat9.exe";

  it("grades the lab shape High + T1190: a tomcat9.exe image running `/c whoami` under PowerShell", () => {
    const r = tagged(
      create({
        Image: "C:\\Users\\Public\\Sim\\hosts\\CONFLUENCE01\\Confluence\\tomcat9.exe",
        CommandLine:
          '"C:\\Users\\Public\\Sim\\hosts\\CONFLUENCE01\\Confluence\\tomcat9.exe" /d /v:off /c echo CANARY tomcat9.exe -^> cmd.exe /c whoami',
        ParentImage: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        ParentCommandLine: "powershell.exe",
      }),
    );
    expect(r.ruleIds).toContain("web_server_named_shell");
    expect(r.severity).toBe("High");
    expect(r.mitre).toContain("T1190");
    expect(r.mitre).toContain("T1036.003");
  });

  it("still fires with cmd's own modifiers before /k and a quoted image path with spaces", () => {
    const r = tagged(
      create({
        Image: "C:\\Program Files\\Apache\\httpd.exe",
        CommandLine: '"C:\\Program Files\\Apache\\httpd.exe" /q /v:on /e:on /t:0a /k whoami',
        ParentImage: "C:\\Windows\\System32\\cmd.exe",
        ParentCommandLine: "cmd.exe",
      }),
    );
    expect(r.ruleIds).toContain("web_server_named_shell");
    expect(r.severity).toBe("High");
  });

  it("grades the real shape High + T1190: tomcat9.exe spawning cmd.exe /c net user", () => {
    const r = tagged(
      create({
        Image: "C:\\Windows\\System32\\cmd.exe",
        CommandLine: "cmd.exe /c net user",
        ParentImage: TOMCAT,
        ParentCommandLine: `"${TOMCAT}" //RS//Tomcat9`,
      }),
    );
    expect(r.ruleIds).toContain("web_server_shell_child");
    expect(r.ruleIds).not.toContain("web_server_named_shell");
    expect(r.severity).toBe("High");
    expect(r.mitre).toContain("T1190");
  });

  it("grades an IIS worker spawning whoami.exe directly", () => {
    const r = tagged(
      create({
        Image: "C:\\Windows\\System32\\whoami.exe",
        CommandLine: "whoami",
        ParentImage: "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
        ParentCommandLine: 'c:\\windows\\system32\\inetsrv\\w3wp.exe -ap "DefaultAppPool"',
      }),
    );
    expect(r.ruleIds).toContain("web_server_shell_child");
    expect(r.severity).toBe("High");
  });

  // ── the benign half ────────────────────────────────────────────────────────────────────────────
  const untouched = (name: string, data: Record<string, string>) => {
    it(`leaves ${name} alone`, () => {
      const r = tagged(create(data));
      expect(r.ruleIds, name).not.toContain("web_server_shell_child");
      expect(r.ruleIds, name).not.toContain("web_server_named_shell");
      expect(r.mitre, name).not.toContain("T1190");
    });
  };

  untouched("a Jenkins build step (java spawning cmd.exe is by design)", {
    Image: "C:\\Windows\\System32\\cmd.exe",
    CommandLine: 'cmd.exe /c call "C:\\Jenkins\\workspace\\build.bat"',
    ParentImage: "C:\\Program Files\\Jenkins\\jre\\bin\\java.exe",
    ParentCommandLine: "java -jar jenkins.war",
  });

  untouched("an npm lifecycle script (node spawning cmd.exe)", {
    Image: "C:\\Windows\\System32\\cmd.exe",
    CommandLine: "cmd.exe /d /s /c tsc -p .",
    ParentImage: "C:\\Program Files\\nodejs\\node.exe",
    ParentCommandLine: "node C:\\Program Files\\nodejs\\node_modules\\npm\\bin\\npm-cli.js run build",
  });

  untouched("an IIS worker's console host", {
    Image: "C:\\Windows\\System32\\conhost.exe",
    CommandLine: "\\??\\C:\\Windows\\system32\\conhost.exe 0xffffffff -ForceV1",
    ParentImage: "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
    ParentCommandLine: 'w3wp.exe -ap "DefaultAppPool"',
  });

  untouched("a genuine Tomcat service start (no shell switch)", {
    Image: TOMCAT,
    CommandLine: `"${TOMCAT}" //RS//Tomcat9`,
    ParentImage: "C:\\Windows\\System32\\services.exe",
    ParentCommandLine: "C:\\Windows\\system32\\services.exe",
  });

  untouched("Linux CGI — httpd spawning sh has no .exe and is ordinary", {
    Image: "/bin/sh",
    CommandLine: "sh -c /var/www/cgi-bin/report.pl",
    ParentImage: "/usr/sbin/httpd",
    ParentCommandLine: "/usr/sbin/httpd -DFOREGROUND",
  });

  untouched("an Apache directive that happens to contain ` /c ` — not a shell switch", {
    Image: "C:\\Apache24\\bin\\httpd.exe",
    CommandLine: 'httpd.exe -c "Redirect /c /new" -k start',
    ParentImage: "C:\\Windows\\System32\\services.exe",
    ParentCommandLine: "C:\\Windows\\system32\\services.exe",
  });

  untouched("cmd.exe /c under an ordinary parent", {
    Image: "C:\\Windows\\System32\\cmd.exe",
    CommandLine: "cmd.exe /c dir",
    ParentImage: "C:\\Windows\\explorer.exe",
    ParentCommandLine: "C:\\Windows\\Explorer.EXE",
  });
});

describe("bundled data/tags.yaml — shadow-copy and backup deletion in any spelling (#4193)", () => {
  const RULES = compileText(
    readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
  );
  const SYS = "C:\\Windows\\System32\\";
  // The command stands in ONE field, so each half of the rule is proven by itself.
  const fires = (field: "description" | "message", text: string): boolean => {
    const event: ForensicEvent = {
      id: "e1",
      timestamp: "2026-06-01T00:00:00Z",
      description: "Process started",
      severity: "Info",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      [field]: text,
    };
    return (runTagger([event], RULES).perEvent[0]?.ruleIds ?? []).includes("win_shadow_copy_delete");
  };

  it.each(["description", "message"] as const)("matches every spelling of the program in %s", (field) => {
    for (const [prog, args] of [
      ["vssadmin", "delete shadows /all /quiet"],
      ["wmic", "shadowcopy delete"],
      ["wbadmin", "delete backup -keepVersions:0"],
      ["wbadmin", "delete catalog -quiet"],
    ])
      for (const name of [
        prog,
        `${prog}.exe`,
        `${SYS}${prog}.exe`,
        `"${SYS}${prog}.exe"`,
        `& '${SYS}${prog}.exe'`,
      ]) {
        const text = `Process Create: CommandLine: ${name} ${args}`;
        expect(fires(field, text), text).toBe(true);
      }
    for (const text of ["bcdedit /set {default} recoveryenabled no", "Delete Catalog"])
      expect(fires(field, text), text).toBe(true);
  });

  it.each(["description", "message"] as const)("leaves list, get and start commands in %s alone", (field) => {
    for (const text of [
      "vssadmin.exe list shadows",
      `& '${SYS}vssadmin.exe' list shadows`,
      "wmic.exe shadowcopy list brief",
      "wbadmin.exe get versions",
      "wbadmin.exe start backup -backupTarget:E:",
      "bcdedit /enum",
    ])
      expect(fires(field, text), text).toBe(false);
  });
});
