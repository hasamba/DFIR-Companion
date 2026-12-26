import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { compileText } from "../../src/analysis/taggerStore.js";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { runTagger, applyToForensicEvent } from "../../src/analysis/tagger.js";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { isServerMaintenance } from "../../src/analysis/serverCommandBurst.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// A web or database server starting a shell, and a web server writing its own page, read from the
// log shapes the rules used to miss: Security 4688 (ParentProcessName, not Sysmon's ParentImage) and
// Defender XDR (full image paths, and no Sysmon "(EID 11)" text). Real importers, shipped ruleset,
// synthetic rows only.

const RULES = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);
const AT = "2026-03-01T08:00:00Z";
const W3WP = "C:\\Windows\\System32\\inetsrv\\w3wp.exe";
const CMD = "C:\\Windows\\System32\\cmd.exe";
const ROBOCOPY = "C:\\Windows\\System32\\Robocopy.exe";

type Graded = { severity: string; ruleIds: string[] };

function tag(mapped: Partial<ForensicEvent> | SiemEvent): Graded {
  const event = {
    ...mapped,
    id: "e1",
    relatedFindingIds: [],
    sourceScreenshots: [],
    mitreTechniques: mapped.mitreTechniques ?? [],
  } as unknown as ForensicEvent;
  const proposal = runTagger([event], RULES).perEvent[0];
  const after = proposal ? applyToForensicEvent(event, proposal) : event;
  return { severity: after.severity, ruleIds: proposal?.ruleIds ?? [] };
}

function split(path: string): [string, string] {
  const cut = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
  return [path.slice(0, cut), path.slice(cut + 1)];
}

function security4688(parent: string, image: string, commandLine: string, at = AT) {
  return {
    TimeGenerated: at,
    Computer: "iis-a.example.test",
    Channel: "Security",
    EventSourceName: "Microsoft-Windows-Security-Auditing",
    EventID: 4688,
    NewProcessId: "0x1018",
    NewProcessName: image,
    ParentProcessName: parent,
    CommandLine: commandLine,
  };
}

function defenderProcess(parent: string, image: string, commandLine: string, at = AT) {
  const [folder, file] = split(parent);
  return {
    Timestamp: at,
    DeviceName: "srv01.example.test",
    ActionType: "ProcessCreated",
    FileName: split(image)[1],
    FolderPath: image,
    ProcessCommandLine: commandLine,
    InitiatingProcessFileName: file,
    InitiatingProcessFolderPath: `${folder}${parent.includes("/") ? "/" : "\\"}${file}`,
    ReportId: 1,
  };
}

function defenderFile(action: string, target: string, writer: string) {
  return {
    Timestamp: AT,
    DeviceName: "iis-a.example.test",
    ActionType: action,
    FileName: split(target)[1],
    FolderPath: target,
    InitiatingProcessFileName: split(writer)[1],
    InitiatingProcessFolderPath: writer,
    ReportId: 1,
  };
}

const mde = (...rows: object[]) => parseMdeHunting(rows.map((r) => JSON.stringify(r)).join("\n")).events;
const siem = (...rows: object[]) => parseSiemExport(rows.map((r) => JSON.stringify(r)).join("\n")).events;

describe("a web server opening a shell, in every Windows log shape", () => {
  it("carries the parent of a Security 4688 process creation", () => {
    const [e] = siem(security4688(W3WP, CMD, "cmd.exe /c dir"));
    expect(e.parentName).toBe("w3wp.exe");
    expect(e.canonical?.process?.parent?.executable).toBe(W3WP);
  });

  it("grades it High from a Security 4688 record", () => {
    const r = tag(siem(security4688(W3WP, CMD, "cmd.exe /c dir"))[0]);
    expect(r.ruleIds).toContain("web_server_shell_child");
    expect(r.severity).toBe("High");
  });

  it("grades it High from a Defender record, whose names are full paths", () => {
    const r = tag(mde(defenderProcess(W3WP, CMD, "cmd.exe /c dir"))[0]);
    expect(r.ruleIds).toContain("web_server_shell_child");
    expect(r.severity).toBe("High");
  });

  it("grades a renamed shell High from a Defender record", () => {
    const r = tag(mde(defenderProcess(CMD, "C:\\site\\httpd.exe", '"C:\\site\\httpd.exe" /c dir'))[0]);
    expect(r.ruleIds).toContain("web_server_named_shell");
  });

  it("leaves an ordinary parent, and a look-alike name, alone", () => {
    for (const parent of ["C:\\Windows\\explorer.exe", "C:\\tools\\notw3wp.exe"]) {
      expect(tag(mde(defenderProcess(parent, CMD, "cmd.exe /c dir"))[0]).ruleIds).not.toContain(
        "web_server_shell_child",
      );
      expect(tag(siem(security4688(parent, CMD, "cmd.exe /c dir"))[0]).ruleIds).not.toContain(
        "web_server_shell_child",
      );
    }
  });

  it("keeps the shell row when the import cuts to its row limit", async () => {
    const minute = (i: number) => new Date(Date.parse(AT) + i * 60_000).toISOString();
    const quiet = Array.from({ length: 5 }, (_, i) =>
      defenderProcess("C:\\Windows\\explorer.exe", `C:\\apps\\app${i}.exe`, `app${i}.exe`, minute(i)),
    );
    const shell = defenderProcess(W3WP, CMD, "cmd.exe /c dir", minute(60));
    const text = [...quiet, shell].map((r) => JSON.stringify(r)).join("\n");
    const events = await runInImportPreGrade(createPreGrader(RULES), async () => {
      return parseMdeHunting(text, { maxEvents: 2 }).events;
    });
    expect(events[0].severity).toBe("High");
    expect(events[0].commandLine).toBe("cmd.exe /c dir");
  });
});

describe("a web server writing its own page, in a Defender log", () => {
  const PAGE = "C:\\inetpub\\shop\\uploads\\42\\x.ASHX";
  const LAYOUTS =
    "C:\\Program Files\\Common Files\\microsoft shared\\Web Server Extensions\\16\\TEMPLATE\\LAYOUTS\\";

  it("grades a page w3wp.exe created under a web root High", () => {
    const r = tag(mde(defenderFile("FileCreated", PAGE, W3WP))[0]);
    expect(r.ruleIds).toContain("web_server_script_write_defender");
    expect(r.severity).toBe("High");
  });

  // #4158: Medium, because a CMS or a deploy tool that runs inside the worker writes web.config too.
  it.each(["web.config", "global.asa", "Global.asax", "a.ascx", "a.cshtml", "a.svc", "a.soap", "a.rem"])(
    "grades %s w3wp.exe created under a web root Medium",
    (file) => {
      const r = tag(mde(defenderFile("FileCreated", `C:\\inetpub\\shop\\uploads\\42\\${file}`, W3WP))[0]);
      expect(r.ruleIds).toContain("web_server_config_write_defender");
      expect(r.severity).toBe("Medium");
    },
  );

  it("grades a page w3wp.exe created in SharePoint LAYOUTS High", () => {
    const r = tag(mde(defenderFile("FileCreated", `${LAYOUTS}x.aspx`, W3WP))[0]);
    expect(r.ruleIds).toContain("sharepoint_layouts_script_write_defender");
    expect(r.severity).toBe("High");
  });

  it("grades a documented ToolShell page name High whoever wrote it", () => {
    const r = tag(mde(defenderFile("FileCreated", `${LAYOUTS}spinstall0.aspx`, CMD))[0]);
    expect(r.ruleIds).toContain("sharepoint_toolshell_file");
  });

  it.each([
    ["a modified page", defenderFile("FileModified", PAGE, W3WP)],
    ["an uploaded picture", defenderFile("FileCreated", "C:\\inetpub\\shop\\uploads\\42\\x.png", W3WP)],
    ["a page a deploy tool wrote", defenderFile("FileCreated", PAGE, "C:\\deploy\\msdeploy.exe")],
    ["IIS's own scratch folder", defenderFile("FileCreated", "C:\\inetpub\\temp\\x\\a.aspx", W3WP)],
    ["another .config file", defenderFile("FileCreated", "C:\\inetpub\\shop\\app.config", W3WP)],
    ["a scratch web.config", defenderFile("FileCreated", "C:\\inetpub\\temp\\x\\web.config", W3WP)],
    ["a copied web.config", defenderFile("FileCreated", "C:\\inetpub\\shop\\web.config", ROBOCOPY)],
    [
      "a file name that imitates the writer text",
      defenderFile("FileCreated", "C:\\inetpub\\shop\\a via w3wp.exe\\b.aspx", "C:\\deploy\\msdeploy.exe"),
    ],
  ])("leaves %s alone", (_name, row) => {
    expect(tag(mde(row)[0]).severity).toBe("Low");
  });
});

describe("a database server opening a shell", () => {
  const POSTGRES = "/usr/lib/postgresql/16/bin/postgres";
  const SQLSERVR = "C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe";
  const DASH = "/usr/bin/dash";
  const RULE = "database_server_shell_child";

  it("grades PostgreSQL starting a shell Medium", () => {
    const r = tag(mde(defenderProcess(POSTGRES, DASH, "sh -c -- 'ls /srv'"))[0]);
    expect(r.ruleIds).toContain(RULE);
    expect(r.severity).toBe("Medium");
  });

  it("grades SQL Server starting cmd.exe Medium, from Defender and from Security 4688", () => {
    expect(tag(mde(defenderProcess(SQLSERVR, CMD, '"cmd.exe" /c dir'))[0]).ruleIds).toContain(RULE);
    expect(tag(siem(security4688(SQLSERVR, CMD, '"cmd.exe" /c dir'))[0]).ruleIds).toContain(RULE);
  });

  it.each(["bash.exe", "sh.exe"])("grades SQL Server starting %s Medium, as it does cmd.exe", (shell) => {
    const image = `C:\\Program Files\\Git\\bin\\${shell}`;
    const commandLine = `"${image}" -c "ls /srv"`;
    for (const e of [
      mde(defenderProcess(SQLSERVR, image, commandLine))[0],
      siem(security4688(SQLSERVR, image, commandLine))[0],
    ]) {
      const r = tag(e);
      expect(r.ruleIds).toContain(RULE);
      expect(r.severity).toBe("Medium");
    }
  });

  const WAL = "pg_wal/0000000100000000000000A1";
  it.each([
    `sh -c -- 'pgbackrest --stanza=main archive-push ${WAL}'`,
    `sh -c "/usr/bin/wal-g wal-push ${WAL}"`,
    `sh -c -- 'test ! -f /mnt/archive/0000000100000000000000A1 && cp ${WAL} /mnt/archive/0000000100000000000000A1'`,
    `sh -c cp ${WAL} /mnt/archive/0000000100000000000000A1`,
    `sh -c 'wsrep_sst_rsync --role joiner --address 192.0.2.7'`,
    `bash.exe -c "cp ${WAL} /mnt/archive/0000000100000000000000A1"`,
    `sh.exe -c "pgbackrest --stanza=main archive-push ${WAL}"`,
    `"C:\\Program Files\\Git\\bin\\bash.exe" -c "cp ${WAL} /mnt/archive/0000000100000000000000A1"`,
    `"C:\\Program Files\\Git\\bin\\sh.exe" -c "pgbackrest --stanza=main archive-push ${WAL}"`,
    `sh -c 'cp "${WAL}" "/mnt/wal archive/0000000100000000000000A1"'`,
    `sh -c -- 'test ! -f "/mnt/wal archive/A1" && cp "${WAL}" "/mnt/wal archive/A1"'`,
    `C:\\Windows\\system32\\cmd.exe /c copy "pg_wal\\0000000100000000000000A1" "D:\\wal archive\\0000000100000000000000A1"`,
  ])("leaves the server's own archive or replication job alone: %s", (commandLine) => {
    const image = commandLine.startsWith("C:") ? CMD : DASH;
    const events = mde(defenderProcess(POSTGRES, image, commandLine));
    expect(tag(events[0]).ruleIds).not.toContain(RULE);
    // The burst detector holds the same exclusion; the two must agree.
    expect(isServerMaintenance(events[0].commandLine ?? "")).toBe(true);
  });

  it.each([
    `sh -c -- 'pgbackrest --version; ls /srv'`,
    `bash.exe -c "pgbackrest --version; ls /srv"`,
    `"C:\\Program Files\\Git\\bin\\bash.exe" -c "pgbackrest --version; ls /srv"`,
    `sh -c -- 'cp ${WAL} /mnt/archive/a && ls /srv'`,
    `sh -c -- 'pgbackrest $(ls /srv)'`,
    `sh -c 'cp "${WAL}" "/mnt/$(ls /srv)"'`,
    `sh -c 'cp "${WAL}" "/mnt/a" ; "ls" "/srv"'`,
    `cmd.exe /c copy "pg_wal\\0000000100000000000000A1" "D:\\a" & dir "D:\\"`,
    `sh -c -- 'ls /srv # pgbackrest'`,
  ])("still grades a command that only borrows a backup tool's name: %s", (commandLine) => {
    expect(tag(mde(defenderProcess(POSTGRES, DASH, commandLine))[0]).ruleIds).toContain(RULE);
    expect(isServerMaintenance(commandLine)).toBe(false);
  });

  it("leaves the server's own worker processes alone", () => {
    const r = tag(mde(defenderProcess(POSTGRES, POSTGRES, "postgres: autovacuum worker"))[0]);
    expect(r.ruleIds).not.toContain(RULE);
  });
});
