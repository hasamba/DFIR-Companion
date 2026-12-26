import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { compileText } from "../../src/analysis/taggerStore.js";
import { runTagger, applyToForensicEvent } from "../../src/analysis/tagger.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import { parseShellHistoryFile } from "../../src/analysis/bashHistoryImport.js";
import { parseOsqueryLog } from "../../src/analysis/osqueryImport.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import { parseHayabusaTimeline } from "../../src/analysis/hayabusaImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #1964: a web vulnerability scanner (sqlmap, dirsearch, xray, vulmap, WebLogicScan) run from a host
// in the case reached the timeline with no technique and no raised grade, so an Info row never
// reached the AI and a playbook that starts with scanning (T1595.002) could not match. These tests
// run the REAL importers and the SHIPPED ruleset: a scan grades Medium, an exploit mode grades High
// with T1190, and file paths, package installs and the radiology "xray" viewer stay untouched.
const RULES = compileText(
  readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
);
const BASE = "web_scanner_tool";
const EXPLOIT = "web_scanner_exploit_mode";

type Tagged = { severity: string; ruleIds: string[]; mitre: string[]; tags: string[] };

function apply(mapped: Partial<ForensicEvent>): Tagged {
  const event = {
    ...mapped,
    id: "e1",
    relatedFindingIds: [],
    sourceScreenshots: [],
    mitreTechniques: mapped.mitreTechniques ?? [],
  } as unknown as ForensicEvent;
  const proposal = runTagger([event], RULES).perEvent[0];
  const after = proposal ? applyToForensicEvent(event, proposal) : event;
  return {
    severity: after.severity,
    ruleIds: proposal?.ruleIds ?? [],
    mitre: after.mitreTechniques ?? [],
    tags: proposal?.tags ?? [],
  };
}

function sysmon(commandLine: string): Tagged {
  const mapped = parseSiemExport(
    JSON.stringify([
      {
        "@timestamp": "2026-01-02T03:04:05Z",
        channel: "Microsoft-Windows-Sysmon/Operational",
        computer_name: "H1",
        event_id: 1,
        event_data: { Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: commandLine },
      },
    ]),
  );
  return apply(mapped.events[0]);
}

function bash(cmd: string): Tagged {
  const parsed = parseShellHistoryFile(`${cmd}\n`, { user: "lab" });
  return apply(parsed.events[0]);
}

function hayabusa(cmdline: string): Tagged {
  const row = {
    Timestamp: "2026-09-22 14:37:51.894 +00:00",
    Computer: "WS-01",
    Channel: "Microsoft-Windows-Sysmon/Operational",
    EID: 1,
    Level: "info",
    Title: "Proc Exec",
    RecordID: 1001,
    Details: { Cmdline: cmdline, Proc: "C:\\Python311\\python.exe", PID: 1112 },
  };
  const parsed = parseHayabusaTimeline(JSON.stringify([row]));
  return apply(parsed.events[0]);
}

const SCANS: string[] = [
  '"C:\\Python311\\python.exe" sqlmap.py -u http://203.0.113.5/?id=1 --batch',
  '"C:\\Program Files\\Python311\\python.exe" C:\\tools\\sqlmap\\sqlmap.py -r req.txt',
  "xray_windows_amd64.exe webscan --basic-crawler http://203.0.113.5",
  '"C:\\tools\\xray\\xray.exe" ws --url http://203.0.113.5',
  "xray.exe --config c.yaml webscan --listen 127.0.0.1:7777",
  "xray_windows_amd64.exe servicescan --target 203.0.113.5",
  "python dirsearch.py -u http://203.0.113.5 -e php",
  "python vulmap.py -u http://203.0.113.5",
  "python WeblogicScan.py -u 10.0.0.9 -p 7001",
  "py -3 WeblogicScan.py 10.0.0.9 7001",
];

const EXPLOITS: string[] = [
  '"C:\\Python311\\python.exe" sqlmap.py -u http://203.0.113.5/?id=1 --os-shell',
  "sqlmap.exe --url=http://203.0.113.5 --file-write=a.php --file-dest=C:\\inetpub\\wwwroot\\a.php",
  "python vulmap.py -u http://203.0.113.5 -m exp -a weblogic",
  "python vulmap.py -u http://203.0.113.5 --mode=exp",
];

const SYSMON_NEGATIVES: string[] = [
  "notepad C:\\Users\\a\\Documents\\xray\\notes.txt",
  '"C:\\Program Files\\XRay Viewer\\xray.exe" --open study.dcm',
  '"C:\\Program Files\\Radiology\\xray.exe" ss1.dcm',
  "xray.exe --help",
  'mspaint "C:\\scans\\xray-chest.png"',
  "cmd.exe /c type C:\\logs\\weblogicscan.log",
  "python -m pip download sqlmap --no-deps",
  "git clone https://github.com/sqlmapproject/sqlmap.git",
  "notepad++.exe C:\\tools\\sqlmap\\README.md",
  "findstr /i sqlmap C:\\inetpub\\logs\\u_ex.log",
  "python3 -m http.server 8000",
];

describe("bundled data/tags.yaml — web vulnerability scanners (#1964)", () => {
  it("loads both rules with their grades and techniques", () => {
    const base = RULES.rules.find((r) => r.id === BASE);
    const exploit = RULES.rules.find((r) => r.id === EXPLOIT);
    expect(base?.severity).toBe("Medium");
    expect(base?.mitre).toEqual(["T1595.002"]);
    expect(base?.tags).toEqual(expect.arrayContaining(["web-scanner", "reconnaissance"]));
    expect(exploit?.severity).toBe("High");
    expect(exploit?.mitre).toEqual(expect.arrayContaining(["T1595.002", "T1190"]));
  });

  describe("Sysmon EID 1 command lines", () => {
    it.each(SCANS)("grades a scan Medium with T1595.002: %s", (cmd) => {
      const r = sysmon(cmd);
      expect(r.ruleIds).toContain(BASE);
      expect(r.ruleIds).not.toContain(EXPLOIT);
      expect(r.severity).toBe("Medium");
      expect(r.mitre).toContain("T1595.002");
      expect(r.tags).toContain("web-scanner");
    });

    it.each(EXPLOITS)("grades an exploit mode High with T1190: %s", (cmd) => {
      const r = sysmon(cmd);
      expect(r.ruleIds).toContain(EXPLOIT);
      expect(r.severity).toBe("High");
      expect(r.mitre).toEqual(expect.arrayContaining(["T1595.002", "T1190"]));
    });

    it.each(SYSMON_NEGATIVES)("does not match: %s", (cmd) => {
      const r = sysmon(cmd);
      expect(r.ruleIds).not.toContain(BASE);
      expect(r.ruleIds).not.toContain(EXPLOIT);
    });

    it("needs a token boundary after the exploit flag", () => {
      const r = sysmon("sqlmap -u http://203.0.113.5 --os-shellfoo");
      expect(r.ruleIds).toContain(BASE);
      expect(r.ruleIds).not.toContain(EXPLOIT);
    });
  });

  describe("Hayabusa EID 1 rows", () => {
    it("grades a sqlmap command line Medium with T1595.002", () => {
      const r = hayabusa('"C:\\Python311\\python.exe" sqlmap.py -u http://203.0.113.5/?id=1 --batch');
      expect(r.ruleIds).toContain(BASE);
      expect(r.severity).toBe("Medium");
      expect(r.mitre).toContain("T1595.002");
    });
  });

  describe("bash history rows", () => {
    it.each([
      "sqlmap -u http://203.0.113.5 --batch",
      "cd /opt/dirsearch && python3 dirsearch.py -u http://203.0.113.5",
      "./xray_linux_amd64 webscan --url http://203.0.113.5",
      "python3 WeblogicScan.py 10.0.0.9 7001",
    ])("grades a scan Medium: %s", (cmd) => {
      const r = bash(cmd);
      expect(r.ruleIds).toContain(BASE);
      expect(r.severity).toBe("Medium");
      expect(r.mitre).toContain("T1595.002");
    });

    it.each([
      "sudo sqlmap -u 'http://203.0.113.5/?id=1' --os-shell",
      "proxychains4 python3 vulmap.py -u http://203.0.113.5 -m exp",
    ])("grades an exploit mode High with T1190: %s", (cmd) => {
      const r = bash(cmd);
      expect(r.ruleIds).toContain(EXPLOIT);
      expect(r.severity).toBe("High");
      expect(r.mitre).toEqual(expect.arrayContaining(["T1595.002", "T1190"]));
    });

    it.each([
      "cd /opt/sqlmap",
      "vim vulmap.py",
      "git clone https://github.com/sqlmapproject/sqlmap.git",
      "grep -r sqlmap /var/log/nginx/access.log",
      "cat /opt/sqlmap/README.md",
      "pip install sqlmap",
      "ls ~/xray",
    ])("does not match: %s", (cmd) => {
      const r = bash(cmd);
      expect(r.ruleIds).not.toContain(BASE);
      expect(r.ruleIds).not.toContain(EXPLOIT);
    });
  });
});

// #4229: the same command, collected with Velociraptor instead of imported as a file.
describe("bundled data/tags.yaml — web scanners in a collected shell history (#4229)", () => {
  const ARTIFACT = "Linux.Sys.BashHistory";
  const collected = (Line: string, artifactInRow = true, extra: object = {}): Tagged => {
    const row = {
      Line,
      OSPath: "/home/lab.example/.bash_history",
      ...extra,
      ...(artifactInRow ? { _Source: ARTIFACT } : {}),
    };
    return apply(parseVelociraptorJson(JSON.stringify([row]), { artifact: ARTIFACT }).events[0]);
  };

  it.each([
    "sqlmap -u http://203.0.113.5/?id=1 --batch",
    "python3 dirsearch.py -u http://203.0.113.5",
    "./xray webscan --url http://203.0.113.5",
    "sudo sqlmap -u http://203.0.113.5/?id=1 && cat /etc/shadow",
  ])("tags a scan like the imported file: %s", (cmd) => {
    for (const r of [collected(cmd), collected(cmd, false)]) {
      expect(r.ruleIds).toContain(BASE);
      expect(r.severity).toBe(bash(cmd).severity);
      expect(r.mitre).toContain("T1595.002");
    }
  });

  it("grades an exploit mode High", () => {
    const r = collected("sqlmap -u http://203.0.113.5/?id=1 --os-shell");
    expect(r.ruleIds).toContain(EXPLOIT);
    expect(r.severity).toBe("High");
  });

  it.each(["cd /opt/sqlmap", "git clone https://github.com/sqlmapproject/sqlmap.git", "vim vulmap.py"])(
    "does not match: %s",
    (cmd) => {
      expect(collected(cmd).ruleIds).not.toContain(BASE);
    },
  );

  // #4259: a zsh history line starts with the time, so a `;` stands in front of the tool name.
  it.each([
    "sqlmap -u http://203.0.113.5/?id=1 --batch",
    "./xray webscan --url http://203.0.113.5",
    "python3 dirsearch.py -u http://203.0.113.5",
  ])("tags a scan behind a zsh time prefix: %s", (cmd) => {
    const r = collected(`: 1715688014:0;${cmd}`);
    expect(r.ruleIds).toContain(BASE);
    expect(r.severity).toBe("Medium");
  });

  it("grades an exploit mode behind a zsh time prefix High", () => {
    const r = collected(": 1715688014:0;sqlmap -u http://203.0.113.5/?id=1 --os-shell");
    expect(r.ruleIds).toContain(EXPLOIT);
    expect(r.severity).toBe("High");
  });

  it("does not match a prefixed git clone", () => {
    const r = collected(": 1715688014:0;git clone https://github.com/sqlmapproject/sqlmap.git");
    expect(r.ruleIds).not.toContain(BASE);
  });

  // #4259: the host suffix " - @ host" must not read as the tool's argument.
  describe("on a row with a host name", () => {
    const Fqdn = "h1.example";

    it.each(["cd /opt/sqlmap", "vim vulmap.py", "ls /opt/dirsearch", "cat /opt/WeblogicScan.py"])(
      "does not match: %s",
      (cmd) => {
        for (const line of [cmd, `: 1715688014:0;${cmd}`]) {
          const r = collected(line, true, { Fqdn });
          expect(r.ruleIds).not.toContain(BASE);
          expect(r.ruleIds).not.toContain(EXPLOIT);
        }
      },
    );

    it.each([
      ["sqlmap -u http://203.0.113.5/?id=1", BASE],
      ["sqlmap -u http://203.0.113.5/?id=1 --os-shell", EXPLOIT],
      ["python3 WeblogicScan.py 10.0.0.9 7001", BASE],
    ])("still matches: %s", (cmd, rule) => {
      expect(collected(cmd, true, { Fqdn }).ruleIds).toContain(rule);
    });
  });

  it("does not read rows of other artifacts", () => {
    const row = { Line: "sqlmap -u http://203.0.113.5", OSPath: "/srv/notes.txt", _Source: "Custom.Lines" };
    expect(apply(parseVelociraptorJson(JSON.stringify([row])).events[0]).ruleIds).not.toContain(BASE);
  });
});

// #4242: the same command in a shell history row of an osquery result log.
describe("bundled data/tags.yaml — web scanners in osquery shell history rows (#4242)", () => {
  const osquery = (columns: object): Tagged =>
    apply(
      parseOsqueryLog(
        JSON.stringify({
          name: "pack/example/typed",
          hostIdentifier: "web-1",
          unixTime: 1722513600,
          action: "added",
          columns,
        }),
      ).events[0],
    );
  const typed = (command: string): Tagged =>
    osquery({ uid: "1000", time: "0", command, history_file: "/root/.bash_history" });

  it.each([
    "sqlmap -u http://203.0.113.5/?id=1 --batch",
    "sudo python3 /opt/sqlmap/sqlmap.py -r req.txt",
    "python3 dirsearch.py -u http://203.0.113.5",
    "./xray_linux_amd64 webscan --url http://203.0.113.5",
    "xray ws",
  ])("grades a scan like the imported file: %s", (cmd) => {
    const r = typed(cmd);
    expect(r.ruleIds).toContain(BASE);
    expect(r.ruleIds).not.toContain(EXPLOIT);
    expect(r.severity).toBe("Medium");
    expect(bash(cmd).severity).toBe("Medium");
    expect(r.mitre).toContain("T1595.002");
  });

  it.each([
    "sqlmap -u http://203.0.113.5/?id=1 --os-shell",
    "python3 vulmap.py -u http://203.0.113.5 -m exp",
    "sqlmap -u http://203.0.113.5 --file-write=a.php",
  ])("grades an exploit mode High, also at the end of the command: %s", (cmd) => {
    const r = typed(cmd);
    expect(r.ruleIds).toContain(EXPLOIT);
    expect(r.severity).toBe("High");
    expect(r.mitre).toEqual(expect.arrayContaining(["T1595.002", "T1190"]));
  });

  it.each([
    "cd /opt/sqlmap",
    "vim vulmap.py",
    "git clone https://github.com/sqlmapproject/sqlmap.git",
    "pip install sqlmap",
    "ls ~/xray",
  ])("does not match: %s", (cmd) => {
    const r = typed(cmd);
    expect(r.ruleIds).not.toContain(BASE);
    expect(r.ruleIds).not.toContain(EXPLOIT);
  });

  it("does not read process, crontab and container rows", () => {
    const command = "sqlmap -u http://203.0.113.5 --os-shell";
    const others = [
      { pid: "4410", path: "/usr/bin/python3", cmdline: command },
      { minute: "5", hour: "*", command, path: "/etc/cron.d/example" },
      { id: "0123456789ab", name: "/app1", image: "example/app:1", command, state: "running" },
    ];
    for (const columns of others) {
      const r = osquery(columns);
      expect(r.ruleIds).not.toContain(BASE);
      expect(r.ruleIds).not.toContain(EXPLOIT);
    }
  });
});
