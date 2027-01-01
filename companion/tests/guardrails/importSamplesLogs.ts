// Samples for the host, log and network formats. Each record is cut from the shape the importer's own
// test uses (named above it), with invented values. importSamples.ts holds the rule.
import {
  array,
  at,
  csv,
  iso,
  lines,
  ndjson,
  nixPath,
  pid,
  sample,
  secs,
  sha,
  user,
  winPath,
  type ImportSample,
  type Row,
  uid,
} from "./importSampleKit.js";
import { PANOS_FIELDS } from "../../src/analysis/panosFields.js";

const stamp = (r: Row): string => iso(r).replace(/[-:T]/g, "").slice(0, 14);

const xmlEvent = (r: Row): string =>
  `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>` +
  `<Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><Level>4</Level>` +
  `<EventRecordID>${uid(r)}</EventRecordID>` +
  `<TimeCreated SystemTime="${iso(r)}"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel>` +
  `<Computer>${r.host}</Computer></System><EventData>` +
  `<Data Name="Image">${winPath(r)}</Data><Data Name="ProcessId">${pid(r)}</Data>` +
  `<Data Name="CommandLine">run.exe --to ${r.addr}</Data><Data Name="User">ACME\\${user(r)}</Data>` +
  `<Data Name="Hashes">SHA256=${sha(r)}</Data></EventData></Event>`;

const psSep = "**********************";
const transcript = (rows: readonly Row[]): string => {
  const head = [
    psSep,
    "Windows PowerShell transcript start",
    `Start time: ${stamp(rows[0])}`,
    `Username: ACME\\${user(rows[0])}`,
    `RunAs User: ACME\\${user(rows[0])}`,
    "Configuration Name: ",
    `Machine: ${rows[0].host} (Microsoft Windows NT 10.0.19045.0)`,
    "Host Application: powershell.exe -NoLogo",
    `Process ID: ${pid(rows[0])}`,
    "PSVersion: 5.1.19041.1",
    psSep,
  ];
  const body = rows.flatMap((r) => [
    psSep,
    `Command start time: ${stamp(r)}`,
    psSep,
    `PS C:\\Users\\alice> Invoke-WebRequest http://${r.addr}/a.ps1`,
    "ok",
  ]);
  return [...head, ...body, ""].join("\n");
};

export const LOG_SAMPLES: readonly ImportSample[] = [
  // tests/analysis/thorImport.test.ts
  sample(
    "thor",
    "thor.json",
    ndjson((r) => ({
      time: iso(r),
      hostname: r.host,
      level: "Alert",
      module: "ProcessCheck",
      message: "Malicious process found",
      pid: pid(r),
      process_name: "evil.exe",
      owner: `ACME\\${user(r)}`,
      ip: r.addr,
      image_file: winPath(r),
      image_sha256: sha(r),
      reason_1: "YARA rule Test_Rule / test",
    })),
    { carries: ["user", "hash", "path", "pid"] },
  ),
  // tests/analysis/evtxXmlImport.test.ts
  sample("evtxxml", "events.xml", (rows) => `<Events>\n${rows.map(xmlEvent).join("\n")}\n</Events>\n`, {
    carries: ["user", "hash", "path", "pid"],
    form: "document",
  }),
  // tests/analysis/crowdstrikeImport.test.ts
  sample(
    "crowdstrike",
    "falcon.json",
    ndjson((r) => ({
      "#event_simpleName": "ProcessRollup2",
      aid: "0123456789abcdef0123456789abcdef",
      ComputerName: r.host,
      timestamp: String(at(r).getTime()),
      ImageFileName: winPath(r),
      CommandLine: `run.exe --to ${r.addr}`,
      ParentBaseFileName: "explorer.exe",
      UserName: user(r),
      RawProcessId: String(pid(r)),
      TargetProcessId: String(uid(r)),
      SHA256HashData: sha(r),
    })),
    { carries: ["user", "hash", "path", "pid"] },
  ),
  // tests/analysis/socratesImport.test.ts (YARA file alert)
  sample(
    "socrates",
    "socrates.json",
    array((r) => ({
      event_type: "filealerts",
      timestamp: iso(r).replace("Z", "+0000"),
      filealerts: {
        rule_name: `Test_Rule_${r.addr}`,
        tags: ["malware", "attack.t1055"],
        author: "x",
        sha256: sha(r),
        meta: { filename: "run.exe" },
      },
    })),
    { hasHost: false, carries: ["hash"], form: "json" },
  ),
  // tests/analysis/kapeImport.test.ts (Amcache)
  sample(
    "kape",
    "Amcache.csv",
    csv("ApplicationName,FullPath,FileKeyLastWriteTimestamp,SHA1,Size", (r) => [
      "evil",
      r.path ?? `C:\\Temp\\${r.addr}\\evil.exe`,
      iso(r).slice(0, 19).replace("T", " "),
      sha(r).slice(0, 40),
      "2048",
    ]),
    { hasHost: false, carries: ["hash", "path"], form: "csv" },
  ),
  // tests/analysis/cybertriageImport.test.ts
  sample(
    "cybertriage",
    "cybertriage.json",
    ndjson((r) => ({
      ctType: "process",
      datetime: iso(r).slice(0, 19),
      epoch_timestamp: secs(r),
      event_timestamp: iso(r).slice(0, 19),
      hostName: r.host,
      message: `${nixPath(r)} --to ${r.addr}`,
      path: nixPath(r),
      parentProcess: "cscript.exe",
      pid: pid(r),
      ppid: 5904,
      score: "LikelyNotable_Normal",
      scoreDescription: "Had unexpected parent",
      timestamp_desc: "Process Created",
    })),
    { carries: ["path", "pid"] },
  ),
  // tests/analysis/psTranscriptImport.test.ts
  sample("pstranscript", "PowerShell_transcript.ACME-WS01.AbCdEf12.20260514120000.txt", transcript, {
    hasHost: false, // the host is in the file's head, so two hosts are two files
    form: "document",
  }),
  // tests/analysis/bashHistoryImport.test.ts
  sample(
    "bashhistory",
    "alice.bash_history",
    lines((r) => `#${secs(r)}\nwget http://${r.addr}/a -O ${nixPath(r)}`),
    { hasHost: false, carries: ["path"], form: "lines" },
  ),
  // tests/analysis/panosImport.test.ts builds records from PANOS_FIELDS; the same columns, spelled out
  sample("panos", "panos.log", lines(panosTraffic), { carries: ["user"], form: "lines" }),
  // tests/analysis/azureDnsImport.test.ts
  sample(
    "azuredns",
    "ASimDnsActivityLogs.jsonl",
    ndjson((r) => ({
      TenantId: "00000000-0000-0000-0000-000000000000",
      TimeGenerated: iso(r),
      EventCount: 1,
      EventType: "Query",
      EventSubType: "request",
      EventResult: "NA",
      EventResultDetails: "NA",
      EventOriginalType: "256",
      EventProduct: "DNS Server",
      EventVendor: "Microsoft",
      DvcIpAddr: "192.0.2.10",
      DvcHostname: r.host,
      SrcIpAddr: r.addr,
      DstIpAddr: "192.0.2.10",
      DnsQuery: "www.example.com",
      DnsQueryType: 1,
      DnsQueryTypeName: "A",
      DnsResponseCode: null,
      DnsResponseName: "[]",
      DvcAction: "",
      ThreatCategory: "",
      ThreatName: "",
      Type: "ASimDnsActivityLogs",
    })),
  ),
  // tests/analysis/rcloneImport.test.ts
  sample(
    "rclone",
    "rclone.log",
    (rows) =>
      [
        `${rcloneTime(rows[0])} INFO  : rclone v1.65.0 starting`,
        ...rows.map((r) => `${rcloneTime(r)} INFO  : docs/${r.addr}/report.pdf: Copied (new)`),
        "",
      ].join("\n"),
    { hasHost: false, form: "lines" },
  ),
];

function rcloneTime(r: Row): string {
  return iso(r).slice(0, 19).replace("T", " ").replaceAll("-", "/");
}

function panosTraffic(r: Row): string {
  const t = iso(r).slice(0, 19).replace("T", " ").replaceAll("-", "/");
  const values: Record<string, string> = {
    futureuse0: "1",
    receivetime: t,
    serial: "013201000001",
    type: "TRAFFIC",
    subtype: "deny",
    generatedtime: t,
    src: "192.0.2.200",
    dst: r.addr,
    rule: "deny-web",
    srcuser: `acme\\${user(r)}`,
    app: "ssl",
    vsys: "vsys1",
    fromzone: "trust",
    tozone: "untrust",
    sport: "50123",
    dport: "443",
    proto: "tcp",
    action: "deny",
    devicename: r.host,
  };
  return PANOS_FIELDS.TRAFFIC.map((n) => values[n] ?? "").join(",");
}
