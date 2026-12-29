import { readdirSync, readFileSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { buildImporter } from "../../src/analysis/declarativeImporter.js";
import { EXAMPLE_IMPORTER_SPEC, parseImporterSpec } from "../../src/analysis/importerSpec.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";
import { buildBulkImportSink } from "../../src/composition/bulkImportSink.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { tempCase, type TempCase } from "../helpers/cloudCollectFakes.js";

// #4374: the stored import line named the busiest host even when the file held many. Every import
// route that prints a host is driven here with one machine and with two. Synthetic values only.

const A = "ACME-WS01";
const B = "ACME-DC01";
const IMPORTED_AT = "2026-12-29T00:00:00Z";
type Row = Record<string, unknown>;

const ndjson = (rows: readonly object[]): string => rows.map((r) => JSON.stringify(r)).join("\n");
const time = (n: number): string => `2026-05-01T10:0${n}:00Z`;

const sigmaHit = (host: string, n: number): Row => ({
  group: "Sigma",
  kind: "individual",
  name: "Suspicious PowerShell Encoded Command",
  level: "high",
  status: "stable",
  timestamp: time(n),
  tags: ["attack.t1059.001"],
  document: {
    kind: "evtx",
    path: "Security.evtx",
    data: {
      Event: {
        System: {
          Provider: { "#attributes": { Name: "Microsoft-Windows-Sysmon" } },
          EventID: 1,
          Channel: "Microsoft-Windows-Sysmon/Operational",
          Computer: host,
          TimeCreated: { "#attributes": { SystemTime: time(n) } },
        },
        EventData: { Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: `cmd.exe /c step${n}` },
      },
    },
  },
});
const xmlEvent = (host: string, n: number): string =>
  `<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID>` +
  `<TimeCreated SystemTime="${time(n)}"/><Channel>Security</Channel><Computer>${host}</Computer></System>` +
  `<EventData><Data Name="TargetUserName">alice</Data><Data Name="LogonType">3</Data></EventData></Event>`;
const siemRow = (host: string, n: number): Row => ({
  "@timestamp": time(n),
  message: `synthetic event ${n}`,
  host: { name: host },
  event: { module: "endpoint" },
});
const elasticAudit = (host: string, n: number): Row => ({
  "@timestamp": time(n),
  host: { name: host },
  event: { action: "syscall", module: "auditd" },
  auditd: { log: { record_type: "SYSCALL", sequence: n, syscall: "execve", success: true } },
  process: { name: "id", executable: "/usr/bin/id" },
});
const wazuhAlert = (host: string, n: number, level = 10): Row => ({
  id: `1700000000.${n}`,
  timestamp: time(n),
  rule: { level, description: `synthetic alert ${n}`, id: `57${n}0`, groups: ["pam"] },
  agent: { id: "001", name: host },
});
const falconRow = (ComputerName: string, n: number): Row => ({
  "#event_simpleName": "ProcessRollup2",
  "@id": `synthetic-event-${n}`,
  aid: "0123456789abcdef0123456789abcdef",
  ComputerName,
  timestamp: `173140000000${n}`,
  ImageFileName: "\\Device\\HarddiskVolume2\\Windows\\System32\\cmd.exe",
  CommandLine: `cmd.exe /c step${n}`,
});
const mftRow = (host: string, n: number): Row => ({
  _Source: "Windows.NTFS.MFT",
  Fqdn: host,
  OSPath: `C:\\Users\\alice\\file${n}.txt`,
  Created0x10: time(n),
  LastModified0x10: time(n),
});

const opts = { label: "export.json", idPrefix: "hn1", importedAt: IMPORTED_AT };
type Route = [
  string,
  (host: string, n: number) => string,
  (t: TempCase, text: string) => Promise<InvestigationState>,
];

const lines = (make: (host: string, n: number) => object) => (host: string, n: number) =>
  JSON.stringify(make(host, n));

const bulkPipeline = (t: TempCase): AnalysisPipeline =>
  new AnalysisPipeline({
    stateStore: t.stateStore,
    superTimelineStore: t.superTimelineStore,
    bulkImportSink: buildBulkImportSink({
      stateStore: t.stateStore,
      superTimelineStore: t.superTimelineStore,
      log: () => {},
      env: { ...process.env, DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "1" },
    }),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });

const fromDisk = async (t: TempCase, text: string, name: string): Promise<string> => {
  const path = join(t.root, name);
  await writeFile(path, text);
  return path;
};

function mdeImporter() {
  const spec = parseImporterSpec(EXAMPLE_IMPORTER_SPEC);
  if (!spec.ok) throw new Error("example importer spec is invalid");
  return buildImporter(spec.spec);
}
const MDE_HEADER =
  "Timestamp,DeviceName,ActionType,FileName,Severity,SHA256,RemoteIP,AccountDomain,AccountName,AttackTechniques\n";

const ROUTES: Route[] = [
  [
    "THOR",
    lines((hostname, n) => ({
      time: time(n),
      hostname,
      level: "Alert",
      module: "ProcessCheck",
      message: `synthetic finding ${n}`,
    })),
    (t, text) => t.pipeline.importThor("c1", text, opts),
  ],
  ["Chainsaw", lines(sigmaHit), (t, text) => t.pipeline.importChainsaw("c1", text, opts)],
  ["Velociraptor", lines(mftRow), (t, text) => t.pipeline.importVelociraptor("c1", text, opts)],
  ["Velociraptor bulk", lines(mftRow), (t, text) => bulkPipeline(t).importVelociraptor("c1", text, opts)],
  [
    "Cyber Triage",
    lines((hostName, n) => ({
      ctType: "File",
      datetime: `2026-05-01T10:0${n}:00`,
      event_timestamp: `2026-05-01T10:0${n}:00`,
      hostName,
      message: `/temp/tool${n}.exe`,
      path: `/temp/tool${n}.exe`,
      score: "Notable_Normal",
      scoreDescription: "synthetic reason",
      threat_type: "File",
      timestamp_desc: "File Created",
    })),
    (t, text) => t.pipeline.importCybertriage("c1", text, opts),
  ],
  [
    "Sentinel Linux",
    lines((Computer, n) => ({
      SourceSystem: "Linux",
      TimeGenerated: time(n),
      EventTime: time(n),
      Computer,
      HostName: Computer,
      Facility: "auth",
      SeverityLevel: "info",
      ProcessName: "sshd",
      SyslogMessage: `Failed password for root from 203.0.113.${n} port 51542 ssh2`,
      Type: "Syslog",
    })),
    (t, text) => t.pipeline.importSentinelLinux("c1", text, opts),
  ],
  [
    "auditd",
    (host, n) =>
      `node=${host} type=SYSCALL msg=audit(177762960${n}.000:${n}): arch=c000003e syscall=59 success=yes exit=0 pid=${n} uid=0 comm="id" exe="/usr/bin/id"`,
    (t, text) => t.pipeline.importAuditd("c1", text, opts),
  ],
  [
    "journald",
    lines((_HOSTNAME, n) => ({
      __REALTIME_TIMESTAMP: `171720000000000${n}`,
      __CURSOR: `s=${n}`,
      PRIORITY: "6",
      MESSAGE: `Failed password for root from 203.0.113.${n} port 51542 ssh2`,
      SYSLOG_IDENTIFIER: "sshd",
      _HOSTNAME,
      _COMM: "sshd",
    })),
    (t, text) => t.pipeline.importJournald("c1", text, opts),
  ],
  [
    "Falco",
    lines((hostname, n) => ({
      time: time(n),
      rule: `Synthetic rule ${n}`,
      priority: "Warning",
      output: "A shell was spawned",
      hostname,
      output_fields: { "proc.name": "bash" },
    })),
    (t, text) => t.pipeline.importSysdig("c1", text, opts),
  ],
  [
    "native sysdig",
    lines((host, n) => ({
      "evt.num": n,
      "evt.time": time(n),
      "evt.type": "execve",
      "evt.dir": "<",
      "evt.hostname": host,
      "container.name": `app${n}`,
      "proc.name": "bash",
      "evt.info": `step ${n}`,
    })),
    (t, text) => t.pipeline.importSysdig("c1", text, opts),
  ],
  [
    "Suricata",
    lines((host, n) => ({
      timestamp: time(n),
      event_type: "alert",
      host,
      src_ip: "192.0.2.5",
      src_port: 51000 + n,
      dest_ip: "203.0.113.9",
      dest_port: 443,
      proto: "TCP",
      alert: { signature: `synthetic signature ${n}`, signature_id: 2027000 + n, severity: 1 },
    })),
    (t, text) => t.pipeline.importNetwork("c1", text, opts),
  ],
  [
    "Security Onion",
    lines((host, n) => ({
      _id: `so${n}`,
      _Source: "Security Onion Alerts",
      "@timestamp": time(n),
      "event.module": "suricata",
      "event.severity_label": "high",
      "rule.name": `synthetic rule ${n}`,
      "observer.name": host,
      "source.ip": "192.0.2.5",
      "destination.ip": "203.0.113.9",
    })),
    (t, text) => t.pipeline.importSecurityOnion("c1", text, opts),
  ],
  ["CrowdStrike", lines(falconRow), (t, text) => t.pipeline.importCrowdstrike("c1", text, opts)],
  [
    "ECAR",
    lines((hostname, n) => ({
      timestamp_ms: 1715688049745 + n,
      id: `00000000-0000-0000-0000-00000000000${n}`,
      hostname,
      object: "PROCESS",
      action: "CREATE",
      properties: { command_line: `id ${n}`, image_path: "/usr/bin/id" },
    })),
    (t, text) => t.pipeline.importEcar("c1", text, opts),
  ],
  [
    "Hayabusa",
    lines((Computer, n) => ({
      Timestamp: `2026-05-01 10:0${n}:00.000 +00:00`,
      Computer,
      Channel: "Sysmon",
      EventID: 1,
      Level: "high",
      RuleTitle: `Synthetic rule ${n}`,
      Details: { Proc: "C:\\Windows\\System32\\cmd.exe" },
    })),
    (t, text) => t.pipeline.importHayabusa("c1", text, opts),
  ],
  ["SIEM", lines(siemRow), (t, text) => t.pipeline.importSiem("c1", text, opts)],
  [
    "SIEM JSON Lines from disk",
    lines(siemRow),
    async (t, text) =>
      t.pipeline.importWindowsLogFile("c1", "siem", await fromDisk(t, text, "siem.ndjson"), opts),
  ],
  ["Elastic auditd documents", lines(elasticAudit), (t, text) => t.pipeline.importSiem("c1", text, opts)],
  ["Wazuh", lines(wazuhAlert), (t, text) => t.pipeline.importWazuh("c1", text, opts)],
  [
    "a declarative importer",
    (host, n) =>
      `${time(n)},${host},ProcessCreated,tool${n}.exe,High,abc12${n},203.0.113.9,ACME,alice,T1059.001`,
    (t, text) => t.pipeline.importDeclarative("c1", MDE_HEADER + text, { ...opts, importer: mdeImporter() }),
  ],
  ["EVTX XML", xmlEvent, (t, text) => t.pipeline.importEvtxXml("c1", `<Events>${text}</Events>`, opts)],
  [
    "EVTX XML from disk",
    xmlEvent,
    async (t, text) =>
      t.pipeline.importWindowsLogFile(
        "c1",
        "evtxxml",
        await fromDisk(t, `<Events>${text}</Events>`, "Security.xml"),
        opts,
      ),
  ],
];

const importLine = (s: InvestigationState): string =>
  s.timeline.map((e) => e.description).find((d) => / import\b/.test(d)) ?? "";

describe.each(ROUTES)("%s import line", (_name, make, run) => {
  it("counts the hosts of a file that holds two", async () => {
    const line = importLine(await run(await tempCase(), [make(A, 1), make(A, 2), make(B, 3)].join("\n")));
    expect(line).toContain("(2 hosts)");
    expect(line).not.toContain("(host ");
  });

  it("names the host of a file that holds one", async () => {
    const line = importLine(await run(await tempCase(), [make(A, 1), make(A, 2)].join("\n")));
    expect(line).toContain(`(host ${A})`);
  });
});

describe("the hosts of the whole file", () => {
  it("Wazuh: counts a host whose only alert is below the level kept", async () => {
    const t = await tempCase();
    const text = ndjson([wazuhAlert(A, 1), wazuhAlert(B, 2, 1)]);
    expect(importLine(await t.pipeline.importWazuh("c1", text, opts))).toContain("(2 hosts)");
  });

  it("Wazuh: counts a host whose alert an earlier export already brought in", async () => {
    const t = await tempCase();
    await t.pipeline.importWazuh("c1", ndjson([wazuhAlert(B, 1)]), opts);
    const text = ndjson([wazuhAlert(B, 1), wazuhAlert(A, 2)]);
    const s = await t.pipeline.importWazuh("c1", text, { ...opts, label: "second.json", idPrefix: "hn2" });
    expect(s.timeline.map((e) => e.description).filter((d) => d.includes("(2 hosts)"))).toHaveLength(1);
  });

  it("CrowdStrike: counts a host whose event an earlier export already brought in", async () => {
    const t = await tempCase();
    await t.pipeline.importCrowdstrike("c1", ndjson([falconRow(B, 1)]), opts);
    const text = ndjson([falconRow(B, 1), falconRow(A, 2)]);
    const s = await t.pipeline.importCrowdstrike("c1", text, {
      ...opts,
      label: "second.json",
      idPrefix: "hn2",
    });
    expect(s.forensicTimeline).toHaveLength(2); // the overlap is still counted once
    expect(s.timeline.map((e) => e.description).filter((d) => d.includes("(2 hosts)"))).toHaveLength(1);
  });

  it("SIEM: counts the hosts of Elastic audit documents and other records together", async () => {
    const t = await tempCase();
    const text = ndjson([elasticAudit(A, 1), siemRow(B, 2)]);
    expect(importLine(await t.pipeline.importSiem("c1", text, opts))).toContain("(2 hosts)");
  });

  it("a renamed machine is one host under its current name", async () => {
    const OLD = "ACME-WS09";
    const renamed: Row = {
      Event: {
        System: {
          Provider: { "#attributes": { Name: "EventLog" } },
          EventID: 6011,
          Channel: "System",
          Computer: A,
          TimeCreated: { "#attributes": { SystemTime: time(5) } },
        },
        EventData: { Data: [OLD, A] },
      },
    };
    const t = await tempCase();
    const text = JSON.stringify([sigmaHit(OLD, 1), sigmaHit(A, 6), renamed]);
    expect(importLine(await t.pipeline.importChainsaw("c1", text, opts))).toContain(`(host ${A})`);
  });
});

describe("import notes", () => {
  it("print the host through hostNote, never a parser's busiest host directly", () => {
    const dir = fileURLToPath(new URL("../../src/analysis/ingest", import.meta.url));
    const direct = readdirSync(dir)
      .filter((f) => f.endsWith(".ts"))
      .filter((f) => /\(host \$\{/.test(readFileSync(join(dir, f), "utf8")));
    expect(direct).toEqual([]);
  });
});
