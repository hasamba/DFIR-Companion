import { describe, expect, it } from "vitest";
import { classifySample, sampleTimes, typeFromName } from "../../src/analysis/dropReviewClassify.js";
import { sampleHead } from "../../src/analysis/dropReviewSample.js";
import {
  adviceFor,
  DROP_REVIEW_TYPES,
  dropReviewType,
  lacksAuditLogs,
  PART_FIRST_MIN_BYTES,
} from "../../src/analysis/dropReviewTypes.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";

// #4334: one invented sample per log type. Shapes follow the vendors' public documentation.
const T = "2026-03-01T08:00:00Z";
const json = (...rows: object[]): string => rows.map((r) => JSON.stringify(r)).join("\n");
const gcp = (log: string, more: object = {}): object => ({
  ...{ logName: `projects/acme-lab/logs/${log}`, timestamp: T, insertId: "a1" },
  ...{ resource: { type: "generic", labels: {} }, textPayload: "x", ...more },
});
const table = (Type: string, more: object = {}): object => ({ Type, TimeGenerated: T, ...more });
const elastic = (dataset: string, more: object = {}): object => ({
  _index: "logs",
  _source: { "@timestamp": T, data_stream: { dataset }, ...more },
});

const typeOf = (relpath: string, text = ""): string =>
  typeFromName(relpath) ??
  classifySample({ relpath, head: sampleHead(text, false), later: [], detectKind: detectImportKind });

const audit = "cloudaudit.googleapis.com%2Factivity";
const SAMPLES: [string, string, string][] = [
  ["alerts", "a.json", json(table("SecurityAlert"), table("SecurityIncident"))],
  ["alerts", "falco.json", json({ rule: "Shell in container", priority: "Notice", output: "x", time: T })],
  ["cloud-audit", "a.json", json(gcp(audit, { protoPayload: { serviceName: "iam.googleapis.com" } }))],
  [
    "cloud-audit",
    "a.json",
    JSON.stringify({
      Records: [{ eventSource: "iam.amazonaws.com", eventName: "CreateUser", eventTime: T }],
    }),
  ],
  ["cloud-audit", "AzureActivity.csv", "TimeGenerated,OperationName,Caller\n" + `${T},write,alice`],
  [
    "signins",
    "a.json",
    json(table("SigninLogs"), table("AADNonInteractiveUserSignInLogs"), table("AuditLogs")),
  ],
  ["m365", "a.json", json(table("OfficeActivity"))],
  ["mail", "a.json", json(table("EmailEvents"))],
  ["graph", "a.json", json(table("MicrosoftGraphActivityLogs"))],
  ["endpoint", "a.json", json({ time: T, category: "AdvancedHunting-DeviceProcessEvents", properties: {} })],
  ["windows", "a.json", json(elastic("windows.sysmon_operational"), elastic("system.security"))],
  ["windows", "a.json", json({ Channel: "Security", EventID: 4624, TimeCreated: T })],
  ["windows", "Security.evtx", ""],
  [
    "pstranscript",
    "t.txt",
    "**********************\nWindows PowerShell transcript start\nStart time: 20260301080000\n",
  ],
  ["linux", "audit.log", 'type=SYSCALL msg=audit(1772352000.123:42): arch=c000003e syscall=59 comm="id"'],
  [
    "linux",
    "auth.log",
    "Mar  1 08:00:00 web01 sshd[812]: Accepted publickey for alice\nMar  1 08:00:01 web01 CRON[9]: x",
  ],
  ["syslog", "messages", "Mar  1 08:00:00 web01 kernel: eth0 up\nMar  1 08:00:01 web01 dhclient[9]: bound"],
  ["syslog", "a.json", json(gcp("serialconsole.googleapis.com%2Fserial_port_1_output"))],
  ["k8s", "a.json", json(gcp(audit, { protoPayload: { serviceName: "k8s.io" } }))],
  ["k8s", "a.json", json(gcp("events"), gcp("kubelet"))],
  [
    "k8s",
    "a.json",
    json({ apiVersion: "audit.k8s.io/v1", kind: "Event", verb: "get", stage: "ResponseComplete" }),
  ],
  ["database", "a.json", json({ time: T, category: "SQLSecurityAuditEvents" })],
  ["firewall", "a.json", json({ time: T, category: "ApplicationGatewayFirewallLog" })],
  ["storage", "a.json", json(table("StorageBlobLogs"))],
  [
    "storage",
    "a.json",
    json(
      gcp("cloudaudit.googleapis.com%2Fdata_access", {
        protoPayload: { serviceName: "storage.googleapis.com" },
      }),
    ),
  ],
  [
    "netalerts",
    "eve.json",
    json({ timestamp: T, event_type: "flow", flow_id: 1 }, { timestamp: T, event_type: "alert", flow_id: 2 }),
  ],
  [
    "netalerts",
    "fast.log",
    "03/01/2026-08:00:00.1  [**] [1:2000001:1] TEST rule [**] [Priority: 1] {TCP} 10.0.0.5:1 -> 10.0.0.6:80",
  ],
  ["settings", "a.json", json({ Name: "r1", Mailbox: "alice", ForwardTo: "bob" })],
  [
    "web",
    "u_ex.log",
    "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time cs-uri-stem\n2026-03-01 08:00:00 /",
  ],
  ["web", "access.log", '10.0.0.5 - - [01/Mar/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "-"'],
  [
    "proxy",
    "squid.log",
    "1772352000.123    50 10.0.0.5 TCP_MISS/200 512 GET http://acme.example/ - DIRECT/10.0.0.6 text/html",
  ],
  ["flows", "a.json", json(gcp("compute.googleapis.com%2Fvpc_flows"))],
  ["zeek", "conn.log", "#separator \\x09\n#path\tconn\n#fields\tts\tuid\n1772352000.1\tC1"],
  ["dns", "a.json", json(table("DNSQueryLogs"))],
  ["container", "a.json", json(gcp("stdout"), gcp("stderr"))],
  ["health", "a.json", json(table("Heartbeat"), table("AzureMetrics"))],
  ["health", "a.json", json(elastic("elastic_agent.filebeat"), elastic("system.cpu"))],
  ["health", "stats.json", json({ timestamp: T, event_type: "stats", stats: {} })],
  [
    "inventory",
    "a.json",
    JSON.stringify([
      { id: "/subscriptions/0/resourceGroups/lab/providers/x/y", type: "x/y", location: "west", name: "vm" },
    ]),
  ],
  ["pcap", "net.pcapng", ""],
  ["disk", "host.vmem", ""],
  ["records", "README.md", ""],
  ["records", "sha256sums.txt", ""],
  ["archives", "host.zip", ""],
  ["archives", "logs.tar.gz", ""],
  ["screenshots", "a.png", ""],
  [
    "tools",
    "hayabusa.csv",
    "Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details\n" + `${T},R,high,WS1,Sec,1,1,x`,
  ],
  ["mixed", "a.json", json(gcp("stdout"), gcp(audit, { protoPayload: {} }))],
  ["mixed", "a.json", json(gcp("stdout"), { hello: "world" })],
  ["mixed", "notes.txt", "some words\nand more words\n"],
];

describe("the log type of a dropped file", () => {
  it.each(SAMPLES)("%s: %s", (expected, relpath, text) => {
    expect(typeOf(relpath, text)).toBe(expected);
  });

  it("reads the name under .gz, in any folder", () => {
    expect(typeOf("day1/net.pcap.gz")).toBe("pcap");
    expect(typeOf("day1\\SigninLogs.json.gz", json({ user: "alice" }))).toBe("signins");
  });

  it("covers every type with a sample, a label and a reason", () => {
    const sampled = new Set(SAMPLES.map(([t]) => t));
    const byFolder = ["velo-hunt", "triage"]; // a hunt is known by its folders; triage by its importer
    expect(
      DROP_REVIEW_TYPES.map((t) => t.id).filter((id) => !sampled.has(id) && !byFolder.includes(id)),
    ).toEqual([]);
    for (const t of DROP_REVIEW_TYPES) expect(t.label && t.reason).toBeTruthy();
  });

  it("never says that a file has no value", () => {
    for (const t of DROP_REVIEW_TYPES) expect(t.reason).not.toMatch(/useless|worthless|no value|noise/i);
  });

  it("says that an unopened file is an archive (#4345)", () => {
    expect(dropReviewType("archives").reason).toBe(
      "Not opened for this review. Triage collections often arrive as archives",
    );
  });

  // The card appends ". <first>" to a reason on "part" rows.
  it("ends no reason with a period", () => {
    for (const t of DROP_REVIEW_TYPES) expect(t.reason.endsWith("."), t.id).toBe(false);
  });
});

// #4340: one importer reads every Google Cloud log, so its name does not make a file an audit log.
describe("Google Cloud logs that are not audit logs", () => {
  const entry = (log: string, type: string, more: object = {}): string =>
    json(gcp(log, { resource: { type, labels: {} }, ...more }));

  it.each([
    ["container", "stdout", "k8s_container"],
    ["container", "example-app", "k8s_container"],
    ["mixed", "example-agent", "k8s_node"],
    ["mixed", "example-agent", "gce_instance"],
    ["mixed", "example-app", "cloud_run_revision"],
    ["mixed", "example-cloudaudit", "gce_instance"],
    ["container", "ops-agent-health", "k8s_container"], // an app can use any name: only the VM's agent waits
    ["mixed", "ops-agent-health", "cloud_run_revision"],
    ["health", "ops-agent-health", "gce_instance"],
    ["health", "ops-agent-health-checks", "gce_instance"],
  ])("%s: %s on %s", (expected, log, resource) => {
    expect(typeOf("a.json", entry(log, resource))).toBe(expected);
  });

  it("leaves the warning about missing audit logs on", () => {
    const types = [entry("example-app", "k8s_container"), entry("example-agent", "gce_instance")];
    expect(lacksAuditLogs(types.map((text) => typeOf("a.json", text)))).toBe(true);
  });

  it("keeps the type of audit logs and of requests", () => {
    const service = (serviceName: string): object => ({ protoPayload: { serviceName } });
    const access = "cloudaudit.googleapis.com%2Fdata_access";
    expect(typeOf("a.json", json(gcp(audit, service("compute.googleapis.com"))))).toBe("cloud-audit");
    expect(typeOf("a.json", json(gcp(access, service("cloudsql.googleapis.com"))))).toBe("database");
    expect(typeOf("a.json", entry("example-app", "k8s_container", { httpRequest: { status: 200 } }))).toBe(
      "web",
    );
  });

  it("reads an export that left the resource out the same way", () => {
    const payload = { "@type": "type.googleapis.com/google.cloud.audit.AuditLog" };
    const row = { logName: "projects/acme-lab/logs/custom-export", timestamp: T, protoPayload: payload };
    expect(typeOf("a.json", json(row))).toBe("mixed");
  });

  it.each(["app", "ops-agent-health"])("does not claim another product's record at /var/logs/%s", (log) => {
    const row = { "@timestamp": T, logName: `/var/logs/${log}`, event: { dataset: "nginx.access" } };
    expect(typeOf("a.json", json(row))).toBe("web");
  });
});

describe("the advice", () => {
  it("imports a small part-first type whole", () => {
    expect(adviceFor("container", PART_FIRST_MIN_BYTES - 1)).toBe("import");
    expect(adviceFor("container", PART_FIRST_MIN_BYTES)).toBe("part");
    expect(adviceFor("pcap", 1)).toBe("later");
    expect(adviceFor("mixed", 1e12)).toBe("import");
    expect(dropReviewType("from-another-version").id).toBe("mixed");
  });
  it("knows when a drop has no audit or endpoint log", () => {
    expect(lacksAuditLogs(["container", "flows"])).toBe(true);
    expect(lacksAuditLogs(["container", "cloud-audit"])).toBe(false);
  });
});

describe("the times of a sample", () => {
  const times = (text: string) => sampleTimes([sampleHead(text, false)]);
  it("gives the first and last, whatever the order in the file", () => {
    expect(times(json({ time: "2026-03-02T00:00:00Z" }, { time: "2026-03-01T00:00:00+02:00" }))).toEqual({
      from: "2026-02-28T22:00:00Z",
      to: "2026-03-02T00:00:00Z",
    });
    expect(times('10.0.0.5 - - [01/Mar/2026:08:00:00 +0100] "GET / HTTP/1.1" 200 1').from).toBe(
      "2026-03-01T07:00:00Z",
    );
    expect(times("type=SYSCALL msg=audit(1772352000.123:42): x").from).toBe("2026-03-01T08:00:00.123Z");
  });
  it("gives none rather than a guess", () => {
    expect(times("Mar  1 08:00:00 web01 kernel: up")).toEqual({ from: "", to: "" });
    expect(times(json({ id: 5 }))).toEqual({ from: "", to: "" });
  });
});
