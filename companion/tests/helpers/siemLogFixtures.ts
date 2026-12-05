// Synthetic SIEM and host-log records for the #3361 part B2 ledger tests: Wazuh, Security Onion,
// journald, auditd, Hayabusa and Chainsaw. Each builder takes the record's index `k` (its minute in
// the hour from 2026-03-01T11:00Z). Documentation addresses only (RFC 5737), example.test names.

const HOUR_START = Date.UTC(2026, 2, 1, 11, 0, 0);
const at = (k: number) => new Date(HOUR_START + k * 60_000);
const iso = (k: number) => at(k).toISOString();
const range = (from: number, to: number) => Array.from({ length: to - from }, (_, i) => from + i);

/** One Wazuh alert (rule 5712, sshd brute force on web01). */
export const wazuhAlert = (k: number) => ({
  timestamp: iso(k).replace("Z", "+0000"),
  rule: {
    level: 10,
    description: "sshd: brute force trying to get access to the system.",
    id: "5712",
    groups: ["syslog", "sshd"],
  },
  agent: { id: "001", name: "web01.example.test" },
  manager: { name: "wazuh-manager" },
  id: `1772362800.${1000 + k}`,
  data: { srcip: "198.51.100.7", dstuser: "root" },
  full_log: `sshd[${2000 + k}]: Failed password for root from 198.51.100.7 port ${40000 + k} ssh2`,
});
export const wazuhExport = (from: number, to: number) =>
  range(from, to)
    .map((k) => JSON.stringify(wazuhAlert(k)))
    .join("\n");
export const wazuhApiExport = (from: number, to: number) =>
  JSON.stringify({
    data: { affected_items: range(from, to).map(wazuhAlert), total_affected_items: to - from },
  });

/** One Security Onion alert document as the console forwards it (flat ECS keys, `_id`/`_index`). */
export const securityOnionDoc = (k: number) => ({
  _id: `soDoc${String(k).padStart(4, "0")}`,
  _index: "so-ids-2026.03.01",
  _Source: "Security Onion Alerts",
  "@timestamp": iso(k),
  "rule.name": "ET SCAN Potential SSH Scan",
  "event.severity_label": "medium",
  "event.module": "suricata",
  "source.ip": "198.51.100.7",
  "source.port": String(40000 + k),
  "destination.ip": "192.0.2.10",
  "destination.port": "22",
  "observer.name": "so-sensor01",
});
export const securityOnionExport = (from: number, to: number) =>
  range(from, to)
    .map((k) => JSON.stringify(securityOnionDoc(k)))
    .join("\n");

/** One journald entry (`journalctl -o json`): an sshd failed password for root. */
export const journaldEntry = (k: number) => ({
  __CURSOR: `s=0a1b2c3d4e5f;i=${(0x1000 + k).toString(16)};b=9f8e7d6c;m=${k};t=${at(k).getTime() * 1000};x=1`,
  __REALTIME_TIMESTAMP: String(at(k).getTime() * 1000),
  _BOOT_ID: "9f8e7d6c5b4a39281706f5e4d3c2b1a0",
  _HOSTNAME: "web01",
  _TRANSPORT: "syslog",
  PRIORITY: "6",
  SYSLOG_IDENTIFIER: "sshd",
  _COMM: "sshd",
  _EXE: "/usr/sbin/sshd",
  MESSAGE: `Failed password for root from 198.51.100.7 port ${40000 + k} ssh2`,
});
export const journaldExport = (from: number, to: number) =>
  range(from, to)
    .map((k) => JSON.stringify(journaldEntry(k)))
    .join("\n");

/** One auditd event: SYSCALL + EXECVE of `curl http://evil.example.test`, serial 500+k. */
export const auditdEvent = (k: number) => {
  const stamp = `msg=audit(${Math.floor(at(k).getTime() / 1000)}.123:${500 + k})`;
  return [
    `type=SYSCALL ${stamp}: arch=c000003e syscall=59 success=yes exit=0 ppid=900 pid=${1000 + k} auid=1000 uid=1000 gid=1000 euid=1000 tty=pts0 ses=3 comm="curl" exe="/usr/bin/curl" key="exec"`,
    `type=EXECVE ${stamp}: argc=2 a0="curl" a1="http://evil.example.test"`,
  ].join("\n");
};
export const auditdExport = (from: number, to: number) => range(from, to).map(auditdEvent).join("\n");

/** One Hayabusa JSONL row: a Failed Logon (4625) on WS01, record 7000+k. */
export const hayabusaRow = (k: number) => ({
  Timestamp: `2026-03-01 ${iso(k).slice(11, 19)}.000 +00:00`,
  RuleTitle: "Failed Logon - Incorrect Password",
  Level: "low",
  Computer: "WS01.example.test",
  Channel: "Security",
  EventID: 4625,
  RecordID: 7000 + k,
  Details: { Type: "3 - NETWORK", TgtUser: "alice", SrcComp: "-", SrcIP: "198.51.100.7", LID: "0x0" },
});
export const hayabusaExport = (from: number, to: number) =>
  range(from, to)
    .map((k) => JSON.stringify(hayabusaRow(k)))
    .join("\n");

/** One Chainsaw hunt detection over a 4625 record on WS01, record 7000+k. */
export const chainsawDetection = (k: number) => ({
  group: "Sigma",
  kind: "individual",
  name: "Failed Logon From Public IP",
  level: "medium",
  timestamp: iso(k),
  tags: ["attack.initial_access", "attack.t1078"],
  authors: ["example"],
  document: {
    kind: "evtx",
    path: "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
    data: {
      Event: {
        System: {
          Provider: { "#attributes": { Name: "Microsoft-Windows-Security-Auditing" } },
          EventID: 4625,
          EventRecordID: 7000 + k,
          Channel: "Security",
          Computer: "WS01.example.test",
          TimeCreated: { "#attributes": { SystemTime: iso(k) } },
        },
        EventData: {
          TargetUserName: "alice",
          LogonType: 3,
          IpAddress: "198.51.100.7",
          IpPort: "0",
          WorkstationName: "-",
        },
      },
    },
  },
});
export const chainsawExport = (from: number, to: number) =>
  JSON.stringify(range(from, to).map(chainsawDetection));
