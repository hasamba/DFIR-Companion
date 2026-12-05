import { PANOS_FIELDS } from "../../src/analysis/panosFields.js";
import type { LineRecordLedger } from "../../src/analysis/lineRecordGate.js";
import type { RecordVerdict, SourceRecordMember } from "../../src/analysis/cloudRecordStore.js";
import type { CloudRecordIdentity } from "../../src/analysis/cloudRecordIdentity.js";
import { recordProvenance } from "../../src/analysis/ingest/cloudRecordIngest.js";

// #3294 synthetic log lines for the five gated importers, one builder per format, all on 2026-03-01.
// Users are example.test, addresses RFC 5737 / RFC 1918, device names made up.

const pad = (n: number) => String(n).padStart(2, "0");
const iso = (h: number, m: number, s = 0) => new Date(Date.UTC(2026, 2, 1, h, m, s)).toISOString();

const FORTI_DEV = 'devname="FGT-EDGE-01" devid="FG100FTK00000001" vd="root"';
const fortiAt = (h: number, m: number, s = 0) => {
  const d = new Date(iso(h, m, s));
  return `date=2026-03-01 time=${pad(h)}:${pad(m)}:${pad(s)} ${FORTI_DEV} eventtime=${d.getTime()}000000 tz="+0000"`;
};
export const fortiFail = (h: number, m: number, s = 0, ip = "198.51.100.7") =>
  `${fortiAt(h, m, s)} logid="0101039426" type="event" subtype="vpn" level="alert" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" tunnelid=0 remip=${ip} user="alice@example.test" group="N/A" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"`;
export const fortiSuccess = (h: number, m: number, s = 0, ip = "198.51.100.7") =>
  `${fortiAt(h, m, s)} logid="0101039947" type="event" subtype="vpn" level="information" logdesc="SSL VPN tunnel up" action="tunnel-up" tunneltype="ssl-tunnel" tunnelid=1846018945 remip=${ip} tunnelip=10.212.134.200 user="alice@example.test" group="vpn-users" reason="tunnel established" msg="SSL tunnel established"`;

function panosRecord(type: string, values: Record<string, string>): string {
  return PANOS_FIELDS[type]
    .map((n) => {
      if (n === "futureuse0") return "1";
      if (n === "type") return type;
      if (n === "serial") return "013201000001";
      const v = values[n] ?? "";
      return /[",]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
    })
    .join(",");
}
export const panosGp = (
  h: number,
  m: number,
  status: "failure" | "success" = "failure",
  ip = "198.51.100.7",
) => {
  const t = `2026/03/01 ${pad(h)}:${pad(m)}:00`;
  return panosRecord("GLOBALPROTECT", {
    receivetime: t,
    subtype: "globalprotect",
    generatedtime: t,
    vsys: "vsys1",
    eventid: "gateway-auth",
    stage: "login",
    authmethod: "LDAP",
    tunneltype: "IPSec",
    srcuser: "alice@example.test",
    machinename: "LAPTOP-0042",
    publicip: ip,
    privateip: "10.99.0.12",
    status,
    error: status === "failure" ? "Authentication failed: Invalid username or password" : "",
    portal: "GP-Portal",
    gateway: "GP-Gateway-01",
    devicename: "PA-EDGE-01",
  });
};

export const asaDeny = (h: number, m: number, src = "198.51.100.7") =>
  `<164>Mar  1 ${pad(h)}:${pad(m)}:00 fw01 %ASA-4-106023: Deny tcp src outside:${src}/60228 dst inside:10.30.10.27/22 by access-group "outside_in" [0x0, 0x0]`;

export const syslogFail = (h: number, m: number, s = 0, ip = "198.51.100.7") =>
  `<38>1 ${iso(h, m, s)} host-a sshd 900 - - Failed password for alice from ${ip} port 22 ssh2`;
export const syslogAccept = (h: number, m: number, s = 0, ip = "198.51.100.7") =>
  `<38>1 ${iso(h, m, s)} host-a sshd 901 - - Accepted password for alice from ${ip} port 22 ssh2`;
export const syslogInfo = (h: number, m: number, s = 0) =>
  `<30>1 ${iso(h, m, s)} host-a cron 77 - - session opened for user root`;

export const zeekConn = (uid: string, ts: number, sent: number, extra: Record<string, unknown> = {}) =>
  JSON.stringify({
    ts,
    uid,
    "id.orig_h": "10.0.5.20",
    "id.orig_p": 51000,
    "id.resp_h": "198.51.100.7",
    "id.resp_p": 443,
    proto: "tcp",
    orig_bytes: sent,
    resp_bytes: 100,
    orig_pkts: 10,
    resp_pkts: 4,
    duration: 1.5,
    ...extra,
  });

/** Every `step` minutes from h1:00 up to (not including) h2:00. */
export function everyMinutes(h1: number, h2: number, step: number, line: (h: number, m: number) => string) {
  const out: string[] = [];
  for (let t = h1 * 60; t < h2 * 60; t += step) out.push(line(Math.floor(t / 60), t % 60));
  return out;
}

/**
 * A ledger fake for parser-level tests: `known` keys are duplicates, everything else is new. Every
 * classified identity is recorded in `seen`, so one parse's keys can be the next parse's `known`.
 */
export function fakeLedger(
  known: ReadonlySet<string> = new Set(),
  verdictOf?: (id: CloudRecordIdentity) => RecordVerdict,
) {
  const seen: CloudRecordIdentity[] = [];
  const members: SourceRecordMember[] = [];
  const ledger: LineRecordLedger = {
    provenance: recordProvenance("log-t", members),
    async classify(ids) {
      seen.push(...ids);
      return ids.map((id) => verdictOf?.(id) ?? (known.has(id.key) ? "duplicate" : "new"));
    },
  };
  return { ledger, seen, members, keys: () => new Set(seen.map((s) => s.key)) };
}
