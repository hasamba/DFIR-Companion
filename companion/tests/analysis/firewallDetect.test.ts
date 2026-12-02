import { describe, it, expect } from "vitest";
import { detectImportKind, detectImportKindEx } from "../../src/analysis/importDetect.js";

// #3237: FortiGate and PAN-OS are detected as their own kinds, with confidence, ahead of the generic
// syslog / CSV / AI-log fallbacks — and nothing that used to route elsewhere moves. Synthetic lines.
const FGT = [
  'date=2026-11-30 time=10:00:01 devname="FGT-EDGE-01" devid="FG100FTK00000001" eventtime=1764496801000000000 tz="+0000" logid="0101039426" type="event" subtype="vpn" level="alert" vd="root" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" remip=198.51.100.7 user="alice" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"',
  'date=2026-11-30 time=10:00:02 devname="FGT-EDGE-01" devid="FG100FTK00000001" eventtime=1764496802000000000 tz="+0000" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.20.30.40 srcport=51234 dstip=203.0.113.10 dstport=443 proto=6 action="close" service="HTTPS" sentbyte=2140 rcvdbyte=18324',
  'date=2026-11-30 time=10:00:03 devname="FGT-EDGE-01" devid="FG100FTK00000001" eventtime=1764496803000000000 tz="+0000" logid="0101039947" type="event" subtype="vpn" level="information" vd="root" logdesc="SSL VPN tunnel up" action="tunnel-up" tunneltype="ssl-tunnel" remip=198.51.100.7 user="alice"',
];
const PAN_TRAFFIC =
  "1,2026/11/30 10:00:01,013201000001,TRAFFIC,end,2560,2026/11/30 10:00:01,10.20.30.40,203.0.113.10,198.51.100.200,203.0.113.10,allow-web,,,ssl,vsys1,trust,untrust,ethernet1/2,ethernet1/1,fwd,2026/11/30 10:00:01,1001,1,51234,443,40000,443,0x400000,tcp,allow,20464,2140,18324,30,2026/11/30 09:59:59,2,any,0,7001,0x0,10.0.0.0-10.255.255.255,United States,0,14,16,tcp-fin,0,0,0,0,vsys1,PA-EDGE-01,from-policy,,";
const PAN_GP =
  "1,2026/11/30 10:00:02,013201000001,GLOBALPROTECT,globalprotect,2560,2026/11/30 10:00:02,vsys1,gateway-auth,login,LDAP,IPSec,alice@example.test,US,LAPTOP-0042,198.51.100.7,,10.99.0.12,,host-1,,6.2.1,Windows,10.0,1,,Authentication failed,,failure,,0,on-demand,0,GP-Portal,7002,0x0,2026-11-30T10:00:02.123+00:00,,,0,,GP-Gateway-01,0,0,0,0,vsys1,PA-EDGE-01,1";
const PAN_EXPORT = [
  '"Domain","Receive Time","Serial #","Type","Threat/Content Type","Generate Time","Source address","Destination address","Rule","Source User","Application","Source Port","Destination Port","IP Protocol","Action","Bytes Sent","Bytes Received","Device Name"',
  '"1","2026/11/30 10:00:01","013201000001","TRAFFIC","end","2026/11/30 10:00:01","10.20.30.41","203.0.113.20","allow-web","","ssl","50000","443","tcp","allow","1000","2000","PA-EDGE-02"',
].join("\n");

describe("detectImportKind — FortiGate (#3237)", () => {
  it("bare key=value lines", () => {
    expect(detectImportKind("fgt.log", FGT.join("\n"))).toBe("fortigate");
  });
  it("behind a <PRI>, an RFC 3164 header and an RFC 5424 header — never the plain syslog importer", () => {
    expect(detectImportKind("fgt.log", FGT.map((l) => `<189>${l}`).join("\n"))).toBe("fortigate");
    expect(
      detectImportKind("syslog", FGT.map((l) => `<189>Nov 30 10:00:01 FGT-EDGE-01 ${l}`).join("\n")),
    ).toBe("fortigate");
    expect(
      detectImportKind(
        "syslog.log",
        FGT.map((l) => `<189>1 2026-11-30T10:00:01Z FGT-EDGE-01 - - - - ${l}`).join("\n"),
      ),
    ).toBe("fortigate");
  });
  it("a single line, with confidence", () => {
    expect(detectImportKindEx("one.txt", FGT[0])).toEqual({ kind: "fortigate", confident: true });
  });
});

describe("detectImportKind — PAN-OS (#3237)", () => {
  it("syslog CSV, bare and behind syslog headers — never the AI CSV importer or plain syslog", () => {
    const body = [PAN_TRAFFIC, PAN_GP];
    expect(detectImportKind("pan.log", body.join("\n"))).toBe("panos");
    expect(detectImportKind("pan.csv", body.join("\n"))).toBe("panos");
    expect(
      detectImportKind("syslog", body.map((l) => `<14>Nov 30 10:00:01 PA-EDGE-01 ${l}`).join("\n")),
    ).toBe("panos");
    expect(
      detectImportKind(
        "syslog.log",
        body.map((l) => `<14>1 2026-11-30T10:00:01Z PA-EDGE-01 - - - - ${l}`).join("\n"),
      ),
    ).toBe("panos");
  });
  it("a CSV export with a header row, with confidence", () => {
    expect(detectImportKindEx("traffic_export.csv", PAN_EXPORT)).toEqual({ kind: "panos", confident: true });
  });
});

describe("detectImportKind — existing routes unchanged (#3237)", () => {
  it("Cisco ASA stays asa", () => {
    const log = [
      "<166>May 15 06:42:06 fw01 %ASA-6-302013: Built outbound TCP connection 1 for inside:10.30.20.30/45083 (198.51.100.1/1) to outside:203.0.113.40/443 (203.0.113.40/443)",
      "<164>May 15 06:42:11 fw01 %ASA-4-106023: Deny tcp src inside:10.30.10.27/60228 dst outside:203.0.113.41/23",
    ].join("\n");
    expect(detectImportKind("fw.log", log)).toBe("asa");
  });
  it("plain syslog stays syslog", () => {
    const log = [
      "Jan  1 00:00:01 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2",
      "Jan  1 00:00:02 host sshd[1]: Failed password for admin from 203.0.113.9 port 22 ssh2",
      "Jan  1 00:00:03 host CRON[42]: pam_unix(cron:session): session opened for user root",
    ].join("\n");
    expect(detectImportKind("syslog.log", log)).toBe("syslog");
  });
  it("a generic CSV and a free-text log are not claimed", () => {
    expect(
      detectImportKind(
        "x.csv",
        "time,user,action,devname\n2026-11-30,alice,login,fw1\n2026-11-30,bob,logout,fw1",
      ),
    ).not.toMatch(/fortigate|panos/);
    expect(detectImportKind("app.log", "app started\nlogid=1 type=x\nprocessing")).toBe("log");
  });
  it("auditd stays auditd", () => {
    const log =
      "type=USER_LOGIN msg=audit(1700000000.123:42): pid=1 uid=0 auid=0 ses=1 msg='op=login acct=\"root\" res=failed'";
    expect(detectImportKind("audit.log", log)).toBe("auditd");
  });
});
