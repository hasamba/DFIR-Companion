import { describe, it, expect } from "vitest";
import {
  looksLikeFortigate,
  parseFortigateKv,
  parseFortigateLog,
  parseFortigateLogProgress,
  FORTIGATE_SOURCE,
} from "../../src/analysis/fortigateImport.js";
import { parseLoginEvent } from "../../src/analysis/loginGraph.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";

// Synthetic FortiOS 7.x log lines in the device's own key=value shape. Addresses are RFC 5737,
// device names and users are made up.
const DEV = 'devname="FGT-EDGE-01" devid="FG100FTK00000001" vd="root"';
const at = (sec: number) => {
  const d = new Date(Date.UTC(2026, 10, 30, 10, 0, sec));
  const iso = d.toISOString();
  return `date=${iso.slice(0, 10)} time=${iso.slice(11, 19)} ${DEV} eventtime=${d.getTime()}000000 tz="+0000"`;
};
const sslFail = (sec: number, user = "alice", ip = "198.51.100.7") =>
  `${at(sec)} logid="0101039426" type="event" subtype="vpn" level="alert" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" tunnelid=0 remip=${ip} user="${user}" group="N/A" dst_host="N/A" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"`;
const tunnelUp = (sec: number, user = "alice", ip = "198.51.100.7") =>
  `${at(sec)} logid="0101039947" type="event" subtype="vpn" level="information" logdesc="SSL VPN tunnel up" action="tunnel-up" tunneltype="ssl-tunnel" tunnelid=1846018945 remip=${ip} tunnelip=10.212.134.200 user="${user}" group="vpn-users" dst_host="N/A" reason="tunnel established" msg="SSL tunnel established"`;
const adminFail = (sec: number) =>
  `${at(sec)} logid="0100032002" type="event" subtype="system" level="alert" logdesc="Admin login failed" sn="0" user="admin" ui="https(203.0.113.40)" method="https" srcip=203.0.113.40 dstip=192.0.2.1 action="login" status="failed" reason="passwd_invalid" msg="Administrator admin login failed from https(203.0.113.40) because of invalid password"`;
const trafficAccept = (sec: number, dst = "203.0.113.10") =>
  `${at(sec)} logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.20.30.40 srcport=51234 srcintf="port2" srcintfrole="lan" dstip=${dst} dstport=443 dstintf="wan1" dstintfrole="wan" sessionid=4412 proto=6 action="close" policyid=12 policytype="policy" service="HTTPS" dstcountry="Reserved" srccountry="Reserved" trandisp="snat" duration=61 sentbyte=2140 rcvdbyte=18324 sentpkt=14 rcvdpkt=19 appcat="unscanned"`;
const trafficDeny = (sec: number) =>
  `${at(sec)} logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=203.0.113.66 srcport=40001 srcintf="wan1" dstip=192.0.2.10 dstport=3389 dstintf="port2" sessionid=4413 proto=6 action="deny" policyid=0 policytype="policy" service="RDP" sentbyte=0 rcvdbyte=0`;
const ips = (sec: number) =>
  `${at(sec)} logid="0419016384" type="utm" subtype="ips" eventtype="signature" level="alert" severity="critical" srcip=203.0.113.77 srcport=55000 dstip=192.0.2.1 dstport=443 sessionid=4414 action="dropped" proto=6 service="HTTPS" attack="Fortinet.FortiOS.SSL.VPN.Heap.Buffer.Overflow" attackid=52020 ref="http://www.fortinet.com/ids/VID52020" msg="web_misc: Fortinet.FortiOS.SSL.VPN.Heap.Buffer.Overflow" crscore=50 craction=4096 crlevel="critical"`;

const logins = (events: SiemEvent[]) =>
  events
    .map((e) => ({
      e,
      p: parseLoginEvent({ ...e, relatedFindingIds: [], sourceScreenshots: [] }),
    }))
    .filter((x) => x.p);

describe("looksLikeFortigate", () => {
  it("claims bare, <PRI>-prefixed, RFC 3164 and RFC 5424 framed key=value lines", () => {
    const body = [sslFail(1), tunnelUp(2), trafficAccept(3)];
    expect(looksLikeFortigate(body.join("\n"))).toBe(true);
    expect(looksLikeFortigate(body.map((l) => `<189>${l}`).join("\n"))).toBe(true);
    expect(looksLikeFortigate(body.map((l) => `<189>Nov 30 10:00:01 FGT-EDGE-01 ${l}`).join("\n"))).toBe(
      true,
    );
    expect(
      looksLikeFortigate(body.map((l) => `<189>1 2026-11-30T10:00:01Z FGT-EDGE-01 - - - - ${l}`).join("\n")),
    ).toBe(true);
  });
  it("does not claim Cisco ASA, plain syslog, auditd or free text", () => {
    expect(
      looksLikeFortigate(
        "<166>May 14 19:00:02 fw01 %ASA-6-302013: Built outbound TCP connection 1 for inside:10.0.0.1/1 (10.0.0.1/1) to outside:203.0.113.5/443 (203.0.113.5/443)",
      ),
    ).toBe(false);
    expect(
      looksLikeFortigate("Jan  1 10:00:00 host-a sshd[123]: Accepted password for alice from 198.51.100.7"),
    ).toBe(false);
    expect(looksLikeFortigate("type=USER_LOGIN msg=audit(1700000000.123:42): pid=1 uid=0")).toBe(false);
    expect(looksLikeFortigate("hello world\nkey=value")).toBe(false);
  });
});

describe("parseFortigateKv", () => {
  it("reads quoted and bare values, escaped quotes, and ignores the syslog header", () => {
    const kv = parseFortigateKv(`<189>Nov 30 10:00:01 FGT-EDGE-01 a=1 b="two words" c="say \\"hi\\"" d=`);
    expect(kv).toEqual({ a: "1", b: "two words", c: 'say "hi"', d: "" });
  });
});

describe("parseFortigateLog — VPN log-ins", () => {
  it("maps a failed SSL VPN login to a structured failed logon (user, remote address, gateway)", () => {
    const r = parseFortigateLog(sslFail(1));
    expect(r.events).toHaveLength(1);
    const e = r.events[0];
    expect(e.severity).toBe("Low");
    expect(e.asset).toBe("FGT-EDGE-01");
    expect(e.srcIp).toBe("198.51.100.7");
    expect(e.timestamp).toBe("2026-11-30T10:00:01.000Z");
    expect(e.sources).toEqual([FORTIGATE_SOURCE]);
    const [{ p }] = logins(r.events);
    expect(p).toMatchObject({
      account: "alice",
      host: "FGT-EDGE-01",
      outcome: "failed",
      sourceIp: "198.51.100.7",
    });
    expect(r.iocs).toContainEqual(expect.objectContaining({ type: "ip", value: "198.51.100.7" }));
  });

  it("maps tunnel-up to a successful logon", () => {
    const r = parseFortigateLog(tunnelUp(5));
    const [{ p }] = logins(r.events);
    expect(p).toMatchObject({ account: "alice", host: "FGT-EDGE-01", outcome: "success" });
    expect(r.events[0].severity).toBe("Low");
  });

  it("maps an admin login failure (srcip) to a failed logon", () => {
    const [{ p }] = logins(parseFortigateLog(adminFail(1)).events);
    expect(p).toMatchObject({ account: "admin", outcome: "failed", sourceIp: "203.0.113.40" });
  });

  it("escalates a success that follows a burst of failures from the same address (brute force)", () => {
    const lines = [1, 2, 3, 4, 5].map((s) => sslFail(s)).concat(tunnelUp(30));
    const r = parseFortigateLog(lines.join("\n"));
    const hit = r.events.find((e) => e.severity === "Medium")!;
    expect(hit).toBeDefined();
    expect(hit.mitreTechniques).toContain("T1110.001");
    expect(hit.description).toMatch(/after 5 failed attempts from 198\.51\.100\.7/);
    // the failures stay one counted Low row
    const fails = r.events.find((e) => e.severity === "Low")!;
    expect(fails.count).toBe(5);
  });

  it("does not escalate a success with too few prior failures or from a different address", () => {
    const lines = [1, 2]
      .map((s) => sslFail(s))
      .concat([3, 4, 5].map((s) => sslFail(s, "alice", "203.0.113.9")));
    const r = parseFortigateLog([...lines, tunnelUp(30)].join("\n"));
    expect(r.events.some((e) => e.severity === "Medium")).toBe(false);
  });
});

describe("parseFortigateLog — traffic and threat rows", () => {
  it("maps allowed traffic to an Info network event with addresses, ports, action and bytes", () => {
    const r = parseFortigateLog(trafficAccept(1));
    const e = r.events[0];
    expect(e.severity).toBe("Info");
    expect(e).toMatchObject({ srcIp: "10.20.30.40", dstIp: "203.0.113.10", port: 443, asset: "FGT-EDGE-01" });
    expect(e.description).toContain("10.20.30.40:51234 → 203.0.113.10:443");
    expect(e.description).toContain("close");
    expect(e.description).toMatch(/sent 2140b, received 18324b/);
    // #3296: an allowed flow is routine telemetry — its addresses stay on the event, not the IOC list.
    expect(r.iocs).toEqual([]);
  });

  it("keeps both public endpoints of an allowed flow on the event but out of the IOC list (#3296)", () => {
    const r = parseFortigateLog(trafficAccept(1).replace("srcip=10.20.30.40", "srcip=198.51.100.20"));
    expect(r.events[0]).toMatchObject({ srcIp: "198.51.100.20", dstIp: "203.0.113.10", severity: "Info" });
    expect(r.iocs).toEqual([]);
  });

  it("grades denied traffic Low", () => {
    expect(parseFortigateLog(trafficDeny(1)).events[0].severity).toBe("Low");
  });

  it("keeps the device's own IPS severity", () => {
    const e = parseFortigateLog(ips(1)).events[0];
    expect(e.severity).toBe("Critical");
    expect(e.description).toContain("Fortinet.FortiOS.SSL.VPN.Heap.Buffer.Overflow");
    expect(e.description).toContain("dropped");
  });

  it("aggregates repeated identical traffic and keeps a non-FortiGate line as its own Info row", () => {
    const r = parseFortigateLog([trafficAccept(1), trafficAccept(2), "garbage line", ""].join("\n"));
    expect(r.events).toHaveLength(2);
    expect(r.events.find((e) => e.description.includes("FortiGate traffic"))?.count).toBe(2);
    const other = r.events.find((e) => e.description.includes("garbage line"))!;
    expect(other.severity).toBe("Info");
    expect(r.total).toBe(3);
  });

  it("a syslog server file that mixes devices keeps the other hosts' lines with syslog grading", () => {
    const ssh =
      "<38>Nov 30 10:00:09 bastion-01 sshd[4242]: Failed password for invalid user admin from 203.0.113.9 port 41022 ssh2";
    const r = parseFortigateLog([sslFail(1), trafficAccept(2), ssh].join("\n"));
    const kept = r.events.find((e) => e.description.includes("sshd"))!;
    expect(kept).toBeDefined();
    expect(kept.severity).toBe("Low"); // the syslog importer's auth-failure grade
    expect(kept.asset).toBe("bastion-01");
  });

  it("keeps another host's ssh lines from two addresses apart (#4204)", () => {
    const ssh = (ip: string) =>
      `<38>Nov 30 10:00:09 bastion-01 sshd[4242]: Failed password for dana from ${ip} port 41022 ssh2`;
    const r = parseFortigateLog(
      [trafficAccept(2), ssh("203.0.113.10"), ssh("198.51.100.20"), ssh("203.0.113.10")].join("\n"),
    );
    const rows = r.events.filter((e) => e.description.includes("sshd"));
    expect(rows.map((e) => [e.labelAddresses?.[0].address, e.count ?? 1])).toEqual([
      ["203.0.113.10", 2],
      ["198.51.100.20", 1],
    ]);
  });

  it("keeps another host's ssh lines for two numbered accounts apart (#4223)", () => {
    const ssh = (account: string) =>
      `<38>Nov 30 10:00:09 bastion-01 sshd[4242]: Failed password for ${account} from 203.0.113.10 port 41022 ssh2`;
    const r = parseFortigateLog([trafficAccept(2), ssh("ops1"), ssh("ops2"), ssh("ops1")].join("\n"));
    const rows = r.events.filter((e) => e.description.includes("sshd"));
    expect(rows.map((e) => [/for (\S+) from/.exec(e.description)?.[1], e.count ?? 1])).toEqual([
      ["ops1", 2],
      ["ops2", 1],
    ]);
  });

  it("falls back to date/time/tz when eventtime is missing", () => {
    const line = `date=2026-11-30 time=12:00:00 ${DEV} tz="+0200" logid="0000000013" type="traffic" subtype="forward" srcip=10.0.0.1 srcport=1 dstip=203.0.113.1 dstport=80 proto=6 action="accept" sentbyte=1 rcvdbyte=2`;
    expect(parseFortigateLog(line).events[0].timestamp).toBe("2026-11-30T10:00:00.000Z");
  });
});

describe("parseFortigateLogProgress", () => {
  it("yields the same result as the sync parser", async () => {
    const text = [sslFail(1), tunnelUp(2), trafficAccept(3), ips(4)].join("\n");
    const a = parseFortigateLog(text);
    const b = await parseFortigateLogProgress(text);
    expect(b.events.map((e) => e.description)).toEqual(a.events.map((e) => e.description));
  });
});
