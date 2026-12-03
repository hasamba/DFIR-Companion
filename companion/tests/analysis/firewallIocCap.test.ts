import { describe, it, expect } from "vitest";
import { parseFortigateLog } from "../../src/analysis/fortigateImport.js";

// #3296: the IOC list from a FortiGate / PAN-OS import is capped (maxIocs). Allowed traffic adds no
// IOCs, and when more eligible IOCs exist than slots, the ones seen on the most severe rows survive —
// a threat/IPS observation before routine traffic or a log-in at the same severity. While the list
// fits, first-seen order is kept. Synthetic FortiOS lines, RFC 5737 addresses, made-up names.
const DEV = 'devname="FGT-EDGE-01" devid="FG100FTK00000001" vd="root"';
const at = (sec: number) => {
  const d = new Date(Date.UTC(2026, 10, 30, 10, 0, sec));
  const iso = d.toISOString();
  return `date=${iso.slice(0, 10)} time=${iso.slice(11, 19)} ${DEV} eventtime=${d.getTime()}000000 tz="+0000"`;
};
// Inbound deny from a public address to an internal one: one public IOC, Low, routine traffic.
const deny = (sec: number, src: string) =>
  `${at(sec)} logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=${src} srcport=40001 dstip=10.0.0.10 dstport=3389 proto=6 action="deny" policyid=0 service="RDP"`;
const allow = (sec: number, dst: string) =>
  `${at(sec)} logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.20.30.40 srcport=51234 dstip=${dst} dstport=443 proto=6 action="accept" policyid=12 service="HTTPS"`;
// Inbound IPS hit from a public address to an internal one: one public IOC, device severity.
const ips = (sec: number, src: string, severity = "critical") =>
  `${at(sec)} logid="0419016384" type="utm" subtype="ips" eventtype="signature" level="alert" severity="${severity}" srcip=${src} srcport=55000 dstip=10.0.0.1 dstport=443 action="dropped" proto=6 attack="Example.Exploit.Attempt"`;
const sslFail = (sec: number, ip: string) =>
  `${at(sec)} logid="0101039426" type="event" subtype="vpn" level="alert" logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" remip=${ip} user="alice" reason="sslvpn_login_permission_denied"`;
const tunnelUp = (sec: number, ip: string) =>
  `${at(sec)} logid="0101039947" type="event" subtype="vpn" level="information" logdesc="SSL VPN tunnel up" action="tunnel-up" tunneltype="ssl-tunnel" remip=${ip} user="alice" reason="tunnel established"`;

const values = (text: string[], maxIocs?: number) =>
  parseFortigateLog(text.join("\n"), maxIocs ? { maxIocs } : {}).iocs.map((i) => i.value);

describe("firewall import IOC cap (#3296)", () => {
  it("lets no allowed-traffic destination take a slot from a later threat address", () => {
    const flood = Array.from({ length: 50 }, (_, i) => allow(i % 60, `203.0.113.${i + 1}`));
    expect(values([...flood, ips(59, "198.51.100.77")], 1)).toEqual(["198.51.100.77"]);
  });

  it("keeps the most severe observations when the eligible IOCs overflow the cap", () => {
    const denies = Array.from({ length: 20 }, (_, i) => deny(i, `203.0.113.${i + 1}`));
    expect(values([...denies, ips(30, "198.51.100.77"), ips(31, "198.51.100.78", "high")], 2)).toEqual([
      "198.51.100.77",
      "198.51.100.78",
    ]);
  });

  it("puts a threat observation before routine traffic at the same severity", () => {
    expect(values([deny(1, "203.0.113.1"), ips(2, "198.51.100.77", "low")], 1)).toEqual(["198.51.100.77"]);
  });

  it("promotes an address first seen on a deny when a later threat row observes it", () => {
    const rows = [
      deny(1, "198.51.100.77"),
      deny(2, "203.0.113.2"),
      deny(3, "203.0.113.3"),
      ips(9, "198.51.100.77"),
    ];
    expect(values(rows, 1)).toEqual(["198.51.100.77"]);
  });

  it("ranks a VPN address by its brute-force-escalated log-in (Medium)", () => {
    const fails = [10, 11, 12, 13, 14].map((s) => sslFail(s, "198.51.100.7"));
    const rows = [deny(1, "203.0.113.1"), ...fails, tunnelUp(30, "198.51.100.7")];
    expect(values(rows, 1)).toEqual(["198.51.100.7"]);
  });

  it("keeps first-seen order when the list fits under the cap", () => {
    expect(values([deny(1, "203.0.113.1"), ips(2, "198.51.100.77"), deny(3, "203.0.113.3")])).toEqual([
      "203.0.113.1",
      "198.51.100.77",
      "203.0.113.3",
    ]);
  });

  it("treats a forward session closed by a UTM block as blocked traffic (Low, listed)", () => {
    const blocked = allow(1, "203.0.113.9").replace('action="accept"', 'action="close" utmaction="block"');
    const r = parseFortigateLog(blocked);
    expect(r.events[0].severity).toBe("Low");
    expect(r.iocs.map((i) => i.value)).toEqual(["203.0.113.9"]);
    // and it never folds into the same counted row as an ordinary closed session
    const plain = allow(2, "203.0.113.9").replace('action="accept"', 'action="close"');
    expect(parseFortigateLog([blocked, plain].join("\n")).events).toHaveLength(2);
  });

  it("gives a permitted web-filter row (ftgd_allow) no IOC slot", () => {
    const permitted = `${at(1)} logid="0316013057" type="utm" subtype="webfilter" eventtype="ftgd_allow" level="notice" srcip=10.20.30.40 srcport=51000 dstip=203.0.113.50 dstport=443 action="passthrough" hostname="cdn.example.test" cat=52 catdesc="Information Technology"`;
    expect(values([permitted, ips(2, "198.51.100.77", "low")], 1)).toEqual(["198.51.100.77"]);
    expect(values([permitted])).toEqual([]);
  });

  it("never lists a private IPv6 endpoint (it cannot take a public address's slot)", () => {
    const v6 = ips(2, "198.51.100.77").replace("dstip=10.0.0.1", "dstip=fd12:3456:789a::2");
    expect(values([v6], 1)).toEqual(["198.51.100.77"]);
  });

  it("still lists the endpoints of an IPS row the device graded informational", () => {
    expect(values([ips(1, "198.51.100.77", "informational")])).toEqual(["198.51.100.77"]);
  });
});
